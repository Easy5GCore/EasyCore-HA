package ha

import (
	"context"
	"fmt"
	"log/slog"
	"os"
	"sync"
	"time"

	"github.com/coreos/go-systemd/v22/daemon"
)

// The supervisor (plan 3.5): one goroutine feeds both watchdogs, the
// systemd unit watchdog (Type=notify, WatchdogSec=10s) and the softdog
// (/dev/watchdog, soft_margin=45 nowayout=0), only while
//
//	the decision loop ticked within LoopStale, AND
//	no action runs, or the running one is inside its deadline (plus the
//	grace the loop needs to act on it), AND
//	each reader (routing, health) finished an attempt, good or "unknown",
//	within ReaderAttempt.
//
// Failed readings never starve the watchdogs: on the active node they act
// through D4 only (peer eligible, frozen in maintenance), so FRR stopped
// for maintenance on the only active node reboots nothing. A clean stop
// writes the softdog's magic close; a crash or a watchdog kill does not, so
// without a restarted feeder the node reboots 45 s after the last feed.

// Watchdog is the supervisor's outlet.
type Watchdog interface {
	// Notify sends a systemd notification (READY=1, WATCHDOG=1,
	// STOPPING=1); no-op outside systemd.
	Notify(state string) error
	// OpenSoftdog opens /dev/watchdog (arms it).
	OpenSoftdog() error
	// FeedSoftdog feeds an open softdog.
	FeedSoftdog() error
	// CloseSoftdog closes it, with the magic close when clean.
	CloseSoftdog(clean bool) error
}

// rebootLoop: this many unclean armed boots within rebootWindow hold the
// softdog (the controller stays FAULT and alerts).
const (
	rebootLoop   = 3
	rebootWindow = 30 * time.Minute
)

// SoftdogDevice is the softdog's device.
const SoftdogDevice = "/dev/watchdog"

type systemWatchdog struct {
	mu sync.Mutex
	f  *os.File
}

func (w *systemWatchdog) Notify(state string) error {
	_, err := daemon.SdNotify(false, state)
	return err
}

func (w *systemWatchdog) OpenSoftdog() error {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.f != nil {
		return nil
	}
	f, err := os.OpenFile(SoftdogDevice, os.O_WRONLY, 0)
	if err != nil {
		return err
	}
	w.f = f
	return nil
}

func (w *systemWatchdog) FeedSoftdog() error {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.f == nil {
		return nil
	}
	_, err := w.f.Write([]byte{'1'})
	return err
}

func (w *systemWatchdog) CloseSoftdog(clean bool) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.f == nil {
		return nil
	}
	if clean {
		_, _ = w.f.Write([]byte{'V'})
	}
	err := w.f.Close()
	w.f = nil
	return err
}

// sysrqReboot reboots the host at once.
func sysrqReboot() error {
	return os.WriteFile("/proc/sysrq-trigger", []byte("b"), 0o200)
}

// bootGuard runs at start: it records this boot, counts the unclean armed
// boots of the last rebootWindow and arms the softdog unless they reach
// rebootLoop (then FAULT until the window passes).
func (c *Controller) bootGuard() {
	now := wall(c.clock.Now())
	c.mu.Lock()
	defer c.mu.Unlock()
	var kept []bootRecord
	unclean := 0
	var newest time.Time
	seen := false
	for _, b := range c.st.Boots {
		if now.Sub(b.At) > rebootWindow {
			continue
		}
		if b.Boot == c.cfg.BootID {
			seen = true
			b.Clean = false
		} else if !b.Clean {
			unclean++
			newest = maxTime(newest, b.At)
		}
		kept = append(kept, b)
	}
	if unclean >= rebootLoop {
		c.held = true
		c.heldTill = newest.Add(rebootWindow)
		c.wd.Softdog = "held"
		c.st.Boots = kept
		c.saveLocked()
		c.log.Error("reboot-loop guard: unclean boots within the window; the softdog is not armed and this node stays FAULT", "unclean", unclean, "window", rebootWindow.String(), "until", c.heldTill)
		return
	}
	if !seen {
		kept = append(kept, bootRecord{Boot: c.cfg.BootID, At: now})
	}
	c.st.Boots = kept
	c.saveLocked()
	c.armLocked()
}

func (c *Controller) armLocked() {
	if err := c.cfg.Watchdog.OpenSoftdog(); err != nil {
		c.wd.Softdog = "unavailable"
		c.log.Error("the softdog is not available: only the unit watchdog guards this controller", "device", SoftdogDevice, "err", err)
		return
	}
	c.softdog = true
	c.wd.Softdog = "armed"
	c.log.Info("softdog armed", "device", SoftdogDevice)
}

// releaseHeldLocked lifts the reboot-loop guard once its window passed.
func (c *Controller) releaseHeldLocked(now time.Time) {
	if !c.held || wall(now).Before(c.heldTill) {
		return
	}
	c.held = false
	c.st.Boots = append(c.st.Boots, bootRecord{Boot: c.cfg.BootID, At: wall(now)})
	c.saveLocked()
	c.log.Warn("reboot-loop guard window passed: arming the softdog")
	c.armLocked()
}

func maxTime(a, b time.Time) time.Time {
	if b.After(a) {
		return b
	}
	return a
}

// feedableLocked is the supervisor's predicate, with why not.
func (c *Controller) feedableLocked(now time.Time) (bool, string) {
	t := c.cfg.Timers
	if d := now.Sub(c.lastTick); d > t.LoopStale {
		return false, fmt.Sprintf("the decision loop has not ticked for %s", d.Round(time.Millisecond))
	}
	if j := c.action; j != nil && now.After(j.deadline.Add(t.DeadlineGrace)) {
		return false, fmt.Sprintf("the %s is %s past its deadline", j.kind, now.Sub(j.deadline).Round(time.Second))
	}
	if d := now.Sub(c.rd.attemptAt); d > t.ReaderAttempt {
		return false, fmt.Sprintf("the routing reader has not finished an attempt for %s", d.Round(time.Second))
	}
	if d := now.Sub(c.hd.attemptAt); d > t.ReaderAttempt {
		return false, fmt.Sprintf("the health reader has not finished an attempt for %s", d.Round(time.Second))
	}
	return true, ""
}

func (c *Controller) superviseLoop(ctx context.Context) {
	t := time.NewTicker(c.cfg.Timers.Feed)
	defer t.Stop()
	for {
		c.supervise()
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// supervise is one feed (or not).
func (c *Controller) supervise() {
	now := c.clock.Now()
	c.mu.Lock()
	ok, why := c.feedableLocked(now)
	c.wd.Feeding, c.wd.Starved = ok, why
	softdog := c.softdog
	if ok {
		c.logOnceLocked("starve", slog.LevelInfo, "")
	} else {
		c.logOnceLocked("starve", slog.LevelError, "not feeding the watchdogs: "+why)
	}
	c.mu.Unlock()
	if !ok {
		return
	}
	if err := c.cfg.Watchdog.Notify("WATCHDOG=1"); err != nil {
		c.logOnce("notify", slog.LevelWarn, "systemd watchdog notification", "err", err)
	}
	if softdog {
		if err := c.cfg.Watchdog.FeedSoftdog(); err != nil {
			c.logOnce("softdog", slog.LevelError, "feeding the softdog", "err", err)
		}
	}
}

// closeWatchdogClean is the clean stop: the magic close, and this boot
// recorded clean.
func (c *Controller) closeWatchdogClean() {
	c.mu.Lock()
	armed := c.softdog
	c.softdog = false
	for i := range c.st.Boots {
		if c.st.Boots[i].Boot == c.cfg.BootID {
			c.st.Boots[i].Clean = true
		}
	}
	c.mu.Unlock()
	if armed {
		if err := c.cfg.Watchdog.CloseSoftdog(true); err != nil {
			c.log.Error("closing the softdog", "err", err)
		}
	}
}

func (c *Controller) removeFaultMarker() {
	if err := os.Remove(c.cfg.FaultMarker); err == nil {
		c.log.Info("fault exit cleared: this node holds nothing", "marker", c.cfg.FaultMarker)
	}
}
