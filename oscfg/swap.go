package oscfg

import (
	"errors"
	"fmt"
	"regexp"
	"strings"
)

// SwapPath is the one swap file the API manages.
const SwapPath = "/swapfile"

// Swap is the swap file setting.
type Swap struct {
	Enabled bool `json:"enabled"`
	SizeMB  int  `json:"size_mb,omitempty"`
	// Swappiness 0-100; nil leaves the kernel default.
	Swappiness *int `json:"swappiness,omitempty"`
}

// Validate checks the swap setting.
func (s Swap) Validate() error {
	if s.Swappiness != nil && (*s.Swappiness < 0 || *s.Swappiness > 100) {
		return errors.New("swappiness is 0-100")
	}
	if !s.Enabled {
		return nil
	}
	if s.SizeMB < 64 || s.SizeMB > 1<<20 {
		return errors.New("size_mb is 64 to 1048576")
	}
	return nil
}

// Plan returns the commands that turn the current state (a swap file of curMB, 0 when none) into the wanted one.
// The fstab edit is separate (EditFstab); the swappiness goes in the sysctl file of the caller's choosing.
func (s Swap) Plan(curMB int) ([]Cmd, error) {
	if err := s.Validate(); err != nil {
		return nil, err
	}
	var c []Cmd
	if !s.Enabled {
		if curMB > 0 {
			c = append(c, Cmd{[]string{"swapoff", SwapPath}}, Cmd{[]string{"rm", "-f", SwapPath}})
		}
		return c, nil
	}
	if curMB == s.SizeMB {
		return nil, nil
	}
	if curMB > 0 {
		c = append(c, Cmd{[]string{"swapoff", SwapPath}}, Cmd{[]string{"rm", "-f", SwapPath}})
	}
	c = append(c,
		Cmd{[]string{"fallocate", "-l", fmt.Sprintf("%dM", s.SizeMB), SwapPath}},
		Cmd{[]string{"chmod", "600", SwapPath}},
		Cmd{[]string{"mkswap", SwapPath}},
		Cmd{[]string{"swapon", SwapPath}})
	return c, nil
}

// EditFstab adds or removes the swap line, leaving every other line alone.
func EditFstab(fstab string, on bool) string {
	var out []string
	for _, l := range strings.Split(strings.TrimRight(fstab, "\n"), "\n") {
		f := strings.Fields(l)
		if len(f) >= 3 && f[0] == SwapPath && f[2] == "swap" {
			continue
		}
		out = append(out, l)
	}
	if on {
		out = append(out, SwapPath+" none swap sw 0 0")
	}
	return strings.Join(out, "\n") + "\n"
}

var devRe = regexp.MustCompile(`^/dev/[a-z0-9]+(/[A-Za-z0-9_.-]+)*$`)

// Grow is a growth of the root file system to the free space of its disk.
type Grow struct {
	// Disk is the whole disk (/dev/sda), Part the partition number, Device the file system's device
	// (/dev/sda1) and FSType ext4 or xfs. Mount is the mount point for xfs.
	Disk   string `json:"disk"`
	Part   int    `json:"part"`
	Device string `json:"device"`
	FSType string `json:"fstype"`
	Mount  string `json:"mount,omitempty"`
}

// Validate checks the growth request.
func (g Grow) Validate() error {
	if !devRe.MatchString(g.Disk) || !devRe.MatchString(g.Device) {
		return errors.New("disk and device must be device paths such as /dev/sda and /dev/sda1")
	}
	if g.Part < 1 || g.Part > 128 {
		return errors.New("partition number is 1-128")
	}
	switch g.FSType {
	case "ext4", "ext3", "ext2":
	case "xfs":
		if !strings.HasPrefix(g.Mount, "/") {
			return errors.New("xfs needs the mount point")
		}
	default:
		return fmt.Errorf("file system %q cannot be grown online here (ext4 and xfs)", g.FSType)
	}
	return nil
}

// Plan returns growpart and the file system resize.
func (g Grow) Plan() ([]Cmd, error) {
	if err := g.Validate(); err != nil {
		return nil, err
	}
	c := []Cmd{{[]string{"growpart", g.Disk, fmt.Sprint(g.Part)}}}
	if g.FSType == "xfs" {
		return append(c, Cmd{[]string{"xfs_growfs", g.Mount}}), nil
	}
	return append(c, Cmd{[]string{"resize2fs", g.Device}}), nil
}
