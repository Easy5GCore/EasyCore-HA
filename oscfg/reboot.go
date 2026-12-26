package oscfg

import (
	"errors"
	"fmt"
)

// Role is the node's place in a pair.
type Role string

// Roles.
const (
	RoleSingle  Role = "single"
	RoleStandby Role = "standby"
	RoleActive  Role = "active"
)

// Power actions.
const (
	Reboot   = "reboot"
	Shutdown = "shutdown"
)

// PowerRequest is POST /system/reboot or /system/shutdown.
type PowerRequest struct {
	Action string `json:"-"`
	// SwitchFirst on an active node: switch over, wait until the peer is
	// active, then act.
	SwitchFirst bool `json:"switch_first"`
	// Force acts on an active node without switching first (a service gap).
	Force bool `json:"force"`
}

// PowerDecision says what the agent does.
type PowerDecision struct {
	// SwitchOverFirst: switch over and wait for the peer before acting.
	SwitchOverFirst bool
	// RecordPowerOff: tell EasyManager only the hypervisor can start the node
	// again (a shutdown).
	RecordPowerOff bool
}

// ErrActiveNeedsSwitch refuses a power action on an active node.
var ErrActiveNeedsSwitch = errors.New("this node is the active one of its pair: pass switch_first to hand over first, or force to accept the gap")

// CheckPower applies the reboot policy to a request.
//
//   - single and standby nodes act at once;
//   - an active node needs switch_first or force; with both, switch_first wins;
//   - switch_first on a single node has no peer to hand over to and is refused.
func CheckPower(role Role, req PowerRequest) (PowerDecision, error) {
	if req.Action != Reboot && req.Action != Shutdown {
		return PowerDecision{}, fmt.Errorf("unknown power action %q", req.Action)
	}
	d := PowerDecision{RecordPowerOff: req.Action == Shutdown}
	switch role {
	case RoleSingle:
		if req.SwitchFirst {
			return d, errors.New("switch_first needs a pair: this node has no peer")
		}
	case RoleStandby:
	case RoleActive:
		switch {
		case req.SwitchFirst:
			d.SwitchOverFirst = true
		case req.Force:
		default:
			return PowerDecision{}, ErrActiveNeedsSwitch
		}
	default:
		return PowerDecision{}, fmt.Errorf("unknown role %q", role)
	}
	return d, nil
}

// Updates is the node's OS update policy. A reboot is never automatic: the
// renderers write Automatic-Reboot "false" and needrestart in list-only mode
// whatever the settings; EasyManager offers the rolling reboot.
type Updates struct {
	// SecurityAuto installs the Ubuntu security updates by itself (never
	// reboots).
	SecurityAuto bool `json:"security_auto"`
}

// Paths of the update policy files.
const (
	PathUnattended  = "/etc/apt/apt.conf.d/52easycore-updates"
	PathNeedrestart = "/etc/needrestart/conf.d/50-easycore.conf"
)

// Render returns the apt and needrestart policy files.
func (u Updates) Render() []File {
	auto := "0"
	if u.SecurityAuto {
		auto = "1"
	}
	apt := Header[:len(Header)-1] + "\n" +
		"APT::Periodic::Update-Package-Lists \"1\";\n" +
		"APT::Periodic::Unattended-Upgrade \"" + auto + "\";\n" +
		"Unattended-Upgrade::Automatic-Reboot \"false\";\n" +
		"Unattended-Upgrade::Allowed-Origins {\n\t\"${distro_id}:${distro_codename}-security\";\n};\n"
	nr := Header + "# List services to restart; never restart them or reboot on our own.\n$nrconf{restart} = 'l';\n$nrconf{kernelhints} = -1;\n"
	return []File{
		{Path: PathUnattended, Mode: 0o644, Content: apt},
		{Path: PathNeedrestart, Mode: 0o644, Content: nr},
	}
}
