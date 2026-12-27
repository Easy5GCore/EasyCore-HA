// Package oscfg is the one contract for the operating-system settings every
// Easy5GCore node offers through its API: host name, resolvers, time (time zone
// and chrony sources), the management NIC (systemd-networkd), the reboot
// policy, the nftables firewall, the operator sysctl file, the swap file and
// storage growth plans, SSH access (sshd drop-in, users, authorized keys) and
// syslog shipping.
//
// Everything here is a pure function. A product's agent, EasyManager's helper
// or the ePDG's root API calls Validate, then Render, and writes the returned
// Files itself (as root, atomically, with the right owner). Nothing in the
// package reads or writes the host, so the tests need no root and compare the
// output with golden files.
//
// The management NIC change has a protocol of its own (see Window): the new
// address is bound while the old one still works, the caller must confirm on
// the NEW address within the window, and an unconfirmed change is reverted.
package oscfg

import (
	"errors"
	"fmt"
	"strings"
)

// Header is the first line of every rendered file.
const Header = "# Managed by Easy5GCore (oscfg). Changes made here are overwritten by the API.\n"

// File is one file to write. Path is absolute on the node.
type File struct {
	Path    string `json:"path"`
	Mode    uint32 `json:"mode"` // permission bits, for example 0o644
	Content string `json:"content"`
}

// Paths the renderers produce.
const (
	PathHostname     = "/etc/hostname"
	PathHosts        = "/etc/hosts"
	PathResolved     = "/etc/systemd/resolved.conf.d/50-easycore.conf"
	PathChronySource = "/etc/chrony/sources.d/50-easycore.sources"
	PathChronyConf   = "/etc/chrony/conf.d/50-easycore.conf"
	PathManagement   = "/etc/systemd/network/10-easycore-mgmt.network"
)

// Settings is the whole contract. A nil part is not managed and renders
// nothing.
type Settings struct {
	Host       *Host       `json:"host,omitempty"`
	Resolvers  *Resolvers  `json:"resolvers,omitempty"`
	Time       *Time       `json:"time,omitempty"`
	Management *Management `json:"management,omitempty"`
	Updates    *Updates    `json:"updates,omitempty"`
}

// Validate checks every part present, naming the part in the error.
func (s Settings) Validate() error {
	var errs []error
	if s.Host != nil {
		if err := s.Host.Validate(); err != nil {
			errs = append(errs, fmt.Errorf("host: %w", err))
		}
	}
	if s.Resolvers != nil {
		if err := s.Resolvers.Validate(); err != nil {
			errs = append(errs, fmt.Errorf("resolvers: %w", err))
		}
	}
	if s.Time != nil {
		if err := s.Time.Validate(); err != nil {
			errs = append(errs, fmt.Errorf("time: %w", err))
		}
	}
	if s.Management != nil {
		if err := s.Management.Validate(); err != nil {
			errs = append(errs, fmt.Errorf("management: %w", err))
		}
	}
	return errors.Join(errs...)
}

// Render validates and returns the files for every part present, in a fixed
// order.
func (s Settings) Render() ([]File, error) {
	if err := s.Validate(); err != nil {
		return nil, err
	}
	var out []File
	if s.Host != nil {
		out = append(out, s.Host.Render()...)
	}
	if s.Resolvers != nil {
		out = append(out, s.Resolvers.Render())
	}
	if s.Time != nil {
		out = append(out, s.Time.Render()...)
	}
	if s.Management != nil {
		out = append(out, s.Management.Render())
	}
	if s.Updates != nil {
		out = append(out, s.Updates.Render()...)
	}
	return out, nil
}

func join(l []string) string { return strings.Join(l, " ") }
