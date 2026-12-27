package oscfg

import (
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strings"
)

// Paths of the access files.
const (
	PathSSHD = "/etc/ssh/sshd_config.d/50-easycore.conf"
)

// Access is SSH and the operator accounts.
type Access struct {
	SSH   SSH    `json:"ssh"`
	Users []User `json:"users"`
}

// SSH is the sshd drop-in.
type SSH struct {
	PasswordAuth bool `json:"password_auth"`
	// RootLogin is "no" or "prohibit-password" (key only).
	RootLogin string `json:"root_login"`
	// Port 0 keeps 22.
	Port int `json:"port,omitempty"`
}

// User is an account whose keys the API manages. An account that does not exist is created (no password).
type User struct {
	Name string `json:"name"`
	Sudo bool   `json:"sudo"`
	// Keys are authorized_keys lines (no options).
	Keys   []string `json:"keys"`
	Locked bool     `json:"locked,omitempty"`
}

var (
	userRe = regexp.MustCompile(`^[a-z_][a-z0-9_-]{0,31}$`)
	keyRe  = regexp.MustCompile(`^(ssh-ed25519|ssh-rsa|ecdsa-sha2-nistp(256|384|521)|sk-ssh-ed25519@openssh\.com|sk-ecdsa-sha2-nistp256@openssh\.com) [A-Za-z0-9+/]+={0,3}( [^\r\n]{0,80})?$`)
	// system accounts the API never manages
	reservedUsers = map[string]bool{"daemon": true, "bin": true, "sys": true, "www-data": true, "nobody": true, "easymanager": true, "frr": true, "mysql": true}
)

// Validate checks the access settings. With password login off at least one account must hold a key, or the node
// could not be reached over SSH any more.
func (a Access) Validate() error {
	if a.SSH.RootLogin != "no" && a.SSH.RootLogin != "prohibit-password" {
		return errors.New(`root_login is "no" or "prohibit-password"`)
	}
	if a.SSH.Port != 0 && (a.SSH.Port < 1 || a.SSH.Port > 65535) {
		return errors.New("port is 1-65535")
	}
	seen := map[string]bool{}
	keys := 0
	for _, u := range a.Users {
		if !userRe.MatchString(u.Name) && u.Name != "root" {
			return fmt.Errorf("%q is not an account name", u.Name)
		}
		if reservedUsers[u.Name] {
			return fmt.Errorf("%s is a system account", u.Name)
		}
		if seen[u.Name] {
			return fmt.Errorf("%s is listed twice", u.Name)
		}
		seen[u.Name] = true
		if u.Name == "root" && u.Sudo {
			return errors.New("root needs no sudo flag")
		}
		for _, k := range u.Keys {
			if !keyRe.MatchString(strings.TrimSpace(k)) {
				return fmt.Errorf("a key of %s is not a plain public key line (ssh-ed25519, ssh-rsa or ecdsa, no options)", u.Name)
			}
			if !u.Locked {
				keys++
			}
		}
	}
	if !a.SSH.PasswordAuth && keys == 0 {
		return errors.New("password login is off and no account has a key: SSH would be unreachable")
	}
	return nil
}

// Render returns the sshd drop-in and each account's authorized_keys content (account name to file content).
func (a Access) Render() (File, map[string]string, error) {
	if err := a.Validate(); err != nil {
		return File{}, nil, err
	}
	var b strings.Builder
	b.WriteString(Header)
	pw := "no"
	if a.SSH.PasswordAuth {
		pw = "yes"
	}
	fmt.Fprintf(&b, "PasswordAuthentication %s\nPermitRootLogin %s\nPubkeyAuthentication yes\nKbdInteractiveAuthentication no\n", pw, a.SSH.RootLogin)
	if a.SSH.Port != 0 {
		fmt.Fprintf(&b, "Port %d\n", a.SSH.Port)
	}
	keys := map[string]string{}
	us := append([]User(nil), a.Users...)
	sort.Slice(us, func(i, j int) bool { return us[i].Name < us[j].Name })
	for _, u := range us {
		var kb strings.Builder
		kb.WriteString(Header)
		if !u.Locked {
			for _, k := range u.Keys {
				kb.WriteString(strings.TrimSpace(k) + "\n")
			}
		}
		keys[u.Name] = kb.String()
	}
	return File{Path: PathSSHD, Mode: 0o644, Content: b.String()}, keys, nil
}

// UserCmds returns the commands that create the account when it does not exist and set its groups and lock.
func UserCmds(u User, exists bool) []Cmd {
	var c []Cmd
	if !exists && u.Name != "root" {
		c = append(c, Cmd{[]string{"useradd", "--create-home", "--shell", "/bin/bash", u.Name}})
	}
	if u.Name == "root" {
		return c
	}
	if u.Sudo {
		c = append(c, Cmd{[]string{"usermod", "-aG", "sudo", u.Name}})
	} else {
		c = append(c, Cmd{[]string{"gpasswd", "-d", u.Name, "sudo"}})
	}
	return c
}
