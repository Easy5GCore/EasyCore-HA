package main

import (
	"bufio"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"strings"

	"github.com/Easy5GCore/EasyCore-HA/ha"
	"github.com/Easy5GCore/EasyCore-HA/hanode"
	"github.com/goccy/go-yaml"
)

// cmdInit is `easycore-ha init`: it writes this node's identity (0640) and
// reads the pair key (64 hex characters) from stdin into the pair key file
// (0600). It refuses to overwrite either without -force and sets up nothing
// else: the WireGuard pair link is the deployer's.
func cmdInit(args []string, stdin io.Reader, stdout, stderr io.Writer) error {
	fs := newFlags("init", stderr)
	var (
		id       = fs.String("node", "", "this node: a or b")
		hostname = fs.String("hostname", "", "this node's host name")
		mgmt     = fs.String("management", "", "this node's management address")
		transit  = fs.String("transit", "", "this node's address on the OSPF transit network (its router ID)")
		loop     = fs.String("loopback", "", "this node's loopback /32")
		link     = fs.String("link", "", "this node's address on the pair link (ha0)")
		upstream = fs.String("upstream-rid", "", "the upstream router's OSPF router ID")
		pHost    = fs.String("peer-hostname", "", "the peer's host name")
		pMgmt    = fs.String("peer-management", "", "the peer's management address")
		pTransit = fs.String("peer-transit", "", "the peer's transit address")
		pLoop    = fs.String("peer-loopback", "", "the peer's loopback /32")
		pLink    = fs.String("peer-link", "", "the peer's pair link address")
		pWG      = fs.String("peer-wireguard-key", "", "the peer's WireGuard public key (optional; the deployer sets WireGuard up)")
		force    = fs.Bool("force", false, "overwrite an existing node identity and pair key")
		nodeFile = fs.String("node-file", hanode.Path, "where to write the node identity")
		keyFile  = fs.String("key-file", ha.PairKeyFile, "where to write the pair key")
	)
	if err := parse(fs, args); err != nil {
		return err
	}
	n, err := buildNode(*id, *hostname, *mgmt, *transit, *loop, *link, *upstream, *pHost, *pMgmt, *pTransit, *pLoop, *pLink, *pWG)
	if err != nil {
		return err
	}
	key, err := readKey(stdin)
	if err != nil {
		return err
	}
	if !*force {
		for _, p := range []string{*nodeFile, *keyFile} {
			if _, err := os.Stat(p); err == nil {
				return fmt.Errorf("%s exists: not overwriting it (use -force)", p)
			}
		}
	}
	b, err := yaml.Marshal(n)
	if err != nil {
		return err
	}
	// The key first: a node identity without a key is a node that cannot
	// run; the reverse leaves nothing that looks paired.
	if err := writeFile(*keyFile, []byte(hex.EncodeToString(key)+"\n"), 0o600, 0o700); err != nil {
		return err
	}
	if err := writeFile(*nodeFile, b, 0o640, 0o755); err != nil {
		return err
	}
	fmt.Fprintf(stdout, "Node: %s\nPeer: %s\nNode Identity: %s\nPair Key: %s\n", strings.ToUpper(string(n.ID)), strings.ToUpper(string(n.Peer.ID)), *nodeFile, *keyFile)
	return nil
}

func buildNode(id, host, mgmt, transit, loop, link, upstream, pHost, pMgmt, pTransit, pLoop, pLink, pWG string) (hanode.Node, error) {
	var errs []error
	addr := func(name, v string) netip.Addr {
		a, err := netip.ParseAddr(v)
		if err != nil || !a.Is4() {
			errs = append(errs, fmt.Errorf("-%s %q: an IPv4 address is required", name, v))
		}
		return a
	}
	n := hanode.Node{ID: hanode.ID(id), Hostname: host}
	switch n.ID {
	case hanode.A:
		n.Peer.ID = hanode.B
	case hanode.B:
		n.Peer.ID = hanode.A
	default:
		errs = append(errs, fmt.Errorf("-node %q: want a or b", id))
	}
	if host == "" || pHost == "" {
		errs = append(errs, errors.New("-hostname and -peer-hostname are required"))
	}
	n.Management, n.Transit, n.Loopback, n.Link = addr("management", mgmt), addr("transit", transit), addr("loopback", loop), addr("link", link)
	n.UpstreamRID = addr("upstream-rid", upstream)
	n.Peer.Hostname = pHost
	n.Peer.Management, n.Peer.Transit = addr("peer-management", pMgmt), addr("peer-transit", pTransit)
	n.Peer.Loopback, n.Peer.Link = addr("peer-loopback", pLoop), addr("peer-link", pLink)
	n.Peer.WireGuardKey = pWG
	if len(errs) > 0 {
		return n, errors.Join(errs...)
	}
	if err := n.Validate(); err != nil {
		return n, err
	}
	return n, nil
}

// readKey reads the 32-byte pair key as 64 hex characters from r.
func readKey(r io.Reader) ([]byte, error) {
	line, err := bufio.NewReader(io.LimitReader(r, 4096)).ReadString('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return nil, err
	}
	k, err := hex.DecodeString(strings.TrimSpace(line))
	if err != nil || len(k) != ha.KeySize {
		return nil, fmt.Errorf("pair key: want %d bytes as %d hex characters on standard input", ha.KeySize, 2*ha.KeySize)
	}
	return k, nil
}

// writeFile writes atomically with the given mode, creating the directory.
func writeFile(path string, b []byte, mode, dirMode os.FileMode) error {
	if err := os.MkdirAll(filepath.Dir(path), dirMode); err != nil {
		return err
	}
	f, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+".tmp-")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if err := f.Chmod(mode); err != nil {
		f.Close()
		return err
	}
	if _, err := f.Write(b); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return os.Rename(f.Name(), path)
}
