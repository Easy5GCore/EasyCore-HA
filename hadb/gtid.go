package hadb

import (
	"fmt"
	"strconv"
	"strings"
)

// parseGTIDs reads a MariaDB GTID list ("0-1-100,1-2-7") into the highest
// sequence number per replication domain.
func parseGTIDs(s string) (map[uint64]uint64, error) {
	out := map[uint64]uint64{}
	s = strings.TrimSpace(s)
	if s == "" {
		return out, nil
	}
	for _, g := range strings.Split(s, ",") {
		p := strings.Split(strings.TrimSpace(g), "-")
		if len(p) != 3 {
			return nil, fmt.Errorf("GTID %q: want domain-server-sequence", g)
		}
		dom, err := strconv.ParseUint(p[0], 10, 32)
		if err != nil {
			return nil, fmt.Errorf("GTID %q: %w", g, err)
		}
		if _, err := strconv.ParseUint(p[1], 10, 32); err != nil {
			return nil, fmt.Errorf("GTID %q: %w", g, err)
		}
		seq, err := strconv.ParseUint(p[2], 10, 64)
		if err != nil {
			return nil, fmt.Errorf("GTID %q: %w", g, err)
		}
		if seq > out[dom] {
			out[dom] = seq
		}
	}
	return out, nil
}

// GTIDCoversAll reports whether the position mine has reached every domain's
// sequence number in want (sequence numbers only grow within a domain, so the
// server id does not matter under gtid_strict_mode).
func GTIDCoversAll(mine, want string) (bool, error) {
	m, err := parseGTIDs(mine)
	if err != nil {
		return false, err
	}
	w, err := parseGTIDs(want)
	if err != nil {
		return false, err
	}
	for dom, seq := range w {
		if m[dom] < seq {
			return false, nil
		}
	}
	return true, nil
}
