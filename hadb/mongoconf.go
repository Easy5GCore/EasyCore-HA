package hadb

import (
	"bytes"
	"fmt"
	"strings"

	"github.com/goccy/go-yaml"
	"github.com/goccy/go-yaml/parser"
)

// mergeMongodConf sets net.bindIp (127.0.0.1 and link, plus every address the
// file already lists) and replication.replSetName in an existing mongod.conf
// and leaves everything else, comments included, as it is. It returns the new
// content and whether it differs. A replSetName other than rs0 is an error.
func mergeMongodConf(existing []byte, link string) ([]byte, bool, error) {
	var cur struct {
		Net struct {
			BindIP string `yaml:"bindIp"`
		} `yaml:"net"`
		Replication struct {
			ReplSetName string `yaml:"replSetName"`
		} `yaml:"replication"`
	}
	if err := yaml.Unmarshal(existing, &cur); err != nil {
		return nil, false, fmt.Errorf("mongod.conf: %w", err)
	}
	if n := cur.Replication.ReplSetName; n != "" && n != ReplSet {
		return nil, false, fmt.Errorf("mongod.conf already sets replication.replSetName to %q: refusing to replace it with %q", n, ReplSet)
	}
	var addrs []string
	for _, a := range strings.Split(cur.Net.BindIP, ",") {
		if a = strings.TrimSpace(a); a != "" {
			addrs = append(addrs, a)
		}
	}
	for _, want := range []string{"127.0.0.1", link} {
		found := false
		for _, a := range addrs {
			found = found || a == want
		}
		if !found {
			addrs = append(addrs, want)
		}
	}
	bind := strings.Join(addrs, ",")

	f, err := parser.ParseBytes(existing, parser.ParseComments)
	if err != nil {
		return nil, false, fmt.Errorf("mongod.conf: %w", err)
	}
	set := func(path, section, key, value string) error {
		p, err := yaml.PathString(path)
		if err != nil {
			return err
		}
		if _, err := p.FilterFile(f); err == nil {
			return p.ReplaceWithReader(f, strings.NewReader(value))
		}
		root, _ := yaml.PathString("$." + section)
		if _, err := root.FilterFile(f); err == nil {
			return root.MergeFromReader(f, strings.NewReader(key+": "+value+"\n"))
		}
		top, _ := yaml.PathString("$")
		return top.MergeFromReader(f, strings.NewReader(section+":\n  "+key+": "+value+"\n"))
	}
	if cur.Net.BindIP != bind {
		if err := set("$.net.bindIp", "net", "bindIp", bind); err != nil {
			return nil, false, fmt.Errorf("mongod.conf net.bindIp: %w", err)
		}
	}
	if cur.Replication.ReplSetName != ReplSet {
		if err := set("$.replication.replSetName", "replication", "replSetName", ReplSet); err != nil {
			return nil, false, fmt.Errorf("mongod.conf replication.replSetName: %w", err)
		}
	}
	if cur.Net.BindIP == bind && cur.Replication.ReplSetName == ReplSet {
		return existing, false, nil
	}
	out := []byte(f.String())
	if !bytes.HasSuffix(out, []byte("\n")) {
		out = append(out, '\n')
	}
	return out, true, nil
}

// unbindMongodConf takes link out of net.bindIp (127.0.0.1 stays, and so
// does every other address and setting) after the node left its pair.
func unbindMongodConf(existing []byte, link string) ([]byte, bool, error) {
	var cur struct {
		Net struct {
			BindIP string `yaml:"bindIp"`
		} `yaml:"net"`
	}
	if err := yaml.Unmarshal(existing, &cur); err != nil {
		return nil, false, fmt.Errorf("mongod.conf: %w", err)
	}
	addrs := []string{}
	found := false
	for _, a := range strings.Split(cur.Net.BindIP, ",") {
		switch a = strings.TrimSpace(a); {
		case a == link:
			found = true
		case a != "":
			addrs = append(addrs, a)
		}
	}
	if !found {
		return existing, false, nil
	}
	if len(addrs) == 0 {
		addrs = []string{"127.0.0.1"}
	}
	f, err := parser.ParseBytes(existing, parser.ParseComments)
	if err != nil {
		return nil, false, fmt.Errorf("mongod.conf: %w", err)
	}
	p, err := yaml.PathString("$.net.bindIp")
	if err != nil {
		return nil, false, err
	}
	if err := p.ReplaceWithReader(f, strings.NewReader(strings.Join(addrs, ","))); err != nil {
		return nil, false, fmt.Errorf("mongod.conf net.bindIp: %w", err)
	}
	out := []byte(f.String())
	if !bytes.HasSuffix(out, []byte("\n")) {
		out = append(out, '\n')
	}
	return out, true, nil
}
