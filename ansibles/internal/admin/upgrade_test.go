package admin

import (
	"encoding/json"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/m1keru/tools/ansibles/internal/coord"
	"github.com/m1keru/tools/ansibles/internal/netmap"
	"github.com/m1keru/tools/ansibles/internal/node"
)

// upgradeHosts reports each node's program version; --upgrade moves a node
// to "v2" unless it is stuck.
type upgradeHosts struct {
	*fakeHosts
	byHost   map[string]string // ssh target -> node name
	versions map[string]string
	seen     map[string]time.Time // last report; only a node that came back reports anew
	stuck    string
}

func (u *upgradeHosts) Run(t Target, cmd string, stdin []byte) ([]byte, error) {
	name := u.byHost[t.SSH]
	switch {
	case strings.Contains(cmd, "--upgrade"):
		u.fakeHosts.calls = append(u.fakeHosts.calls, call{t.SSH, cmd, ""})
		if name != u.stuck {
			u.versions[name] = "v2"
			u.seen[name] = u.seen[name].Add(time.Minute)
		}
		return nil, nil
	case strings.Contains(cmd, "--rollback"):
		u.fakeHosts.calls = append(u.fakeHosts.calls, call{t.SSH, cmd, ""})
		return nil, nil
	case strings.Contains(cmd, "coord status"):
		st := node.Status{MapVersion: u.coordMap, RosterVersion: u.coordRos}
		for n, v := range u.versions {
			st.Nodes = append(st.Nodes, coord.NodeStatus{Node: n, Version: v, MapVersion: u.coordMap, LastSeen: u.seen[n]})
		}
		b, _ := json.Marshal(st)
		return b, nil
	}
	return u.fakeHosts.Run(t, cmd, stdin)
}

func upgradeNetwork(t *testing.T) (Env, *upgradeHosts) {
	f := &fakeHosts{t: t}
	u := &upgradeHosts{fakeHosts: f, byHost: map[string]string{}, versions: map[string]string{}, seen: map[string]time.Time{}}
	e := env(t, f)
	e.SSH = u
	f.prepare("a", netmap.RoleExit, "203.0.113.1", true)
	f.prepare("r", netmap.RoleEntry, "192.0.2.7", false)
	f.prepare("b", netmap.RoleExit, "203.0.113.2", false)
	for _, o := range []NodeAddOpts{exitOpts("a", "203.0.113.1", true),
		{Name: "r", Role: netmap.RoleEntry, Address: "192.0.2.7", Host: Host{SSH: "root@192.0.2.7"}, Hoster: "lab"},
		exitOpts("b", "203.0.113.2", false)} {
		u.byHost[o.Host.SSH] = o.Name
		u.versions[o.Name] = "v1"
		u.seen[o.Name] = time.Unix(1000, 0) // the node has reported once
		if err := NodeAdd(e, o); err != nil {
			t.Fatalf("%s: %v", o.Name, err)
		}
	}
	f.calls = nil
	return e, u
}

func (u *upgradeHosts) order(what string) []string {
	var names []string
	for _, c := range u.fakeHosts.calls {
		if strings.Contains(c.cmd, what) {
			names = append(names, u.byHost[c.host])
		}
	}
	return names
}

func TestUpgradeOrder(t *testing.T) {
	e, u := upgradeNetwork(t)
	if err := Upgrade(e, "v2"); err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(u.order("--upgrade"), " "); got != "b r a" {
		t.Errorf("upgrade order %q, want exits, then entries, the coordinator last: b r a", got)
	}
}

func TestUpgradeRollsBackAndStops(t *testing.T) {
	e, u := upgradeNetwork(t)
	u.stuck = "b"
	err := Upgrade(e, "v2")
	if err == nil || !regexp.MustCompile(`\bb\b`).MatchString(err.Error()) {
		t.Fatalf("err %v, want one that names b", err)
	}
	if got := strings.Join(u.order("--rollback"), " "); got != "b" {
		t.Errorf("rolled back %q, want b", got)
	}
	if got := strings.Join(u.order("--upgrade"), " "); got != "b" {
		t.Errorf("upgraded %q, want only b before the stop", got)
	}
}

// A node already on the target version, or whose status file is stale,
// must still be seen reporting after the restart.
func TestUpgradeNeedsAFreshReport(t *testing.T) {
	e, u := upgradeNetwork(t)
	u.stuck = "b"
	u.versions["b"] = "v2"
	if err := Upgrade(e, "v2"); err == nil {
		t.Fatal("b passed without reporting after its restart")
	}
	if got := strings.Join(u.order("--rollback"), " "); got != "b" {
		t.Errorf("rolled back %q, want b", got)
	}
}
