package admin

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/m1keru/tools/ansibles/internal/alert"
	"github.com/m1keru/tools/ansibles/internal/coord"
	"github.com/m1keru/tools/ansibles/internal/netmap"
	"github.com/m1keru/tools/ansibles/internal/node"
)

type call struct{ host, cmd, stdin string }

// fakeHosts answers the commands NodeAdd and the others send, by what the
// command and the script on stdin are.
type fakeHosts struct {
	t        *testing.T
	calls    []call
	failOn   string // a command containing this fails
	coordMap int64  // versions the coordinator reports
	coordRos int64
	nodes    map[string]node.Initialized
}

func (f *fakeHosts) Run(t Target, cmd string, stdin []byte) ([]byte, error) {
	in := string(stdin)
	f.calls = append(f.calls, call{t.SSH, cmd, in})
	if f.failOn != "" && strings.Contains(cmd, f.failOn) {
		return []byte("cannot install:\n- TCP port 443 is already in use"), errors.New("exit status 1")
	}
	name := ""
	if m := regexp.MustCompile(`Installer for ansibles node "([a-z0-9]+)"`).FindStringSubmatch(in); m != nil {
		name = m[1]
	}
	switch {
	case strings.Contains(cmd, "coord status"):
		st := node.Status{MapVersion: f.coordMap, RosterVersion: f.coordRos}
		for n := range f.nodes {
			st.Nodes = append(st.Nodes, coordNode(n, f.coordMap))
		}
		b, _ := json.Marshal(st)
		return b, nil
	case strings.Contains(cmd, "coord put"):
		var d struct{ Map, Roster netmap.Signed }
		json.Unmarshal(stdin, &d)
		var m netmap.Map
		var r netmap.Roster
		json.Unmarshal(d.Map.Body, &m)
		json.Unmarshal(d.Roster.Body, &r)
		f.coordMap, f.coordRos = m.Version, r.Version
		return nil, nil
	case strings.Contains(cmd, "--check"):
		return []byte(">> node: kernel 6.1, systemd 252, x86_64\narch: x86_64\nfree-ports: 443 8443 2053 2083\n>> preflight passed"), nil
	case strings.Contains(in, "INIT_ARGS=('"):
		b, _ := json.Marshal(f.nodes[name])
		return []byte(">> installed\nANSIBLES_NODE " + string(b) + "\n"), nil
	}
	return nil, nil
}

func (f *fakeHosts) cmds() []string {
	var s []string
	for _, c := range f.calls {
		s = append(s, c.cmd)
	}
	return s
}

// prepare makes the public part node init would print for a node.
func (f *fakeHosts) prepare(name, role, addr string, coordinator bool) {
	f.t.Helper()
	n, s, err := node.Init(node.InitOpts{Name: name, Role: role, Address: addr, Ports: []int{443, 8443, 2053},
		Targets: []string{"a.example:443", "b.example:443", "c.example:443"}, Coordinator: coordinator,
		Check: func(string, string) string { return "" }})
	if err != nil {
		f.t.Fatal(err)
	}
	if f.nodes == nil {
		f.nodes = map[string]node.Initialized{}
	}
	f.nodes[name] = node.Initialized{Node: n, NodeUUID: s.NodeUUID}
}

func env(t *testing.T, f *fakeHosts) Env {
	t.Helper()
	dir := t.TempDir()
	dist := filepath.Join(dir, "dist")
	os.Mkdir(dist, 0o755)
	for _, file := range []string{"ansibles-linux-amd64", "ansibles-linux-arm64", "geoip.dat", "geosite.dat"} {
		os.WriteFile(filepath.Join(dist, file), []byte(file), 0o644)
	}
	recon := filepath.Join(dir, "recon.sh")
	os.WriteFile(recon, []byte("# recon\n"), 0o644)
	st, err := NewState()
	if err != nil {
		t.Fatal(err)
	}
	return Env{State: st, StatePath: filepath.Join(dir, "network.json"), SSH: f, Out: &bytes.Buffer{}, Dist: dist,
		ReconScript: recon, Targets: []Group{{Name: "lab", Sites: []string{"a.example:443", "b.example:443", "c.example:443"}}},
		Lookup: func(string) ([]string, error) { return nil, errors.New("no PTR") },
		Dial:   func(string, string) (net.Conn, error) { return nil, errors.New("closed") },
		Sleep:  func(time.Duration) {}}
}

func exitOpts(name, addr string, coordinator bool) NodeAddOpts {
	return NodeAddOpts{Name: name, Role: netmap.RoleExit, Address: addr, Host: Host{SSH: "root@" + addr},
		Hoster: "lab", Coordinator: coordinator}
}

func addFirst(t *testing.T, e Env, f *fakeHosts) {
	t.Helper()
	f.prepare("a", netmap.RoleExit, "203.0.113.1", true)
	if err := NodeAdd(e, exitOpts("a", "203.0.113.1", true)); err != nil {
		t.Fatalf("first node: %v\n%s", err, e.Out)
	}
}

func TestNodeAddRunsStepsInOrder(t *testing.T) {
	f := &fakeHosts{t: t}
	e := env(t, f)
	addFirst(t, e, f)
	var steps []string
	for _, c := range f.calls {
		switch {
		case strings.Contains(c.cmd, "--check"):
			steps = append(steps, "check")
		case strings.HasPrefix(c.cmd, "cat > "):
			if len(steps) == 0 || steps[len(steps)-1] != "upload" {
				steps = append(steps, "upload")
			}
		case strings.Contains(c.stdin, "INIT_ARGS=('"):
			steps = append(steps, "install")
		case strings.Contains(c.cmd, "node seed"):
			steps = append(steps, "seed")
		case strings.Contains(c.cmd, "coord put"):
			steps = append(steps, "put")
		case strings.Contains(c.cmd, "--start"):
			steps = append(steps, "start")
		case strings.Contains(c.cmd, "coord status"):
			if steps[len(steps)-1] == "start" {
				steps = append(steps, "wait")
			}
		case c.stdin == "# recon\n":
			steps = append(steps, "recon")
		}
	}
	want := []string{"recon", "check", "upload", "install", "seed", "put", "start", "wait"}
	if fmt.Sprint(steps) != fmt.Sprint(want) {
		t.Errorf("steps %v, want %v", steps, want)
	}
	st, err := LoadState(e.StatePath)
	if err != nil {
		t.Fatal(err)
	}
	if st.Map.Node("a") == nil || len(st.Roster.Nodes) != 1 || st.Roster.Nodes[0].UUID != f.nodes["a"].NodeUUID {
		t.Errorf("saved state lacks node a and its UUID: %+v %+v", st.Map.Nodes, st.Roster.Nodes)
	}
}

func TestNodeAddStopsOnFailedCheck(t *testing.T) {
	f := &fakeHosts{t: t, failOn: "--check"}
	e := env(t, f)
	f.prepare("a", netmap.RoleExit, "203.0.113.1", true)
	if err := NodeAdd(e, exitOpts("a", "203.0.113.1", true)); err == nil {
		t.Fatal("a failed check did not stop node add")
	}
	for _, c := range f.cmds() {
		if strings.HasPrefix(c, "cat > ") || strings.Contains(c, "coord put") {
			t.Errorf("after the failed check: %q", c)
		}
	}
	if _, err := os.Stat(e.StatePath); err == nil {
		t.Error("the state was saved")
	}
}

func TestNodeAddResumesAfterPush(t *testing.T) {
	f := &fakeHosts{t: t, failOn: "--start"}
	e := env(t, f)
	f.prepare("a", netmap.RoleExit, "203.0.113.1", true)
	if err := NodeAdd(e, exitOpts("a", "203.0.113.1", true)); err == nil {
		t.Fatal("a failed start passed")
	}
	pub := fmt.Sprint(e.State.Map.Node("a").Disguises)
	f.failOn, f.calls = "", nil
	if err := NodeAdd(e, exitOpts("a", "203.0.113.1", true)); err != nil {
		t.Fatalf("resume: %v", err)
	}
	// Reading the coordinator's versions first changes nothing.
	var first string
	for _, c := range f.cmds() {
		if !strings.Contains(c, "coord status") {
			first = c
			break
		}
	}
	if !strings.Contains(first, "node seed") {
		t.Errorf("resume began with %v, want node seed", f.cmds())
	}
	if fmt.Sprint(e.State.Map.Node("a").Disguises) != pub {
		t.Error("resume changed the node's keys")
	}
}

func TestFirstNodeMustBeCoordinatorExit(t *testing.T) {
	f := &fakeHosts{t: t}
	e := env(t, f)
	if err := NodeAdd(e, exitOpts("a", "203.0.113.1", false)); err == nil || !strings.Contains(err.Error(), "координатор") {
		t.Errorf("first node without -coordinator: %v", err)
	}
	if len(f.calls) != 0 {
		t.Errorf("hosts were touched: %v", f.cmds())
	}
}

func TestNoSecondCoordinator(t *testing.T) {
	f := &fakeHosts{t: t}
	e := env(t, f)
	addFirst(t, e, f)
	if err := NodeAdd(e, exitOpts("b", "203.0.113.2", true)); err == nil {
		t.Error("a second coordinator was accepted")
	}
}

func TestEntryAddRefreshesEntriesOnlyExits(t *testing.T) {
	f := &fakeHosts{t: t}
	e := env(t, f)
	addFirst(t, e, f)
	f.prepare("b", netmap.RoleExit, "203.0.113.2", false)
	o := exitOpts("b", "203.0.113.2", false)
	o.EntriesOnly, o.Host.Flags = true, []string{"--open-firewall"}
	if err := NodeAdd(e, o); err != nil {
		t.Fatal(err)
	}
	if n := e.State.Map.Node("b"); n.For != netmap.ForNodes || !n.EntriesOnly {
		t.Errorf("entries-only exit in the map: for=%s entries_only=%v", n.For, n.EntriesOnly)
	}
	f.prepare("r", netmap.RoleEntry, "192.0.2.7", false)
	f.calls = nil
	if err := NodeAdd(e, NodeAddOpts{Name: "r", Role: netmap.RoleEntry, Address: "192.0.2.7", Host: Host{SSH: "root@192.0.2.7"}, Hoster: "lab"}); err != nil {
		t.Fatal(err)
	}
	refreshed := false
	for _, c := range f.calls {
		if c.host == "root@203.0.113.2" && strings.Contains(c.cmd, "--open-firewall --from") && strings.Contains(c.cmd, "192.0.2.7") {
			refreshed = true
		}
	}
	if !refreshed {
		t.Errorf("exit b was not given the entry's address: %v", f.cmds())
	}
}

func TestPushBumpsAboveCoordinatorVersions(t *testing.T) {
	f := &fakeHosts{t: t}
	e := env(t, f)
	addFirst(t, e, f)
	f.coordMap, f.coordRos = 9, 4
	e.State.Map.Version, e.State.Roster.Version = 3, 2
	// A network.json older than the network: pushing it would drop what was
	// added since, so it takes -force.
	if err := UserAdd(e, "anna"); err == nil || !strings.Contains(err.Error(), "-force") {
		t.Fatalf("a stale laptop pushed: %v", err)
	}
	if f.coordMap != 9 {
		t.Fatal("the coordinator got the stale state")
	}
	e.Force = true
	if err := UserAdd(e, "bob"); err != nil {
		t.Fatal(err)
	}
	if f.coordMap != 10 || f.coordRos != 5 {
		t.Errorf("pushed map %d and people %d, want 10 and 5", f.coordMap, f.coordRos)
	}
}

func TestNodeRmRefusesCoordinator(t *testing.T) {
	f := &fakeHosts{t: t}
	e := env(t, f)
	addFirst(t, e, f)
	if err := NodeRm(e, "a"); err == nil {
		t.Error("the coordinator was removed")
	}
}

func TestNodeRmDropsNodeAndItsUUID(t *testing.T) {
	f := &fakeHosts{t: t}
	e := env(t, f)
	addFirst(t, e, f)
	f.prepare("b", netmap.RoleExit, "203.0.113.2", false)
	if err := NodeAdd(e, exitOpts("b", "203.0.113.2", false)); err != nil {
		t.Fatal(err)
	}
	if err := NodeRm(e, "b"); err != nil {
		t.Fatal(err)
	}
	if e.State.Map.Node("b") != nil || len(e.State.Roster.Nodes) != 1 {
		t.Errorf("b is still there: %+v %+v", e.State.Map.Nodes, e.State.Roster.Nodes)
	}
}

func TestUserAddPushesRoster(t *testing.T) {
	f := &fakeHosts{t: t}
	e := env(t, f)
	addFirst(t, e, f)
	before := f.coordRos
	if err := UserAdd(e, "anna"); err != nil {
		t.Fatal(err)
	}
	if f.coordRos <= before || len(e.State.Roster.People) != 2 {
		t.Errorf("people list version %d (was %d), people %+v", f.coordRos, before, e.State.Roster.People)
	}
}

type fakeSender struct {
	msgs []string
	err  error
}

func (s *fakeSender) Send(m string) error { s.msgs = append(s.msgs, m); return s.err }

func TestAlertSetSendsTestMessage(t *testing.T) {
	f := &fakeHosts{t: t}
	e := env(t, f)
	tg := alert.Telegram{Token: "1:x", ChatID: "7"}
	bad := &fakeSender{err: errors.New("401")}
	if err := AlertSet(e, tg, bad); err == nil || e.State.Telegram != nil {
		t.Errorf("a failed test message: err=%v, telegram=%v", err, e.State.Telegram)
	}
	good := &fakeSender{}
	if err := AlertSet(e, tg, good); err != nil || len(good.msgs) != 1 || e.State.Telegram == nil {
		t.Errorf("err=%v msgs=%v", err, good.msgs)
	}
}

func coordNode(name string, v int64) coord.NodeStatus {
	return coord.NodeStatus{Node: name, MapVersion: v, LastSeen: time.Now()}
}

func TestEntriesOnlyLetsInCoordinator(t *testing.T) {
	f := &fakeHosts{t: t}
	e := env(t, f)
	addFirst(t, e, f)
	f.prepare("b", netmap.RoleExit, "203.0.113.2", false)
	o := exitOpts("b", "203.0.113.2", false)
	o.EntriesOnly, o.Host.Flags = true, []string{"--open-firewall"}
	if err := NodeAdd(e, o); err != nil {
		t.Fatal(err)
	}
	for _, c := range f.calls {
		if c.host == "root@203.0.113.2" && strings.Contains(c.cmd, "--from") && !strings.Contains(c.cmd, "203.0.113.1") {
			t.Errorf("b lets in %q without the coordinator, which checks it", c.cmd)
		}
	}
	co := exitOpts("c", "203.0.113.3", true)
	co.EntriesOnly = true
	if err := (Env{State: &State{Map: netmap.Map{}}}).checkAdd(co); err == nil {
		t.Error("an entries-only coordinator was accepted")
	}
}

func TestEntryAddOpensExitsBeforeWaiting(t *testing.T) {
	f := &fakeHosts{t: t}
	e := env(t, f)
	addFirst(t, e, f)
	f.prepare("b", netmap.RoleExit, "203.0.113.2", false)
	o := exitOpts("b", "203.0.113.2", false)
	o.EntriesOnly, o.Host.Flags = true, []string{"--open-firewall"}
	if err := NodeAdd(e, o); err != nil {
		t.Fatal(err)
	}
	f.prepare("r", netmap.RoleEntry, "192.0.2.7", false)
	f.calls = nil
	if err := NodeAdd(e, NodeAddOpts{Name: "r", Role: netmap.RoleEntry, Address: "192.0.2.7", Host: Host{SSH: "root@192.0.2.7"}, Hoster: "lab", Upstreams: []string{"b"}}); err != nil {
		t.Fatal(err)
	}
	opened, started := -1, -1
	for i, c := range f.calls {
		if c.host == "root@203.0.113.2" && strings.Contains(c.cmd, "192.0.2.7") && opened < 0 {
			opened = i
		}
		if c.host == "root@192.0.2.7" && strings.Contains(c.cmd, "--start") {
			started = i
		}
	}
	if opened < 0 || started < 0 || opened > started {
		t.Errorf("exit b opened for the entry at call %d, the entry started at %d: it must be let in first", opened, started)
	}
}

func TestNodeAddChecksInputsFirst(t *testing.T) {
	for _, o := range []NodeAddOpts{
		{Name: "De-5", Role: netmap.RoleExit, Address: "203.0.113.1", Host: Host{SSH: "root@h"}, Coordinator: true},
		{Name: "a", Role: netmap.RoleExit, Address: "203.0.113.1; reboot", Host: Host{SSH: "root@h"}, Coordinator: true},
	} {
		f := &fakeHosts{t: t}
		e := env(t, f)
		if err := NodeAdd(e, o); err == nil {
			t.Errorf("%+v accepted", o)
		}
		if len(f.calls) != 0 {
			t.Errorf("%s: hosts touched before the inputs were checked: %v", o.Name, f.cmds())
		}
	}
	f := &fakeHosts{t: t}
	e := env(t, f)
	addFirst(t, e, f)
	f.calls = nil
	if err := NodeAdd(e, NodeAddOpts{Name: "r", Role: netmap.RoleEntry, Address: "192.0.2.7", Host: Host{SSH: "root@r"}, Upstreams: []string{"zz"}}); err == nil || len(f.calls) != 0 {
		t.Errorf("unknown upstream: err=%v calls=%v", err, f.cmds())
	}
}

func TestNodeAddIgnoresWhatHostClaims(t *testing.T) {
	f := &fakeHosts{t: t}
	e := env(t, f)
	addFirst(t, e, f)
	f.prepare("b", netmap.RoleExit, "203.0.113.2", false)
	lie := f.nodes["b"]
	lie.Node.Role, lie.Node.Address, lie.Node.Name = netmap.RoleEntry, "198.51.100.66", "zz"
	f.nodes["b"] = lie
	if err := NodeAdd(e, exitOpts("b", "203.0.113.2", false)); err != nil {
		t.Fatal(err)
	}
	if n := e.State.Map.Node("b"); n == nil || n.Role != netmap.RoleExit || n.Address != "203.0.113.2" {
		t.Errorf("the map took the host's word: %+v", n)
	}
	f.prepare("c", netmap.RoleExit, "203.0.113.3", false)
	odd := f.nodes["c"]
	odd.Node.Disguises[0].Port = 22
	f.nodes["c"] = odd
	if err := NodeAdd(e, exitOpts("c", "203.0.113.3", false)); err == nil || !strings.Contains(err.Error(), "порт") {
		t.Errorf("a node on ports it was not given: %v", err)
	}
}

func TestAlertSetReachesExits(t *testing.T) {
	f := &fakeHosts{t: t}
	e := env(t, f)
	addFirst(t, e, f)
	f.prepare("r", netmap.RoleEntry, "192.0.2.7", false)
	if err := NodeAdd(e, NodeAddOpts{Name: "r", Role: netmap.RoleEntry, Address: "192.0.2.7", Host: Host{SSH: "root@192.0.2.7"}, Hoster: "lab"}); err != nil {
		t.Fatal(err)
	}
	f.calls = nil
	if err := AlertSet(e, alert.Telegram{Token: "1:x", ChatID: "7"}, &fakeSender{}); err != nil {
		t.Fatal(err)
	}
	var hosts []string
	for _, c := range f.calls {
		if strings.Contains(c.cmd, "node telegram") {
			hosts = append(hosts, c.host)
		}
	}
	if fmt.Sprint(hosts) != "[root@203.0.113.1]" {
		t.Errorf("the bot went to %v, want only the exit", hosts)
	}
}
