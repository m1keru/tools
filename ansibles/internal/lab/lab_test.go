// Package lab runs a small network in one process: a coordinator exit a, an
// exit b and an entry r, with real Xray cores on loopback.
package lab

import (
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/m1keru/tools/ansibles/internal/coord"
	"github.com/m1keru/tools/ansibles/internal/netmap"
	"github.com/m1keru/tools/ansibles/internal/node"
	"github.com/m1keru/tools/ansibles/internal/target"
	"github.com/m1keru/tools/ansibles/internal/xcfg"
)

type sender struct {
	sync.Mutex
	msgs []string
}

func (s *sender) Send(m string) error {
	s.Lock()
	defer s.Unlock()
	s.msgs = append(s.msgs, m)
	return nil
}

func (s *sender) about(name, word string) int {
	s.Lock()
	defer s.Unlock()
	n := 0
	for _, m := range s.msgs {
		if strings.Contains(m, "Узел "+name+" ") && strings.Contains(m, word) {
			n++
		}
	}
	return n
}

func freePorts(t *testing.T, n int) []int {
	t.Helper()
	var ps []int
	var ls []net.Listener
	for i := 0; i < n; i++ {
		l, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		ls = append(ls, l)
		ps = append(ps, l.Addr().(*net.TCPAddr).Port)
	}
	for _, l := range ls {
		l.Close()
	}
	return ps
}

// site is what REALITY borrows its handshake from: TLS 1.3, X25519, HTTP/2.
func site(t *testing.T) string {
	t.Helper()
	s := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	s.EnableHTTP2 = true
	s.TLS = &tls.Config{MinVersion: tls.VersionTLS13, CurvePreferences: []tls.CurveID{tls.X25519}}
	s.StartTLS()
	t.Cleanup(s.Close)
	return s.Listener.Addr().String()
}

func requireGeodata(t *testing.T) {
	t.Helper()
	dist, _ := filepath.Abs("../../dist")
	for _, f := range []string{"geoip.dat", "geosite.dat"} {
		if _, err := os.Stat(filepath.Join(dist, f)); err != nil {
			t.Skipf("no %s in dist/: run scripts/build.sh", f)
		}
	}
	t.Setenv("XRAY_LOCATION_ASSET", dist)
}

func write(t *testing.T, path string, v any) {
	t.Helper()
	b, _ := json.Marshal(v)
	if err := os.WriteFile(path, b, 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestLab(t *testing.T) {
	if testing.Short() {
		t.Skip("the lab takes half a minute")
	}
	requireGeodata(t)
	if l, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", xcfg.CoordLocalPort)); err != nil {
		t.Skipf("port %d is taken here: %v", xcfg.CoordLocalPort, err)
	} else {
		l.Close()
	}
	pub, priv, _ := ed25519.GenerateKey(nil)
	tgt := site(t)
	check := func(tg, _ string) string { return target.Problem(tg, "lab.test", 5*time.Second) }

	ports := freePorts(t, 9)
	var m netmap.Map
	roster := netmap.Roster{Version: 1, People: []netmap.Person{{Name: "me", UUID: "00000000-0000-4000-8000-000000000001"}}}
	secrets := map[string]netmap.Secrets{}
	for i, spec := range []struct {
		name, role  string
		coordinator bool
	}{{"a", netmap.RoleExit, true}, {"b", netmap.RoleExit, false}, {"r", netmap.RoleEntry, false}} {
		n, s, err := node.Init(node.InitOpts{Name: spec.name, Role: spec.role, Address: "127.0.0.1",
			Ports: ports[3*i : 3*i+3], Targets: []string{tgt, tgt, tgt}, Coordinator: spec.coordinator, Check: check})
		if err != nil {
			t.Fatal(err)
		}
		// REALITY needs a name in SNI, and an IP address sends none.
		for j := range n.Disguises {
			n.Disguises[j].ServerName = "lab.test"
		}
		m.Nodes = append(m.Nodes, n)
		roster.Nodes = append(roster.Nodes, netmap.NodeID{Name: spec.name, UUID: s.NodeUUID})
		secrets[spec.name] = s
	}
	m.Version, m.Fingerprint = 1, "firefox"
	sign := func(m netmap.Map, r netmap.Roster) (netmap.Signed, netmap.Signed) {
		ms, err := netmap.Sign(netmap.KindMap, m, priv)
		if err != nil {
			t.Fatal(err)
		}
		rs, err := netmap.Sign(netmap.KindRoster, r, priv)
		if err != nil {
			t.Fatal(err)
		}
		return ms, rs
	}
	ms, rs := sign(m, roster)

	alerts := &sender{}
	paths := map[string]node.Paths{}
	cancels := map[string]context.CancelFunc{}
	var wg sync.WaitGroup
	for _, name := range []string{"a", "b", "r"} {
		p := node.Paths{Etc: t.TempDir(), Var: t.TempDir()}
		paths[name] = p
		write(t, filepath.Join(p.Etc, "secrets.json"), secrets[name])
		seed, _ := json.Marshal(node.SeedData{Owner: pub, Map: ms, Roster: rs})
		if err := node.Seed(p, strings.NewReader(string(seed))); err != nil {
			t.Fatal(err)
		}
		r := &node.Runner{Paths: p, Version: "lab", Poll: time.Second, CheckEvery: time.Second,
			NodeDownAfter: 5 * time.Second, CoordLostAfter: time.Hour}
		if name == "a" {
			r.Alert = alerts
			if err := (coord.Store{Dir: filepath.Join(p.Var, "coord"), Owner: pub}).Put(ms, rs); err != nil {
				t.Fatal(err)
			}
		}
		ctx, cancel := context.WithCancel(context.Background())
		cancels[name] = cancel
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := r.Run(ctx); err != nil && ctx.Err() == nil {
				t.Errorf("node %s: %v", name, err)
			}
		}()
	}
	t.Cleanup(func() {
		for _, c := range cancels {
			c()
		}
		wg.Wait()
	})

	health := func() map[string]coord.NodeStatus {
		var ns []coord.NodeStatus
		b, err := os.ReadFile(filepath.Join(paths["a"].Var, "coord", "health.json"))
		if err == nil {
			json.Unmarshal(b, &ns)
		}
		out := map[string]coord.NodeStatus{}
		for _, n := range ns {
			out[n.Node] = n
		}
		return out
	}
	waitFor := func(what string, d time.Duration, cond func() bool) {
		t.Helper()
		deadline := time.Now().Add(d)
		for !cond() {
			if time.Now().After(deadline) {
				t.Fatalf("timed out after %s waiting for %s; coordinator sees %+v; alerts %q", d, what, health(), alerts.msgs)
			}
			time.Sleep(200 * time.Millisecond)
		}
	}

	t.Run("RosterReachesEveryNode", func(t *testing.T) {
		m2, r2 := m, roster
		m2.Version, r2.Version = 2, 2
		r2.People = append(append([]netmap.Person(nil), roster.People...), netmap.Person{Name: "anna", UUID: "00000000-0000-4000-8000-000000000002"})
		if err := (coord.Store{Dir: filepath.Join(paths["a"].Var, "coord"), Owner: pub}).Put(sign(m2, r2)); err != nil {
			t.Fatal(err)
		}
		// The entry asks through an exit's tunnel: seeing it on version 2 is
		// the whole path working.
		waitFor("every node on people list 2", 30*time.Second, func() bool {
			h := health()
			return h["a"].RosterVersion == 2 && h["b"].RosterVersion == 2 && h["r"].RosterVersion == 2
		})
	})

	t.Run("StoppedNodeRaisesOneAlert", func(t *testing.T) {
		cancels["b"]()
		waitFor("an alert that b is down", 30*time.Second, func() bool { return alerts.about("b", "упал") > 0 })
		time.Sleep(3 * time.Second)
		if n := alerts.about("b", "упал"); n != 1 {
			t.Errorf("%d alerts that b is down, want one", n)
		}
		if alerts.about("a", "упал")+alerts.about("r", "упал") != 0 {
			t.Errorf("alerts about live nodes: %q", alerts.msgs)
		}
	})
}
