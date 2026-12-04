package node

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/m1keru/tools/ansibles/internal/coord"
	"github.com/m1keru/tools/ansibles/internal/keys"
	"github.com/m1keru/tools/ansibles/internal/netmap"
	"github.com/m1keru/tools/ansibles/internal/xraycore"
)

const anna = "00000000-0000-4000-8000-000000000002"

// fixture: coordinator exit a, exit b (the node under test), people me and
// later anna. The coordinator is a test HTTPS server with a's certificate.
type fixture struct {
	t      *testing.T
	priv   ed25519.PrivateKey
	pub    ed25519.PublicKey
	paths  Paths
	store  coord.Store
	health *coord.Health
	m      netmap.Map
	coord  *httptest.Server

	mu       sync.Mutex
	started  [][]byte
	closed   int
	failAt   int // Start call (1-based) that fails; 0 means none
	failFrom int // every Start call from this one on fails
	noCoord  bool
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	f := &fixture{t: t}
	var err error
	if f.pub, f.priv, err = ed25519.GenerateKey(nil); err != nil {
		t.Fatal(err)
	}
	certPEM, keyPEM, pin, err := keys.NewSelfSignedCert("coord.ansibles.invalid")
	if err != nil {
		t.Fatal(err)
	}
	a, _, err := Init(InitOpts{Name: "a", Role: netmap.RoleExit, Address: "203.0.113.1", Ports: []int{443, 8443, 2053},
		Targets: []string{"x.example:443", "y.example:443", "z.example:443"}, Coordinator: true, Check: fitAll})
	if err != nil {
		t.Fatal(err)
	}
	a.CoordPin = pin
	b, sb, err := Init(InitOpts{Name: "b", Role: netmap.RoleExit, Address: "203.0.113.2", Ports: []int{443, 8443, 2053},
		Targets: []string{"x.example:443", "y.example:443", "z.example:443"}, Check: fitAll})
	if err != nil {
		t.Fatal(err)
	}
	f.m = netmap.Map{Version: 1, Fingerprint: "chrome", Nodes: []netmap.Node{a, b}}

	f.paths = Paths{Etc: t.TempDir(), Var: t.TempDir()}
	if err := writeJSON(filepath.Join(f.paths.Etc, secretsFile), sb, 0o600); err != nil {
		t.Fatal(err)
	}
	ms, rs := f.sign(f.m, f.roster(1, false))
	f.seed(ms, rs)

	f.store = coord.Store{Dir: t.TempDir(), Owner: f.pub}
	if err := f.store.Put(ms, rs); err != nil {
		t.Fatal(err)
	}
	f.health = coord.NewHealth(nil)
	cert, err := tls.X509KeyPair([]byte(certPEM), []byte(keyPEM))
	if err != nil {
		t.Fatal(err)
	}
	f.coord = httptest.NewUnstartedServer((&coord.Server{Store: f.store, Health: f.health}).Handler())
	f.coord.TLS = &tls.Config{Certificates: []tls.Certificate{cert}}
	f.coord.StartTLS()
	t.Cleanup(f.coord.Close)
	return f
}

func (f *fixture) roster(v int64, withAnna bool) netmap.Roster {
	r := netmap.Roster{Version: v,
		People: []netmap.Person{{Name: "me", UUID: "00000000-0000-4000-8000-000000000001"}},
		Nodes:  []netmap.NodeID{{Name: "a", UUID: "00000000-0000-4000-8000-000000000011"}},
	}
	var sec netmap.Secrets
	if err := readJSON(filepath.Join(f.paths.Etc, secretsFile), &sec); err == nil {
		r.Nodes = append(r.Nodes, netmap.NodeID{Name: "b", UUID: sec.NodeUUID})
	}
	if withAnna {
		r.People = append(r.People, netmap.Person{Name: "anna", UUID: anna})
	}
	return r
}

func (f *fixture) sign(m netmap.Map, r netmap.Roster) (netmap.Signed, netmap.Signed) {
	ms, err := netmap.Sign(netmap.KindMap, m, f.priv)
	if err != nil {
		f.t.Fatal(err)
	}
	rs, err := netmap.Sign(netmap.KindRoster, r, f.priv)
	if err != nil {
		f.t.Fatal(err)
	}
	return ms, rs
}

func (f *fixture) seed(m, r netmap.Signed) {
	b, _ := json.Marshal(SeedData{Owner: f.pub, Map: m, Roster: r})
	if err := Seed(f.paths, bytes.NewReader(b)); err != nil {
		f.t.Fatal(err)
	}
}

type fakeInst struct {
	f *fixture
}

func (i fakeInst) Close() error {
	i.f.mu.Lock()
	defer i.f.mu.Unlock()
	i.f.closed++
	return nil
}

// Dial stands in for the tunnel: every connection lands on the coordinator.
func (i fakeInst) Dial(ctx context.Context, network, addr string) (net.Conn, error) {
	i.f.mu.Lock()
	no := i.f.noCoord
	i.f.mu.Unlock()
	if no {
		return nil, errors.New("no path")
	}
	var d net.Dialer
	return d.DialContext(ctx, "tcp", i.f.coord.Listener.Addr().String())
}

func (f *fixture) start(cfg []byte) (xraycore.Instance, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.started = append(f.started, cfg)
	if len(f.started) == f.failAt || (f.failFrom > 0 && len(f.started) >= f.failFrom) {
		return nil, errors.New("bad config")
	}
	return fakeInst{f}, nil
}

func (f *fixture) runner() *Runner {
	return &Runner{Paths: f.paths, Version: "v-test", Poll: 10 * time.Millisecond, CoordLostAfter: 10 * time.Minute,
		Start: f.start, Now: time.Now}
}

func (f *fixture) run(ctx context.Context) chan error {
	done := make(chan error, 1)
	r := f.runner()
	go func() { done <- r.Run(ctx) }()
	return done
}

func (f *fixture) waitFor(what string, cond func() bool) {
	f.t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			f.t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func (f *fixture) starts() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.started)
}

func (f *fixture) config(i int) string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return string(f.started[i])
}

func cachedRosterVersion(t *testing.T, p Paths) int64 {
	var s netmap.Signed
	if err := readJSON(filepath.Join(p.Var, rosterCache), &s); err != nil {
		t.Fatal(err)
	}
	var r netmap.Roster
	json.Unmarshal(s.Body, &r)
	return r.Version
}

func TestRunStartsFromCacheWithoutCoordinator(t *testing.T) {
	f := newFixture(t)
	f.noCoord = true
	ctx, cancel := context.WithCancel(context.Background())
	done := f.run(ctx)
	f.waitFor("the core to start", func() bool { return f.starts() == 1 })
	time.Sleep(50 * time.Millisecond)
	select {
	case err := <-done:
		t.Fatalf("Run ended without its coordinator: %v", err)
	default:
	}
	if !strings.Contains(f.config(0), `"d1"`) {
		t.Error("the config does not serve the primary disguise")
	}
	cancel()
	if err := <-done; err != nil && !errors.Is(err, context.Canceled) {
		t.Errorf("Run: %v", err)
	}
}

func TestRunAppliesNewerRoster(t *testing.T) {
	f := newFixture(t)
	m := f.m
	m.Version = 2
	if err := f.store.Put(f.sign(m, f.roster(2, true))); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := f.run(ctx)
	// The list is kept only after the core runs on it.
	f.waitFor("the new people list to be kept", func() bool { return cachedRosterVersion(t, f.paths) == 2 })
	if f.starts() < 2 || !strings.Contains(f.config(1), anna) {
		t.Error("the restarted core does not let anna in")
	}
	f.mu.Lock()
	closed := f.closed
	f.mu.Unlock()
	if closed < 1 {
		t.Error("the old core was not closed")
	}
	cancel()
	<-done
}

func TestRunKeepsOldCoreWhenNewFailsToStart(t *testing.T) {
	f := newFixture(t)
	f.failAt = 2
	m := f.m
	m.Version = 2
	if err := f.store.Put(f.sign(m, f.roster(2, true))); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := f.run(ctx)
	f.waitFor("the old config to come back", func() bool { return f.starts() >= 3 })
	if f.config(2) != f.config(0) {
		t.Error("after the failed start the node runs something other than its old config")
	}
	if got := cachedRosterVersion(t, f.paths); got != 1 {
		t.Errorf("cached people list version %d, want the old 1", got)
	}
	cancel()
	<-done
}

func TestRunRejectsForeignSignature(t *testing.T) {
	f := newFixture(t)
	_, foreign, _ := ed25519.GenerateKey(nil)
	bad, _ := netmap.Sign(netmap.KindRoster, f.roster(9, true), foreign)
	f.coord.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == "GET" {
			json.NewEncoder(w).Encode(map[string]any{"map": nil, "roster": bad})
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := f.run(ctx)
	time.Sleep(100 * time.Millisecond)
	if f.starts() != 1 {
		t.Errorf("%d starts: a people list signed by someone else was applied", f.starts())
	}
	if got := cachedRosterVersion(t, f.paths); got != 1 {
		t.Errorf("cached version %d, want 1", got)
	}
	cancel()
	<-done
}

type msgs struct {
	sync.Mutex
	list []string
}

func (m *msgs) Send(s string) error {
	m.Lock()
	defer m.Unlock()
	m.list = append(m.list, s)
	return nil
}

func TestExitAlertsWhenCoordinatorGone(t *testing.T) {
	out := &msgs{}
	r := &Runner{CoordLostAfter: 10 * time.Minute, Alert: out, Self: "b"}
	t0 := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	r.coordContact(t0, true)
	for m := 1; m < 10; m++ {
		r.coordContact(t0.Add(time.Duration(m)*time.Minute), false)
	}
	r.coordContact(t0.Add(10*time.Minute-time.Second), false)
	if len(out.list) != 0 {
		t.Fatalf("9:59 without the coordinator: %q", out.list)
	}
	r.coordContact(t0.Add(10*time.Minute), false)
	if len(out.list) != 1 || !strings.Contains(out.list[0], "координатор") || !strings.Contains(out.list[0], "b") {
		t.Fatalf("at 10:00: %q, want one alert from b", out.list)
	}
	r.coordContact(t0.Add(20*time.Hour), false)
	r.coordContact(t0.Add(24*time.Hour+10*time.Minute), false)
	if len(out.list) != 2 {
		t.Fatalf("a day later: %d alerts, want a reminder", len(out.list))
	}
	entry := &Runner{CoordLostAfter: 10 * time.Minute, Self: "r"}
	entry.coordContact(t0, false)
	entry.coordContact(t0.Add(time.Hour), false) // no sender: must not panic
}

func TestHealthReportCarriesVersions(t *testing.T) {
	f := newFixture(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := f.run(ctx)
	f.waitFor("a report", func() bool { return len(f.health.Snapshot()) > 0 })
	s := f.health.Snapshot()[0]
	if s.Node != "b" || s.Version != "v-test" || s.MapVersion != 1 || s.RosterVersion != 1 {
		t.Errorf("report %+v, want b at v-test with map 1 and people 1", s)
	}
	cancel()
	<-done
}

func TestCoordStatusJSON(t *testing.T) {
	f := newFixture(t)
	p := Paths{Etc: f.paths.Etc, Var: t.TempDir()}
	ms, rs := f.sign(f.m, f.roster(1, false))
	in, _ := json.Marshal(map[string]any{"map": ms, "roster": rs})
	if err := CoordPutCommand([]string{"-etc", p.Etc, "-var", p.Var}, bytes.NewReader(in)); err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	nodes := []coord.NodeStatus{{Node: "b", Version: "v1", MapVersion: 1, RosterVersion: 1, LastSeen: now.Add(-time.Minute)}}
	if err := writeJSON(filepath.Join(p.Var, coordDir, "health.json"), nodes, 0o600); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if err := CoordStatusCommand([]string{"-json", "-etc", p.Etc, "-var", p.Var}, &out, now); err != nil {
		t.Fatal(err)
	}
	var st Status
	if err := json.Unmarshal(out.Bytes(), &st); err != nil {
		t.Fatal(err)
	}
	if st.MapVersion != 1 || st.RosterVersion != 1 || len(st.Nodes) != 1 || st.Nodes[0].Version != "v1" {
		t.Errorf("status %+v", st)
	}
}

// With neither the new nor the old config starting, staying alive helps
// nobody: the service manager restarts the node from what it kept.
func TestRunExitsWhenNoCoreStarts(t *testing.T) {
	f := newFixture(t)
	f.failFrom = 2
	m := f.m
	m.Version = 2
	if err := f.store.Put(f.sign(m, f.roster(2, true))); err != nil {
		t.Fatal(err)
	}
	done := f.run(context.Background())
	select {
	case err := <-done:
		if err == nil {
			t.Error("Run ended without an error")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Run kept going with no core")
	}
}

func TestExitRetriesFailedCoordAlert(t *testing.T) {
	out := &failingOnce{}
	r := &Runner{CoordLostAfter: 10 * time.Minute, Alert: out, Self: "b"}
	t0 := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	r.coordContact(t0, true)
	r.coordContact(t0.Add(10*time.Minute), false)
	r.coordContact(t0.Add(11*time.Minute), false)
	if out.sent != 1 {
		t.Errorf("%d alerts delivered, want the failed one sent on the next poll", out.sent)
	}
}

type failingOnce struct{ tries, sent int }

func (f *failingOnce) Send(string) error {
	f.tries++
	if f.tries == 1 {
		return errors.New("telegram down")
	}
	f.sent++
	return nil
}
