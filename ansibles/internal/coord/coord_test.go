package coord

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/m1keru/tools/ansibles/internal/netmap"
)

const (
	uuidMe = "00000000-0000-4000-8000-000000000001"
	uuidA  = "00000000-0000-4000-8000-000000000011"
	uuidB  = "00000000-0000-4000-8000-000000000012"
)

func testMap(v int64) netmap.Map {
	d := netmap.Disguise{ID: "d1", Transport: netmap.TransportVision, Port: 443, Target: "s.example:443",
		ServerName: "s.example", PublicKey: "k", ShortID: "00"}
	return netmap.Map{Version: v, Fingerprint: "chrome", Nodes: []netmap.Node{
		{Name: "a", Role: netmap.RoleExit, Address: "127.0.0.1", Coordinator: true, CoordPin: "ab", For: netmap.ForAll, Disguises: []netmap.Disguise{d}},
		{Name: "b", Role: netmap.RoleExit, Address: "127.0.0.2", For: netmap.ForAll, Disguises: []netmap.Disguise{d}},
	}}
}

func testRoster(v int64) netmap.Roster {
	return netmap.Roster{Version: v,
		People: []netmap.Person{{Name: "me", UUID: uuidMe}},
		Nodes:  []netmap.NodeID{{Name: "a", UUID: uuidA}, {Name: "b", UUID: uuidB}},
	}
}

func signed(t *testing.T, priv ed25519.PrivateKey, mv, rv int64) (netmap.Signed, netmap.Signed) {
	t.Helper()
	m, err := netmap.Sign(netmap.KindMap, testMap(mv), priv)
	if err != nil {
		t.Fatal(err)
	}
	r, err := netmap.Sign(netmap.KindRoster, testRoster(rv), priv)
	if err != nil {
		t.Fatal(err)
	}
	return m, r
}

func newStore(t *testing.T) (Store, ed25519.PrivateKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	s := Store{Dir: t.TempDir(), Owner: pub}
	if err := s.Put(signed(t, priv, 1, 1)); err != nil {
		t.Fatal(err)
	}
	return s, priv
}

func TestStorePutRejectsOlderOrForeign(t *testing.T) {
	s, priv := newStore(t)
	if err := s.Put(signed(t, priv, 1, 2)); err == nil || !strings.Contains(err.Error(), "не новее") {
		t.Errorf("same map version: %v, want a refusal", err)
	}
	_, foreign, _ := ed25519.GenerateKey(nil)
	if err := s.Put(signed(t, foreign, 5, 5)); err == nil {
		t.Error("a state signed by someone else was stored")
	}
	if mv, rv, err := s.Versions(); err != nil || mv != 1 || rv != 1 {
		t.Errorf("after refusals versions %d %d (%v), want 1 1", mv, rv, err)
	}
	if err := s.Put(signed(t, priv, 2, 2)); err != nil {
		t.Errorf("newer state: %v", err)
	}
}

type state struct{ Map, Roster *netmap.Signed }

func get(t *testing.T, h http.Handler, uuid, query string) (int, state) {
	t.Helper()
	req := httptest.NewRequest("GET", "/v1/state?"+query, nil)
	req.Header.Set("Authorization", "Bearer "+uuid)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	var st state
	if w.Code == 200 {
		if err := json.Unmarshal(w.Body.Bytes(), &st); err != nil {
			t.Fatal(err)
		}
	}
	return w.Code, st
}

func TestStateGivesOnlyNewerParts(t *testing.T) {
	s, priv := newStore(t)
	if err := s.Put(signed(t, priv, 2, 2)); err != nil {
		t.Fatal(err)
	}
	h := (&Server{Store: s, Health: NewHealth(nil)}).Handler()
	code, st := get(t, h, uuidB, "map=2&roster=1")
	if code != 200 || st.Map != nil || st.Roster == nil {
		t.Errorf("node with map 2, roster 1: %d map=%v roster=%v, want only the roster", code, st.Map != nil, st.Roster != nil)
	}
	code, st = get(t, h, uuidMe, "map=0&roster=0")
	if code != 200 || st.Map == nil || st.Roster != nil {
		t.Errorf("a person: %d map=%v roster=%v, want the map and never the people list", code, st.Map != nil, st.Roster != nil)
	}
}

func TestStateRefusesUnknownUUID(t *testing.T) {
	s, _ := newStore(t)
	h := (&Server{Store: s, Health: NewHealth(nil)}).Handler()
	if code, _ := get(t, h, "00000000-0000-4000-8000-000000000099", "map=0&roster=0"); code != http.StatusForbidden {
		t.Errorf("unknown UUID: %d, want 403", code)
	}
}

func TestHealthReportMustMatchUUID(t *testing.T) {
	s, _ := newStore(t)
	hl := NewHealth(nil)
	h := (&Server{Store: s, Health: hl}).Handler()
	post := func(uuid string, r Report) int {
		b, _ := json.Marshal(r)
		req := httptest.NewRequest("POST", "/v1/health", bytes.NewReader(b))
		req.Header.Set("Authorization", "Bearer "+uuid)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, req)
		return w.Code
	}
	if code := post(uuidB, Report{Node: "a", Version: "x"}); code != http.StatusForbidden {
		t.Errorf("b reporting as a: %d, want 403", code)
	}
	if code := post(uuidB, Report{Node: "b", Version: "v7", MapVersion: 1, RosterVersion: 1}); code != http.StatusNoContent {
		t.Errorf("b reporting as b: %d, want 204", code)
	}
	snap := hl.Snapshot()
	if len(snap) != 1 || snap[0].Node != "b" || snap[0].Version != "v7" {
		t.Errorf("snapshot %+v, want b at v7", snap)
	}
}

type sent struct {
	sync.Mutex
	msgs []string
}

func (s *sent) Send(text string) error {
	s.Lock()
	defer s.Unlock()
	s.msgs = append(s.msgs, text)
	return nil
}

func (s *sent) count() int {
	s.Lock()
	defer s.Unlock()
	return len(s.msgs)
}

func clock(start time.Time) (func() time.Time, func(time.Duration)) {
	now := start
	return func() time.Time { return now }, func(d time.Duration) { now = now.Add(d) }
}

func TestHealthDownAfterFiveMinutes(t *testing.T) {
	out := &sent{}
	h := NewHealth(out)
	now, advance := clock(time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC))
	h.Now = now

	h.Observe("b", false)
	for i := 0; i < 4; i++ {
		advance(time.Minute)
		h.Observe("b", false)
		h.Tick()
	}
	advance(59 * time.Second)
	h.Tick()
	if out.count() != 0 {
		t.Fatalf("4:59 of failures gave %d alerts, want none", out.count())
	}
	advance(time.Second)
	h.Observe("b", false)
	h.Tick()
	if out.count() != 1 || !strings.Contains(out.msgs[0], "b") || !strings.Contains(out.msgs[0], "упал") {
		t.Fatalf("at 5:00: %q, want one alert that b is down", out.msgs)
	}
	for i := 0; i < 23*60; i++ {
		advance(time.Minute)
		h.Observe("b", false)
		h.Tick()
	}
	if out.count() != 1 {
		t.Fatalf("within a day: %d alerts, want still one", out.count())
	}
	advance(time.Hour)
	h.Tick()
	if out.count() != 2 {
		t.Fatalf("after a day: %d alerts, want a reminder", out.count())
	}
	h.Observe("b", true)
	h.Tick()
	if out.count() != 3 || !strings.Contains(out.msgs[2], "снова доступен") {
		t.Fatalf("after recovery: %q, want a message that b is back", out.msgs)
	}
}

func TestHealthSingleFailureNoAlert(t *testing.T) {
	out := &sent{}
	h := NewHealth(out)
	now, advance := clock(time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC))
	h.Now = now
	for i := 0; i < 24*60; i++ {
		h.Observe("b", i%2 == 0)
		h.Tick()
		advance(time.Minute)
	}
	if out.count() != 0 {
		t.Errorf("alternating checks for a day gave %d alerts: %q", out.count(), out.msgs)
	}
}

// node add waits for the coordinator to see a node; the status file must
// show a report as soon as it arrives, not at the next round of checks.
func TestHealthReportWritesStatusAtOnce(t *testing.T) {
	s, _ := newStore(t)
	h := (&Server{Store: s, Health: NewHealth(nil)}).Handler()
	b, _ := json.Marshal(Report{Node: "b", Version: "v7"})
	req := httptest.NewRequest("POST", "/v1/health", bytes.NewReader(b))
	req.Header.Set("Authorization", "Bearer "+uuidB)
	h.ServeHTTP(httptest.NewRecorder(), req)
	var got []NodeStatus
	if err := readJSON(s.Dir+"/health.json", &got); err != nil || len(got) != 1 || got[0].Version != "v7" {
		t.Errorf("status file %+v (%v), want b at v7", got, err)
	}
}

func TestHealthForgetsRemovedNodes(t *testing.T) {
	out := &sent{}
	h := NewHealth(out)
	now, advance := clock(time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC))
	h.Now = now
	h.Observe("b", false)
	advance(6 * time.Minute)
	h.Observe("b", false)
	h.Tick()
	h.Keep([]string{"a"})
	advance(25 * time.Hour)
	h.Tick()
	if out.count() != 1 {
		t.Errorf("%d alerts, want only the first one: b is out of the map", out.count())
	}
	for _, n := range h.Snapshot() {
		if n.Node == "b" {
			t.Error("b is still in the status")
		}
	}
}

type flaky struct {
	sent
	fail int
}

func (f *flaky) Send(m string) error {
	if f.fail > 0 {
		f.fail--
		return errors.New("telegram down")
	}
	return f.sent.Send(m)
}

func TestHealthRetriesFailedAlert(t *testing.T) {
	out := &flaky{fail: 1}
	h := NewHealth(out)
	now, advance := clock(time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC))
	h.Now = now
	h.Observe("b", false)
	advance(5 * time.Minute)
	h.Observe("b", false)
	h.Tick()
	if out.count() != 0 {
		t.Fatal("the failed send counted")
	}
	advance(time.Minute)
	h.Tick()
	if out.count() != 1 {
		t.Errorf("after a failed send: %d alerts, want the alert on the next tick", out.count())
	}
}
