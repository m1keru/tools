package netmap

import (
	"crypto/ed25519"
	"reflect"
	"strings"
	"testing"
)

func newKey(t *testing.T) (ed25519.PublicKey, ed25519.PrivateKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	return pub, priv
}

func xhttp(id string, port int) Disguise {
	return Disguise{ID: id, Transport: TransportXHTTP, Port: port, Target: "site.example:443", ServerName: "site.example",
		PublicKey: "pub", ShortID: "0123456789abcdef", Path: "/p", EncPublic: "enc"}
}

func vision(id string, port int) Disguise {
	return Disguise{ID: id, Transport: TransportVision, Port: port, Target: "other.example:443", ServerName: "other.example",
		PublicKey: "pub", ShortID: "0123456789abcdef"}
}

// validMap is a coordinator exit a, an exit b and an entry r that uses every exit.
func validMap() Map {
	return Map{Version: 1, Fingerprint: "chrome", Nodes: []Node{
		{Name: "a", Role: RoleExit, Address: "203.0.113.1", Coordinator: true, CoordPin: "ab12", For: ForAll,
			Disguises: []Disguise{xhttp("d1", 443), vision("d2", 8443)}},
		{Name: "b", Role: RoleExit, Address: "203.0.113.2", For: ForAll, Disguises: []Disguise{xhttp("d1", 443)}},
		{Name: "r", Role: RoleEntry, Address: "192.0.2.1", For: ForAll, Disguises: []Disguise{xhttp("d1", 8443)}},
	}}
}

func TestSignOpenRoundTrip(t *testing.T) {
	pub, priv := newKey(t)
	m := validMap()
	s, err := Sign(KindMap, m, priv)
	if err != nil {
		t.Fatal(err)
	}
	var got Map
	if err := Open(s, KindMap, pub, &got); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got, m) {
		t.Fatalf("opened %+v, want %+v", got, m)
	}
}

func TestOpenRejects(t *testing.T) {
	pub, priv := newKey(t)
	otherPub, _ := newKey(t)
	s, err := Sign(KindMap, validMap(), priv)
	if err != nil {
		t.Fatal(err)
	}
	roster, err := Sign(KindRoster, Roster{Version: 1}, priv)
	if err != nil {
		t.Fatal(err)
	}
	tampered := s
	tampered.Body = append([]byte(nil), s.Body...)
	tampered.Body[len(tampered.Body)/2] ^= 1

	for name, c := range map[string]struct {
		s   Signed
		pub ed25519.PublicKey
	}{
		"another owner key":        {s, otherPub},
		"a changed byte":           {tampered, pub},
		"a people list as the map": {roster, pub},
	} {
		var m Map
		if err := Open(c.s, KindMap, c.pub, &m); err == nil {
			t.Errorf("%s: opened", name)
		}
	}
}

func TestMapValidate(t *testing.T) {
	if err := (&Map{}).Validate(); err != nil {
		t.Errorf("an empty map: %v", err)
	}
	if m := validMap(); m.Validate() != nil {
		t.Fatalf("the valid map: %v", m.Validate())
	}
	for _, c := range []struct {
		name   string
		mutate func(m *Map)
		want   string
	}{
		{"name twice", func(m *Map) { m.Nodes[1].Name = "a" }, "дважды"},
		{"bad name", func(m *Map) { m.Nodes[1].Name = "B-1" }, "имя узла"},
		{"unknown role", func(m *Map) { m.Nodes[1].Role = "relay" }, "роль"},
		{"no coordinator", func(m *Map) { m.Nodes[0].Coordinator = false }, "координатор"},
		{"two coordinators", func(m *Map) { m.Nodes[1].Coordinator, m.Nodes[1].CoordPin = true, "cd34" }, "координатор"},
		{"coordinator on an entry", func(m *Map) {
			m.Nodes[0].Coordinator = false
			m.Nodes[2].Coordinator, m.Nodes[2].CoordPin = true, "cd34"
		}, "координатор"},
		{"coordinator without pin", func(m *Map) { m.Nodes[0].CoordPin = "" }, "отпечат"},
		{"entries-only on an entry", func(m *Map) { m.Nodes[2].EntriesOnly = true }, "только для входов"},
		{"upstream is an entry", func(m *Map) { m.Nodes[2].Upstreams = []string{"r"} }, "выход"},
		{"upstream is unknown", func(m *Map) { m.Nodes[2].Upstreams = []string{"zz"} }, "выход"},
		{"no disguises", func(m *Map) { m.Nodes[1].Disguises = nil }, "маскиров"},
		{"disguise id twice", func(m *Map) { m.Nodes[0].Disguises[1].ID = "d1" }, "маскиров"},
		{"port twice", func(m *Map) { m.Nodes[0].Disguises[1].Port = 443 }, "порт"},
		{"xhttp without path", func(m *Map) { m.Nodes[1].Disguises[0].Path = "" }, "xhttp"},
		{"xhttp without encryption key", func(m *Map) { m.Nodes[1].Disguises[0].EncPublic = "" }, "xhttp"},
		{"unknown transport", func(m *Map) { m.Nodes[1].Disguises[0].Transport = "hy2" }, "транспорт"},
		{"unknown audience", func(m *Map) { m.Nodes[1].For = "people" }, "кому"},
	} {
		m := validMap()
		c.mutate(&m)
		err := m.Validate()
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v, want an error about %q", c.name, err, c.want)
		}
	}
}

func TestExitsForEmptyUpstreamsMeansAllExits(t *testing.T) {
	m := validMap()
	names := func(ns []*Node) (s []string) {
		for _, n := range ns {
			s = append(s, n.Name)
		}
		return s
	}
	if got := names(m.ExitsFor(m.Node("r"))); !reflect.DeepEqual(got, []string{"a", "b"}) {
		t.Errorf("no upstreams: %v, want every exit in map order", got)
	}
	m.Node("r").Upstreams = []string{"b", "a"}
	if got := names(m.ExitsFor(m.Node("r"))); !reflect.DeepEqual(got, []string{"b", "a"}) {
		t.Errorf("upstreams b,a: %v, want them in that order", got)
	}
	if c := m.Coordinator(); c == nil || c.Name != "a" {
		t.Errorf("coordinator %v, want a", c)
	}
}

func TestRosterValidate(t *testing.T) {
	ok := Roster{Version: 1,
		People: []Person{{Name: "me", UUID: "0f8a1c2e-3b4d-4e5f-8a9b-0c1d2e3f4a5b"}},
		Nodes:  []NodeID{{Name: "a", UUID: "1f8a1c2e-3b4d-4e5f-8a9b-0c1d2e3f4a5b"}},
	}
	if err := ok.Validate(); err != nil {
		t.Fatalf("valid roster: %v", err)
	}
	for _, c := range []struct {
		name   string
		mutate func(r *Roster)
	}{
		{"person twice", func(r *Roster) { r.People = append(r.People, r.People[0]) }},
		{"node twice", func(r *Roster) { r.Nodes = append(r.Nodes, r.Nodes[0]) }},
		{"bad uuid", func(r *Roster) { r.People[0].UUID = "not-a-uuid" }},
		{"bad name", func(r *Roster) { r.People[0].Name = "Me" }},
	} {
		r := ok
		r.People = append([]Person(nil), ok.People...)
		r.Nodes = append([]NodeID(nil), ok.Nodes...)
		c.mutate(&r)
		if err := r.Validate(); err == nil {
			t.Errorf("%s: passed", c.name)
		}
	}
}
