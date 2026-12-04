package xcfg

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/m1keru/tools/ansibles/internal/netmap"
	"github.com/m1keru/tools/ansibles/internal/xraycore"
)

func disguise(id, transport string, port int) netmap.Disguise {
	d := netmap.Disguise{ID: id, Transport: transport, Port: port, Target: "site.example:443", ServerName: "site.example",
		PublicKey: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", ShortID: "0123456789abcdef"}
	if transport == netmap.TransportXHTTP {
		d.Path, d.EncPublic = "/p"+id, "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
	}
	return d
}

// network: coordinator exit a (xhttp first), exit b (vision first) and an
// entry r in front of both; people me and anna.
func network() (*netmap.Map, *netmap.Roster, map[string]*netmap.Secrets) {
	m := &netmap.Map{Version: 1, Fingerprint: "chrome", Nodes: []netmap.Node{
		{Name: "a", Role: netmap.RoleExit, Address: "203.0.113.1", Coordinator: true, CoordPin: "ab", For: netmap.ForAll,
			Disguises: []netmap.Disguise{disguise("d1", netmap.TransportXHTTP, 443), disguise("d2", netmap.TransportVision, 8443)}},
		{Name: "b", Role: netmap.RoleExit, Address: "203.0.113.2", For: netmap.ForAll,
			Disguises: []netmap.Disguise{disguise("d1", netmap.TransportVision, 2053)}},
		{Name: "r", Role: netmap.RoleEntry, Address: "192.0.2.1", For: netmap.ForAll,
			Disguises: []netmap.Disguise{disguise("d1", netmap.TransportXHTTP, 8443)}},
	}}
	uuid := func(n int) string { return fmt.Sprintf("00000000-0000-4000-8000-%012d", n) }
	r := &netmap.Roster{Version: 1,
		People: []netmap.Person{{Name: "me", UUID: uuid(1)}, {Name: "anna", UUID: uuid(2)}},
		Nodes:  []netmap.NodeID{{Name: "a", UUID: uuid(11)}, {Name: "b", UUID: uuid(12)}, {Name: "r", UUID: uuid(13)}},
	}
	key := "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
	sec := map[string]*netmap.Secrets{}
	for i, name := range []string{"a", "b", "r"} {
		keys := map[string]netmap.DisguiseKeys{}
		for _, d := range m.Node(name).Disguises {
			keys[d.ID] = netmap.DisguiseKeys{RealityPrivate: key, EncPrivate: key}
		}
		sec[name] = &netmap.Secrets{Name: name, NodeUUID: uuid(11 + i), Disguises: keys}
	}
	return m, r, sec
}

func build(t *testing.T, self string) obj {
	t.Helper()
	m, r, sec := network()
	b, err := NodeConfig(m, r, sec[self])
	if err != nil {
		t.Fatal(err)
	}
	var c obj
	if err := json.Unmarshal(b, &c); err != nil {
		t.Fatal(err)
	}
	return c
}

func list(v any) []any { l, _ := v.([]any); return l }
func asObj(v any) obj  { o, _ := v.(obj); return o }

func inboundIDs(c obj) []string {
	var ids []string
	for _, u := range list(asObj(asObj(list(c["inbounds"])[0])["settings"])["users"]) {
		ids = append(ids, asObj(u)["id"].(string))
	}
	return ids
}

func outbound(c obj, tag string) obj {
	for _, o := range list(c["outbounds"]) {
		if asObj(o)["tag"] == tag {
			return asObj(o)
		}
	}
	return nil
}

func rules(c obj) []obj {
	var rs []obj
	for _, r := range list(asObj(c["routing"])["rules"]) {
		rs = append(rs, asObj(r))
	}
	return rs
}

func TestExitAcceptsPeopleAndOtherNodes(t *testing.T) {
	got := inboundIDs(build(t, "b"))
	want := []string{"00000000-0000-4000-8000-000000000001", "00000000-0000-4000-8000-000000000002",
		"00000000-0000-4000-8000-000000000011", "00000000-0000-4000-8000-000000000013"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("exit b accepts %v, want people and the other nodes %v", got, want)
	}
	if n := len(list(build(t, "b")["inbounds"])); n != 1 {
		t.Errorf("%d inbounds, want only the primary disguise", n)
	}
}

func TestEntryAcceptsOnlyPeople(t *testing.T) {
	got := inboundIDs(build(t, "r"))
	want := []string{"00000000-0000-4000-8000-000000000001", "00000000-0000-4000-8000-000000000002"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("entry r accepts %v, want only people %v", got, want)
	}
}

func TestEntryUsesEveryExit(t *testing.T) {
	c := build(t, "r")
	for _, tag := range []string{"a-up", "b-up"} {
		o := outbound(c, tag)
		if o == nil {
			t.Fatalf("no outbound %s", tag)
		}
		if id := asObj(o["settings"])["id"]; id != "00000000-0000-4000-8000-000000000013" {
			t.Errorf("%s goes as %v, want the entry's own node UUID", tag, id)
		}
	}
	if net := asObj(outbound(c, "b-up")["streamSettings"])["network"]; net != "raw" {
		t.Errorf("b-up network %v, want raw for b's vision disguise", net)
	}
	bal := asObj(list(asObj(c["routing"])["balancers"])[0])
	if !reflect.DeepEqual(bal["selector"], []any{"a-up", "b-up"}) {
		t.Errorf("balancer selector %v", bal["selector"])
	}
	costs := list(asObj(asObj(bal["strategy"])["settings"])["costs"])
	if len(costs) != 2 || asObj(costs[0])["value"] != 1.0 || asObj(costs[1])["value"] != 100.0 {
		t.Errorf("costs %v, want 1 and 100", costs)
	}
	last := rules(c)[len(rules(c))-1]
	if last["balancerTag"] != "upstream" {
		t.Errorf("last rule %v, want everything else to the upstream balancer", last)
	}
}

func TestCoordinatorSendsCoordHostToLocalPort(t *testing.T) {
	c := build(t, "a")
	if r := rules(c)[0]; !reflect.DeepEqual(r["domain"], []any{"full:" + CoordHost}) || r["outboundTag"] != "coord" {
		t.Fatalf("first rule %v, want the coordinator's name to coord", r)
	}
	o := outbound(c, "coord")
	if o["protocol"] != "freedom" || asObj(o["settings"])["redirect"] != fmt.Sprintf("127.0.0.1:%d", CoordLocalPort) {
		t.Errorf("coord outbound %v, want freedom to the local coordinator port", o)
	}
	if len(list(asObj(o["settings"])["finalRules"])) == 0 {
		t.Error("coord outbound has no finalRules: freedom refuses loopback for traffic that came over VLESS")
	}
}

func TestExitSendsCoordHostToCoordinator(t *testing.T) {
	o := outbound(build(t, "b"), "coord")
	s := asObj(o["settings"])
	if o["protocol"] != "vless" || s["address"] != "203.0.113.1" || s["port"] != 443.0 {
		t.Errorf("coord outbound %v, want VLESS to a's primary disguise", o)
	}
	if s["id"] != "00000000-0000-4000-8000-000000000012" {
		t.Errorf("coord outbound id %v, want b's node UUID", s["id"])
	}
}

func TestNodesRefuseRussianAndMail(t *testing.T) {
	for _, self := range []string{"a", "b", "r"} {
		rs := rules(build(t, self))
		blocked := map[string]bool{}
		for i, r := range rs {
			if r["outboundTag"] != "block" {
				continue
			}
			if i == 0 {
				t.Errorf("%s: a block rule comes before the coordinator rule", self)
			}
			switch {
			case r["port"] == "25":
				blocked["25"] = true
			case r["protocol"] != nil:
				blocked["bittorrent"] = true
			case r["domain"] != nil:
				blocked["ru domains"] = true
			case r["ip"] != nil:
				blocked["geoip:ru"] = true
			}
		}
		if len(blocked) != 4 {
			t.Errorf("%s blocks %v, want port 25, bittorrent, Russian domains and geoip:ru", self, blocked)
		}
	}
}

func TestNodeConfigsLoadInXray(t *testing.T) {
	requireGeodata(t)
	m, r, sec := network()
	for _, self := range []string{"a", "b", "r"} {
		b, err := NodeConfig(m, r, sec[self])
		if err != nil {
			t.Fatal(err)
		}
		if err := xraycore.Check(b); err != nil {
			t.Errorf("%s: Xray rejects the config: %v", self, err)
		}
	}
}

// requireGeodata points Xray at dist/, where scripts/build.sh puts
// geoip.dat and geosite.dat.
func requireGeodata(t *testing.T) {
	t.Helper()
	dist, err := filepath.Abs("../../dist")
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range []string{"geoip.dat", "geosite.dat"} {
		if _, err := os.Stat(filepath.Join(dist, f)); err != nil {
			t.Skipf("no %s in dist/: run scripts/build.sh", f)
		}
	}
	t.Setenv("XRAY_LOCATION_ASSET", dist)
}
