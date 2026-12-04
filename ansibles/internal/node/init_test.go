package node

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/m1keru/tools/ansibles/internal/netmap"
)

func fitAll(string, string) string { return "" }

func opts() InitOpts {
	return InitOpts{Name: "a", Role: netmap.RoleExit, Address: "203.0.113.1", Ports: []int{443, 8443, 2053},
		Targets:     []string{"one.example:443", "two.example:443", "three.example:443", "four.example:443"},
		Coordinator: true, Check: fitAll}
}

func TestInitMakesDisguisePerPort(t *testing.T) {
	n, sec, err := Init(opts())
	if err != nil {
		t.Fatal(err)
	}
	if len(n.Disguises) != 3 {
		t.Fatalf("%d disguises, want one per port", len(n.Disguises))
	}
	want := []string{netmap.TransportXHTTP, netmap.TransportVision, netmap.TransportXHTTP}
	sites := map[string]bool{}
	for i, d := range n.Disguises {
		if d.Transport != want[i] || d.Port != opts().Ports[i] {
			t.Errorf("disguise %d: %s on %d, want %s on %d", i, d.Transport, d.Port, want[i], opts().Ports[i])
		}
		if sites[d.Target] {
			t.Errorf("site %s used twice", d.Target)
		}
		sites[d.Target] = true
		if _, ok := sec.Disguises[d.ID]; !ok {
			t.Errorf("no keys for %s", d.ID)
		}
	}
	m := netmap.Map{Version: 1, Fingerprint: "chrome", Nodes: []netmap.Node{n}}
	if err := m.Validate(); err != nil {
		t.Errorf("a map with the new node: %v", err)
	}
}

func TestInitSkipsUnfitTargets(t *testing.T) {
	o := opts()
	o.Check = func(target, _ string) string {
		if target == "one.example:443" {
			return "не годится"
		}
		return ""
	}
	n, _, err := Init(o)
	if err != nil {
		t.Fatal(err)
	}
	for _, d := range n.Disguises {
		if d.Target == "one.example:443" {
			t.Error("an unfit site became a disguise")
		}
	}
}

func TestInitNeedsEnoughTargets(t *testing.T) {
	o := opts()
	o.Targets = o.Targets[:2]
	if _, _, err := Init(o); err == nil || !strings.Contains(err.Error(), "2 из 3") {
		t.Errorf("two sites for three ports: %v", err)
	}
}

func TestInitKeepsPrivateKeysOut(t *testing.T) {
	n, sec, err := Init(opts())
	if err != nil {
		t.Fatal(err)
	}
	pub, _ := json.Marshal(n)
	secrets := []string{sec.NodeUUID, sec.CoordKeyPEM}
	for _, k := range sec.Disguises {
		secrets = append(secrets, k.RealityPrivate)
		if k.EncPrivate != "" {
			secrets = append(secrets, k.EncPrivate)
		}
	}
	for _, s := range secrets {
		if s == "" || bytes.Contains(pub, []byte(s)) {
			t.Errorf("secret %.12q… is empty or in the public part", s)
		}
	}
}

func TestInitReusesExistingSecrets(t *testing.T) {
	etc := t.TempDir()
	args := []string{"-name", "a", "-role", "exit", "-addr", "203.0.113.1", "-ports", "443,8443,2053",
		"-targets", "one.example:443,two.example:443,three.example:443", "-coordinator", "-etc", etc}
	var first, second bytes.Buffer
	if err := InitCommand(args, &first, fitAll); err != nil {
		t.Fatal(err)
	}
	if err := InitCommand(args, &second, fitAll); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(first.String(), "ANSIBLES_NODE ") {
		t.Fatalf("output %q, want an ANSIBLES_NODE line", first.String())
	}
	if first.String() != second.String() {
		t.Error("a second init changed the node's public part")
	}
}
