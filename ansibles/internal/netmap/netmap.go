// Package netmap holds the state of the network the owner signs: the map of
// nodes everybody gets and the list of people and node credentials only
// nodes get, and the keys a node keeps to itself.
package netmap

import (
	"fmt"
	"regexp"
)

const (
	RoleExit  = "exit"
	RoleEntry = "entry"

	ForAll   = "all"   // every client gets the node
	ForNodes = "nodes" // only nodes do: an exit that lets in entries only

	TransportXHTTP  = "xhttp"
	TransportVision = "vision"

	KindMap    = "map"
	KindRoster = "roster"
)

// Disguise is how a node looks from outside: transport, port and the site
// REALITY borrows its handshake from. Only public halves of keys are here.
type Disguise struct {
	ID         string `json:"id"`
	Transport  string `json:"transport"`
	Port       int    `json:"port"`
	Target     string `json:"target"`
	ServerName string `json:"server_name"`
	PublicKey  string `json:"public_key"`
	ShortID    string `json:"short_id"`
	Path       string `json:"path,omitempty"`
	EncPublic  string `json:"enc_public,omitempty"`
}

type Node struct {
	Name    string `json:"name"`
	Role    string `json:"role"`
	Address string `json:"address"`
	// Upstreams names the exits an entry uses, in order of preference;
	// empty means every exit in the map.
	Upstreams   []string   `json:"upstreams,omitempty"`
	Coordinator bool       `json:"coordinator,omitempty"`
	CoordPin    string     `json:"coord_pin,omitempty"` // sha256 hex of the coordinator's certificate
	For         string     `json:"for"`
	EntriesOnly bool       `json:"entries_only,omitempty"`
	Disguises   []Disguise `json:"disguises"`
}

type Map struct {
	Version     int64  `json:"version"`
	Fingerprint string `json:"fingerprint"` // uTLS fingerprint of outbound REALITY connections
	Nodes       []Node `json:"nodes"`
}

type Person struct {
	Name string `json:"name"`
	UUID string `json:"uuid"`
}

// NodeID is the credential a node presents to other nodes.
type NodeID struct {
	Name string `json:"name"`
	UUID string `json:"uuid"`
}

type Roster struct {
	Version int64    `json:"version"`
	People  []Person `json:"people"`
	Nodes   []NodeID `json:"nodes"`
}

// Secrets never leave the node that made them.
type Secrets struct {
	Name         string                  `json:"name"`
	NodeUUID     string                  `json:"node_uuid"`
	Disguises    map[string]DisguiseKeys `json:"disguises"`
	CoordCertPEM string                  `json:"coord_cert_pem,omitempty"`
	CoordKeyPEM  string                  `json:"coord_key_pem,omitempty"`
}

type DisguiseKeys struct {
	RealityPrivate string `json:"reality_private"`
	EncPrivate     string `json:"enc_private,omitempty"`
}

// Names become outbound tags; Xray balancers match tags by prefix, so names
// stay plain lowercase letters and digits.
var (
	nameRe = regexp.MustCompile(`^[a-z0-9]{1,24}$`)
	uuidRe = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
)

func (m *Map) Node(name string) *Node {
	for i := range m.Nodes {
		if m.Nodes[i].Name == name {
			return &m.Nodes[i]
		}
	}
	return nil
}

func (m *Map) Coordinator() *Node {
	for i := range m.Nodes {
		if m.Nodes[i].Coordinator {
			return &m.Nodes[i]
		}
	}
	return nil
}

// ExitsFor lists the exits an entry forwards to, in order of preference.
func (m *Map) ExitsFor(entry *Node) []*Node {
	var exits []*Node
	if len(entry.Upstreams) == 0 {
		for i := range m.Nodes {
			if m.Nodes[i].Role == RoleExit {
				exits = append(exits, &m.Nodes[i])
			}
		}
		return exits
	}
	for _, name := range entry.Upstreams {
		if n := m.Node(name); n != nil {
			exits = append(exits, n)
		}
	}
	return exits
}

func (m *Map) Validate() error {
	seen := map[string]bool{}
	coordinators := 0
	for _, n := range m.Nodes {
		if !nameRe.MatchString(n.Name) {
			return fmt.Errorf("имя узла %q: только строчные латинские буквы и цифры, до 24", n.Name)
		}
		if seen[n.Name] {
			return fmt.Errorf("узел %s указан дважды", n.Name)
		}
		seen[n.Name] = true
		if n.Role != RoleExit && n.Role != RoleEntry {
			return fmt.Errorf("узел %s: роль %q, а бывает exit или entry", n.Name, n.Role)
		}
		if n.For != ForAll && n.For != ForNodes {
			return fmt.Errorf("узел %s: «кому» %q, а бывает all или nodes", n.Name, n.For)
		}
		if n.Coordinator {
			coordinators++
			if n.Role != RoleExit {
				return fmt.Errorf("узел %s: координатор должен быть выходом", n.Name)
			}
			if n.CoordPin == "" {
				return fmt.Errorf("узел %s: координатор без отпечатка сертификата", n.Name)
			}
		}
		if n.EntriesOnly && n.Role != RoleExit {
			return fmt.Errorf("узел %s: «только для входов» бывает только у выхода", n.Name)
		}
		if err := validDisguises(n); err != nil {
			return err
		}
	}
	if len(m.Nodes) > 0 && coordinators != 1 {
		return fmt.Errorf("координатор должен быть ровно один, а их %d", coordinators)
	}
	for _, n := range m.Nodes {
		for _, up := range n.Upstreams {
			if u := m.Node(up); u == nil || u.Role != RoleExit {
				return fmt.Errorf("узел %s ходит на %q, а это не выход из карты", n.Name, up)
			}
		}
	}
	return nil
}

func validDisguises(n Node) error {
	if len(n.Disguises) == 0 {
		return fmt.Errorf("узел %s без маскировок", n.Name)
	}
	ids, ports := map[string]bool{}, map[int]bool{}
	for _, d := range n.Disguises {
		if ids[d.ID] {
			return fmt.Errorf("узел %s: маскировка %s указана дважды", n.Name, d.ID)
		}
		if ports[d.Port] {
			return fmt.Errorf("узел %s: порт %d занят двумя маскировками", n.Name, d.Port)
		}
		ids[d.ID], ports[d.Port] = true, true
		switch d.Transport {
		case TransportVision:
		case TransportXHTTP:
			if d.Path == "" || d.EncPublic == "" {
				return fmt.Errorf("узел %s: маскировке xhttp %s нужны путь и ключ шифрования", n.Name, d.ID)
			}
		default:
			return fmt.Errorf("узел %s: транспорт %q у маскировки %s, а бывает xhttp или vision", n.Name, d.Transport, d.ID)
		}
	}
	return nil
}

func (r *Roster) Validate() error {
	people, nodes := map[string]bool{}, map[string]bool{}
	for _, p := range r.People {
		if err := validID("человек", p.Name, p.UUID, people); err != nil {
			return err
		}
	}
	for _, n := range r.Nodes {
		if err := validID("узел", n.Name, n.UUID, nodes); err != nil {
			return err
		}
	}
	return nil
}

func validID(what, name, uuid string, seen map[string]bool) error {
	if !nameRe.MatchString(name) {
		return fmt.Errorf("%s %q: имя только из строчных латинских букв и цифр, до 24", what, name)
	}
	if seen[name] {
		return fmt.Errorf("%s %s указан дважды", what, name)
	}
	seen[name] = true
	if !uuidRe.MatchString(uuid) {
		return fmt.Errorf("%s %s: UUID %q не в виде 8-4-4-4-12", what, name, uuid)
	}
	return nil
}

// ValidName says whether s can name a node or a person.
func ValidName(s string) bool { return nameRe.MatchString(s) }
