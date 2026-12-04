package admin

import (
	"crypto/ed25519"
	"encoding/json"
	"fmt"
	"os"

	"github.com/m1keru/tools/ansibles/internal/alert"
	"github.com/m1keru/tools/ansibles/internal/keys"
	"github.com/m1keru/tools/ansibles/internal/netmap"
)

// Host is how the laptop reaches a node and what the owner allowed there.
type Host struct {
	SSH      string   `json:"ssh"`                 // user@host or a name from ~/.ssh/config
	PassFile string   `json:"pass_file,omitempty"` // password login through sshpass -f
	Arch     string   `json:"arch"`                // amd64 or arm64
	Flags    []string `json:"flags,omitempty"`     // consented installer flags, e.g. --open-firewall
	Hoster   string   `json:"hoster,omitempty"`    // group in targets.txt the disguise sites came from
}

// State is the owner's: it holds the signing key and lives only on the laptop.
type State struct {
	OwnerKey ed25519.PrivateKey `json:"owner_key"`
	Map      netmap.Map         `json:"map"`
	Roster   netmap.Roster      `json:"roster"`
	Hosts    map[string]Host    `json:"hosts"`
	Telegram *alert.Telegram    `json:"telegram,omitempty"`
}

func NewState() (*State, error) {
	_, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		return nil, err
	}
	id, err := keys.NewUUID()
	if err != nil {
		return nil, err
	}
	// The same TLS fingerprint the legacy generator gives clients.
	return &State{
		OwnerKey: priv,
		Map:      netmap.Map{Fingerprint: "firefox", Nodes: []netmap.Node{}},
		Roster:   netmap.Roster{People: []netmap.Person{{Name: "me", UUID: id}}, Nodes: []netmap.NodeID{}},
		Hosts:    map[string]Host{},
	}, nil
}

func LoadState(path string) (*State, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, fmt.Errorf("%s нет: сначала ansibles init", path)
		}
		return nil, err
	}
	var st State
	if err := json.Unmarshal(b, &st); err != nil {
		return nil, fmt.Errorf("%s: %v", path, err)
	}
	if st.Hosts == nil {
		st.Hosts = map[string]Host{}
	}
	return &st, nil
}

// Save writes with mode 0600 through a temporary file: the state holds the
// key that signs the whole network.
func (s *State) Save(path string) error {
	b, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}
