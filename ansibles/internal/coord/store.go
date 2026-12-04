// Package coord is the coordinator: it keeps the state the owner signed,
// hands it to nodes and clients inside the tunnels, watches nodes from
// abroad and tells the owner when one is down.
package coord

import (
	"crypto/ed25519"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"

	"github.com/m1keru/tools/ansibles/internal/netmap"
)

// Store keeps the signed map and people list in Dir.
type Store struct {
	Dir   string
	Owner ed25519.PublicKey
}

const (
	mapFile    = "map.signed"
	rosterFile = "roster.signed"
	healthFile = "health.json"
)

// Put stores a new map and people list. Both must carry the owner's
// signature, be valid and be newer than what is stored.
func (s Store) Put(m, r netmap.Signed) error {
	var nm netmap.Map
	if err := netmap.Open(m, netmap.KindMap, s.Owner, &nm); err != nil {
		return fmt.Errorf("карта: %v", err)
	}
	if err := nm.Validate(); err != nil {
		return fmt.Errorf("карта: %v", err)
	}
	var nr netmap.Roster
	if err := netmap.Open(r, netmap.KindRoster, s.Owner, &nr); err != nil {
		return fmt.Errorf("список людей: %v", err)
	}
	if err := nr.Validate(); err != nil {
		return fmt.Errorf("список людей: %v", err)
	}
	if mv, rv, err := s.Versions(); err == nil {
		if nm.Version <= mv {
			return fmt.Errorf("версия карты %d не новее текущей %d", nm.Version, mv)
		}
		if nr.Version <= rv {
			return fmt.Errorf("версия списка людей %d не новее текущей %d", nr.Version, rv)
		}
	} else if !os.IsNotExist(err) {
		return err
	}
	if err := os.MkdirAll(s.Dir, 0o700); err != nil {
		return err
	}
	if err := writeJSON(filepath.Join(s.Dir, rosterFile), r); err != nil {
		return err
	}
	return writeJSON(filepath.Join(s.Dir, mapFile), m)
}

func (s Store) Get() (m, r netmap.Signed, err error) {
	if err = readJSON(filepath.Join(s.Dir, mapFile), &m); err != nil {
		return
	}
	err = readJSON(filepath.Join(s.Dir, rosterFile), &r)
	return
}

// Open returns the stored map and people list, checked against the owner key.
func (s Store) Open() (*netmap.Map, *netmap.Roster, error) {
	m, r, err := s.Get()
	if err != nil {
		return nil, nil, err
	}
	var nm netmap.Map
	var nr netmap.Roster
	if err := netmap.Open(m, netmap.KindMap, s.Owner, &nm); err != nil {
		return nil, nil, err
	}
	if err := netmap.Open(r, netmap.KindRoster, s.Owner, &nr); err != nil {
		return nil, nil, err
	}
	return &nm, &nr, nil
}

func (s Store) Versions() (mapV, rosterV int64, err error) {
	m, r, err := s.Open()
	if err != nil {
		return 0, 0, err
	}
	return m.Version, r.Version, nil
}

func readJSON(path string, v any) error {
	b, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	return json.Unmarshal(b, v)
}

// writeJSON replaces the file in one step, so a reader never sees half of it.
func writeJSON(path string, v any) error {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}
