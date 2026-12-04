package coord

import (
	"encoding/json"
	"net/http"
	"strconv"
	"strings"

	"github.com/m1keru/tools/ansibles/internal/netmap"
)

// Server answers nodes and clients inside the tunnels.
type Server struct {
	Store  Store
	Health *Health
}

// Report is what a node tells the coordinator about itself on every poll.
type Report struct {
	Node          string `json:"node"`
	Version       string `json:"version"`
	MapVersion    int64  `json:"map_version"`
	RosterVersion int64  `json:"roster_version"`
}

func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/state", s.state)
	mux.HandleFunc("POST /v1/health", s.health)
	return mux
}

// who finds the caller by the UUID it presents: a node name, or "" with
// person true for one of the people. ok is false for anyone else.
func (s *Server) who(r *http.Request, roster *netmap.Roster) (node string, person, ok bool) {
	id, found := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	if !found || id == "" {
		return "", false, false
	}
	for _, n := range roster.Nodes {
		if n.UUID == id {
			return n.Name, false, true
		}
	}
	for _, p := range roster.People {
		if p.UUID == id {
			return "", true, true
		}
	}
	return "", false, false
}

func (s *Server) state(w http.ResponseWriter, r *http.Request) {
	m, ro, err := s.Store.Get()
	if err != nil {
		http.Error(w, "no state", http.StatusServiceUnavailable)
		return
	}
	var cur netmap.Map
	var roster netmap.Roster
	if netmap.Open(m, netmap.KindMap, s.Store.Owner, &cur) != nil || netmap.Open(ro, netmap.KindRoster, s.Store.Owner, &roster) != nil {
		http.Error(w, "bad state", http.StatusServiceUnavailable)
		return
	}
	node, _, ok := s.who(r, &roster)
	if !ok {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	haveMap, _ := strconv.ParseInt(r.URL.Query().Get("map"), 10, 64)
	haveRoster, _ := strconv.ParseInt(r.URL.Query().Get("roster"), 10, 64)
	out := struct {
		Map    *netmap.Signed `json:"map"`
		Roster *netmap.Signed `json:"roster"`
	}{}
	if cur.Version > haveMap {
		out.Map = &m
	}
	// UUIDs of people and nodes are credentials: only nodes get the list.
	if node != "" && roster.Version > haveRoster {
		out.Roster = &ro
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(out)
}

func (s *Server) health(w http.ResponseWriter, r *http.Request) {
	_, ro, err := s.Store.Get()
	var roster netmap.Roster
	if err != nil || netmap.Open(ro, netmap.KindRoster, s.Store.Owner, &roster) != nil {
		http.Error(w, "no state", http.StatusServiceUnavailable)
		return
	}
	node, _, ok := s.who(r, &roster)
	var rep Report
	if !ok || node == "" || json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&rep) != nil || rep.Node != node {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	s.Health.Seen(rep)
	// Written now, not at the next round of checks: node add waits on it.
	s.Health.Save(s.Store.Dir)
	w.WriteHeader(http.StatusNoContent)
}
