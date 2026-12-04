package coord

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"log"
	"net"
	"path/filepath"
	"sort"
	"strconv"
	"sync"
	"time"

	"github.com/m1keru/tools/ansibles/internal/alert"
)

// NodeStatus is what the coordinator knows about one node.
type NodeStatus struct {
	Node          string    `json:"node"`
	Version       string    `json:"version,omitempty"`
	MapVersion    int64     `json:"map_version,omitempty"`
	RosterVersion int64     `json:"roster_version,omitempty"`
	LastSeen      time.Time `json:"last_seen,omitzero"`  // the node's last poll
	LastAlive     time.Time `json:"last_alive,omitzero"` // last check from abroad that passed
	Down          bool      `json:"down,omitempty"`
}

type nodeHealth struct {
	NodeStatus
	failingSince time.Time // zero while the last check passed
	alertedAt    time.Time
}

// Health decides from checks made abroad when a node is down, and tells
// the owner once per change, with a reminder while it lasts.
type Health struct {
	DownAfter time.Duration
	Remind    time.Duration
	Alert     alert.Sender
	Now       func() time.Time

	mu    sync.Mutex
	nodes map[string]*nodeHealth
	save  sync.Mutex // the status file has two writers: reports and checks
}

func NewHealth(a alert.Sender) *Health {
	return &Health{DownAfter: 5 * time.Minute, Remind: 24 * time.Hour, Alert: a, Now: time.Now, nodes: map[string]*nodeHealth{}}
}

func (h *Health) node(name string) *nodeHealth {
	n := h.nodes[name]
	if n == nil {
		n = &nodeHealth{NodeStatus: NodeStatus{Node: name}}
		h.nodes[name] = n
	}
	return n
}

func (h *Health) Observe(name string, alive bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	n := h.node(name)
	switch {
	case alive:
		n.failingSince = time.Time{}
		n.LastAlive = h.Now()
	case n.failingSince.IsZero():
		n.failingSince = h.Now()
	}
}

func (h *Health) Seen(r Report) {
	h.mu.Lock()
	defer h.mu.Unlock()
	n := h.node(r.Node)
	n.Version, n.MapVersion, n.RosterVersion, n.LastSeen = r.Version, r.MapVersion, r.RosterVersion, h.Now()
}

// Tick tells the owner what changed. A change counts only once its message
// is sent: a failed send is tried again on the next tick.
func (h *Health) Tick() {
	h.mu.Lock()
	defer h.mu.Unlock() // shortcut: sends under the lock; fine for one owner and a few nodes
	now := h.Now()
	since := func(n *nodeHealth) string { return n.failingSince.UTC().Format("2006-01-02 15:04") }
	for _, n := range h.nodes {
		var msg string
		var apply func()
		switch {
		case !n.Down && !n.failingSince.IsZero() && now.Sub(n.failingSince) >= h.DownAfter:
			msg = fmt.Sprintf("Узел %s упал: из-за границы недоступен с %s UTC. Чините у хостера.", n.Node, since(n))
			apply = func() { n.Down, n.alertedAt = true, now }
		case n.Down && n.failingSince.IsZero():
			msg = fmt.Sprintf("Узел %s снова доступен.", n.Node)
			apply = func() { n.Down = false }
		case n.Down && now.Sub(n.alertedAt) >= h.Remind:
			msg = fmt.Sprintf("Узел %s всё ещё недоступен, с %s UTC.", n.Node, since(n))
			apply = func() { n.alertedAt = now }
		default:
			continue
		}
		if h.Alert != nil {
			if err := h.Alert.Send(msg); err != nil {
				if !errors.Is(err, alert.ErrNoBot) {
					log.Printf("алерт не ушёл, повторю: %v", err)
				}
				continue
			}
		}
		apply()
	}
}

// Keep forgets nodes that are no longer in the map, so a removed node
// stops being reported and reminded about.
func (h *Health) Keep(names []string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	keep := map[string]bool{}
	for _, n := range names {
		keep[n] = true
	}
	for n := range h.nodes {
		if !keep[n] {
			delete(h.nodes, n)
		}
	}
}

func (h *Health) Snapshot() []NodeStatus {
	h.mu.Lock()
	defer h.mu.Unlock()
	out := make([]NodeStatus, 0, len(h.nodes))
	for _, n := range h.nodes {
		out = append(out, n.NodeStatus)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Node < out[j].Node })
	return out
}

// Alive completes a TLS 1.3 handshake with a node's disguise. REALITY hands
// a stranger the borrowed site's handshake, so a finished one means the
// node answers.
func Alive(ctx context.Context, addr, serverName string) error {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	d := tls.Dialer{Config: &tls.Config{ServerName: serverName, MinVersion: tls.VersionTLS13, InsecureSkipVerify: true}}
	c, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		return err
	}
	return c.Close()
}

// RunChecks checks every node's primary disguise from here, decides and
// writes what it knows next to the store, until ctx ends.
func RunChecks(ctx context.Context, s Store, h *Health, every time.Duration) {
	for {
		if m, _, err := s.Open(); err == nil {
			var names []string
			for _, n := range m.Nodes {
				names = append(names, n.Name)
			}
			h.Keep(names)
			for _, n := range m.Nodes {
				d := n.Disguises[0]
				h.Observe(n.Name, Alive(ctx, net.JoinHostPort(n.Address, strconv.Itoa(d.Port)), d.ServerName) == nil)
			}
			h.Tick()
			h.Save(s.Dir)
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(every):
		}
	}
}

// Save writes what Snapshot returns next to the store, for `coord status`.
func (h *Health) Save(dir string) {
	h.save.Lock()
	defer h.save.Unlock()
	if err := writeJSON(filepath.Join(dir, healthFile), h.Snapshot()); err != nil {
		log.Printf("состояние узлов не записано: %v", err)
	}
}
