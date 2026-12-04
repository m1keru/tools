package coord

import (
	"context"
	"crypto/tls"
	"fmt"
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

// Tick sends what changed since the last call.
func (h *Health) Tick() {
	h.mu.Lock()
	var msgs []string
	now := h.Now()
	for _, n := range h.nodes {
		switch {
		case !n.Down && !n.failingSince.IsZero() && now.Sub(n.failingSince) >= h.DownAfter:
			n.Down, n.alertedAt = true, now
			msgs = append(msgs, fmt.Sprintf("Узел %s упал: из-за границы недоступен с %s UTC. Чините у хостера.",
				n.Node, n.failingSince.UTC().Format("2006-01-02 15:04")))
		case n.Down && n.failingSince.IsZero():
			n.Down = false
			msgs = append(msgs, fmt.Sprintf("Узел %s снова доступен.", n.Node))
		case n.Down && now.Sub(n.alertedAt) >= h.Remind:
			n.alertedAt = now
			msgs = append(msgs, fmt.Sprintf("Узел %s всё ещё недоступен, с %s UTC.",
				n.Node, n.failingSince.UTC().Format("2006-01-02 15:04")))
		}
	}
	h.mu.Unlock()
	if h.Alert == nil {
		return
	}
	for _, m := range msgs {
		h.Alert.Send(m) // a lost alert comes back with the daily reminder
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
			for _, n := range m.Nodes {
				d := n.Disguises[0]
				h.Observe(n.Name, Alive(ctx, net.JoinHostPort(n.Address, strconv.Itoa(d.Port)), d.ServerName) == nil)
			}
			h.Tick()
			writeJSON(filepath.Join(s.Dir, healthFile), h.Snapshot())
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(every):
		}
	}
}
