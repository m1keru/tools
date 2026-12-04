package node

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/m1keru/tools/ansibles/internal/alert"
	"github.com/m1keru/tools/ansibles/internal/coord"
	"github.com/m1keru/tools/ansibles/internal/fsutil"
	"github.com/m1keru/tools/ansibles/internal/netmap"
	"github.com/m1keru/tools/ansibles/internal/xcfg"
	"github.com/m1keru/tools/ansibles/internal/xraycore"
)

// errCoreDown: neither the new config nor the old one started. The process
// ends so the service manager starts it again from what it kept.
var errCoreDown = errors.New("ядро Xray не поднялось ни на новом, ни на прежнем конфиге")

// Paths are the node's directories: Etc for keys, Var for what changes.
type Paths struct{ Etc, Var string }

const (
	ownerFile    = "owner.pub"
	telegramFile = "telegram.json"
	mapCache     = "map.signed"
	rosterCache  = "roster.signed"
	coordDir     = "coord"
)

// Runner keeps a node serving the newest map and people list it can get.
type Runner struct {
	Paths          Paths
	Version        string
	Poll           time.Duration // how often to ask the coordinator
	CoordLostAfter time.Duration // exits alert after this long without the coordinator
	CheckEvery     time.Duration // on the coordinator: how often to check nodes
	NodeDownAfter  time.Duration // on the coordinator: when a node counts as down
	Start          func(cfg []byte) (xraycore.Instance, error)
	Alert          alert.Sender // nil on entries
	Now            func() time.Time
	Self           string

	owner          ed25519.PublicKey
	sec            netmap.Secrets
	m              *netmap.Map
	r              *netmap.Roster
	inst           xraycore.Instance
	cfg            []byte
	badMap, badRos int64 // versions whose config did not start; not retried
	lastContact    time.Time
	lostAlerted    time.Time
}

func (r *Runner) defaults() {
	if r.Poll == 0 {
		r.Poll = time.Minute
	}
	if r.CoordLostAfter == 0 {
		r.CoordLostAfter = 10 * time.Minute
	}
	if r.CheckEvery == 0 {
		r.CheckEvery = time.Minute
	}
	if r.NodeDownAfter == 0 {
		r.NodeDownAfter = 5 * time.Minute
	}
	if r.Start == nil {
		r.Start = xraycore.Start
	}
	if r.Now == nil {
		r.Now = time.Now
	}
}

// Run serves until ctx ends. It starts from what the node last kept, so a
// node whose coordinator is gone still carries traffic.
func (r *Runner) Run(ctx context.Context) error {
	r.defaults()
	var err error
	if r.owner, err = loadOwner(r.Paths.Etc); err != nil {
		return err
	}
	if err := readJSON(filepath.Join(r.Paths.Etc, secretsFile), &r.sec); err != nil {
		return err
	}
	r.Self = r.sec.Name
	var ms, rs netmap.Signed
	if err := readJSON(filepath.Join(r.Paths.Var, mapCache), &ms); err != nil {
		return fmt.Errorf("нет карты: сначала node seed (%v)", err)
	}
	if err := readJSON(filepath.Join(r.Paths.Var, rosterCache), &rs); err != nil {
		return fmt.Errorf("нет списка людей: сначала node seed (%v)", err)
	}
	if r.m, r.r, err = r.open(&ms, &rs); err != nil {
		return err
	}
	if r.cfg, err = xcfg.NodeConfig(r.m, r.r, &r.sec); err != nil {
		return err
	}
	if r.inst, err = r.Start(r.cfg); err != nil {
		return err
	}
	defer func() {
		if r.inst != nil {
			r.inst.Close()
		}
	}()
	if self := r.m.Node(r.Self); self != nil && self.Coordinator {
		if err := r.serveCoordinator(ctx); err != nil {
			return err
		}
	}
	for {
		err := r.poll(ctx)
		if errors.Is(err, errCoreDown) {
			return err
		}
		if err != nil && ctx.Err() == nil {
			log.Printf("координатор: %v", err)
		}
		r.coordContact(r.Now(), err == nil)
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(r.Poll):
		}
	}
}

// open checks signatures and validity. A nil part keeps the current one.
func (r *Runner) open(ms, rs *netmap.Signed) (*netmap.Map, *netmap.Roster, error) {
	m, ro := r.m, r.r
	if ms != nil {
		var nm netmap.Map
		if err := netmap.Open(*ms, netmap.KindMap, r.owner, &nm); err != nil {
			return nil, nil, fmt.Errorf("карта: %v", err)
		}
		if err := nm.Validate(); err != nil {
			return nil, nil, fmt.Errorf("карта: %v", err)
		}
		m = &nm
	}
	if rs != nil {
		var nr netmap.Roster
		if err := netmap.Open(*rs, netmap.KindRoster, r.owner, &nr); err != nil {
			return nil, nil, fmt.Errorf("список людей: %v", err)
		}
		if err := nr.Validate(); err != nil {
			return nil, nil, fmt.Errorf("список людей: %v", err)
		}
		ro = &nr
	}
	return m, ro, nil
}

func (r *Runner) client() *http.Client {
	pin := r.m.Coordinator().CoordPin
	return &http.Client{Timeout: 30 * time.Second, Transport: &http.Transport{
		DisableKeepAlives: true,
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return r.inst.Dial(ctx, "tcp", net.JoinHostPort(xcfg.CoordHost, "443"))
		},
		TLSClientConfig: &tls.Config{
			ServerName: xcfg.CoordHost,
			// The coordinator's certificate is self-signed; its hash is in
			// the map the owner signed, and nothing else is trusted.
			InsecureSkipVerify: true,
			VerifyPeerCertificate: func(raw [][]byte, _ [][]*x509.Certificate) error {
				if len(raw) == 0 {
					return errors.New("координатор без сертификата")
				}
				if sum := sha256.Sum256(raw[0]); hex.EncodeToString(sum[:]) != pin {
					return errors.New("сертификат координатора не тот, что в карте")
				}
				return nil
			},
		},
	}}
}

// poll asks the coordinator for anything newer, applies it, and reports.
func (r *Runner) poll(ctx context.Context) error {
	c := r.client()
	base := "https://" + xcfg.CoordHost
	req, err := http.NewRequestWithContext(ctx, "GET",
		fmt.Sprintf("%s/v1/state?map=%d&roster=%d", base, r.m.Version, r.r.Version), nil)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+r.sec.NodeUUID)
	resp, err := c.Do(req)
	if err != nil {
		return err
	}
	var got struct {
		Map    *netmap.Signed `json:"map"`
		Roster *netmap.Signed `json:"roster"`
	}
	err = json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&got)
	resp.Body.Close()
	if err != nil {
		return fmt.Errorf("ответ координатора: %v", err)
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("координатор ответил %s", resp.Status)
	}
	if err := r.apply(got.Map, got.Roster); err != nil {
		if errors.Is(err, errCoreDown) {
			return err
		}
		log.Print(err)
	}

	rep, _ := json.Marshal(coord.Report{Node: r.Self, Version: r.Version, MapVersion: r.m.Version, RosterVersion: r.r.Version})
	req, err = http.NewRequestWithContext(ctx, "POST", base+"/v1/health", strings.NewReader(string(rep)))
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+r.sec.NodeUUID)
	resp, err = c.Do(req)
	if err != nil {
		return err
	}
	resp.Body.Close()
	return nil
}

func (r *Runner) apply(ms, rs *netmap.Signed) error {
	if ms == nil && rs == nil {
		return nil
	}
	m, ro, err := r.open(ms, rs)
	if err != nil {
		return err
	}
	if m.Version < r.m.Version || ro.Version < r.r.Version || (m.Version == r.m.Version && ro.Version == r.r.Version) {
		return nil
	}
	if m.Version == r.badMap && ro.Version == r.badRos {
		return nil
	}
	cfg, err := xcfg.NodeConfig(m, ro, &r.sec)
	if err == nil {
		err = r.restart(cfg)
	}
	if err != nil {
		r.badMap, r.badRos = m.Version, ro.Version
		return fmt.Errorf("карта %d и список людей %d не поднялись, работаю на прежних: %w", m.Version, ro.Version, err)
	}
	// Kept only once the core runs on them.
	if ms != nil {
		if err := writeKept(filepath.Join(r.Paths.Var, mapCache), ms); err != nil {
			return err
		}
	}
	if rs != nil {
		if err := writeKept(filepath.Join(r.Paths.Var, rosterCache), rs); err != nil {
			return err
		}
	}
	r.m, r.r = m, ro
	return nil
}

// restart swaps the core; the ports are the same, so the old one goes first,
// and comes back if the new one does not start.
func (r *Runner) restart(cfg []byte) error {
	r.inst.Close()
	inst, err := r.Start(cfg)
	if err == nil {
		r.inst, r.cfg = inst, cfg
		return nil
	}
	back, err2 := r.Start(r.cfg)
	if err2 != nil {
		r.inst = nil
		return fmt.Errorf("%w: %v; прежний конфиг тоже не поднялся: %v", errCoreDown, err, err2)
	}
	r.inst = back
	return err
}

// coordContact counts time without the coordinator and, on exits, tells
// the owner once it passes CoordLostAfter, then once a day.
func (r *Runner) coordContact(now time.Time, ok bool) {
	if r.lastContact.IsZero() {
		r.lastContact = now
	}
	if ok {
		r.lastContact, r.lostAlerted = now, time.Time{}
		return
	}
	if r.Alert == nil || now.Sub(r.lastContact) < r.CoordLostAfter {
		return
	}
	if !r.lostAlerted.IsZero() && now.Sub(r.lostAlerted) < 24*time.Hour {
		return
	}
	if err := r.Alert.Send(fmt.Sprintf("Узел %s: нет связи с координатором с %s UTC. Узлы работают на последней карте, но сеть не перестраивается.",
		r.Self, r.lastContact.UTC().Format("2006-01-02 15:04"))); err != nil {
		if !errors.Is(err, alert.ErrNoBot) {
			log.Printf("алерт не ушёл, повторю: %v", err)
		}
		return // tried again on the next poll
	}
	r.lostAlerted = now
}

func (r *Runner) serveCoordinator(ctx context.Context) error {
	cert, err := tls.X509KeyPair([]byte(r.sec.CoordCertPEM), []byte(r.sec.CoordKeyPEM))
	if err != nil {
		return fmt.Errorf("сертификат координатора: %v", err)
	}
	store := coord.Store{Dir: filepath.Join(r.Paths.Var, coordDir), Owner: r.owner}
	health := coord.NewHealth(r.Alert)
	health.DownAfter = r.NodeDownAfter
	ln, err := tls.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", xcfg.CoordLocalPort),
		&tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS13})
	if err != nil {
		return err
	}
	srv := &http.Server{Handler: (&coord.Server{Store: store, Health: health}).Handler(), ReadHeaderTimeout: 10 * time.Second}
	go srv.Serve(ln)
	go coord.RunChecks(ctx, store, health, r.CheckEvery)
	go func() { <-ctx.Done(); srv.Close() }()
	return nil
}

// SeedData is what the owner's laptop hands a new node over ssh.
type SeedData struct {
	Owner    ed25519.PublicKey `json:"owner"`
	Map      netmap.Signed     `json:"map"`
	Roster   netmap.Signed     `json:"roster"`
	Telegram *alert.Telegram   `json:"telegram,omitempty"`
}

// Seed stores the owner's key, the first map and people list and, on exits,
// the bot to alert through.
func Seed(p Paths, in io.Reader) error {
	var d SeedData
	if err := json.NewDecoder(in).Decode(&d); err != nil {
		return err
	}
	if len(d.Owner) != ed25519.PublicKeySize {
		return errors.New("нет ключа владельца")
	}
	var m netmap.Map
	var ro netmap.Roster
	if err := netmap.Open(d.Map, netmap.KindMap, d.Owner, &m); err != nil {
		return fmt.Errorf("карта: %v", err)
	}
	if err := netmap.Open(d.Roster, netmap.KindRoster, d.Owner, &ro); err != nil {
		return fmt.Errorf("список людей: %v", err)
	}
	if err := writeKeptRaw(filepath.Join(p.Etc, ownerFile), []byte(base64.StdEncoding.EncodeToString(d.Owner)+"\n"), 0o644); err != nil {
		return err
	}
	if d.Telegram != nil {
		b, _ := json.Marshal(d.Telegram)
		if err := writeKeptRaw(filepath.Join(p.Etc, telegramFile), b, 0o640); err != nil {
			return err
		}
	}
	if err := writeKept(filepath.Join(p.Var, mapCache), d.Map); err != nil {
		return err
	}
	return writeKept(filepath.Join(p.Var, rosterCache), d.Roster)
}

func loadOwner(etc string) (ed25519.PublicKey, error) {
	b, err := os.ReadFile(filepath.Join(etc, ownerFile))
	if err != nil {
		return nil, fmt.Errorf("нет ключа владельца: сначала node seed (%v)", err)
	}
	k, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(b)))
	if err != nil || len(k) != ed25519.PublicKeySize {
		return nil, errors.New("ключ владельца испорчен")
	}
	return k, nil
}

func writeKept(path string, v any) error {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	return writeKeptRaw(path, b, 0o640)
}

// writeKeptRaw: commands run as root over ssh, the service as its own user;
// the file takes its directory's owner and nothing planted there redirects it.
func writeKeptRaw(path string, b []byte, mode os.FileMode) error {
	return fsutil.WriteFile(path, b, mode)
}
