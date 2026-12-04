package admin

import (
	"bufio"
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/m1keru/tools/ansibles/internal/alert"
	"github.com/m1keru/tools/ansibles/internal/keys"
	"github.com/m1keru/tools/ansibles/internal/netmap"
	"github.com/m1keru/tools/ansibles/internal/node"
)

// Env is everything an owner command touches.
type Env struct {
	State       *State
	StatePath   string
	SSH         Runner
	Out         io.Writer
	Dist        string // scripts/build.sh output
	ReconScript string
	Targets     []Group
	Lookup      func(addr string) ([]string, error)
	Dial        func(network, addr string) (net.Conn, error)
	Sleep       func(time.Duration)
	Force       bool // push even when the coordinator is ahead of this state
}

type NodeAddOpts struct {
	Name, Role, Address string
	Host                Host
	Hoster              string
	Targets             []string
	Upstreams           []string
	Coordinator         bool
	EntriesOnly         bool
}

// The node takes three of these that are free on its host.
var candidatePorts = []int{443, 8443, 2053, 2083, 2087, 2096, 9443}

const remote = "/opt/ansibles/bin/ansibles"

func (e Env) say(format string, a ...any) { fmt.Fprintf(e.Out, ">> "+format+"\n", a...) }

func target(h Host) Target { return Target{SSH: h.SSH, PassFile: h.PassFile} }

// NodeAdd puts a new VPS into the network. Run again after a failure past
// the push, it picks up from the start of the node.
func NodeAdd(e Env, o NodeAddOpts) error {
	if n := e.State.Map.Node(o.Name); n != nil {
		if n.Address != o.Address {
			return fmt.Errorf("узел %s уже есть, с адресом %s", o.Name, n.Address)
		}
		e.say("%s уже в карте: продолжаю с запуска", o.Name)
		return e.finish(o.Name)
	}
	if err := e.checkAdd(o); err != nil {
		return err
	}
	t := target(o.Host)

	script, err := os.ReadFile(e.ReconScript)
	if err != nil {
		return err
	}
	e.say("разведка %s (только чтение)", o.Host.SSH)
	out, err := e.SSH.Run(t, "bash -s", script)
	if err != nil {
		return err
	}
	e.Out.Write(out)

	flags := e.flags(o.Name, o.Host, o.EntriesOnly)
	check, err := RenderNodeSh(NodeSh{Node: o.Name, Candidates: candidatePorts})
	if err != nil {
		return err
	}
	e.say("проверка хоста")
	out, err = e.SSH.Run(t, Root(t, "bash -s -- --check"+flags), check)
	e.Out.Write(out)
	if err != nil {
		return fmt.Errorf("проверка не прошла, на хосте ничего не менялось: %v", err)
	}
	arch, free := parseCheck(out)
	if arch == "" {
		return fmt.Errorf("проверка не назвала архитектуру хоста")
	}
	if len(free) < 3 {
		return fmt.Errorf("на хосте свободно меньше трёх портов из %v", candidatePorts)
	}
	ports := free[:3]

	sites := o.Targets
	if len(sites) == 0 {
		g, err := PickGroup(e.Targets, o.Hoster, o.Address, e.Lookup)
		if err != nil {
			return err
		}
		o.Hoster = g.Name
		sites = OrderSites(g, e.usedSites())
	}

	upload := "/tmp/ansibles-upload-" + o.Name
	e.say("загрузка программы (%s) и geodata", arch)
	if _, err := e.SSH.Run(t, "mkdir -p "+upload, nil); err != nil {
		return err
	}
	sums := map[string]string{}
	for dst, src := range map[string]string{"ansibles": "ansibles-linux-" + arch, "geoip.dat": "geoip.dat", "geosite.dat": "geosite.dat"} {
		b, err := os.ReadFile(filepath.Join(e.Dist, src))
		if err != nil {
			return fmt.Errorf("%v: сначала scripts/build.sh", err)
		}
		sums[dst] = sha256hex(b)
		if _, err := e.SSH.Run(t, "cat > "+upload+"/"+dst, b); err != nil {
			return err
		}
	}

	init := []string{"-name", o.Name, "-role", o.Role, "-addr", o.Address, "-ports", joinPorts(ports), "-targets", strings.Join(sites, ",")}
	if o.Coordinator {
		init = append(init, "-coordinator")
	}
	install, err := RenderNodeSh(NodeSh{Node: o.Name, Ports: ports, Init: init, Upload: upload, Sums: sums})
	if err != nil {
		return err
	}
	e.say("установка")
	out, err = e.SSH.Run(t, Root(t, "bash -s --"+flags), install)
	e.Out.Write(out)
	if err != nil {
		return err
	}
	got, err := parseInit(out)
	if err != nil {
		return err
	}

	// The host may be anyone's: from it only its keys and disguises are
	// taken, and those only on the ports it was given.
	n := got.Node
	n.Name, n.Role, n.Address, n.Coordinator, n.For = o.Name, o.Role, o.Address, o.Coordinator, netmap.ForAll
	if !o.Coordinator {
		n.CoordPin = ""
	}
	if len(n.Disguises) != len(ports) {
		return fmt.Errorf("узел вернул %d маскировок вместо %d", len(n.Disguises), len(ports))
	}
	for i, d := range n.Disguises {
		if d.Port != ports[i] {
			return fmt.Errorf("узел вернул не те порты маскировок: %d вместо %d", d.Port, ports[i])
		}
	}
	n.Upstreams = o.Upstreams
	if o.EntriesOnly {
		n.EntriesOnly, n.For = true, netmap.ForNodes
	}
	e.State.Map.Nodes = append(e.State.Map.Nodes, n)
	e.State.Roster.Nodes = append(e.State.Roster.Nodes, netmap.NodeID{Name: o.Name, UUID: got.NodeUUID})
	h := o.Host
	h.Arch, h.Hoster = arch, o.Hoster
	e.State.Hosts[o.Name] = h
	if err := e.State.Map.Validate(); err != nil {
		return err
	}
	return e.finish(o.Name)
}

// finish lets an entry through the exits that admit entries only, then
// starts the node: the entry reaches the coordinator through those exits.
func (e Env) finish(name string) error {
	n := e.State.Map.Node(name)
	if n.Role == netmap.RoleEntry {
		if err := e.refreshEntriesOnly(); err != nil {
			return err
		}
	}
	if err := e.startNode(name); err != nil {
		return err
	}
	e.portHint(*n)
	return nil
}

func (e Env) checkAdd(o NodeAddOpts) error {
	m := &e.State.Map
	// Everything checkable here is checked before any host is touched.
	if !netmap.ValidName(o.Name) {
		return fmt.Errorf("имя узла %q: строчные латинские буквы и цифры, до 24", o.Name)
	}
	if _, err := netip.ParseAddr(o.Address); err != nil {
		return fmt.Errorf("-addr %q: нужен IP-адрес", o.Address)
	}
	for _, up := range o.Upstreams {
		if u := m.Node(up); u == nil || u.Role != netmap.RoleExit {
			return fmt.Errorf("-upstream %s: такого выхода в карте нет", up)
		}
	}
	switch {
	case o.Coordinator && o.EntriesOnly:
		return errors.New("координатор не может пускать только входы: к нему ходят все узлы")
	case o.Role != netmap.RoleExit && o.Role != netmap.RoleEntry:
		return fmt.Errorf("роль %q: exit или entry", o.Role)
	case len(m.Nodes) == 0 && !(o.Role == netmap.RoleExit && o.Coordinator):
		return errors.New("первый узел — выход с координатором: добавьте -role exit -coordinator")
	case o.Coordinator && m.Coordinator() != nil:
		return fmt.Errorf("координатор уже есть: %s", m.Coordinator().Name)
	case o.Coordinator && o.Role != netmap.RoleExit:
		return errors.New("координатор бывает только на выходе")
	case o.EntriesOnly && o.Role != netmap.RoleExit:
		return errors.New("«только для входов» бывает только у выхода")
	case o.Host.SSH == "":
		return errors.New("нужен -ssh: как зайти на сервер")
	}
	return nil
}

// flags are the installer flags the owner allowed on this host, with the
// entries' addresses for an exit that lets in entries only.
func (e Env) flags(name string, h Host, entriesOnly bool) string {
	var f []string
	for _, fl := range h.Flags {
		f = append(f, fl)
	}
	if entriesOnly {
		var addrs []string
		for _, n := range e.State.Map.Nodes {
			// Entries come through it; the coordinator checks it from abroad.
			if n.Role == netmap.RoleEntry || (n.Coordinator && n.Name != name) {
				addrs = append(addrs, n.Address)
			}
		}
		// No entry yet: nobody outside gets in until one appears.
		if len(addrs) == 0 {
			addrs = []string{"127.0.0.1/32"}
		}
		f = append(f, "--from", strings.Join(addrs, ","))
	}
	if len(f) == 0 {
		return ""
	}
	return " " + strings.Join(f, " ")
}

// startNode signs the state, hands it to the node, then to the coordinator,
// saves it, starts the node and waits until the coordinator sees it.
func (e Env) startNode(name string) error {
	h := e.State.Hosts[name]
	t := target(h)
	ms, rs, err := e.sign()
	if err != nil {
		return err
	}
	seed := node.SeedData{Owner: e.State.OwnerKey.Public().(ed25519.PublicKey), Map: ms, Roster: rs}
	if e.State.Map.Node(name).Role == netmap.RoleExit {
		seed.Telegram = e.State.Telegram
	}
	b, err := json.Marshal(seed)
	if err != nil {
		return err
	}
	e.say("карта %d и список людей %d — на узел", e.State.Map.Version, e.State.Roster.Version)
	if _, err := e.SSH.Run(t, Root(t, remote+" node seed"), b); err != nil {
		return err
	}
	if err := e.put(ms, rs); err != nil {
		return err
	}
	e.say("запуск %s", name)
	start, err := RenderNodeSh(NodeSh{Node: name})
	if err != nil {
		return err
	}
	out, err := e.SSH.Run(t, Root(t, "bash -s -- --start"), start)
	e.Out.Write(out)
	if err != nil {
		return err
	}
	// Three minutes: the coordinator takes up to a minute to let a new node's
	// credential in, and the node asks once a minute.
	return e.waitSeen(name, e.State.Map.Version, "", time.Time{}, 18)
}

// sign raises both versions above what the coordinator has and signs them.
func (e Env) sign() (netmap.Signed, netmap.Signed, error) {
	mv, rv := e.coordVersions()
	m, r := &e.State.Map, &e.State.Roster
	if (mv > m.Version || rv > r.Version) && !e.Force {
		return netmap.Signed{}, netmap.Signed{}, fmt.Errorf("у координатора карта %d и список людей %d, а в %s — %d и %d: файл старее сети "+
			"(восстановлен из копии?), и отправка убрала бы узлы и людей, добавленных позже. Если так и задумано, повторите с -force",
			mv, rv, e.StatePath, m.Version, r.Version)
	}
	m.Version, r.Version = max(m.Version, mv)+1, max(r.Version, rv)+1
	if err := m.Validate(); err != nil {
		return netmap.Signed{}, netmap.Signed{}, err
	}
	if err := r.Validate(); err != nil {
		return netmap.Signed{}, netmap.Signed{}, err
	}
	ms, err := netmap.Sign(netmap.KindMap, m, e.State.OwnerKey)
	if err != nil {
		return ms, ms, err
	}
	rs, err := netmap.Sign(netmap.KindRoster, r, e.State.OwnerKey)
	return ms, rs, err
}

// coordVersions is 0, 0 while there is no coordinator or it has no state yet.
func (e Env) coordVersions() (int64, int64) {
	st, err := e.coordStatus()
	if err != nil {
		return 0, 0
	}
	return st.MapVersion, st.RosterVersion
}

func (e Env) coordStatus() (node.Status, error) {
	var st node.Status
	c := e.State.Map.Coordinator()
	if c == nil {
		return st, errors.New("координатора нет")
	}
	t := target(e.State.Hosts[c.Name])
	out, err := e.SSH.Run(t, Root(t, remote+" coord status -json"), nil)
	if err != nil {
		return st, err
	}
	return st, json.Unmarshal(out, &st)
}

// put gives the coordinator the signed state and keeps it on the laptop.
func (e Env) put(ms, rs netmap.Signed) error {
	c := e.State.Map.Coordinator()
	t := target(e.State.Hosts[c.Name])
	b, err := json.Marshal(map[string]netmap.Signed{"map": ms, "roster": rs})
	if err != nil {
		return err
	}
	if out, err := e.SSH.Run(t, Root(t, remote+" coord put"), b); err != nil {
		return fmt.Errorf("координатор не принял: %v %s", err, out)
	}
	return e.State.Save(e.StatePath)
}

// push signs the current state and gives it to the coordinator; nodes pick
// it up within a minute.
func (e Env) push() error {
	ms, rs, err := e.sign()
	if err != nil {
		return err
	}
	if err := e.put(ms, rs); err != nil {
		return err
	}
	e.say("карта %d и список людей %d у координатора; узлы заберут их в течение минуты", e.State.Map.Version, e.State.Roster.Version)
	return nil
}

// waitSeen waits, tries × 10 s, for a report from the node that came after
// `after` (by the coordinator's clock), on at least mapVersion and, unless
// version is "", running that program version.
func (e Env) waitSeen(name string, mapVersion int64, version string, after time.Time, tries int) error {
	for i := 0; i < tries; i++ {
		if st, err := e.coordStatus(); err == nil {
			for _, n := range st.Nodes {
				if n.Node == name && n.LastSeen.After(after) && n.MapVersion >= mapVersion && (version == "" || n.Version == version) {
					e.say("%s на связи с координатором", name)
					return nil
				}
			}
		}
		e.Sleep(10 * time.Second)
	}
	return fmt.Errorf("узел %s не вышел на связь с координатором за %d с: смотрите журнал службы ansibles на нём", name, tries*10)
}

// lastSeen is when the coordinator last heard from the node, by its clock.
func (e Env) lastSeen(name string) time.Time {
	st, _ := e.coordStatus()
	for _, n := range st.Nodes {
		if n.Node == name {
			return n.LastSeen
		}
	}
	return time.Time{}
}

// refreshEntriesOnly gives exits that let in entries only the current list
// of entry addresses.
func (e Env) refreshEntriesOnly() error {
	for _, n := range e.State.Map.Nodes {
		if !n.EntriesOnly {
			continue
		}
		h := e.State.Hosts[n.Name]
		t := target(h)
		script, err := RenderNodeSh(NodeSh{Node: n.Name, Ports: diguisePorts(n)})
		if err != nil {
			return err
		}
		e.say("%s: пускать только входы", n.Name)
		out, err := e.SSH.Run(t, Root(t, "bash -s --"+e.flags(n.Name, h, true)), script)
		e.Out.Write(out)
		if err != nil {
			return err
		}
	}
	return nil
}

func diguisePorts(n netmap.Node) []int {
	var ps []int
	for _, d := range n.Disguises {
		ps = append(ps, d.Port)
	}
	return ps
}

// portHint names the ports a cloud console must let in, and checks from
// here which of them answer.
func (e Env) portHint(n netmap.Node) {
	ps := diguisePorts(n)
	e.say("в облачной консоли хостера откройте TCP %s для %s", joinPorts(ps), map[bool]string{true: "адресов входов", false: "всех"}[n.EntriesOnly])
	for _, p := range ps {
		c, err := e.Dial("tcp", net.JoinHostPort(n.Address, strconv.Itoa(p)))
		if err != nil {
			e.say("порт %d с этой машины не отвечает (%v)", p, err)
			continue
		}
		c.Close()
	}
}

func (e Env) usedSites() map[string]bool {
	used := map[string]bool{}
	for _, n := range e.State.Map.Nodes {
		for _, d := range n.Disguises {
			used[d.Target] = true
		}
	}
	return used
}

// NodeRm takes a node out of the network. The VPS itself is the owner's.
func NodeRm(e Env, name string) error {
	n := e.State.Map.Node(name)
	if n == nil {
		return fmt.Errorf("узла %s нет", name)
	}
	if n.Coordinator {
		return errors.New("это координатор: перенесите его на другой выход, прежде чем убирать узел")
	}
	wasEntry := n.Role == netmap.RoleEntry
	m := &e.State.Map
	var keep []netmap.Node
	for _, x := range m.Nodes {
		if x.Name == name {
			continue
		}
		x.Upstreams = without(x.Upstreams, name)
		keep = append(keep, x)
	}
	m.Nodes = keep
	var ids []netmap.NodeID
	for _, id := range e.State.Roster.Nodes {
		if id.Name != name {
			ids = append(ids, id)
		}
	}
	e.State.Roster.Nodes = ids
	delete(e.State.Hosts, name)
	if err := e.push(); err != nil {
		return err
	}
	if wasEntry {
		if err := e.refreshEntriesOnly(); err != nil {
			return err
		}
	}
	e.say("узел %s убран из сети; сам VPS удалите у хостера", name)
	return nil
}

func without(list []string, s string) []string {
	var out []string
	for _, x := range list {
		if x != s {
			out = append(out, x)
		}
	}
	return out
}

func UserAdd(e Env, name string) error {
	for _, p := range e.State.Roster.People {
		if p.Name == name {
			return fmt.Errorf("%s уже есть", name)
		}
	}
	id, err := keys.NewUUID()
	if err != nil {
		return err
	}
	e.State.Roster.People = append(e.State.Roster.People, netmap.Person{Name: name, UUID: id})
	return e.push()
}

func UserRm(e Env, name string) error {
	var keep []netmap.Person
	for _, p := range e.State.Roster.People {
		if p.Name != name {
			keep = append(keep, p)
		}
	}
	if len(keep) == len(e.State.Roster.People) {
		return fmt.Errorf("%s нет", name)
	}
	e.State.Roster.People = keep
	return e.push()
}

// Status prints what the coordinator knows.
func Status(e Env) error {
	c := e.State.Map.Coordinator()
	if c == nil {
		return errors.New("в сети ещё нет узлов")
	}
	t := target(e.State.Hosts[c.Name])
	out, err := e.SSH.Run(t, Root(t, remote+" coord status"), nil)
	e.Out.Write(out)
	return err
}

// AlertSet keeps the bot only after a test message got through.
func AlertSet(e Env, tg alert.Telegram, s alert.Sender) error {
	if err := s.Send("ansibles: проверка алертов, всё в порядке"); err != nil {
		return fmt.Errorf("пробное сообщение не ушло, ничего не сохранено: %v", err)
	}
	e.State.Telegram = &tg
	if err := e.State.Save(e.StatePath); err != nil {
		return err
	}
	// Exits read the bot at every alert, so running ones need no restart.
	b, err := json.Marshal(tg)
	if err != nil {
		return err
	}
	var failed []string
	for _, n := range e.State.Map.Nodes {
		if n.Role != netmap.RoleExit {
			continue // entries never get the bot
		}
		t := target(e.State.Hosts[n.Name])
		if _, err := e.SSH.Run(t, Root(t, remote+" node telegram"), b); err != nil {
			failed = append(failed, fmt.Sprintf("%s: %v", n.Name, err))
		}
	}
	if len(failed) > 0 {
		return fmt.Errorf("бот сохранён, но не дошёл до выходов:\n%s", strings.Join(failed, "\n"))
	}
	e.say("бот сохранён и разложен по выходам")
	return nil
}

var initLine = regexp.MustCompile(`(?m)^ANSIBLES_NODE (.*)$`)

func parseInit(out []byte) (node.Initialized, error) {
	var got node.Initialized
	m := initLine.FindSubmatch(out)
	if m == nil {
		return got, errors.New("установщик не вернул ключи узла")
	}
	return got, json.Unmarshal(m[1], &got)
}

// parseCheck reads `arch: …` and `free-ports: …` from node.sh --check.
func parseCheck(out []byte) (arch string, free []int) {
	sc := bufio.NewScanner(bytes.NewReader(out))
	for sc.Scan() {
		line := sc.Text()
		if a, ok := strings.CutPrefix(line, "arch: "); ok {
			switch strings.TrimSpace(a) {
			case "x86_64", "amd64":
				arch = "amd64"
			case "aarch64", "arm64":
				arch = "arm64"
			}
		}
		if f, ok := strings.CutPrefix(line, "free-ports:"); ok {
			for _, w := range strings.Fields(f) {
				if p, err := strconv.Atoi(w); err == nil {
					free = append(free, p)
				}
			}
		}
	}
	return arch, free
}

func joinPorts(ps []int) string {
	s := make([]string, len(ps))
	for i, p := range ps {
		s[i] = strconv.Itoa(p)
	}
	return strings.Join(s, ",")
}
