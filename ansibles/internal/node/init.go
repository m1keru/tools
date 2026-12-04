// Package node runs on a server: it makes the node's own keys once and then
// keeps the node serving the map the owner signed.
package node

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/m1keru/tools/ansibles/internal/keys"
	"github.com/m1keru/tools/ansibles/internal/netmap"
	"github.com/m1keru/tools/ansibles/internal/xcfg"
)

type InitOpts struct {
	Name, Role, Address string
	Ports               []int    // one per disguise, primary first
	Targets             []string // candidate sites host:port, in order of preference
	Coordinator         bool
	Check               func(target, serverName string) string // "" means the site fits
}

// Init makes the node's disguises and keys. The returned node holds only
// public halves; the secrets stay on this server.
func Init(o InitOpts) (netmap.Node, netmap.Secrets, error) {
	n := netmap.Node{Name: o.Name, Role: o.Role, Address: o.Address, Coordinator: o.Coordinator, For: netmap.ForAll}
	sec := netmap.Secrets{Name: o.Name, Disguises: map[string]netmap.DisguiseKeys{}}
	if len(o.Ports) < 3 {
		return n, sec, fmt.Errorf("узлу нужно три порта: основная маскировка и две запасные, дано %d", len(o.Ports))
	}
	var sites [][2]string // target, server name
	for _, t := range o.Targets {
		host, _, err := net.SplitHostPort(t)
		if err != nil {
			return n, sec, fmt.Errorf("сайт-маска %q: нужен вид host:port", t)
		}
		if o.Check(t, host) == "" {
			sites = append(sites, [2]string{t, host})
		}
		if len(sites) == len(o.Ports) {
			break
		}
	}
	if len(sites) < len(o.Ports) {
		return n, sec, fmt.Errorf("сайтов-масок прошло проверку %d из %d нужных", len(sites), len(o.Ports))
	}

	var err error
	if sec.NodeUUID, err = keys.NewUUID(); err != nil {
		return n, sec, err
	}
	for i, port := range o.Ports {
		d := netmap.Disguise{ID: "d" + strconv.Itoa(i+1), Transport: netmap.TransportXHTTP, Port: port,
			Target: sites[i][0], ServerName: sites[i][1]}
		if i%2 == 1 {
			d.Transport = netmap.TransportVision
		}
		var k netmap.DisguiseKeys
		if k.RealityPrivate, d.PublicKey, err = keys.NewX25519(); err != nil {
			return n, sec, err
		}
		if d.ShortID, err = keys.RandHex(8); err != nil {
			return n, sec, err
		}
		if d.Transport == netmap.TransportXHTTP {
			p, err := keys.RandHex(12)
			if err != nil {
				return n, sec, err
			}
			d.Path = "/" + p
			if k.EncPrivate, d.EncPublic, err = keys.NewX25519(); err != nil {
				return n, sec, err
			}
		}
		n.Disguises = append(n.Disguises, d)
		sec.Disguises[d.ID] = k
	}
	if o.Coordinator {
		if sec.CoordCertPEM, sec.CoordKeyPEM, n.CoordPin, err = keys.NewSelfSignedCert(xcfg.CoordHost); err != nil {
			return n, sec, err
		}
	}
	return n, sec, nil
}

// Initialized is what `node init` prints for the owner's laptop to pick up.
type Initialized struct {
	Node     netmap.Node `json:"node"`
	NodeUUID string      `json:"node_uuid"`
}

const (
	secretsFile = "secrets.json"
	publicFile  = "node.json"
	initPrefix  = "ANSIBLES_NODE "
)

// InitCommand is `ansibles node init`. Run twice, it keeps the keys it made
// the first time and prints the same line.
func InitCommand(args []string, out io.Writer, check func(target, serverName string) string) error {
	fs := flag.NewFlagSet("node init", flag.ContinueOnError)
	name := fs.String("name", "", "имя узла")
	role := fs.String("role", "", "exit или entry")
	addr := fs.String("addr", "", "адрес узла")
	ports := fs.String("ports", "", "порты маскировок через запятую, основная первой")
	targets := fs.String("targets", "", "сайты-маски host:port через запятую, по порядку предпочтения")
	coordinator := fs.Bool("coordinator", false, "узел ведёт координатор")
	etc := fs.String("etc", "/opt/ansibles/etc", "каталог ключей узла")
	if err := fs.Parse(args); err != nil {
		return err
	}
	secPath, pubPath := filepath.Join(*etc, secretsFile), filepath.Join(*etc, publicFile)

	var res Initialized
	var sec netmap.Secrets
	if err := readJSON(secPath, &sec); err == nil {
		if sec.Name != *name {
			return fmt.Errorf("на сервере уже есть ключи узла %s, а не %s", sec.Name, *name)
		}
		if err := readJSON(pubPath, &res.Node); err != nil {
			return err
		}
		res.NodeUUID = sec.NodeUUID
	} else if errors.Is(err, os.ErrNotExist) {
		var ps []int
		for _, p := range strings.Split(*ports, ",") {
			n, err := strconv.Atoi(strings.TrimSpace(p))
			if err != nil {
				return fmt.Errorf("порт %q", p)
			}
			ps = append(ps, n)
		}
		n, s, err := Init(InitOpts{Name: *name, Role: *role, Address: *addr, Ports: ps,
			Targets: strings.Split(*targets, ","), Coordinator: *coordinator, Check: check})
		if err != nil {
			return err
		}
		// The secrets go first: a public part without them is useless.
		if err := writeJSON(secPath, s, 0o640); err != nil {
			return err
		}
		if err := writeJSON(pubPath, n, 0o644); err != nil {
			return err
		}
		res = Initialized{Node: n, NodeUUID: s.NodeUUID}
	} else {
		return err
	}
	b, err := json.Marshal(res)
	if err != nil {
		return err
	}
	_, err = fmt.Fprintf(out, "%s%s\n", initPrefix, b)
	return err
}

func readJSON(path string, v any) error {
	b, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	return json.Unmarshal(b, v)
}

func writeJSON(path string, v any, mode os.FileMode) error {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, b, mode); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}
