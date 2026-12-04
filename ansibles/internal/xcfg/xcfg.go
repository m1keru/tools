// Package xcfg builds a node's Xray config from the signed map, the people
// list and the node's own keys. Values that shape traffic on the wire are
// the ones the current generator (server.go, client.go) uses on live nodes.
package xcfg

import (
	"encoding/json"
	"fmt"

	"github.com/m1keru/tools/ansibles/internal/netmap"
)

// CoordHost is the name the coordinator answers on inside the tunnels; the
// .invalid domain never resolves outside them.
const CoordHost = "coord.ansibles.invalid"

// CoordLocalPort is where the coordinator's HTTPS listens on its own node.
const CoordLocalPort = 10443

type obj = map[string]any

const visionFlow = "xtls-rprx-vision"

var ruDomains = []string{"geosite:category-ru", "domain:ru", "domain:su", "domain:xn--p1ai"}

func xmux() obj {
	return obj{
		"maxConnections":   2,
		"cMaxReuseTimes":   0,
		"hMaxRequestTimes": "600-900",
		"hMaxReusableSecs": "1800-3000",
		"hKeepAlivePeriod": 0,
	}
}

// NodeConfig returns the Xray config for the node the secrets belong to.
func NodeConfig(m *netmap.Map, r *netmap.Roster, sec *netmap.Secrets) ([]byte, error) {
	self := m.Node(sec.Name)
	if self == nil {
		return nil, fmt.Errorf("узла %s нет в карте", sec.Name)
	}
	coord := m.Coordinator()
	if coord == nil {
		return nil, fmt.Errorf("в карте нет координатора")
	}
	primary := self.Disguises[0] // the spares wait for stage four
	keys, ok := sec.Disguises[primary.ID]
	if !ok {
		return nil, fmt.Errorf("узел %s: нет ключей маскировки %s", self.Name, primary.ID)
	}

	users := []any{}
	for _, p := range r.People {
		users = append(users, obj{"id": p.UUID, "email": p.Name + "@" + primary.ID, "flow": visionFlow})
	}
	if self.Role == netmap.RoleExit {
		for _, n := range r.Nodes {
			if n.Name != self.Name {
				users = append(users, obj{"id": n.UUID, "email": "node-" + n.Name + "@" + primary.ID, "flow": visionFlow})
			}
		}
	}

	direct := obj{"tag": "direct", "protocol": "freedom"}
	block := obj{"tag": "block", "protocol": "blackhole"}
	var outbounds []any
	coordRule := obj{"domain": []string{"full:" + CoordHost}}
	var balancer, checks obj

	switch {
	case self.Role == netmap.RoleEntry:
		var tags []string
		var costs []any
		cost := 1.0
		for _, exit := range m.ExitsFor(self) {
			// The exit's name comes first in the tag: balancers match tags
			// by prefix, and names cannot prefix one another once a dash follows.
			tag := exit.Name + "-up"
			outbounds = append(outbounds, outboundTo(tag, exit, sec.NodeUUID, m.Fingerprint))
			tags = append(tags, tag)
			costs = append(costs, obj{"match": tag, "value": cost})
			cost *= 100
		}
		if len(tags) == 0 {
			return nil, fmt.Errorf("у входа %s нет выходов", self.Name)
		}
		outbounds = append(outbounds, direct, block)
		balancer, checks = failover("upstream", tags, costs)
		coordRule["balancerTag"] = "upstream"
	case self.Coordinator:
		local := fmt.Sprintf("127.0.0.1:%d", CoordLocalPort)
		outbounds = []any{direct, block, obj{"tag": "coord", "protocol": "freedom", "settings": obj{
			"redirect": local,
			// Freedom refuses loopback for traffic that came over VLESS;
			// this one address is let through.
			"finalRules": []any{obj{"action": "allow", "ip": []string{"127.0.0.1"}, "port": fmt.Sprint(CoordLocalPort)}},
		}}}
		coordRule["outboundTag"] = "coord"
	default:
		outbounds = []any{direct, block, outboundTo("coord", coord, sec.NodeUUID, m.Fingerprint)}
		coordRule["outboundTag"] = "coord"
	}

	rules := []any{
		coordRule,
		// Port 25 is how a compromised client turns a node into a spam source.
		obj{"network": "tcp", "port": "25", "outboundTag": "block"},
		obj{"protocol": []string{"bittorrent"}, "outboundTag": "block"},
		obj{"domain": ruDomains, "outboundTag": "block"},
		obj{"ip": []string{"geoip:ru"}, "outboundTag": "block"},
	}
	routing := obj{"domainStrategy": "AsIs", "rules": rules}
	c := obj{
		// No access log: the server keeps no record of who went where.
		"log":       obj{"loglevel": "warning", "access": "none"},
		"inbounds":  []any{inbound(primary, keys, users)},
		"outbounds": outbounds,
		"routing":   routing,
	}
	if balancer != nil {
		routing["rules"] = append(rules, obj{"network": "tcp,udp", "balancerTag": "upstream"})
		routing["balancers"] = []any{balancer}
		c["burstObservatory"] = checks
	}
	return json.MarshalIndent(c, "", "  ")
}

func inbound(d netmap.Disguise, k netmap.DisguiseKeys, users []any) obj {
	reality := obj{
		"target":      d.Target,
		"serverNames": []string{d.ServerName},
		"privateKey":  k.RealityPrivate,
		"shortIds":    []string{d.ShortID},
	}
	sniff := obj{"enabled": true, "destOverride": []string{"http", "tls", "quic"}, "routeOnly": true}
	if d.Transport == netmap.TransportXHTTP {
		return obj{
			"tag": d.ID, "port": d.Port, "protocol": "vless",
			"settings": obj{"users": users, "decryption": "mlkem768x25519plus.native.600s." + k.EncPrivate},
			"streamSettings": obj{
				"network":         "xhttp",
				"xhttpSettings":   obj{"path": d.Path, "mode": "auto"},
				"security":        "reality",
				"realitySettings": reality,
			},
			"sniffing": sniff,
		}
	}
	return obj{
		"tag": d.ID, "port": d.Port, "protocol": "vless",
		"settings":       obj{"users": users, "decryption": "none"},
		"streamSettings": obj{"network": "raw", "security": "reality", "realitySettings": reality},
		"sniffing":       sniff,
	}
}

// outboundTo connects to node n's primary disguise as id.
func outboundTo(tag string, n *netmap.Node, id, fp string) obj {
	d := n.Disguises[0]
	reality := obj{"serverName": d.ServerName, "fingerprint": fp, "password": d.PublicKey, "shortId": d.ShortID}
	if d.Transport == netmap.TransportXHTTP {
		return obj{
			"tag": tag, "protocol": "vless",
			"settings": obj{"address": n.Address, "port": d.Port, "id": id,
				"encryption": "mlkem768x25519plus.native.0rtt." + d.EncPublic, "flow": visionFlow},
			"streamSettings": obj{
				"network":         "xhttp",
				"xhttpSettings":   obj{"path": d.Path, "mode": "stream-one", "xmux": xmux()},
				"security":        "reality",
				"realitySettings": reality,
			},
		}
	}
	return obj{
		"tag": tag, "protocol": "vless",
		"settings":       obj{"address": n.Address, "port": d.Port, "id": id, "encryption": "none", "flow": visionFlow},
		"streamSettings": obj{"network": "raw", "security": "reality", "realitySettings": reality},
	}
}

// failover keeps traffic on the cheapest outbound that answers; the values
// are the ones tuned on live nodes (see client.go in the legacy generator).
func failover(tag string, tags []string, costs []any) (balancer, checks obj) {
	balancer = obj{
		"tag":         tag,
		"selector":    tags,
		"fallbackTag": tags[0],
		"strategy":    obj{"type": "leastLoad", "settings": obj{"expected": 1, "costs": costs, "tolerance": 0.5}},
	}
	checks = obj{
		"subjectSelector": tags,
		"pingConfig": obj{
			"destination": "https://www.gstatic.com/generate_204",
			"interval":    "30s",
			"sampling":    3,
			"timeout":     "10s",
		},
	}
	return balancer, checks
}
