package admin

import (
	"bufio"
	"fmt"
	"io"
	"net"
	"strings"
)

// Group is one hoster's line in targets.txt: sites a node there may borrow
// its REALITY handshake from, best first.
type Group struct {
	Name      string
	PTRSuffix string // ending of the reverse DNS names of this hoster's addresses
	Sites     []string
}

// ParseTargets reads lines of the form `name [ptr=SUFFIX] site site ...`;
// a site without a port gets 443. # starts a comment.
func ParseTargets(r io.Reader) ([]Group, error) {
	var gs []Group
	sc := bufio.NewScanner(r)
	for n := 1; sc.Scan(); n++ {
		line, _, _ := strings.Cut(sc.Text(), "#")
		f := strings.Fields(line)
		if len(f) == 0 {
			continue
		}
		g := Group{Name: f[0]}
		for _, w := range f[1:] {
			if s, ok := strings.CutPrefix(w, "ptr="); ok {
				g.PTRSuffix = s
				continue
			}
			if _, _, err := net.SplitHostPort(w); err != nil {
				w = net.JoinHostPort(w, "443")
			}
			g.Sites = append(g.Sites, w)
		}
		if len(g.Sites) == 0 {
			return nil, fmt.Errorf("targets.txt, строка %d: у группы %s нет сайтов", n, g.Name)
		}
		gs = append(gs, g)
	}
	return gs, sc.Err()
}

// PickGroup takes the group the owner named, or the one whose PTR suffix
// matches the node's reverse DNS name.
func PickGroup(gs []Group, hoster, address string, lookup func(string) ([]string, error)) (Group, error) {
	if hoster != "" {
		for _, g := range gs {
			if g.Name == hoster {
				return g, nil
			}
		}
		return Group{}, fmt.Errorf("в targets.txt нет группы %s", hoster)
	}
	names, _ := lookup(address)
	for _, name := range names {
		name = strings.TrimSuffix(name, ".")
		for _, g := range gs {
			if g.PTRSuffix != "" && strings.HasSuffix(name, strings.TrimSuffix(g.PTRSuffix, ".")) {
				return g, nil
			}
		}
	}
	return Group{}, fmt.Errorf("не понял, какой это хостер (обратное имя %v): укажите -hoster или -targets", names)
}

// OrderSites puts sites no node uses yet first: one site behind many nodes
// ties them together.
func OrderSites(g Group, used map[string]bool) []string {
	var fresh, taken []string
	for _, s := range g.Sites {
		if used[s] {
			taken = append(taken, s)
		} else {
			fresh = append(fresh, s)
		}
	}
	return append(fresh, taken...)
}
