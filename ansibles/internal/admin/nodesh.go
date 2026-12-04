// Package admin is what runs on the owner's laptop: the signed state, the
// node installer it renders, and the commands that reach hosts over ssh.
package admin

import (
	"bytes"
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"strconv"
	"strings"
	"text/template"
)

//go:embed node.sh.tmpl
var nodeShTmpl string

var nodeShTemplate = template.Must(template.New("node.sh").Parse(nodeShTmpl))

// NodeSh is what one run of the node installer needs.
type NodeSh struct {
	Node       string
	Ports      []int             // every disguise port of the node
	Candidates []int             // for --check on a new host: ports it may take
	Init       []string          // arguments for `ansibles node init`; empty on an update
	Upload     string            // remote directory with ansibles, geoip.dat, geosite.dat
	Sums       map[string]string // sha256 hex of each uploaded file, by its name there
}

func RenderNodeSh(v NodeSh) ([]byte, error) {
	var b bytes.Buffer
	err := nodeShTemplate.Execute(&b, map[string]any{
		"Node":       v.Node,
		"Ports":      joinInts(v.Ports),
		"Candidates": joinInts(v.Candidates),
		"Init":       shellWords(v.Init),
		"Upload":     v.Upload,
		"SumProgram": v.Sums["ansibles"],
		"SumGeoip":   v.Sums["geoip.dat"],
		"SumGeosite": v.Sums["geosite.dat"],
	})
	return b.Bytes(), err
}

func joinInts(ps []int) string {
	s := make([]string, len(ps))
	for i, p := range ps {
		s[i] = strconv.Itoa(p)
	}
	return strings.Join(s, " ")
}

// shellWords quotes each argument for bash: single quotes, with a quote
// inside closed, escaped and reopened.
func shellWords(args []string) string {
	q := make([]string, len(args))
	for i, a := range args {
		q[i] = "'" + strings.ReplaceAll(a, "'", `'\''`) + "'"
	}
	return strings.Join(q, " ")
}

func sha256hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}
