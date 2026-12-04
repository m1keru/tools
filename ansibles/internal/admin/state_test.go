package admin

import (
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestStateSaveIsPrivate(t *testing.T) {
	st, err := NewState()
	if err != nil {
		t.Fatal(err)
	}
	st.Hosts["a"] = Host{SSH: "ec2-user@203.0.113.1", Arch: "arm64"}
	path := filepath.Join(t.TempDir(), "network.json")
	if err := st.Save(path); err != nil {
		t.Fatal(err)
	}
	fi, err := os.Stat(path)
	if err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("mode %v (%v), want 0600", fi.Mode().Perm(), err)
	}
	got, err := LoadState(path)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got, st) {
		t.Errorf("loaded %+v, want %+v", got, st)
	}
	if len(st.Roster.People) != 1 || st.Roster.People[0].Name != "me" {
		t.Errorf("a new state has people %+v, want the owner as me", st.Roster.People)
	}
}

// recorder stands in for exec: it keeps every call and answers from a list.
type recorder struct {
	calls   [][]string
	answers []answer
}

type answer struct {
	out string
	err error
}

func (r *recorder) exec(name string, args []string, stdin []byte) ([]byte, error) {
	r.calls = append(r.calls, append([]string{name}, args...))
	if len(r.answers) == 0 {
		return nil, nil
	}
	a := r.answers[0]
	r.answers = r.answers[1:]
	return []byte(a.out), a.err
}

func TestSSHArgs(t *testing.T) {
	rec := &recorder{}
	s := SystemSSH{exec: rec.exec}
	s.Run(Target{SSH: "ec2-user@h"}, "uname -m", nil)
	s.Run(Target{SSH: "m1ke@h", PassFile: "/k/.passwd"}, "uname -m", nil)
	want := [][]string{
		{"ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=15", "ec2-user@h", "uname -m"},
		{"sshpass", "-f", "/k/.passwd", "ssh", "-o", "PubkeyAuthentication=no", "-o", "PreferredAuthentications=password",
			"-o", "NumberOfPasswordPrompts=1", "-o", "ConnectTimeout=15", "m1ke@h", "uname -m"},
	}
	if !reflect.DeepEqual(rec.calls, want) {
		t.Errorf("calls:\n%q\nwant:\n%q", rec.calls, want)
	}
}

func TestSSHRetriesPermissionDenied(t *testing.T) {
	denied := answer{"m1ke@h: Permission denied (publickey,password).", errors.New("exit status 255")}
	rec := &recorder{answers: []answer{denied, denied, {"ok", nil}}}
	s := SystemSSH{Retries: 3, Pause: time.Millisecond, exec: rec.exec}
	out, err := s.Run(Target{SSH: "m1ke@h", PassFile: "p"}, "true", nil)
	if err != nil || string(out) != "ok" || len(rec.calls) != 3 {
		t.Errorf("out=%q err=%v calls=%d, want success on the third try", out, err, len(rec.calls))
	}
	rec = &recorder{answers: []answer{{"ssh: connect to host h port 22: Connection refused", errors.New("exit status 255")}, {"ok", nil}}}
	s.exec = rec.exec
	if _, err := s.Run(Target{SSH: "m1ke@h"}, "true", nil); err == nil || len(rec.calls) != 1 {
		t.Errorf("a refused connection: err=%v calls=%d, want one failed call", err, len(rec.calls))
	}
}

func TestRootWrapsNonRoot(t *testing.T) {
	if got := Root(Target{SSH: "root@h"}, "id -u"); got != "id -u" {
		t.Errorf("root: %q", got)
	}
	if got := Root(Target{SSH: "ec2-user@h"}, "echo 'a b'"); got != `sudo -n sh -c 'echo '\''a b'\'''` {
		t.Errorf("non-root: %q", got)
	}
}

const targetsFile = `
# group  [ptr=suffix]  sites
aws ptr=.eu-central-1.compute.amazonaws.com lambda.example:443 s3.example cdn.example:443
ru-hosting news.example.ru:443 shop.example.ru
`

func TestPickGroup(t *testing.T) {
	gs, err := ParseTargets(strings.NewReader(targetsFile))
	if err != nil {
		t.Fatal(err)
	}
	if len(gs) != 2 || !reflect.DeepEqual(gs[0].Sites, []string{"lambda.example:443", "s3.example:443", "cdn.example:443"}) {
		t.Fatalf("parsed %+v", gs)
	}
	noLookup := func(string) ([]string, error) { return nil, errors.New("no PTR") }
	if g, err := PickGroup(gs, "ru-hosting", "192.0.2.1", noLookup); err != nil || g.Name != "ru-hosting" {
		t.Errorf("by -hoster: %v %v", g.Name, err)
	}
	ptr := func(string) ([]string, error) {
		return []string{"ec2-3-65-11-40.eu-central-1.compute.amazonaws.com."}, nil
	}
	if g, err := PickGroup(gs, "", "203.0.113.1", ptr); err != nil || g.Name != "aws" {
		t.Errorf("by PTR: %v %v", g.Name, err)
	}
	if _, err := PickGroup(gs, "", "203.0.113.1", noLookup); err == nil || !strings.Contains(err.Error(), "-hoster") {
		t.Errorf("nothing matches: %v, want a hint about -hoster or -targets", err)
	}
}

func TestOrderSitesPrefersUnused(t *testing.T) {
	g := Group{Sites: []string{"a:443", "b:443", "c:443"}}
	got := OrderSites(g, map[string]bool{"a:443": true})
	if !reflect.DeepEqual(got, []string{"b:443", "c:443", "a:443"}) {
		t.Errorf("order %v", got)
	}
}

// sudo on many VPSes prints warnings to stderr; what a command prints to
// stdout is what gets parsed, so the two must not mix.
func TestOSExecKeepsStderrOutOfOutput(t *testing.T) {
	out, err := osExec("sh", []string{"-c", "echo '{\"a\":1}'; echo 'sudo: unable to resolve host x' >&2"}, nil)
	if err != nil || string(out) != "{\"a\":1}\n" {
		t.Errorf("out %q, err %v, want only stdout", out, err)
	}
	_, err = osExec("sh", []string{"-c", "echo 'cannot install' >&2; exit 1"}, nil)
	if err == nil || !strings.Contains(err.Error(), "cannot install") {
		t.Errorf("a failure must carry stderr in its error: %v", err)
	}
}
