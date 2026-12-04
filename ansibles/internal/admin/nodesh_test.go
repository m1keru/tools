package admin

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// fakeHost describes a server to the installer through stand-in commands, so
// its read-only preflight can run against hosts we do not have.
type fakeHost struct {
	kernel   string // uname -r
	arch     string // uname -m
	systemd  string // systemd version; empty means another init system
	sysv     bool   // sysvinit with start-stop-daemon and update-rc.d
	noInitd  bool   // those tools are installed, but there is no /etc/init.d
	tcpBusy  []int  // ports something already listens on
	running  bool   // the node's own service is already up
	freeKB   int
	iptables string // what `iptables -S INPUT` prints; empty means no iptables
	oldNode  bool   // an obhod-xray installation is on the host
}

func modernHost() fakeHost {
	return fakeHost{kernel: "6.1.0-18-amd64", arch: "x86_64", systemd: "252", freeKB: 5 << 20}
}

func oldDebian() fakeHost {
	return fakeHost{kernel: "3.2.0-4-amd64", arch: "x86_64", sysv: true, freeKB: 5 << 20}
}

// A node on 443, 8443 and 2053.
func nodeSh() NodeSh { return NodeSh{Node: "de5", Ports: []int{443, 8443, 2053}} }

func highPorts() NodeSh { return NodeSh{Node: "de5", Ports: []int{8443, 9443, 2053}} }

// preflight runs `node.sh --check` on the fake host.
func preflight(t *testing.T, v NodeSh, h fakeHost, args ...string) (string, bool) {
	t.Helper()
	bash, err := exec.LookPath("bash")
	if err != nil {
		t.Skip("bash not available")
	}
	script, err := RenderNodeSh(v)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	scriptPath := filepath.Join(dir, "node.sh")
	if err := os.WriteFile(scriptPath, script, 0o600); err != nil {
		t.Fatal(err)
	}
	bin := filepath.Join(dir, "bin")
	if err := os.Mkdir(bin, 0o755); err != nil {
		t.Fatal(err)
	}
	fake := func(name, body string) {
		if err := os.WriteFile(filepath.Join(bin, name), []byte("#!/bin/sh\n"+body+"\n"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	// The text tools are the real ones; everything that describes the host
	// is a stand-in, so the host's real state cannot leak into the result.
	for _, tool := range []string{"awk", "grep"} {
		real, err := exec.LookPath(tool)
		if err != nil {
			t.Skipf("%s not available", tool)
		}
		if err := os.Symlink(real, filepath.Join(bin, tool)); err != nil {
			t.Fatal(err)
		}
	}
	fake("id", `if [ "$1" = -u ]; then echo 0; else exit 1; fi`)
	fake("uname", fmt.Sprintf(`case "$1" in -r) echo %s ;; -m) echo %s ;; esac`, h.kernel, h.arch))
	fake("df", fmt.Sprintf(`echo "Filesystem 1024-blocks Used Available Capacity Mounted on"; echo "/dev/vda1 99999999 1 %d 1%% /"`, h.freeKB))
	var listen strings.Builder
	for _, p := range h.tcpBusy {
		fmt.Fprintf(&listen, "echo 'LISTEN 0 128 0.0.0.0:%d 0.0.0.0:*'; ", p)
	}
	fake("ss", fmt.Sprintf(`echo "State Recv-Q Send-Q Local Address:Port Peer Address:Port"
case "$1" in -ltn) %s: ;; esac`, listen.String()))

	old := filepath.Join(dir, "old")
	if h.oldNode {
		if err := os.MkdirAll(filepath.Join(old, "etc"), 0o755); err != nil {
			t.Fatal(err)
		}
		os.WriteFile(filepath.Join(old, "etc", "config.json"), []byte("{}"), 0o600)
	}
	env := []string{"PATH=" + bin, "ANSIBLES_OLD_PREFIX=" + old}
	if h.systemd != "" {
		active := "exit 3"
		if h.running {
			active = "exit 0"
		}
		fake("systemctl", fmt.Sprintf(`case "$1" in --version) echo "systemd %s (%s-1)" ;; is-active) %s ;; esac`, h.systemd, h.systemd, active))
		env = append(env, "ANSIBLES_SYSTEMD_DIR="+dir)
	} else {
		env = append(env, "ANSIBLES_SYSTEMD_DIR="+filepath.Join(dir, "absent"))
		if h.sysv {
			fake("start-stop-daemon", "exit 0")
			fake("update-rc.d", "exit 0")
			initd := filepath.Join(dir, "init.d")
			if !h.noInitd {
				if err := os.Mkdir(initd, 0o755); err != nil {
					t.Fatal(err)
				}
			}
			if h.running {
				os.WriteFile(filepath.Join(initd, "ansibles"), []byte("#!/bin/sh\nexit 0\n"), 0o755)
			}
			env = append(env, "ANSIBLES_INITD_DIR="+initd)
		}
	}
	if h.iptables != "" {
		var q strings.Builder
		for _, rule := range strings.Split(strings.TrimSpace(h.iptables), "\n") {
			fmt.Fprintf(&q, " '%s'", strings.TrimSpace(rule))
		}
		fake("iptables", fmt.Sprintf(`case "$1 $2" in "-S INPUT") printf '%%s\n'%s ;; *) exit 1 ;; esac`, q.String()))
	}
	if len(args) == 0 || !strings.HasPrefix(args[0], "--verify") {
		args = append([]string{"--check"}, args...)
	}
	for _, tool := range []string{"cp", "mktemp", "cut", "rm", "mkdir"} {
		if real, err := exec.LookPath(tool); err == nil {
			os.Symlink(real, filepath.Join(bin, tool))
		}
	}
	if real, err := exec.LookPath("sha256sum"); err == nil {
		os.Symlink(real, filepath.Join(bin, "sha256sum"))
	} else if real, err := exec.LookPath("shasum"); err == nil {
		fake("sha256sum", real+` -a 256 "$@"`)
	}
	cmd := exec.Command(bash, append([]string{scriptPath}, args...)...)
	cmd.Env = env
	out, err := cmd.CombinedOutput()
	return string(out), err == nil
}

func TestPreflightPassesOnModernHost(t *testing.T) {
	out, ok := preflight(t, nodeSh(), modernHost())
	if !ok || !strings.Contains(out, "preflight passed; nothing was changed") {
		t.Fatalf("ok=%v\n%s", ok, out)
	}
}

func TestPreflightRefusals(t *testing.T) {
	for _, c := range []struct {
		name   string
		mutate func(*fakeHost)
		want   string
	}{
		{"kernel too old for the Go runtime", func(h *fakeHost) { h.kernel = "2.6.32-754.el6.x86_64" }, "kernel 2.6.32-754.el6.x86_64 is too old"},
		{"no init system we know", func(h *fakeHost) { h.systemd = "" }, "no supported init system"},
		{"tcp port taken", func(h *fakeHost) { h.tcpBusy = []int{80, 443} }, "TCP port 443 is already in use"},
		{"disk full", func(h *fakeHost) { h.freeKB = 1024 }, "less than 150 MB free"},
		{"unknown cpu", func(h *fakeHost) { h.arch = "mips" }, "unsupported architecture mips"},
		{"low port on old systemd", func(h *fakeHost) { h.systemd, h.kernel = "219", "3.10.0-1160.el7.x86_64" }, "move the node to ports above 1024"},
	} {
		h := modernHost()
		c.mutate(&h)
		out, ok := preflight(t, nodeSh(), h)
		if ok || !strings.Contains(out, c.want) {
			t.Errorf("%s: ok=%v, want refusal containing %q\n%s", c.name, ok, c.want, out)
		}
	}
}

func TestPreflightSysvinitHost(t *testing.T) {
	out, ok := preflight(t, highPorts(), oldDebian())
	if !ok || !strings.Contains(out, "sysvinit") {
		t.Fatalf("a sysvinit host must be accepted on high ports: ok=%v\n%s", ok, out)
	}
	h := oldDebian()
	h.running, h.tcpBusy = true, []int{8443, 9443}
	if out, ok := preflight(t, highPorts(), h); !ok {
		t.Errorf("update of a running sysvinit node refused:\n%s", out)
	}
	h = oldDebian()
	h.noInitd = true
	if out, ok := preflight(t, highPorts(), h); ok || !strings.Contains(out, "no supported init system") {
		t.Errorf("a host without /etc/init.d must be refused: ok=%v\n%s", ok, out)
	}
}

func TestSysvinitServiceShape(t *testing.T) {
	script, err := RenderNodeSh(nodeSh())
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"### BEGIN INIT INFO", "# Default-Start:     2 3 4 5", `--chuid $SVC_USER`,
		`update-rc.d "$UNIT" defaults`, `update-rc.d -f "$UNIT" remove`} {
		if !strings.Contains(string(script), want) {
			t.Errorf("installer lacks %q", want)
		}
	}
}

func TestUnitRunsNodeProgram(t *testing.T) {
	script, err := RenderNodeSh(nodeSh())
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`local run="$PREFIX/bin/ansibles node run -etc $PREFIX/etc -var $PREFIX/var"`,
		"ExecStart=$run", "Environment=XRAY_LOCATION_ASSET=$PREFIX/share", "ReadWritePaths=$PREFIX/var",
		"PREFIX=/opt/ansibles", "UNIT=ansibles", "SVC_USER=ansibles"} {
		if !strings.Contains(string(script), want) {
			t.Errorf("installer lacks %q", want)
		}
	}
}

func TestCheckReportsArchAndFreePorts(t *testing.T) {
	v := NodeSh{Node: "de5", Candidates: []int{443, 8443, 2053, 2083}}
	h := modernHost()
	h.arch, h.tcpBusy = "aarch64", []int{443}
	out, ok := preflight(t, v, h)
	if !ok || !strings.Contains(out, "arch: aarch64") || !strings.Contains(out, "free-ports: 8443 2053 2083\n") {
		t.Errorf("ok=%v\n%s", ok, out)
	}
	h.tcpBusy = []int{443, 8443}
	if out, ok := preflight(t, v, h); ok || !strings.Contains(out, "fewer than 3 free ports") {
		t.Errorf("two free ports: ok=%v\n%s", ok, out)
	}
}

func TestCheckRefusesOldInstall(t *testing.T) {
	h := modernHost()
	h.oldNode = true
	if out, ok := preflight(t, nodeSh(), h); ok || !strings.Contains(out, "--uninstall") {
		t.Errorf("ok=%v\n%s", ok, out)
	}
}

const closedByIptables = `
-P INPUT ACCEPT
-A INPUT -i lo -j ACCEPT
-A INPUT -p tcp -m tcp --dport 22 -j ACCEPT
-A INPUT -j REJECT --reject-with icmp-host-prohibited`

func TestPreflightSeesIptablesClosingPorts(t *testing.T) {
	h := modernHost()
	h.iptables = closedByIptables
	out, ok := preflight(t, nodeSh(), h)
	if !ok || !strings.Contains(out, "iptables rules close tcp/443 tcp/8443 tcp/2053:") {
		t.Errorf("ok=%v\n%s", ok, out)
	}
}

func TestPreflightOpenFirewallFrom(t *testing.T) {
	h := modernHost()
	h.iptables = closedByIptables
	out, ok := preflight(t, nodeSh(), h, "--open-firewall", "--from", "192.0.2.44,198.51.100.0/24")
	if !ok || !strings.Contains(out, "would open the ports in iptables for 192.0.2.44 198.51.100.0/24") {
		t.Errorf("--from on a closed host: ok=%v\n%s", ok, out)
	}
	if out, ok := preflight(t, nodeSh(), h, "--from", "192.0.2.44"); ok || !strings.Contains(out, "--from needs --open-firewall") {
		t.Errorf("--from alone: ok=%v\n%s", ok, out)
	}
	if out, ok := preflight(t, nodeSh(), h, "--open-firewall", "--from", "example.org"); ok || !strings.Contains(out, "not an IPv4") {
		t.Errorf("a name in --from: ok=%v\n%s", ok, out)
	}
}

func TestFirewallHelperRules(t *testing.T) {
	script, err := RenderNodeSh(nodeSh())
	if err != nil {
		t.Fatal(err)
	}
	m := regexp.MustCompile(`(?s)<<'ANSIBLES_FIREWALL_EOF'\n(.*?)\nANSIBLES_FIREWALL_EOF`).FindSubmatch(script)
	if m == nil {
		t.Fatal("the installer carries no firewall helper")
	}
	dir := t.TempDir()
	for _, d := range []string{"bin", "etc", "stub"} {
		os.Mkdir(filepath.Join(dir, d), 0o755)
	}
	helper, conf, log := filepath.Join(dir, "bin", "firewall"), filepath.Join(dir, "etc", "firewall.conf"), filepath.Join(dir, "log")
	os.WriteFile(helper, append(m[1], '\n'), 0o755)
	os.WriteFile(filepath.Join(dir, "stub", "iptables"), []byte(fmt.Sprintf("#!/bin/sh\necho \"$*\" >> %s\n", log)), 0o755)
	os.WriteFile(conf, []byte("TCP='443 8443'\nUDP=''\nFROM='192.0.2.44'\n"), 0o600)
	cmd := exec.Command("/bin/sh", helper, "open")
	cmd.Env = []string{"PATH=" + filepath.Join(dir, "stub")}
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	got, _ := os.ReadFile(log)
	want := `-D INPUT -j ANSIBLES
-F ANSIBLES
-X ANSIBLES
-N ANSIBLES
-A ANSIBLES -p tcp -s 192.0.2.44 --dport 443 -j ACCEPT
-A ANSIBLES -p tcp -s 192.0.2.44 --dport 8443 -j ACCEPT
-I INPUT 1 -j ANSIBLES
`
	if string(got) != want {
		t.Errorf("open:\n got:\n%s\nwant:\n%s", got, want)
	}
}

func TestInitArgsAreQuoted(t *testing.T) {
	v := nodeSh()
	v.Init = []string{"-name", "de5", "-targets", "a.example:443,it's.example:443"}
	script, err := RenderNodeSh(v)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(script), `INIT_ARGS=('-name' 'de5' '-targets' 'a.example:443,it'\''s.example:443')`) {
		t.Errorf("init args not quoted for bash:\n%s", regexp.MustCompile(`INIT_ARGS=.*`).Find(script))
	}
}

// Files arrive in /tmp as the login user. Root installs only a copy that
// it made itself and that matches the sums computed on the laptop.
func TestUploadIsVerified(t *testing.T) {
	up := t.TempDir()
	os.WriteFile(filepath.Join(up, "ansibles"), []byte("good"), 0o644)
	v := NodeSh{Node: "de5", Upload: up, Sums: map[string]string{"ansibles": sha256hex([]byte("good"))}}
	if out, ok := preflight(t, v, modernHost(), "--verify-upload"); !ok || !strings.Contains(out, "upload verified") {
		t.Fatalf("a good upload: ok=%v\n%s", ok, out)
	}
	os.WriteFile(filepath.Join(up, "ansibles"), []byte("swapped"), 0o644)
	if out, ok := preflight(t, v, modernHost(), "--verify-upload"); ok || !strings.Contains(out, "checksum") {
		t.Errorf("a swapped program passed: ok=%v\n%s", ok, out)
	}
}
