package admin

import (
	"bytes"
	"fmt"
	"os/exec"
	"strings"
	"time"
)

// Target is a host as the owner reaches it.
type Target struct{ SSH, PassFile string }

// Runner runs one command on a host and returns what it printed.
type Runner interface {
	Run(t Target, cmd string, stdin []byte) ([]byte, error)
}

// SystemSSH runs the system ssh, so the owner's ~/.ssh/config, agent and
// known_hosts apply. Every call is its own process: no session stays open.
type SystemSSH struct {
	Retries int           // tries when a password login is refused; 3 if zero
	Pause   time.Duration // between them; 3s if zero
	exec    func(name string, args []string, stdin []byte) ([]byte, error)
}

func (s SystemSSH) Run(t Target, cmd string, stdin []byte) ([]byte, error) {
	run := s.exec
	if run == nil {
		run = osExec
	}
	retries, pause := s.Retries, s.Pause
	if retries == 0 {
		retries = 3
	}
	if pause == 0 {
		pause = 3 * time.Second
	}
	name, args := "ssh", []string{"-o", "BatchMode=yes", "-o", "ConnectTimeout=15", t.SSH, cmd}
	if t.PassFile != "" {
		// The password stays in its file; sshpass reads it from there.
		name, args = "sshpass", []string{"-f", t.PassFile, "ssh", "-o", "PubkeyAuthentication=no",
			"-o", "PreferredAuthentications=password", "-o", "NumberOfPasswordPrompts=1",
			"-o", "ConnectTimeout=15", t.SSH, cmd}
	}
	var out []byte
	var err error
	for try := 1; try <= retries; try++ {
		out, err = run(name, args, stdin)
		// Some hosts now and then refuse a correct password; anything else
		// is not worth a second try.
		denied := bytes.Contains(out, []byte("Permission denied")) || (err != nil && strings.Contains(err.Error(), "Permission denied"))
		if err == nil || !denied || try == retries {
			break
		}
		time.Sleep(pause)
	}
	if err != nil {
		return out, fmt.Errorf("%s: %v\n%s", t.SSH, err, out)
	}
	return out, nil
}

// osExec returns what the command printed to stdout; stderr goes only into
// the error. sudo on many hosts warns on stderr, and stdout gets parsed.
func osExec(name string, args []string, stdin []byte) ([]byte, error) {
	c := exec.Command(name, args...)
	if stdin != nil {
		c.Stdin = bytes.NewReader(stdin)
	}
	var stderr bytes.Buffer
	c.Stderr = &stderr
	out, err := c.Output()
	if err != nil {
		return out, fmt.Errorf("%v: %s", err, bytes.TrimSpace(stderr.Bytes()))
	}
	return out, nil
}

// Root runs cmd as root: as is when the login user is root, through
// `sudo -n` otherwise (also for a name from ~/.ssh/config, whose user the
// laptop cannot see).
func Root(t Target, cmd string) string {
	if strings.HasPrefix(t.SSH, "root@") {
		return cmd
	}
	return "sudo -n sh -c " + shellWords([]string{cmd})
}
