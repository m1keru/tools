package admin

import (
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/m1keru/tools/ansibles/internal/netmap"
)

// Upgrade puts the program from dist/ on every node, one at a time: exits,
// then entries, the coordinator last. A node that does not come back on the
// new version within two minutes goes back to the old one, and nothing
// after it is touched.
func Upgrade(e Env, version string) error {
	var order []netmap.Node
	for _, role := range []string{netmap.RoleExit, netmap.RoleEntry} {
		for _, n := range e.State.Map.Nodes {
			if n.Role == role && !n.Coordinator {
				order = append(order, n)
			}
		}
	}
	if c := e.State.Map.Coordinator(); c != nil {
		order = append(order, *c)
	}
	for _, n := range order {
		h := e.State.Hosts[n.Name]
		t := target(h)
		upload := "/tmp/ansibles-upload-" + n.Name
		e.say("%s: новая программа %s", n.Name, version)
		if _, err := e.SSH.Run(t, "mkdir -p "+upload, nil); err != nil {
			return err
		}
		b, err := os.ReadFile(filepath.Join(e.Dist, "ansibles-linux-"+h.Arch))
		if err != nil {
			return fmt.Errorf("%v: сначала scripts/build.sh", err)
		}
		sums := map[string]string{"ansibles": sha256hex(b)}
		if _, err := e.SSH.Run(t, "cat > "+upload+"/ansibles", b); err != nil {
			return err
		}
		script, err := RenderNodeSh(NodeSh{Node: n.Name, Upload: upload, Sums: sums})
		if err != nil {
			return err
		}
		before := e.lastSeen(n.Name)
		out, err := e.SSH.Run(t, Root(t, "bash -s -- --upgrade"), script)
		e.Out.Write(out)
		if err == nil {
			// A report from before the restart, or the same version string from
			// another dirty build, proves nothing: the node must report anew.
			err = e.waitSeen(n.Name, 0, version, before, 13)
		}
		if err != nil {
			out, rerr := e.SSH.Run(t, Root(t, "bash -s -- --rollback"), script)
			e.Out.Write(out)
			if rerr != nil {
				return fmt.Errorf("узел %s не поднялся на %s и не вернулся на прежнюю: %v; %v", n.Name, version, err, rerr)
			}
			return fmt.Errorf("узел %s не поднялся на %s, возвращён на прежнюю; остальные узлы не тронуты: %v", n.Name, version, err)
		}
	}
	e.say("все узлы на %s", version)
	return nil
}

// UpgradeCommand is `ansibles upgrade`: the version is what scripts/build.sh
// wrote into dist/VERSION.
func UpgradeCommand(args []string) error {
	fs := flag.NewFlagSet("upgrade", flag.ContinueOnError)
	path := stateFlag(fs)
	if err := fs.Parse(args); err != nil {
		return err
	}
	e, err := loadEnv(*path)
	if err != nil {
		return err
	}
	v, err := os.ReadFile(filepath.Join(e.Dist, "VERSION"))
	if err != nil {
		return errors.New("нет dist/VERSION: сначала scripts/build.sh")
	}
	return Upgrade(e, strings.TrimSpace(string(v)))
}
