package node

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	"github.com/m1keru/tools/ansibles/internal/alert"
	"github.com/m1keru/tools/ansibles/internal/coord"
	"github.com/m1keru/tools/ansibles/internal/netmap"
)

func pathFlags(name string) (*flag.FlagSet, *Paths) {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	p := &Paths{}
	fs.StringVar(&p.Etc, "etc", "/opt/ansibles/etc", "каталог ключей узла")
	fs.StringVar(&p.Var, "var", "/opt/ansibles/var", "каталог состояния узла")
	return fs, p
}

// RunCommand is `ansibles node run`, what the node's service starts.
func RunCommand(args []string, version string) error {
	fs, p := pathFlags("node run")
	if err := fs.Parse(args); err != nil {
		return err
	}
	// Entries never get a bot file; exits get it at node add or alert set.
	r := &Runner{Paths: *p, Version: version, Alert: alert.File(filepath.Join(p.Etc, telegramFile))}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	if err := r.Run(ctx); err != nil && !errors.Is(err, context.Canceled) {
		return err
	}
	return nil
}

// SeedCommand is `ansibles node seed`: the laptop pipes SeedData in.
func SeedCommand(args []string, in io.Reader) error {
	fs, p := pathFlags("node seed")
	if err := fs.Parse(args); err != nil {
		return err
	}
	return Seed(*p, in)
}

func coordStore(p Paths) (coord.Store, error) {
	owner, err := loadOwner(p.Etc)
	if err != nil {
		return coord.Store{}, err
	}
	return coord.Store{Dir: filepath.Join(p.Var, coordDir), Owner: owner}, nil
}

// CoordPutCommand is `ansibles coord put`: the laptop pipes {"map", "roster"} in.
func CoordPutCommand(args []string, in io.Reader) error {
	fs, p := pathFlags("coord put")
	if err := fs.Parse(args); err != nil {
		return err
	}
	var d struct {
		Map    netmap.Signed `json:"map"`
		Roster netmap.Signed `json:"roster"`
	}
	if err := json.NewDecoder(in).Decode(&d); err != nil {
		return err
	}
	s, err := coordStore(*p)
	if err != nil {
		return err
	}
	if err := storeDir(s.Dir, p.Var); err != nil {
		return err
	}
	return s.Put(d.Map, d.Roster)
}

// storeDir makes the coordinator's directory once, owned like var: root runs
// coord put, the coordinator reads and writes there as the service user. A
// link in its place would send root's writes elsewhere, so it is refused.
func storeDir(dir, like string) error {
	fi, err := os.Lstat(dir)
	switch {
	case err == nil && fi.IsDir():
		return nil
	case err == nil:
		return fmt.Errorf("%s не каталог", dir)
	case !errors.Is(err, os.ErrNotExist):
		return err
	}
	if err := os.Mkdir(dir, 0o700); err != nil {
		return err
	}
	if os.Geteuid() == 0 {
		if fi, err := os.Stat(like); err == nil {
			if st, ok := fi.Sys().(*syscall.Stat_t); ok {
				return os.Lchown(dir, int(st.Uid), int(st.Gid))
			}
		}
	}
	return nil
}

// Status is what `coord status -json` prints.
type Status struct {
	MapVersion    int64              `json:"map_version"`
	RosterVersion int64              `json:"roster_version"`
	Nodes         []coord.NodeStatus `json:"nodes"`
}

// CoordStatusCommand is `ansibles coord status`.
func CoordStatusCommand(args []string, out io.Writer, now time.Time) error {
	fs, p := pathFlags("coord status")
	asJSON := fs.Bool("json", false, "для команд владельца")
	if err := fs.Parse(args); err != nil {
		return err
	}
	s, err := coordStore(*p)
	if err != nil {
		return err
	}
	var st Status
	if st.MapVersion, st.RosterVersion, err = s.Versions(); err != nil {
		return fmt.Errorf("у координатора нет состояния: %v", err)
	}
	if err := readJSON(filepath.Join(s.Dir, "health.json"), &st.Nodes); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if *asJSON {
		return json.NewEncoder(out).Encode(st)
	}
	fmt.Fprintf(out, "карта %d, список людей %d\n", st.MapVersion, st.RosterVersion)
	for _, n := range st.Nodes {
		seen := "не выходил на связь"
		if !n.LastSeen.IsZero() {
			seen = fmt.Sprintf("на связи %s назад", now.Sub(n.LastSeen).Round(time.Second))
		}
		down := ""
		if n.Down {
			down = "  УПАЛ"
		}
		fmt.Fprintf(out, "  %-10s %-16s карта %d, список %d, %s%s\n", n.Node, n.Version, n.MapVersion, n.RosterVersion, seen, down)
	}
	return nil
}

// TelegramCommand is `ansibles node telegram`: `alert set` gives a running
// exit the bot; the node reads it at its next alert, without a restart.
func TelegramCommand(args []string, in io.Reader) error {
	fs, p := pathFlags("node telegram")
	if err := fs.Parse(args); err != nil {
		return err
	}
	var tg alert.Telegram
	if err := json.NewDecoder(in).Decode(&tg); err != nil {
		return err
	}
	if tg.Token == "" || tg.ChatID == "" {
		return errors.New("нужны token и chat_id")
	}
	b, err := json.Marshal(tg)
	if err != nil {
		return err
	}
	return writeKeptRaw(filepath.Join(p.Etc, telegramFile), b, 0o640)
}
