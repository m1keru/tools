package admin

import (
	"errors"
	"flag"
	"fmt"
	"net"
	"os"
	"strings"
	"time"

	"github.com/m1keru/tools/ansibles/internal/alert"
)

func stateFlag(fs *flag.FlagSet) *string {
	return fs.String("state", "network.json", "состояние сети на этом ноутбуке")
}

// loadEnv is the real world: system ssh, this repository's dist/ and
// scripts/, targets.txt next to the state.
func loadEnv(path string) (Env, error) {
	st, err := LoadState(path)
	if err != nil {
		return Env{}, err
	}
	e := Env{State: st, StatePath: path, SSH: SystemSSH{}, Out: os.Stdout, Dist: "dist", ReconScript: "scripts/recon.sh",
		Lookup: net.LookupAddr, Sleep: time.Sleep,
		Dial: func(network, addr string) (net.Conn, error) { return net.DialTimeout(network, addr, 5*time.Second) }}
	if f, err := os.Open("targets.txt"); err == nil {
		defer f.Close()
		if e.Targets, err = ParseTargets(f); err != nil {
			return e, err
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return e, err
	}
	return e, nil
}

// InitCommand is `ansibles init`.
func InitCommand(args []string) error {
	fs := flag.NewFlagSet("init", flag.ContinueOnError)
	path := stateFlag(fs)
	if err := fs.Parse(args); err != nil {
		return err
	}
	if _, err := os.Stat(*path); err == nil {
		return fmt.Errorf("%s уже есть: в нём ключ подписи всей сети, второй раз не создаю", *path)
	}
	st, err := NewState()
	if err != nil {
		return err
	}
	if err := st.Save(*path); err != nil {
		return err
	}
	fmt.Printf("создан %s (права 0600): ключ подписи владельца и человек me. Держите копию вне этого ноутбука.\n", *path)
	return nil
}

// NodeCommand is `ansibles node add|rm`.
func NodeCommand(sub string, args []string) error {
	fs := flag.NewFlagSet("node "+sub, flag.ContinueOnError)
	path := stateFlag(fs)
	force := forceFlag(fs)
	if sub == "rm" {
		if err := fs.Parse(args); err != nil {
			return err
		}
		if fs.NArg() != 1 {
			return errors.New("usage: ansibles node rm ИМЯ")
		}
		e, err := loadEnv(*path)
		if err != nil {
			return err
		}
		e.Force = *force
		return NodeRm(e, fs.Arg(0))
	}
	var o NodeAddOpts
	var targets, upstreams string
	var openFW bool
	fs.StringVar(&o.Name, "name", "", "имя узла: строчные латинские буквы и цифры")
	fs.StringVar(&o.Role, "role", "", "exit или entry")
	fs.StringVar(&o.Address, "addr", "", "адрес, на который подключаются")
	fs.StringVar(&o.Host.SSH, "ssh", "", "как зайти: user@host или имя из ~/.ssh/config")
	fs.StringVar(&o.Host.PassFile, "ssh-pass-file", "", "файл с паролем, если вход по паролю")
	fs.StringVar(&o.Hoster, "hoster", "", "группа сайтов-масок из targets.txt")
	fs.StringVar(&targets, "targets", "", "сайты-маски host:443 через запятую вместо targets.txt")
	fs.StringVar(&upstreams, "upstream", "", "выходы входа через запятую; пусто — все")
	fs.BoolVar(&o.Coordinator, "coordinator", false, "на этом выходе работает координатор")
	fs.BoolVar(&o.EntriesOnly, "entries-only", false, "выход пускает только входы (нужен и -open-firewall)")
	fs.BoolVar(&openFW, "open-firewall", false, "владелец разрешает открыть порты в firewall этого хоста")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if targets != "" {
		o.Targets = strings.Split(targets, ",")
	}
	if upstreams != "" {
		o.Upstreams = strings.Split(upstreams, ",")
	}
	if openFW {
		o.Host.Flags = append(o.Host.Flags, "--open-firewall")
	}
	e, err := loadEnv(*path)
	if err != nil {
		return err
	}
	e.Force = *force
	return NodeAdd(e, o)
}

// UserCommand is `ansibles user add|rm ИМЯ`.
func UserCommand(sub string, args []string) error {
	fs := flag.NewFlagSet("user "+sub, flag.ContinueOnError)
	path := stateFlag(fs)
	force := forceFlag(fs)
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 1 || (sub != "add" && sub != "rm") {
		return errors.New("usage: ansibles user add|rm ИМЯ")
	}
	e, err := loadEnv(*path)
	if err != nil {
		return err
	}
	e.Force = *force
	if sub == "add" {
		return UserAdd(e, fs.Arg(0))
	}
	return UserRm(e, fs.Arg(0))
}

// StatusCommand is `ansibles status`.
func StatusCommand(args []string) error {
	fs := flag.NewFlagSet("status", flag.ContinueOnError)
	path := stateFlag(fs)
	if err := fs.Parse(args); err != nil {
		return err
	}
	e, err := loadEnv(*path)
	if err != nil {
		return err
	}
	return Status(e)
}

// AlertCommand is `ansibles alert set -token-file F -chat ID`.
func AlertCommand(args []string) error {
	fs := flag.NewFlagSet("alert set", flag.ContinueOnError)
	path := stateFlag(fs)
	tokenFile := fs.String("token-file", "", "файл с токеном бота (токен в командной строке попал бы в историю)")
	chat := fs.String("chat", "", "номер чата для алертов")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *tokenFile == "" || *chat == "" {
		return errors.New("usage: ansibles alert set -token-file ФАЙЛ -chat НОМЕР")
	}
	b, err := os.ReadFile(*tokenFile)
	if err != nil {
		return err
	}
	e, err := loadEnv(*path)
	if err != nil {
		return err
	}
	tg := alert.Telegram{Token: strings.TrimSpace(string(b)), ChatID: *chat}
	return AlertSet(e, tg, tg)
}

func forceFlag(fs *flag.FlagSet) *bool {
	return fs.Bool("force", false, "отправить, даже если у координатора версия новее: network.json восстановлен из копии и так задумано")
}
