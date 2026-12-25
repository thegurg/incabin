// incabin — anti-surveillance утилита для Linux.
// Временно применяет случайные MAC-адрес и hostname вместо настоящих
// и по команде restore (или флагу --restore) возвращает исходные значения,
// сохранённые перед применением.
package main

import (
	"crypto/rand"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"

	"incabin/internal/profile"
	"incabin/internal/session"
	"incabin/internal/system"
)

const usage = `incabin — временная подмена MAC/hostname устройства (Linux, нужно root)

Использование:
  incabin status [--json] [--interface IFACE]        текущие MAC/hostname и применённый профиль
  incabin generate [--json]                           сгенерировать случайный профиль, ничего не меняя
  incabin apply [--dry-run] [--interface IFACE]
                     [--mac XX:XX:XX:XX:XX:XX] [--hostname NAME]
                                                      применить случайный MAC/hostname
                                                      (оригиналы сохраняются для restore)
  incabin restore [--dry-run]                         ВЕРНУТЬ исходные MAC и hostname
  incabin --restore                                   то же, что incabin restore
  incabin run [--interface IFACE] -- <команда...>     применить профиль на время команды,
                                                      после завершения — восстановить исходные

Примеры:
  sudo incabin apply --dry-run        # посмотреть план, ничего не меняется
  sudo incabin apply                  # подменить MAC/hostname на случайные
  sudo incabin run -- hostname        # команда видит подменённый hostname, потом всё вернётся
  sudo incabin restore                # вернуть СТАРЫЕ mac/hostname из сохранённого состояния
`

func main() {
	os.Exit(run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
}

func run(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	mgr := session.New(system.NewLinux())
	mgr.Stdin, mgr.Stdout, mgr.Stderr = stdin, stdout, stderr

	if len(args) == 0 {
		return cmdStatus(mgr, nil, stdout, stderr)
	}
	// Флаг восстановления как альтернатива подкоманде restore.
	if args[0] == "--restore" || args[0] == "-restore" {
		return cmdRestore(mgr, args[1:], stdout, stderr)
	}

	switch args[0] {
	case "status":
		return cmdStatus(mgr, args[1:], stdout, stderr)
	case "generate":
		return cmdGenerate(args[1:], stdout, stderr)
	case "apply":
		return cmdApply(mgr, args[1:], stdout, stderr)
	case "restore":
		return cmdRestore(mgr, args[1:], stdout, stderr)
	case "run":
		return cmdRun(mgr, args[1:], stdout, stderr)
	case "help", "-h", "--help", "-help":
		fmt.Fprint(stdout, usage)
		return 0
	default:
		fmt.Fprintf(stderr, "incabin: неизвестная команда %q\n\n%s", args[0], usage)
		return 2
	}
}

func newFlagSet(name string, stderr io.Writer) *flag.FlagSet {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() {}
	return fs
}

func cmdStatus(mgr *session.Manager, args []string, stdout, stderr io.Writer) int {
	if args == nil {
		args = []string{}
	}
	fs := newFlagSet("status", stderr)
	toJSON := fs.Bool("json", false, "вывод в JSON")
	iface := fs.String("interface", "", "интерфейс (по умолчанию — default route)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	st, err := mgr.Status(*iface)
	if err != nil && st == nil {
		fmt.Fprintf(stderr, "incabin: %v\n", err)
		return 1
	}
	if *toJSON {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(st)
		return 0
	}
	fmt.Fprintf(stdout, "hostname: %s\n", st.Hostname)
	if st.Interface != "" {
		fmt.Fprintf(stdout, "интерфейс: %s  MAC: %s\n", st.Interface, st.MAC)
	}
	if st.Applied != nil {
		a := st.Applied
		fmt.Fprintf(stdout, "профиль ПРИМЕНЁН с %s на %s:\n", a.AppliedAt, a.Interface)
		fmt.Fprintf(stdout, "  MAC:      %s (было %s)\n", a.AppliedMAC, a.OriginalMAC)
		fmt.Fprintf(stdout, "  hostname: %s (было %s)\n", a.AppliedHostname, a.OriginalHostname)
		fmt.Fprintln(stdout, "восстановить исходные: sudo incabin restore   (или: sudo incabin --restore)")
	} else {
		fmt.Fprintln(stdout, "профиль не применён: устройство работает с исходными идентификаторами")
	}
	if st.StateError != "" {
		fmt.Fprintf(stdout, "примечание: не удалось прочитать сохранённое состояние (%s) — для статуса применённого профиля запустите через sudo\n", st.StateError)
	}
	if err != nil {
		fmt.Fprintf(stderr, "incabin: %v\n", err)
		return 1
	}
	return 0
}

func cmdGenerate(args []string, stdout, stderr io.Writer) int {
	fs := newFlagSet("generate", stderr)
	toJSON := fs.Bool("json", false, "вывод в JSON")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	p, err := profile.Generate(rand.Reader)
	if err != nil {
		fmt.Fprintf(stderr, "incabin: %v\n", err)
		return 1
	}
	if *toJSON {
		_ = json.NewEncoder(stdout).Encode(p)
		return 0
	}
	fmt.Fprintf(stdout, "MAC:      %s\nhostname: %s\n", p.MAC, p.Hostname)
	return 0
}

func printWarnings(w io.Writer, warnings []string) {
	for _, warn := range warnings {
		fmt.Fprintf(w, "incabin: предупреждение: %s\n", warn)
	}
}

func cmdApply(mgr *session.Manager, args []string, stdout, stderr io.Writer) int {
	fs := newFlagSet("apply", stderr)
	iface := fs.String("interface", "", "интерфейс (по умолчанию — default route)")
	mac := fs.String("mac", "", "MAC вручную (по умолчанию — случайный)")
	host := fs.String("hostname", "", "hostname вручную (по умолчанию — случайный)")
	dryRun := fs.Bool("dry-run", false, "только показать план, ничего не менять")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	res, err := mgr.Apply(session.Options{
		Interface: *iface, MAC: *mac, Hostname: *host, DryRun: *dryRun,
	})
	if err != nil {
		fmt.Fprintf(stderr, "incabin: %v\n", err)
		return 1
	}
	printWarnings(stderr, res.Warnings)
	s := res.State
	if res.DryRun {
		fmt.Fprintln(stdout, "[dry-run] ничего не изменено и не сохранено. План:")
	} else {
		fmt.Fprintf(stdout, "исходное состояние сохранено в %s\n", mgr.StatePath)
	}
	fmt.Fprintf(stdout, "интерфейс: %s\n", s.Interface)
	fmt.Fprintf(stdout, "  MAC:      %s -> %s\n", s.OriginalMAC, s.AppliedMAC)
	fmt.Fprintf(stdout, "  hostname: %s -> %s\n", s.OriginalHostname, s.AppliedHostname)
	if !res.DryRun {
		fmt.Fprintln(stdout, "применено. Вернуть исходные значения: sudo incabin restore  (или флаг: sudo incabin --restore)")
	}
	return 0
}

func cmdRestore(mgr *session.Manager, args []string, stdout, stderr io.Writer) int {
	fs := newFlagSet("restore", stderr)
	dryRun := fs.Bool("dry-run", false, "только показать, что будет восстановлено")
	if err := fs.Parse(args); err != nil {
		return 2
	}

	if *dryRun {
		st, err := mgr.PlanRestore()
		if err != nil {
			if errors.Is(err, session.ErrNoState) {
				fmt.Fprintln(stdout, "восстанавливать нечего: профиль не был применён или уже восстановлен")
				return 0
			}
			fmt.Fprintf(stderr, "incabin: %v\n", err)
			return 1
		}
		fmt.Fprintln(stdout, "[dry-run] будет восстановлено:")
		fmt.Fprintf(stdout, "  интерфейс %s: MAC %s -> %s\n", st.Interface, st.AppliedMAC, st.OriginalMAC)
		fmt.Fprintf(stdout, "  hostname: %s -> %s\n", st.AppliedHostname, st.OriginalHostname)
		return 0
	}

	st, err := mgr.Restore()
	if err != nil {
		if errors.Is(err, session.ErrNoState) {
			fmt.Fprintln(stdout, "восстанавливать нечего: профиль не был применён или уже восстановлен")
			return 0
		}
		fmt.Fprintf(stderr, "incabin: %v\n", err)
		return 1
	}
	fmt.Fprintln(stdout, "восстановлено исходное состояние:")
	fmt.Fprintf(stdout, "  интерфейс %s: MAC -> %s\n", st.Interface, st.OriginalMAC)
	fmt.Fprintf(stdout, "  hostname -> %s\n", st.OriginalHostname)
	return 0
}

func cmdRun(mgr *session.Manager, args []string, stdout, stderr io.Writer) int {
	// опции отделяются от команды маркером -- (как в env(1)/sudo(8)).
	sep := -1
	for i, a := range args {
		if a == "--" {
			sep = i
			break
		}
	}
	if sep < 0 || sep+1 >= len(args) {
		fmt.Fprintln(stderr, "incabin: usage: incabin run [опции] -- <команда...>")
		return 2
	}
	fs := newFlagSet("run", stderr)
	iface := fs.String("interface", "", "интерфейс (по умолчанию — default route)")
	mac := fs.String("mac", "", "MAC вручную (по умолчанию — случайный)")
	host := fs.String("hostname", "", "hostname вручную (по умолчанию — случайный)")
	if err := fs.Parse(args[:sep]); err != nil {
		return 2
	}
	command := args[sep+1:]
	code, err := mgr.Run(session.Options{
		Interface: *iface, MAC: *mac, Hostname: *host,
	}, command[0], command[1:]...)
	if err != nil {
		fmt.Fprintf(stderr, "incabin: %v\n", err)
		return 1
	}
	fmt.Fprintln(stdout, "incabin: исходные MAC/hostname восстановлены")
	if code < 0 {
		code = 1
	}
	return code
}
