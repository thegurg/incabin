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

	"incabin/internal/audit"
	"incabin/internal/profile"
	"incabin/internal/session"
	"incabin/internal/state"
	"incabin/internal/system"
)

const usage = `incabin — временная подмена MAC/hostname устройства (Linux, нужно root)

Использование:
  incabin status [--json] [--interface IFACE]        текущие MAC/hostname и применённый профиль
  incabin audit [--json] [--strict] [--connections]
                     [--interface IFACE]              аудит утечек без изменения системы
  incabin generate [--json]                           сгенерировать случайный профиль, ничего не меняя
  incabin apply [--dry-run] [--interface IFACE]
                     [--mac XX:XX:XX:XX:XX:XX] [--hostname NAME]
                     [--network-profile | --dns cloudflare|quad9|custom
                      [--dns-address IP] [--dns-name NAME]
                      --no-llmnr --no-mdns --ipv6-privacy --nm-randomize]
                                                      применить случайный MAC/hostname и, если указано,
                                                      сетевой профиль (оригиналы сохраняются для restore)
  incabin restore [--dry-run]                         ВЕРНУТЬ исходные MAC, hostname и сетевые настройки
  incabin --restore                                   то же, что incabin restore
  incabin run [--interface IFACE] [сетевые опции как в apply]
                     -- <команда...>                  применить профиль на время команды,
                                                      после завершения — восстановить исходные

Примеры:
  incabin audit                           # проверить утечки без root и изменений
  sudo incabin apply --dry-run            # посмотреть план, ничего не меняется
  sudo incabin apply                      # подменить MAC/hostname на случайные
  sudo incabin apply --network-profile    # + DNS/LLMNR/mDNS/IPv6/NetworkManager
  sudo incabin run -- hostname            # команда видит подменённый hostname, потом всё вернётся
  sudo incabin restore                    # вернуть СТАРЫЕ значения из сохранённого состояния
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
	case "audit":
		return cmdAudit(mgr, args[1:], stdout, stderr)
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
		if s := networkSummary(a.Network); s != "" {
			fmt.Fprintf(stdout, "  сеть:     %s\n", s)
		}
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

func cmdAudit(mgr *session.Manager, args []string, stdout, stderr io.Writer) int {
	fs := newFlagSet("audit", stderr)
	toJSON := fs.Bool("json", false, "вывод в JSON")
	iface := fs.String("interface", "", "интерфейс (по умолчанию — default route)")
	strict := fs.Bool("strict", false, "код 1 при наличии fail-находок")
	withConns := fs.Bool("connections", false, "добавить проверку исходящих TCP-соединений")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	env := audit.Env{IncludeConnections: *withConns}
	if st, _ := mgr.Status(*iface); st != nil {
		env.Interface = st.Interface
		env.MAC = st.MAC
		env.Hostname = st.Hostname
		env.Applied = st.Applied
		env.StateError = st.StateError
	}
	var insp system.NetworkInspector
	if mgr.Net != nil {
		insp = mgr.Net
	}
	rep := audit.Run(insp, env)
	if *toJSON {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(rep)
	} else {
		fmt.Fprint(stdout, audit.FormatText(rep))
	}
	if *strict && rep.StrictFail() {
		return 1
	}
	return 0
}

// networkFlagValues хранит указатели на флаги сетевого профиля (apply/run).
type networkFlagValues struct {
	profile    *bool
	dns        *string
	dnsAddress *string
	dnsName    *string
	noLLMNR    *bool
	noMDNS     *bool
	ipv6       *bool
	nm         *bool
}

func addNetworkFlags(fs *flag.FlagSet) networkFlagValues {
	return networkFlagValues{
		profile:    fs.Bool("network-profile", false, "применить весь сетевой профиль (DNS cloudflare, без LLMNR/mDNS, IPv6 privacy, NM randomize)"),
		dns:        fs.String("dns", "", "DNS-провайдер: cloudflare, quad9 или custom"),
		dnsAddress: fs.String("dns-address", "", "IP-адрес(а) для --dns custom"),
		dnsName:    fs.String("dns-name", "", "имя для проверки сертификата DoT для --dns custom"),
		noLLMNR:    fs.Bool("no-llmnr", false, "отключить LLMNR в systemd-resolved"),
		noMDNS:     fs.Bool("no-mdns", false, "отключить mDNS в systemd-resolved (avahi не останавливается)"),
		ipv6:       fs.Bool("ipv6-privacy", false, "включить IPv6 privacy extensions (use_tempaddr=2)"),
		nm:         fs.Bool("nm-randomize", false, "включить постоянную рандомизацию MAC в NetworkManager"),
	}
}

func (n networkFlagValues) fill(opts *session.Options) {
	opts.NetworkProfile = *n.profile
	opts.DNS = *n.dns
	opts.DNSAddress = *n.dnsAddress
	opts.DNSTLSName = *n.dnsName
	opts.NoLLMNR = *n.noLLMNR
	opts.NoMDNS = *n.noMDNS
	opts.IPv6Privacy = *n.ipv6
	opts.NMRandomize = *n.nm
}

// networkSummary собирает краткое описание применённой сетевой части.
func networkSummary(ns *state.NetworkState) string {
	if ns == nil {
		return ""
	}
	var parts []string
	if ns.DNSProvider != "" {
		parts = append(parts, "DNS "+ns.DNSProvider)
	}
	if ns.DisableLLMNR {
		parts = append(parts, "LLMNR off")
	}
	if ns.DisableMDNS {
		parts = append(parts, "mDNS off")
	}
	if ns.IPv6Privacy != nil {
		parts = append(parts, "IPv6 privacy")
	}
	if ns.NM != nil {
		parts = append(parts, "NM randomize ("+ns.NM.ConnectionID+")")
	}
	out := ""
	for i, p := range parts {
		if i > 0 {
			out += ", "
		}
		out += p
	}
	return out
}

func printNetworkPlan(w io.Writer, ns *state.NetworkState) {
	if ns == nil {
		return
	}
	if s := networkSummary(ns); s != "" {
		fmt.Fprintf(w, "  сеть:      %s\n", s)
	}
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
	netFlags := addNetworkFlags(fs)
	if err := fs.Parse(args); err != nil {
		return 2
	}
	opts := session.Options{
		Interface: *iface, MAC: *mac, Hostname: *host, DryRun: *dryRun,
	}
	netFlags.fill(&opts)
	res, err := mgr.Apply(opts)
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
	printNetworkPlan(stdout, s.Network)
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
		if s := networkSummary(st.Network); s != "" {
			fmt.Fprintf(stdout, "  сеть:     %s\n", s)
		}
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
	if s := networkSummary(st.Network); s != "" {
		fmt.Fprintf(stdout, "  сеть:     восстановлено (%s)\n", s)
	}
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
	netFlags := addNetworkFlags(fs)
	if err := fs.Parse(args[:sep]); err != nil {
		return 2
	}
	command := args[sep+1:]
	opts := session.Options{Interface: *iface, MAC: *mac, Hostname: *host}
	netFlags.fill(&opts)
	code, err := mgr.Run(opts, command[0], command[1:]...)
	if err != nil {
		fmt.Fprintf(stderr, "incabin: %v\n", err)
		return 1
	}
	fmt.Fprintln(stdout, "incabin: исходные значения восстановлены")
	if code < 0 {
		code = 1
	}
	return code
}
