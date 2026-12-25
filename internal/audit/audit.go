// Package audit выполняет read-only проверки утечек и стабильных
// идентификаторов устройства. Пакет не изменяет систему: все сведения
// получаются через system.NetworkInspector.
package audit

import (
	"fmt"
	"sort"
	"strings"
	"time"

	"incabin/internal/state"
	"incabin/internal/system"
)

// Status — итог одной проверки.
type Status string

const (
	StatusPass    Status = "pass"
	StatusWarn    Status = "warn"
	StatusFail    Status = "fail"
	StatusUnknown Status = "unknown"
)

// Result — результат одной проверки.
type Result struct {
	ID             string   `json:"id"`
	Title          string   `json:"title"`
	Status         Status   `json:"status"`
	Evidence       []string `json:"evidence,omitempty"`
	Recommendation string   `json:"recommendation,omitempty"`
}

// Summary — счётчики статусов.
type Summary struct {
	Pass    int `json:"pass"`
	Warn    int `json:"warn"`
	Fail    int `json:"fail"`
	Unknown int `json:"unknown"`
}

// Report — полный отчёт аудита.
type Report struct {
	Version     int      `json:"version"`
	GeneratedAt string   `json:"generated_at"`
	Interface   string   `json:"interface,omitempty"`
	Results     []Result `json:"results"`
	Summary     Summary  `json:"summary"`
}

// StrictFail сообщает, есть ли провалы (для флага --strict).
func (r *Report) StrictFail() bool {
	return r.Summary.Fail > 0
}

// Env — контекст проверок: текущие значения и применённый профиль, если есть.
type Env struct {
	Interface          string
	MAC                string
	Hostname           string
	Applied            *state.State
	StateError         string
	IncludeConnections bool
}

// Run выполняет все проверки. insp может быть nil — тогда все проверки
// вернутся со статусом unknown.
func Run(insp system.NetworkInspector, env Env) *Report {
	rep := &Report{
		Version:     1,
		GeneratedAt: time.Now().UTC().Format(time.RFC3339),
		Interface:   env.Interface,
	}
	checks := []func() Result{
		func() Result { return checkDNS(insp) },
		func() Result { return checkLLMNR(insp) },
		func() Result { return checkMDNS(insp) },
		func() Result { return checkIPv6(insp, env.Interface) },
		func() Result { return checkNMRandomize(insp, env.Interface) },
		func() Result { return checkStableIDs(insp) },
		func() Result { return checkGeoClue(insp) },
	}
	if env.IncludeConnections {
		checks = append(checks, func() Result { return checkConnections(insp) })
	}
	checks = append(checks, func() Result { return checkProfileConsistency(env) })
	for _, fn := range checks {
		res := fn()
		rep.Results = append(rep.Results, res)
		switch res.Status {
		case StatusPass:
			rep.Summary.Pass++
		case StatusWarn:
			rep.Summary.Warn++
		case StatusFail:
			rep.Summary.Fail++
		default:
			rep.Summary.Unknown++
		}
	}
	return rep
}

var errNoInspector = "низкоуровневые проверки недоступны"

func unknown(id, title, evidence string) Result {
	return Result{ID: id, Title: title, Status: StatusUnknown, Evidence: []string{evidence}}
}

func checkDNS(insp system.NetworkInspector) Result {
	id, title := "dns", "DNS-резолвер и шифрование DNS"
	if insp == nil {
		return unknown(id, title, errNoInspector)
	}
	info, err := insp.ResolvedStatus()
	if err == nil && info != nil && info.Active {
		ev := []string{"systemd-resolved активен"}
		if len(info.Servers) > 0 {
			ev = append(ev, "DNS-серверы: "+strings.Join(info.Servers, ", "))
		}
		if len(info.LinkServers) > 0 {
			for iface, servers := range info.LinkServers {
				ev = append(ev, fmt.Sprintf("DNS (%s): %s", iface, strings.Join(servers, ", ")))
			}
		}
		if info.DNSOverTLSMod != "" {
			ev = append(ev, "DNSOverTLS: "+info.DNSOverTLSMod)
		}
		if info.DNSSEC != "" {
			ev = append(ev, "DNSSEC: "+info.DNSSEC)
		}
		servers := len(info.Servers)
		for _, v := range info.LinkServers {
			servers += len(v)
		}
		switch {
		case servers == 0:
			return Result{ID: id, Title: title, Status: StatusFail, Evidence: ev,
				Recommendation: "назначьте DNS-серверы (DHCP или профиль incabin --dns)"}
		case info.DNSOverTLS == "yes":
			return Result{ID: id, Title: title, Status: StatusPass, Evidence: ev}
		default:
			return Result{ID: id, Title: title, Status: StatusWarn, Evidence: ev,
				Recommendation: "DNS-запросы не шифруются (DoT не включён): локальный наблюдатель и провайдер видят все имена. Включите DoH/DoT"}
		}
	}
	// resolved неактивен: оцениваем fallback через resolv.conf.
	ev := []string{"systemd-resolved не активен"}
	if err != nil {
		ev = append(ev, "resolvectl недоступен: "+err.Error())
	}
	servers := insp.ResolvConfServers()
	if len(servers) > 0 {
		ev = append(ev, "nameserver из resolv.conf: "+strings.Join(servers, ", "))
		return Result{ID: id, Title: title, Status: StatusWarn, Evidence: ev,
			Recommendation: "шифрование DNS и его фактический маршрут проверить невозможно без systemd-resolved; запросы, вероятно, идут открытым текстом"}
	}
	return unknown(id, title, strings.Join(ev, "; "))
}

func checkLLMNR(insp system.NetworkInspector) Result {
	id, title := "llmnr", "LLMNR"
	if insp == nil {
		return unknown(id, title, errNoInspector)
	}
	info, err := insp.ResolvedStatus()
	if err == nil && info != nil && info.Active {
		switch info.LLMNR {
		case "yes":
			return Result{ID: id, Title: title, Status: StatusWarn,
				Evidence:       []string{"LLMNR включён в systemd-resolved"},
				Recommendation: "отключите LLMNR (incabin apply --no-llmnr): он транслирует hostname в локальную сеть и подвержен перехвату"}
		case "no":
			return Result{ID: id, Title: title, Status: StatusPass, Evidence: []string{"LLMNR отключён"}}
		}
		return unknown(id, title, "режим LLMNR не определён из вывода resolvectl")
	}
	if !insp.ResolvedActive() {
		return Result{ID: id, Title: title, Status: StatusPass,
			Evidence: []string{"systemd-resolved не активен, LLMNR через resolved не работает"}}
	}
	return unknown(id, title, "не удалось прочитать статус resolved")
}

func checkMDNS(insp system.NetworkInspector) Result {
	id, title := "mdns", "mDNS"
	if insp == nil {
		return unknown(id, title, errNoInspector)
	}
	var ev []string
	on := false
	info, err := insp.ResolvedStatus()
	if err == nil && info != nil && info.Active {
		switch info.MulticastDNS {
		case "yes":
			on = true
			ev = append(ev, "mDNS включён в systemd-resolved")
		case "no":
			ev = append(ev, "mDNS отключён в systemd-resolved")
		default:
			ev = append(ev, "режим mDNS в resolved не определён")
		}
	} else {
		ev = append(ev, "systemd-resolved не активен или недоступен")
	}
	if insp.ServiceActive("avahi-daemon") {
		on = true
		ev = append(ev, "avahi-daemon активен и публикует службы")
	} else {
		ev = append(ev, "avahi-daemon не активен")
	}
	if on {
		return Result{ID: id, Title: title, Status: StatusWarn, Evidence: ev,
			Recommendation: "mDNS транслирует hostname и список служб в локальную сеть. Отключите mDNS, если публикация не нужна (incabin apply --no-mdns отключает mDNS в resolved; avahi потребуется отключить отдельно)"}
	}
	return Result{ID: id, Title: title, Status: StatusPass, Evidence: ev}
}

func checkIPv6(insp system.NetworkInspector, iface string) Result {
	id, title := "ipv6", "IPv6 privacy extensions"
	if insp == nil {
		return unknown(id, title, errNoInspector)
	}
	if iface == "" {
		return unknown(id, title, "интерфейс не определён")
	}
	hasGlobal, err := insp.HasGlobalIPv6(iface)
	if err != nil {
		return unknown(id, title, "не удалось проверить адреса: "+err.Error())
	}
	if !hasGlobal {
		return Result{ID: id, Title: title, Status: StatusPass,
			Evidence: []string{fmt.Sprintf("у интерфейса %s нет глобального IPv6-адреса", iface)}}
	}
	all, ifaceVal, err := insp.IPv6Privacy(iface)
	if err != nil {
		return unknown(id, title, "не удалось прочитать use_tempaddr: "+err.Error())
	}
	ev := []string{fmt.Sprintf("интерфейс %s имеет глобальный IPv6; use_tempaddr(all)=%d, use_tempaddr(%s)=%d", iface, all, iface, ifaceVal)}
	switch {
	case ifaceVal == 2 || all == 2:
		return Result{ID: id, Title: title, Status: StatusPass, Evidence: ev}
	case ifaceVal == 1 || all == 1:
		return Result{ID: id, Title: title, Status: StatusWarn, Evidence: ev,
			Recommendation: "временные адреса включены, но не предпочитаются: стабильный адрес может оставаться основным (incabin apply --ipv6-privacy)"}
	default:
		return Result{ID: id, Title: title, Status: StatusFail, Evidence: ev,
			Recommendation: "стабильный глобальный IPv6 адрес не скрывается временным (incabin apply --ipv6-privacy выставит use_tempaddr=2)"}
	}
}

func checkNMRandomize(insp system.NetworkInspector, iface string) Result {
	id, title := "nm-mac-randomize", "Рандомизация MAC в NetworkManager"
	if insp == nil {
		return unknown(id, title, errNoInspector)
	}
	if iface == "" {
		return unknown(id, title, "интерфейс не определён")
	}
	conn, err := insp.NMConnection(iface)
	if err != nil {
		return unknown(id, title, "nmcli недоступен или завершился с ошибкой: "+err.Error())
	}
	if conn == nil {
		return unknown(id, title, fmt.Sprintf("интерфейс %s не находится под управлением NetworkManager", iface))
	}
	desired, ok := system.DesiredNMRandomizeProps(conn.Type)
	if !ok {
		return unknown(id, title, fmt.Sprintf("тип подключения %q не поддерживает проверку рандомизации", conn.Type))
	}
	var keys []string
	for k := range desired {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var ev []string
	allSet := true
	for _, k := range keys {
		v := conn.Properties[k]
		ev = append(ev, fmt.Sprintf("%s: %s", k, shownOr(v, "(не задано)")))
		if v != desired[k] {
			allSet = false
		}
	}
	ev = append([]string{fmt.Sprintf("подключение %q (%s)", conn.ID, conn.Type)}, ev...)
	if allSet {
		return Result{ID: id, Title: title, Status: StatusPass, Evidence: ev}
	}
	return Result{ID: id, Title: title, Status: StatusWarn, Evidence: ev,
		Recommendation: "включите постоянную рандомизацию MAC для этого подключения (incabin apply --nm-randomize)"}
}

func shownOr(v, fallback string) string {
	if v == "" {
		return fallback
	}
	return v
}

func checkStableIDs(insp system.NetworkInspector) Result {
	id, title := "stable-ids", "Стабильные идентификаторы устройства"
	if insp == nil {
		return unknown(id, title, errNoInspector)
	}
	var ev []string
	warn := false
	if hash, present := insp.MachineIDHash(); present {
		warn = true
		ev = append(ev, fmt.Sprintf("machine-id присутствует (SHA-256 префикс %s), incabin его не меняет", hash))
	} else {
		ev = append(ev, "machine-id не найден")
	}
	if files := insp.StableIDFiles(); len(files) > 0 {
		warn = true
		ev = append(ev, "найдены файлы с DUID: "+strings.Join(files, ", "))
	} else {
		ev = append(ev, "известные DUID-файлы не найдены")
	}
	if warn {
		return Result{ID: id, Title: title, Status: StatusWarn, Evidence: ev,
			Recommendation: "эти идентификаторы связывают устройство между сетями и сессиями; incabin их намеренно не меняет"}
	}
	return Result{ID: id, Title: title, Status: StatusPass, Evidence: ev}
}

func checkGeoClue(insp system.NetworkInspector) Result {
	id, title := "geoclue", "Служба геолокации GeoClue"
	if insp == nil {
		return unknown(id, title, errNoInspector)
	}
	if insp.ServiceActive("geoclue") {
		return Result{ID: id, Title: title, Status: StatusWarn,
			Evidence:       []string{"geoclue активен"},
			Recommendation: "служба геолокации может сообщать местоположение приложениям; отключите её, если геолокация не используется"}
	}
	return Result{ID: id, Title: title, Status: StatusPass, Evidence: []string{"geoclue не активен"}}
}

func checkConnections(insp system.NetworkInspector) Result {
	id, title := "connections", "Исходящие TCP-соединения"
	if insp == nil {
		return unknown(id, title, errNoInspector)
	}
	conns, err := insp.Connections()
	if err != nil {
		return unknown(id, title, "ss недоступен: "+err.Error())
	}
	if len(conns) == 0 {
		return Result{ID: id, Title: title, Status: StatusPass, Evidence: []string{"установленных TCP-соединений не найдено"}}
	}
	procSet := map[string]bool{}
	remoteSet := map[string]bool{}
	noProc := false
	for _, c := range conns {
		remoteSet[c.Remote] = true
		if c.Process == "" {
			noProc = true
		} else {
			procSet[c.Process] = true
		}
	}
	var procs []string
	for p := range procSet {
		procs = append(procs, p)
	}
	sort.Strings(procs)
	ev := []string{fmt.Sprintf("TCP ESTABLISHED: %d, уникальных удалённых адресов: %d", len(conns), len(remoteSet))}
	if len(procs) > 0 {
		ev = append(ev, "процессы: "+strings.Join(procs, ", "))
	}
	if noProc {
		ev = append(ev, "процессы части соединений недоступны без root")
	}
	return Result{ID: id, Title: title, Status: StatusWarn, Evidence: ev,
		Recommendation: "проверьте процессы на предмет фоновой телеметрии; само по себе наличие соединений нарушением не является"}
}

func checkProfileConsistency(env Env) Result {
	id, title := "profile", "Соответствие применённого профиля"
	if env.Applied == nil {
		if env.StateError != "" {
			return unknown(id, title, "сохранённое состояние не прочитано ("+env.StateError+"); для проверки запустите audit через sudo")
		}
		return Result{ID: id, Title: title, Status: StatusPass,
			Evidence: []string{"профиль incabin не применён"}}
	}
	a := env.Applied
	if env.MAC == "" || env.Hostname == "" {
		return unknown(id, title, "текущие MAC/hostname недоступны для сравнения")
	}
	ev := []string{
		fmt.Sprintf("применено: MAC %s, hostname %s (с %s)", a.AppliedMAC, a.AppliedHostname, a.AppliedAt),
		fmt.Sprintf("текущие:  MAC %s, hostname %s", env.MAC, env.Hostname),
	}
	if env.MAC == a.AppliedMAC && env.Hostname == a.AppliedHostname {
		return Result{ID: id, Title: title, Status: StatusPass, Evidence: ev}
	}
	return Result{ID: id, Title: title, Status: StatusWarn, Evidence: ev,
		Recommendation: "текущие значения не совпадают с применённым профилем — возможно, NetworkManager или другая служба вернула исходные значения"}
}

// FormatText рендерит отчёт для терминала.
func FormatText(rep *Report) string {
	var b strings.Builder
	if rep.Interface != "" {
		fmt.Fprintf(&b, "incabin audit — интерфейс %s\n", rep.Interface)
	} else {
		b.WriteString("incabin audit\n")
	}
	for _, r := range rep.Results {
		fmt.Fprintf(&b, "[%s] %s (%s)\n", strings.ToUpper(string(displayStatus(r.Status))), r.Title, r.ID)
		for _, e := range r.Evidence {
			fmt.Fprintf(&b, "       %s\n", e)
		}
		if r.Recommendation != "" {
			fmt.Fprintf(&b, "       -> %s\n", r.Recommendation)
		}
	}
	fmt.Fprintf(&b, "Итого: pass=%d warn=%d fail=%d unknown=%d\n",
		rep.Summary.Pass, rep.Summary.Warn, rep.Summary.Fail, rep.Summary.Unknown)
	return b.String()
}

func displayStatus(s Status) string {
	switch s {
	case StatusPass:
		return "ok"
	case StatusWarn:
		return "warn"
	case StatusFail:
		return "fail"
	default:
		return "unknown"
	}
}
