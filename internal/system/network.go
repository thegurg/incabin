package system

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"incabin/internal/state"
)

// ResolvedInfo — распарсенный вывод `resolvectl status`.
type ResolvedInfo struct {
	Active        bool
	Servers       []string            // глобальные DNS-серверы
	LinkServers   map[string][]string // DNS-серверы по интерфейсам
	LLMNR         string              // "yes", "no" или "" (неизвестно)
	MulticastDNS  string              // "yes", "no" или ""
	DNSOverTLS    string              // "yes", "no" или ""
	DNSOverTLSMod string              // сырое значение режима, напр. "opportunistic"
	DNSSEC        string
}

// ResolvedConfig — содержимое drop-in конфигурации systemd-resolved.
type ResolvedConfig struct {
	DNS          string // значение ключа DNS= (может быть несколько через пробел)
	DisableLLMNR bool
	DisableMDNS  bool
}

// DNSProvider — провайдер DNS для drop-in: Key и готовое значение DNS=.
type DNSProvider struct {
	Key   string
	Value string
}

// DNSProviderSpec разрешает имя провайдера в значение для ключа DNS=.
// Пустой ключ означает «DNS не трогать». Для custom требуются адрес(а)
// и имя для проверки сертификата DoT.
func DNSProviderSpec(key, address, tlsName string) (DNSProvider, error) {
	switch strings.ToLower(strings.TrimSpace(key)) {
	case "":
		return DNSProvider{}, nil
	case "cloudflare":
		return DNSProvider{Key: "cloudflare", Value: "1.1.1.1#cloudflare-dns.com 1.0.0.1#cloudflare-dns.com"}, nil
	case "quad9":
		return DNSProvider{Key: "quad9", Value: "9.9.9.9#dns.quad9.net 149.112.112.112#dns.quad9.net"}, nil
	case "custom":
		addrs := strings.Fields(address)
		if len(addrs) == 0 {
			return DNSProvider{}, fmt.Errorf("для --dns custom нужен --dns-address")
		}
		if !validDNSName(tlsName) {
			return DNSProvider{}, fmt.Errorf("для --dns custom нужен корректный --dns-name, получен %q", tlsName)
		}
		parts := make([]string, 0, len(addrs))
		for _, a := range addrs {
			if net.ParseIP(a) == nil {
				return DNSProvider{}, fmt.Errorf("некорректный DNS-адрес %q", a)
			}
			parts = append(parts, a+"#"+tlsName)
		}
		return DNSProvider{Key: "custom", Value: strings.Join(parts, " ")}, nil
	default:
		return DNSProvider{}, fmt.Errorf("неизвестный DNS-провайдер %q (доступны: cloudflare, quad9, custom)", key)
	}
}

var dnsNameRe = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)+$`)

func validDNSName(s string) bool {
	return dnsNameRe.MatchString(s)
}

// NMConnectionInfo — активное NetworkManager-подключение интерфейса.
type NMConnectionInfo struct {
	ID         string
	Type       string // тип устройства из nmcli: wifi, ethernet, ...
	Properties map[string]string
}

// DesiredNMRandomizeProps возвращает свойства рандомизации MAC для типа
// подключения. Второй результат false, если свойства для типа неизвестны.
func DesiredNMRandomizeProps(connType string) (map[string]string, bool) {
	switch {
	case strings.Contains(connType, "wifi") || strings.Contains(connType, "802-11"):
		return map[string]string{"802-11-wireless.mac-address-randomization": "yes"}, true
	case strings.Contains(connType, "ethernet") || strings.Contains(connType, "wired"):
		return map[string]string{"ethernet.cloned-mac-address": "random"}, true
	}
	return nil, false
}

// NMRestoreProps преобразует сохранённые исходные значения в значения для
// восстановления: пустое значение означает «не было задано», для него
// возвращается безопасное значение по умолчанию соответствующего свойства.
func NMRestoreProps(original map[string]string) map[string]string {
	out := make(map[string]string, len(original))
	for k, v := range original {
		if v != "" {
			out[k] = v
			continue
		}
		switch k {
		case "802-11-wireless.mac-address-randomization":
			out[k] = "default"
		case "ethernet.cloned-mac-address":
			out[k] = "preserve"
		default:
			out[k] = v
		}
	}
	return out
}

// Connection — одно установленное TCP-соединение из `ss`.
type Connection struct {
	Proto   string
	Remote  string
	Process string // может быть пустым без прав root
}

// NetworkInspector — read-only доступ к сетевой конфигурации для audit
// и снапшотов перед apply. Тесты используют фейк с этим интерфейсом.
type NetworkInspector interface {
	ResolvedActive() bool
	ResolvedStatus() (*ResolvedInfo, error)
	ResolvConfServers() []string
	ServiceActive(name string) bool
	IPv6Privacy(iface string) (all int, ifaceVal int, err error)
	HasGlobalIPv6(iface string) (bool, error)
	NMConnection(iface string) (*NMConnectionInfo, error)
	MachineIDHash() (hash string, present bool)
	StableIDFiles() []string
	Connections() ([]Connection, error)
}

// NetworkConfigurer — операции по применению сетевой части профиля.
type NetworkConfigurer interface {
	ResolvedDropInPath() string
	WriteResolvedDropIn(cfg ResolvedConfig) error
	RestoreResolvedDropIn(b *state.FileBackup) error
	RestartResolved() error
	SetIPv6Privacy(iface string, allVal, ifaceVal int) error
	NMSetProperties(connID string, props map[string]string) error
	NMReapply(iface string) error
}

// Network объединяет чтение и применение; Linux реализует оба интерфейса.
type Network interface {
	NetworkInspector
	NetworkConfigurer
}

// ResolvedActive сообщает, активна ли служба systemd-resolved.
func (l *Linux) ResolvedActive() bool {
	return l.ServiceActive("systemd-resolved")
}

// ServiceActive сообщает, находится ли служба в состоянии active.
func (l *Linux) ServiceActive(name string) bool {
	if name == "" || strings.ContainsAny(name, " \t/") {
		return false
	}
	out, err := l.cmd().Output("systemctl", "is-active", name)
	_ = err
	return strings.TrimSpace(out) == "active"
}

// ResolvedStatus читает и парсит `resolvectl status`. При неактивном
// resolved возвращает информацию с Active=false без ошибки.
func (l *Linux) ResolvedStatus() (*ResolvedInfo, error) {
	if !l.ResolvedActive() {
		return &ResolvedInfo{Active: false, LinkServers: map[string][]string{}}, nil
	}
	out, err := l.cmd().Output("resolvectl", "status")
	if err != nil {
		return nil, err
	}
	info := parseResolvectlStatus(out)
	info.Active = true
	return info, nil
}

// ResolvConfServers возвращает nameserver-ы из resolv.conf.
func (l *Linux) ResolvConfServers() []string {
	data, err := os.ReadFile(l.resolvConfPath())
	if err != nil {
		return nil
	}
	return parseResolvConf(string(data))
}

// parseResolvConf извлекает адреса из строк nameserver.
func parseResolvConf(content string) []string {
	var servers []string
	for _, line := range strings.Split(content, "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "nameserver") {
			fields := strings.Fields(line)
			if len(fields) == 2 {
				servers = append(servers, fields[1])
			}
		}
	}
	return servers
}

// parseResolvectlStatus разбирает вывод resolvectl status разных версий:
// учитывает и токены строки Protocols (+LLMNR/-mDNS/...), и явные строки
// вида "LLMNR setting: ...".
func parseResolvectlStatus(out string) *ResolvedInfo {
	info := &ResolvedInfo{LinkServers: map[string][]string{}}
	link := "" // "" — глобальная секция
	llmnrYes, llmnrNo := false, false
	mdnsYes, mdnsNo := false, false
	dotYes, dotNo := false, false
	for _, raw := range strings.Split(out, "\n") {
		line := strings.TrimSpace(raw)
		if strings.HasPrefix(line, "Link ") {
			if open := strings.Index(line, "("); open >= 0 {
				if closeIdx := strings.Index(line[open:], ")"); closeIdx >= 0 {
					link = line[open+1 : open+closeIdx]
				}
			}
			continue
		}
		switch {
		case strings.HasPrefix(line, "DNS Servers:"):
			servers := strings.Fields(strings.TrimSpace(strings.TrimPrefix(line, "DNS Servers:")))
			if link == "" {
				info.Servers = append(info.Servers, servers...)
			} else {
				info.LinkServers[link] = append(info.LinkServers[link], servers...)
			}
		case strings.HasPrefix(line, "Current DNS Server:"):
			if link == "" {
				info.Servers = append(info.Servers, strings.Fields(strings.TrimSpace(strings.TrimPrefix(line, "Current DNS Server:")))...)
			}
		case strings.HasPrefix(line, "Protocols:"):
			for _, tok := range strings.Fields(strings.TrimPrefix(line, "Protocols:")) {
				switch tok {
				case "+LLMNR":
					llmnrYes, llmnrNo = true, false
				case "-LLMNR":
					llmnrNo = true
				case "+mDNS":
					mdnsYes, mdnsNo = true, false
				case "-mDNS":
					mdnsNo = true
				case "+DNSOverTLS":
					dotYes, dotNo = true, false
				case "-DNSOverTLS":
					dotNo = true
				}
				if strings.HasPrefix(tok, "DNSSEC=") {
					info.DNSSEC = strings.TrimPrefix(tok, "DNSSEC=")
				}
			}
		case strings.HasPrefix(line, "LLMNR setting:"):
			v := strings.ToLower(firstField(strings.TrimPrefix(line, "LLMNR setting:")))
			llmnrYes, llmnrNo = v == "yes" || v == "true", v == "no" || v == "false"
		case strings.HasPrefix(line, "MulticastDNS setting:"):
			v := strings.ToLower(firstField(strings.TrimPrefix(line, "MulticastDNS setting:")))
			mdnsYes, mdnsNo = v == "yes" || v == "true", v == "no" || v == "false"
		case strings.HasPrefix(line, "DNSOverTLS setting:"):
			v := strings.ToLower(firstField(strings.TrimPrefix(line, "DNSOverTLS setting:")))
			info.DNSOverTLSMod = v
			dotYes, dotNo = v != "" && v != "no" && v != "false", v == "no" || v == "false"
		}
	}
	if llmnrYes {
		info.LLMNR = "yes"
	} else if llmnrNo {
		info.LLMNR = "no"
	}
	if mdnsYes {
		info.MulticastDNS = "yes"
	} else if mdnsNo {
		info.MulticastDNS = "no"
	}
	if dotYes {
		info.DNSOverTLS = "yes"
	} else if dotNo {
		info.DNSOverTLS = "no"
	}
	return info
}

func firstField(s string) string {
	f := strings.Fields(s)
	if len(f) == 0 {
		return ""
	}
	return f[0]
}

// ResolvedDropInPath возвращает путь drop-in файла конфигурации resolved.
func (l *Linux) ResolvedDropInPath() string {
	return l.dropInPath()
}

// WriteResolvedDropIn записывает drop-in конфигурацию resolved атомарно.
func (l *Linux) WriteResolvedDropIn(cfg ResolvedConfig) error {
	var b strings.Builder
	b.WriteString("# Managed by incabin. The original configuration is kept in the state backup.\n[Resolve]\n")
	if cfg.DNS != "" {
		b.WriteString("DNS=" + cfg.DNS + "\n")
	}
	if cfg.DNS != "" {
		b.WriteString("DNSOverTLS=opportunistic\n")
	}
	if cfg.DisableLLMNR {
		b.WriteString("LLMNR=no\n")
	}
	if cfg.DisableMDNS {
		b.WriteString("MulticastDNS=no\n")
	}
	content := b.String()
	if content == "# Managed by incabin. The original configuration is kept in the state backup.\n[Resolve]\n" {
		return fmt.Errorf("пустая конфигурация resolved: ни один параметр не задан")
	}
	path := l.dropInPath()
	if err := writeFileAtomicMode(path, []byte(content), 0o644); err != nil {
		return fmt.Errorf("записать drop-in %s: %w", path, err)
	}
	return nil
}

// RestoreResolvedDropIn восстанавливает drop-in из бэкапа и перезапускает resolved.
func (l *Linux) RestoreResolvedDropIn(b *state.FileBackup) error {
	if err := state.RestoreFile(b); err != nil {
		return err
	}
	return l.RestartResolved()
}

// RestartResolved перезапускает systemd-resolved и сбрасывает кэш DNS.
func (l *Linux) RestartResolved() error {
	if err := l.cmd().Run("systemctl", "restart", "systemd-resolved"); err != nil {
		return fmt.Errorf("перезапустить systemd-resolved: %w", err)
	}
	// Сброс кэша не критичен для корректности и может отсутствовать в старых версиях.
	_ = l.cmd().Run("resolvectl", "flush-caches")
	return nil
}

func writeFileAtomicMode(path string, data []byte, perm os.FileMode) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".incabin-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Chmod(tmpName, perm); err != nil {
		return err
	}
	return os.Rename(tmpName, path)
}

// IPv6Privacy читает use_tempaddr для all и конкретного интерфейса.
func (l *Linux) IPv6Privacy(iface string) (int, int, error) {
	if err := ValidateInterfaceName(iface); err != nil {
		return 0, 0, err
	}
	base := filepath.Join(l.procRoot(), "sys/net/ipv6/conf")
	all, err := readPrivacyValue(filepath.Join(base, "all/use_tempaddr"))
	if err != nil {
		return 0, 0, fmt.Errorf("use_tempaddr(all): %w", err)
	}
	ifaceVal, err := readPrivacyValue(filepath.Join(base, iface, "use_tempaddr"))
	if err != nil {
		return 0, 0, fmt.Errorf("use_tempaddr(%s): %w", iface, err)
	}
	return all, ifaceVal, nil
}

func readPrivacyValue(path string) (int, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return 0, err
	}
	return strconv.Atoi(strings.TrimSpace(string(data)))
}

// SetIPv6Privacy записывает значения use_tempaddr напрямую в /proc/sys.
func (l *Linux) SetIPv6Privacy(iface string, allVal, ifaceVal int) error {
	if err := ValidateInterfaceName(iface); err != nil {
		return err
	}
	base := filepath.Join(l.procRoot(), "sys/net/ipv6/conf")
	if err := os.WriteFile(filepath.Join(base, "all/use_tempaddr"), []byte(strconv.Itoa(allVal)+"\n"), 0o644); err != nil {
		return fmt.Errorf("use_tempaddr(all)=%d: %w", allVal, err)
	}
	if err := os.WriteFile(filepath.Join(base, iface, "use_tempaddr"), []byte(strconv.Itoa(ifaceVal)+"\n"), 0o644); err != nil {
		return fmt.Errorf("use_tempaddr(%s)=%d: %w", iface, ifaceVal, err)
	}
	return nil
}

// HasGlobalIPv6 сообщает, есть ли у интерфейса глобальный IPv6-адрес global scope.
func (l *Linux) HasGlobalIPv6(iface string) (bool, error) {
	if err := ValidateInterfaceName(iface); err != nil {
		return false, err
	}
	data, err := os.ReadFile(filepath.Join(l.procRoot(), "net/if_inet6"))
	if err != nil {
		return false, err
	}
	for _, line := range strings.Split(string(data), "\n") {
		f := strings.Fields(line)
		if len(f) < 6 {
			continue
		}
		// Формат: addr ifindex plen scope flags lifetime name
		if f[5] == iface && f[3] == "00" && f[0] != "00000000000000000000000000000001" {
			return true, nil
		}
	}
	return false, nil
}

// NMConnection возвращает активное подключение NM для интерфейса или nil,
// если интерфейс не под управлением NM / не подключён.
func (l *Linux) NMConnection(iface string) (*NMConnectionInfo, error) {
	if err := ValidateInterfaceName(iface); err != nil {
		return nil, err
	}
	out, err := l.cmd().Output("nmcli", "-t", "-f", "DEVICE,TYPE,STATE,CONNECTION", "device", "status")
	if err != nil {
		return nil, err
	}
	connID, connType, found := parseNMDeviceStatus(out, iface)
	if !found || connID == "" {
		return nil, nil
	}
	info := &NMConnectionInfo{ID: connID, Type: connType, Properties: map[string]string{}}
	desired, ok := DesiredNMRandomizeProps(connType)
	if !ok {
		return info, nil
	}
	fields := make([]string, 0, len(desired))
	for k := range desired {
		fields = append(fields, k)
	}
	sort.Strings(fields)
	propsOut, err := l.cmd().Output("nmcli", "-t", "-f", strings.Join(fields, ","), "connection", "show", connID)
	if err != nil {
		return nil, err
	}
	info.Properties = parseNMProps(propsOut)
	return info, nil
}

// parseNMDeviceStatus выбирает подключение для интерфейса.
// Учитывая экранирование двоеточий в выводе nmcli -t.
func parseNMDeviceStatus(out, iface string) (connID, connType string, found bool) {
	for _, line := range strings.Split(out, "\n") {
		parts := splitEscapedColon(line)
		if len(parts) < 4 || parts[0] != iface {
			continue
		}
		return parts[3], parts[1], true
	}
	return "", "", false
}

func splitEscapedColon(s string) []string {
	var parts []string
	var cur strings.Builder
	escaped := false
	for _, ch := range s {
		switch {
		case escaped:
			cur.WriteRune(ch)
			escaped = false
		case ch == '\\':
			escaped = true
		case ch == ':':
			parts = append(parts, cur.String())
			cur.Reset()
		default:
			cur.WriteRune(ch)
		}
	}
	if escaped {
		cur.WriteRune('\\')
	}
	parts = append(parts, cur.String())
	return parts
}

// parseNMProps разбирает строки вида "ключ:значение" вывода nmcli -t -f.
func parseNMProps(out string) map[string]string {
	props := map[string]string{}
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimRight(line, "\r")
		if line == "" {
			continue
		}
		parts := splitEscapedColon(line)
		if len(parts) == 1 {
			props[parts[0]] = ""
			continue
		}
		props[parts[0]] = strings.Join(parts[1:], ":")
	}
	return props
}

// NMSetProperties устанавливает свойства подключения через nmcli modify.
func (l *Linux) NMSetProperties(connID string, props map[string]string) error {
	if connID == "" {
		return fmt.Errorf("пустой идентификатор подключения NetworkManager")
	}
	keys := make([]string, 0, len(props))
	for k := range props {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		if err := l.cmd().Run("nmcli", "connection", "modify", connID, k, props[k]); err != nil {
			return fmt.Errorf("nmcli modify %s %s=%s: %w", connID, k, props[k], err)
		}
	}
	return nil
}

// NMReapply применяет конфигурацию NM к устройству без полного disconnect.
func (l *Linux) NMReapply(iface string) error {
	if err := ValidateInterfaceName(iface); err != nil {
		return err
	}
	if err := l.cmd().Run("nmcli", "device", "reapply", iface); err != nil {
		return fmt.Errorf("nmcli device reapply %s: %w", iface, err)
	}
	return nil
}

// MachineIDHash возвращает первые 8 hex-символов SHA-256 от machine-id:
// сам идентификатор в отчёты не попадает, но значение можно сопоставлять
// между запусками. Второй результат — найден ли идентификатор вообще.
func (l *Linux) MachineIDHash() (string, bool) {
	for _, path := range l.machineIDPaths() {
		data, err := os.ReadFile(path)
		if err != nil {
			continue
		}
		id := strings.TrimSpace(string(data))
		if id == "" {
			continue
		}
		sum := sha256.Sum256([]byte(id))
		return hex.EncodeToString(sum[:])[:8], true
	}
	return "", false
}

// StableIDFiles ищет известные файлы с DUID в стандартных каталогах.
// Результат — только пути, содержимое не читается.
func (l *Linux) StableIDFiles() []string {
	var found []string
	for _, dir := range l.stableIDDirs() {
		entries, err := os.ReadDir(dir)
		if err != nil {
			continue
		}
		isDHCPcd := strings.HasSuffix(filepath.Clean(dir), "dhcpcd")
		for _, e := range entries {
			if e.IsDir() {
				continue
			}
			name := strings.ToLower(e.Name())
			if strings.Contains(name, "duid") || (isDHCPcd && strings.HasSuffix(name, ".lease")) {
				found = append(found, filepath.Join(dir, e.Name()))
			}
		}
	}
	sort.Strings(found)
	return found
}

// Connections возвращает установленные TCP-соединения из `ss -tunap`.
func (l *Linux) Connections() ([]Connection, error) {
	out, err := l.cmd().Output("ss", "-tunap")
	if err != nil {
		return nil, err
	}
	return parseSSConnections(out), nil
}

var ssProcessRe = regexp.MustCompile(`\(\("([^"]+)"`)

func parseSSConnections(out string) []Connection {
	var conns []Connection
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "Netid") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 6 || fields[0] != "tcp" || fields[1] != "ESTAB" {
			continue
		}
		proc := ""
		if m := ssProcessRe.FindStringSubmatch(line); m != nil {
			proc = m[1]
		}
		conns = append(conns, Connection{Proto: fields[0], Remote: fields[5], Process: proc})
	}
	return conns
}
