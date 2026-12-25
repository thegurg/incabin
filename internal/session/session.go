// Package session связывает профиль, состояние и системные операции:
// apply (применить случайные MAC/hostname), restore (вернуть исходные),
// run (применить на время выполнения команды, затем восстановить).
package session

import (
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"incabin/internal/profile"
	"incabin/internal/state"
	"incabin/internal/system"
)

// ErrAlreadyApplied — профиль уже применён; оригиналы нельзя перезаписывать.
var ErrAlreadyApplied = errors.New("профиль уже применён")

// ErrNoState пробрасывается из state: восстанавливать нечего.
var ErrNoState = state.ErrNoState

// Options — параметры apply/run. Пустые MAC/Hostname генерируются случайно.
type Options struct {
	Interface string
	MAC       string
	Hostname  string
	DryRun    bool

	// Сетевой профиль (необязателен; без него применяется только MAC/hostname).
	NetworkProfile bool   // пресет: DNS cloudflare + LLMNR/mDNS off + IPv6 privacy + NM randomize
	DNS            string // cloudflare | quad9 | custom
	DNSAddress     string // адрес(а) для --dns custom
	DNSTLSName     string // имя для проверки сертификата DoT (custom)
	NoLLMNR        bool
	NoMDNS         bool
	IPv6Privacy    bool
	NMRandomize    bool
}

// Result — итог apply: применённое (или спланированное при DryRun) состояние.
type Result struct {
	State    *state.State
	Warnings []string
	DryRun   bool
}

// Status — снимок текущего состояния устройства и применённого профиля.
type Status struct {
	Interface  string       `json:"interface"`
	MAC        string       `json:"mac"`
	Hostname   string       `json:"hostname"`
	Applied    *state.State `json:"applied,omitempty"`     // nil, если профиль не применён
	StateError string       `json:"state_error,omitempty"` // непусто, если state прочитать не удалось (например, без sudo)
}

// Manager выполняет операции. Поля можно подменять в тестах.
type Manager struct {
	Sys         system.System
	Net         system.Network // nil, если Sys не реализует сетевой профиль
	StatePath   string
	RequireRoot bool
	EUID        func() int
	Rand        io.Reader
	Now         func() time.Time
	Stdin       io.Reader
	Stdout      io.Writer
	Stderr      io.Writer
}

// New создаёт Manager с реальными системными операциями.
func New(sys system.System) *Manager {
	m := &Manager{
		Sys:         sys,
		StatePath:   state.Path(),
		RequireRoot: true,
		EUID:        os.Geteuid,
		Now:         time.Now,
		Stdin:       os.Stdin,
		Stdout:      os.Stdout,
		Stderr:      os.Stderr,
	}
	if netSys, ok := sys.(system.Network); ok {
		m.Net = netSys
	}
	return m
}

func (m *Manager) checkRoot() error {
	if m.RequireRoot && m.EUID != nil && m.EUID() != 0 {
		return fmt.Errorf("требуется root: запустите через sudo (для просмотра плана используйте --dry-run)")
	}
	return nil
}

func (m *Manager) now() time.Time {
	if m.Now != nil {
		return m.Now()
	}
	return time.Now()
}

// ExcludedInterface отсекает интерфейсы, которые не являются физическим
// устройством пользователя: loopback, VPN-туннели, docker-бриджи и т.п.
func ExcludedInterface(name string) bool {
	if name == "lo" {
		return true
	}
	for _, prefix := range []string{"tun", "tap", "wg", "tailscale", "docker", "br-", "veth", "virbr"} {
		if strings.HasPrefix(name, prefix) {
			return true
		}
	}
	return false
}

type current struct {
	iface    string
	mac      string
	hostname string
}

func (m *Manager) resolveCurrent(iface string) (current, error) {
	if iface == "" {
		def, err := m.Sys.DefaultInterface()
		if err != nil {
			return current{}, err
		}
		iface = def
	}
	if ExcludedInterface(iface) {
		return current{}, fmt.Errorf("интерфейс %s не является физическим устройством; укажите --interface явно", iface)
	}
	mac, err := m.Sys.InterfaceMAC(iface)
	if err != nil {
		return current{}, err
	}
	host, err := m.Sys.Hostname()
	if err != nil {
		return current{}, fmt.Errorf("текущий hostname: %w", err)
	}
	return current{iface: iface, mac: mac, hostname: host}, nil
}

func (m *Manager) loadState() (*state.State, error) {
	return state.Load(m.StatePath)
}

// Status возвращает текущие идентификаторы и, если есть, применённый профиль.
func (m *Manager) Status(iface string) (*Status, error) {
	st := &Status{}
	applied, err := m.loadState()
	switch {
	case err == nil:
		st.Applied = applied
	case errors.Is(err, ErrNoState):
		// профиль не применён — это норма
	default:
		st.StateError = err.Error()
	}
	if iface == "" && st.Applied != nil {
		iface = st.Applied.Interface
	}
	cur, err := m.resolveCurrentAllowExcluded(iface)
	if err != nil {
		// Для status показываем, что смогли, и не падаем целиком.
		if st.Applied != nil {
			return st, nil
		}
		return st, err
	}
	st.Interface, st.MAC, st.Hostname = cur.iface, cur.mac, cur.hostname
	return st, nil
}

// resolveCurrentAllowExcluded нужен status: применённый интерфейс мог стать
// default route позже, а VPN-интерфейс в статусе всё равно полезно показать.
func (m *Manager) resolveCurrentAllowExcluded(iface string) (current, error) {
	if iface == "" {
		def, err := m.Sys.DefaultInterface()
		if err != nil {
			return current{}, err
		}
		iface = def
	}
	mac, err := m.Sys.InterfaceMAC(iface)
	if err != nil {
		return current{}, err
	}
	host, err := m.Sys.Hostname()
	if err != nil {
		return current{}, err
	}
	return current{iface: iface, mac: mac, hostname: host}, nil
}

// PlanRestore только читает сохранённое состояние (для restore --dry-run).
func (m *Manager) PlanRestore() (*state.State, error) {
	return m.loadState()
}

// Apply сохраняет оригиналы в state ДО любых изменений, затем применяет профиль.
// При ошибке на hostname делается откат MAC к исходному.
func (m *Manager) Apply(opts Options) (*Result, error) {
	if !opts.DryRun {
		if err := m.checkRoot(); err != nil {
			return nil, err
		}
	}
	if existing, err := m.loadState(); err == nil {
		return nil, fmt.Errorf("%w: на %s уже применены MAC %s и hostname %s (с %s). Сначала выполните restore",
			ErrAlreadyApplied, existing.Interface, existing.AppliedMAC, existing.AppliedHostname, existing.AppliedAt)
	} else if !errors.Is(err, ErrNoState) {
		return nil, err
	}

	cur, err := m.resolveCurrent(opts.Interface)
	if err != nil {
		return nil, err
	}

	gen, err := profile.Generate(m.Rand)
	if err != nil {
		return nil, err
	}
	newMAC := gen.MAC
	if opts.MAC != "" {
		if newMAC, err = profile.ValidateMAC(opts.MAC); err != nil {
			return nil, err
		}
	}
	newHost := gen.Hostname
	if opts.Hostname != "" {
		if err := profile.ValidateHostname(opts.Hostname); err != nil {
			return nil, err
		}
		newHost = strings.ToLower(opts.Hostname)
	}
	if newMAC == cur.mac {
		return nil, fmt.Errorf("новый MAC совпадает с текущим (%s) — выберите другой или сгенерируйте заново", cur.mac)
	}
	// Случайный hostname теоретически может совпасть с текущим; перегенерируем.
	for tries := 0; newHost == cur.hostname && opts.Hostname == "" && tries < 10; tries++ {
		next, gerr := profile.RandomHostname(m.Rand)
		if gerr != nil {
			return nil, gerr
		}
		newHost = next
	}
	if newHost == cur.hostname {
		return nil, fmt.Errorf("новый hostname совпадает с текущим (%s) — выберите другой", cur.hostname)
	}

	appliedAt := m.now().UTC().Format(time.RFC3339)
	plan, err := opts.buildNetworkPlan()
	if err != nil {
		return nil, err
	}
	st := &state.State{
		Version:          1,
		AppliedAt:        appliedAt,
		Interface:        cur.iface,
		OriginalMAC:      cur.mac,
		AppliedMAC:       newMAC,
		OriginalHostname: cur.hostname,
		AppliedHostname:  newHost,
	}
	res := &Result{State: st, DryRun: opts.DryRun}
	if m.Sys.NetworkManaged(cur.iface) && !plan.nm {
		res.Warnings = append(res.Warnings, fmt.Sprintf("интерфейс %s управляется NetworkManager: он может вернуть исходный MAC. Учтите это при проверке результата", cur.iface))
	}
	if plan.requested() {
		ns, warnings, err := m.snapshotNetwork(plan, cur.iface, appliedAt, !opts.DryRun)
		if err != nil {
			return nil, err
		}
		st.Version = 2
		st.Network = ns
		res.Warnings = append(res.Warnings, warnings...)
	}

	if opts.DryRun {
		return res, nil
	}

	// Ключевой инвариант: сначала сохраняем оригиналы, потом что-то меняем.
	if err := state.Save(m.StatePath, st); err != nil {
		return nil, fmt.Errorf("сохранить исходное состояние перед применением: %w", err)
	}

	// rollbackAll откатывает применённое в обратном порядке и чистит state
	// только при полном успехе; возвращает nil, если всё вернулось обратно.
	networkApplied := false
	macApplied := false
	rollbackAll := func() error {
		var errs []error
		if macApplied {
			if err := m.Sys.SetMAC(cur.iface, st.OriginalMAC); err != nil {
				errs = append(errs, fmt.Errorf("откат MAC: %w", err))
			}
		}
		if networkApplied {
			if err := m.restoreNetwork(st.Network, cur.iface); err != nil {
				errs = append(errs, fmt.Errorf("откат сетевого профиля: %w", err))
			}
		}
		if len(errs) > 0 {
			return errors.Join(errs...)
		}
		_ = state.Clear(m.StatePath)
		cleanupNetworkBackups(st.Network)
		return nil
	}

	if st.Network != nil {
		warnings, err := m.applyNetwork(st.Network, cur.iface)
		res.Warnings = append(res.Warnings, warnings...)
		if err != nil {
			// applyNetwork уже откатил свои части; state нужен только если
			// сам откат не удался (тогда restore сможет повторить его).
			if !errors.Is(err, ErrNetworkRollbackIncomplete) {
				_ = state.Clear(m.StatePath)
				cleanupNetworkBackups(st.Network)
			}
			return nil, err
		}
		networkApplied = true
	}
	if err := m.Sys.SetMAC(cur.iface, newMAC); err != nil {
		if rbErr := rollbackAll(); rbErr != nil {
			return nil, fmt.Errorf("применить MAC: %w; откат не завершён (%v) — выполните restore", err, rbErr)
		}
		return nil, fmt.Errorf("применить MAC: %w (применённое уже возвращено к исходному)", err)
	}
	macApplied = true
	if err := m.Sys.SetHostname(newHost); err != nil {
		if rbErr := rollbackAll(); rbErr != nil {
			return nil, fmt.Errorf("применить hostname: %w; откат не завершён (%v) — выполните restore", err, rbErr)
		}
		return nil, fmt.Errorf("применить hostname: %w (применённое уже возвращено к исходному)", err)
	}
	return res, nil
}

// Restore возвращает MAC, hostname и сетевые настройки из сохранённого
// состояния и только после успеха удаляет state-файл. Без состояния — ErrNoState.
// Сетевой профиль восстанавливается первым, MAC/hostname — последними,
// чтобы NetworkManager не перезаписал итоговые значения.
func (m *Manager) Restore() (*state.State, error) {
	if err := m.checkRoot(); err != nil {
		return nil, err
	}
	st, err := m.loadState()
	if err != nil {
		return nil, err
	}
	var errs []error
	if st.Network != nil {
		if err := m.restoreNetwork(st.Network, st.Interface); err != nil {
			errs = append(errs, fmt.Errorf("восстановить сетевой профиль: %w", err))
		}
	}
	if err := m.Sys.SetMAC(st.Interface, st.OriginalMAC); err != nil {
		errs = append(errs, fmt.Errorf("восстановить MAC на %s: %w", st.Interface, err))
	}
	if err := m.Sys.SetHostname(st.OriginalHostname); err != nil {
		errs = append(errs, fmt.Errorf("восстановить hostname: %w", err))
	}
	if len(errs) > 0 {
		// state-файл сохраняем: restore можно повторить.
		return st, errors.Join(append([]error{fmt.Errorf("восстановление не завершено, state сохранён для повторного restore")}, errs...)...)
	}
	cleanupNetworkBackups(st.Network)
	if err := state.Clear(m.StatePath); err != nil {
		return st, err
	}
	return st, nil
}

// Run применяет профиль, запускает команду и ВСЕГДА восстанавливает оригиналы
// после её завершения (в т.ч. по SIGINT/SIGTERM, которые пробрасываются команде).
// Возвращает код завершения команды; ошибка возвращается только когда не удалось
// применить/восстановить профиль или запустить команду.
func (m *Manager) Run(opts Options, name string, args ...string) (int, error) {
	if opts.DryRun {
		return -1, fmt.Errorf("run --dry-run не имеет смысла: используйте apply --dry-run")
	}
	if name == "" {
		return -1, fmt.Errorf("не задана команда для запуска")
	}
	if _, err := m.Apply(opts); err != nil {
		return -1, err
	}

	stdin, stdout, stderr := m.Stdin, m.Stdout, m.Stderr
	if stdin == nil {
		stdin = os.Stdin
	}
	if stdout == nil {
		stdout = os.Stdout
	}
	if stderr == nil {
		stderr = os.Stderr
	}

	cmd := exec.Command(name, args...)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = stdin, stdout, stderr
	if err := cmd.Start(); err != nil {
		restoreErr := m.restoreQuiet()
		if restoreErr != nil {
			return -1, fmt.Errorf("запустить команду %q: %w; восстановление тоже не удалось: %v", name, err, restoreErr)
		}
		return -1, fmt.Errorf("запустить команду %q: %w (исходные значения уже восстановлены)", name, err)
	}

	sigCh := make(chan os.Signal, 4)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	done := make(chan struct{})
	go func() {
		for {
			select {
			case sig := <-sigCh:
				if cmd.Process != nil {
					_ = cmd.Process.Signal(sig)
				}
			case <-done:
				return
			}
		}
	}()
	waitErr := cmd.Wait()
	close(done)
	signal.Stop(sigCh)

	code := exitCode(cmd.ProcessState, waitErr)
	if _, err := m.Restore(); err != nil {
		return code, fmt.Errorf("команда завершена (код %d), но восстановить исходные значения не удалось: %w. Повторите: sudo incabin restore", code, err)
	}
	return code, nil
}

func (m *Manager) restoreQuiet() error {
	_, err := m.Restore()
	return err
}

func exitCode(ps *os.ProcessState, waitErr error) int {
	if ps != nil {
		if ws, ok := ps.Sys().(syscall.WaitStatus); ok && ws.Signaled() {
			return 128 + int(ws.Signal())
		}
		if c := ps.ExitCode(); c >= 0 {
			return c
		}
	}
	if waitErr != nil {
		return 1
	}
	return 0
}
