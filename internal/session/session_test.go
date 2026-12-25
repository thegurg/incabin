package session

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"
)

type fakeSystem struct {
	hostname       string
	mac            string
	iface          string
	failSetMAC     bool
	failSetHost    bool
	managed        bool
	calls          []string
	onSetMAC       func()
	clearStateHook func() bool // используется тестом инварианта state-before-change
}

func (f *fakeSystem) Hostname() (string, error) { return f.hostname, nil }
func (f *fakeSystem) SetHostname(name string) error {
	f.calls = append(f.calls, "sethost:"+name)
	if f.failSetHost {
		return fmt.Errorf("fake: hostname fail")
	}
	f.hostname = name
	return nil
}
func (f *fakeSystem) DefaultInterface() (string, error) { return f.iface, nil }
func (f *fakeSystem) InterfaceMAC(iface string) (string, error) {
	if iface != f.iface {
		return "", fmt.Errorf("no such iface %s", iface)
	}
	return f.mac, nil
}
func (f *fakeSystem) SetMAC(iface, mac string) error {
	f.calls = append(f.calls, "setmac:"+mac)
	if f.onSetMAC != nil {
		f.onSetMAC()
	}
	if f.failSetMAC {
		return fmt.Errorf("fake: mac fail")
	}
	f.mac = mac
	return nil
}
func (f *fakeSystem) NetworkManaged(string) bool { return f.managed }

func newTestManager(t *testing.T, fake *fakeSystem) *Manager {
	t.Helper()
	m := New(fake)
	m.RequireRoot = false
	m.StatePath = filepath.Join(t.TempDir(), "state.json")
	return m
}

func opts() Options { return Options{MAC: "02:11:22:33:44:55", Hostname: "laptop-test"} }

func TestApplyAndRestore(t *testing.T) {
	fake := &fakeSystem{hostname: "origpc", mac: "aa:bb:cc:dd:ee:ff", iface: "eth0"}
	m := newTestManager(t, fake)

	res, err := m.Apply(opts())
	if err != nil {
		t.Fatalf("Apply: %v", err)
	}
	if res.State.OriginalMAC != "aa:bb:cc:dd:ee:ff" || res.State.OriginalHostname != "origpc" {
		t.Errorf("сохранены не оригиналы: %+v", res.State)
	}
	if fake.mac != "02:11:22:33:44:55" || fake.hostname != "laptop-test" {
		t.Errorf("профиль не применён: mac=%s host=%s", fake.mac, fake.hostname)
	}
	if _, err := os.Stat(m.StatePath); err != nil {
		t.Fatalf("state-файл должен существовать после Apply: %v", err)
	}

	// Повторный apply не должен затереть оригиналы.
	if _, err := m.Apply(opts()); !errors.Is(err, ErrAlreadyApplied) {
		t.Fatalf("повторный Apply: ожидался ErrAlreadyApplied, получен %v", err)
	}

	// Restore возвращает ИМЕННО исходные значения, а не applied.
	if _, err := m.Restore(); err != nil {
		t.Fatalf("Restore: %v", err)
	}
	if fake.mac != "aa:bb:cc:dd:ee:ff" || fake.hostname != "origpc" {
		t.Errorf("после Restore: mac=%s host=%s, ожидались оригиналы", fake.mac, fake.hostname)
	}
	if _, err := os.Stat(m.StatePath); !os.IsNotExist(err) {
		t.Errorf("после Restore state-файл должен быть удалён")
	}
	// Повторный restore — ErrNoState (CLI трактует это как «нечего восстанавливать»).
	if _, err := m.Restore(); !errors.Is(err, ErrNoState) {
		t.Errorf("повторный Restore: ожидался ErrNoState, получен %v", err)
	}
}

func TestApplySavesStateBeforeChanging(t *testing.T) {
	fake := &fakeSystem{hostname: "origpc", mac: "aa:bb:cc:dd:ee:ff", iface: "eth0"}
	m := newTestManager(t, fake)
	sawState := false
	fake.onSetMAC = func() {
		if _, err := os.Stat(m.StatePath); err == nil {
			sawState = true
		}
	}
	if _, err := m.Apply(opts()); err != nil {
		t.Fatalf("Apply: %v", err)
	}
	if !sawState {
		t.Error("state-файл должен быть сохранён ДО первой смены MAC")
	}
}

func TestApplyHostnameFailureRollsBackMAC(t *testing.T) {
	fake := &fakeSystem{hostname: "origpc", mac: "aa:bb:cc:dd:ee:ff", iface: "eth0", failSetHost: true}
	m := newTestManager(t, fake)
	if _, err := m.Apply(opts()); err == nil {
		t.Fatal("Apply должен завершиться ошибкой при отказе hostname")
	}
	if fake.mac != "aa:bb:cc:dd:ee:ff" {
		t.Errorf("MAC должен был откатиться к исходному, получен %s", fake.mac)
	}
	if _, err := os.Stat(m.StatePath); !os.IsNotExist(err) {
		t.Error("при успешном откате state-файл должен быть очищен")
	}
}

func TestApplyDryRunChangesNothing(t *testing.T) {
	fake := &fakeSystem{hostname: "origpc", mac: "aa:bb:cc:dd:ee:ff", iface: "eth0"}
	m := newTestManager(t, fake)
	o := opts()
	o.DryRun = true
	res, err := m.Apply(o)
	if err != nil {
		t.Fatalf("Apply dry-run: %v", err)
	}
	if !res.DryRun || res.State.AppliedMAC != "02:11:22:33:44:55" {
		t.Errorf("неверный DryRun результат: %+v", res)
	}
	if fake.mac != "aa:bb:cc:dd:ee:ff" || fake.hostname != "origpc" {
		t.Errorf("dry-run изменять систему не должен: mac=%s host=%s", fake.mac, fake.hostname)
	}
	if _, err := os.Stat(m.StatePath); !os.IsNotExist(err) {
		t.Error("dry-run не должен создавать state-файл")
	}
}

func TestApplyRejectsSameMAC(t *testing.T) {
	fake := &fakeSystem{hostname: "origpc", mac: "aa:bb:cc:dd:ee:ff", iface: "eth0"}
	m := newTestManager(t, fake)
	o := opts()
	o.MAC = "aa:bb:cc:dd:ee:ff"
	if _, err := m.Apply(o); err == nil {
		t.Fatal("совпадающий MAC должен отклоняться")
	}
}

func TestRunRestoresAfterCommand(t *testing.T) {
	fake := &fakeSystem{hostname: "origpc", mac: "aa:bb:cc:dd:ee:ff", iface: "eth0"}
	m := newTestManager(t, fake)

	code, err := m.Run(opts(), "true")
	if err != nil {
		t.Fatalf("Run(true): %v", err)
	}
	if code != 0 {
		t.Errorf("Run(true) код = %d, ожидалось 0", code)
	}
	if fake.mac != "aa:bb:cc:dd:ee:ff" || fake.hostname != "origpc" {
		t.Errorf("после Run должны восстановиться оригиналы: mac=%s host=%s", fake.mac, fake.hostname)
	}

	code, err = m.Run(opts(), "false")
	if err != nil {
		t.Fatalf("Run(false) не должен быть ошибкой менеджера: %v", err)
	}
	if code != 1 {
		t.Errorf("Run(false) код = %d, ожидалось 1", code)
	}
	if fake.hostname != "origpc" {
		t.Errorf("после Run(false) hostname должен восстановиться, получен %s", fake.hostname)
	}
}

func TestStatusAndPlanRestore(t *testing.T) {
	fake := &fakeSystem{hostname: "origpc", mac: "aa:bb:cc:dd:ee:ff", iface: "eth0"}
	m := newTestManager(t, fake)

	st, err := m.Status("")
	if err != nil {
		t.Fatalf("Status: %v", err)
	}
	if st.Applied != nil || st.MAC != "aa:bb:cc:dd:ee:ff" {
		t.Errorf("Status без apply: %+v", st)
	}
	if _, err := m.PlanRestore(); !errors.Is(err, ErrNoState) {
		t.Errorf("PlanRestore без состояния: ожидался ErrNoState, получен %v", err)
	}

	if _, err := m.Apply(opts()); err != nil {
		t.Fatalf("Apply: %v", err)
	}
	plan, err := m.PlanRestore()
	if err != nil {
		t.Fatalf("PlanRestore: %v", err)
	}
	if plan.OriginalMAC != "aa:bb:cc:dd:ee:ff" || plan.OriginalHostname != "origpc" {
		t.Errorf("PlanRestore должен вернуть оригиналы: %+v", plan)
	}
}
