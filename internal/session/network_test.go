package session

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"incabin/internal/state"
	"incabin/internal/system"
)

type fakeNetwork struct {
	resolvedActive bool
	dropInPath     string
	ipv6All        int
	ipv6Iface      int
	nmConn         *system.NMConnectionInfo
	failReapply    bool
}

func (f *fakeNetwork) ResolvedActive() bool { return f.resolvedActive }
func (f *fakeNetwork) ResolvedStatus() (*system.ResolvedInfo, error) {
	return &system.ResolvedInfo{Active: f.resolvedActive}, nil
}
func (f *fakeNetwork) ResolvConfServers() []string { return nil }
func (f *fakeNetwork) ServiceActive(string) bool   { return false }
func (f *fakeNetwork) IPv6Privacy(string) (int, int, error) {
	return f.ipv6All, f.ipv6Iface, nil
}
func (f *fakeNetwork) HasGlobalIPv6(string) (bool, error) { return true, nil }
func (f *fakeNetwork) NMConnection(string) (*system.NMConnectionInfo, error) {
	return f.nmConn, nil
}
func (f *fakeNetwork) MachineIDHash() (string, bool) { return "", false }
func (f *fakeNetwork) StableIDFiles() []string       { return nil }
func (f *fakeNetwork) Connections() ([]system.Connection, error) {
	return nil, nil
}

func (f *fakeNetwork) ResolvedDropInPath() string { return f.dropInPath }
func (f *fakeNetwork) WriteResolvedDropIn(cfg system.ResolvedConfig) error {
	if err := os.MkdirAll(filepath.Dir(f.dropInPath), 0o755); err != nil {
		return err
	}
	content := fmt.Sprintf("DNS=%s\nLLMNRno=%v\nMDNSno=%v\n", cfg.DNS, cfg.DisableLLMNR, cfg.DisableMDNS)
	return os.WriteFile(f.dropInPath, []byte(content), 0o644)
}
func (f *fakeNetwork) RestoreResolvedDropIn(b *state.FileBackup) error {
	return state.RestoreFile(b)
}
func (f *fakeNetwork) RestartResolved() error { return nil }
func (f *fakeNetwork) SetIPv6Privacy(_ string, allVal, ifaceVal int) error {
	f.ipv6All, f.ipv6Iface = allVal, ifaceVal
	return nil
}
func (f *fakeNetwork) NMSetProperties(_ string, props map[string]string) error {
	for k, v := range props {
		f.nmConn.Properties[k] = v
	}
	return nil
}
func (f *fakeNetwork) NMReapply(string) error {
	if f.failReapply {
		return fmt.Errorf("fake reapply fail")
	}
	return nil
}

const nmRandomKey = "802-11-wireless.mac-address-randomization"

func newNetworkFixture(t *testing.T) (*Manager, *fakeSystem, *fakeNetwork, string) {
	t.Helper()
	fake := &fakeSystem{hostname: "origpc", mac: "aa:bb:cc:dd:ee:ff", iface: "eth0"}
	m := newTestManager(t, fake)
	dropIn := filepath.Join(t.TempDir(), "resolved.conf.d", "incabin.conf")
	if err := os.MkdirAll(filepath.Dir(dropIn), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(dropIn, []byte("# original dropin\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	net := &fakeNetwork{
		resolvedActive: true,
		dropInPath:     dropIn,
		nmConn: &system.NMConnectionInfo{
			ID: "Home", Type: "wifi",
			Properties: map[string]string{nmRandomKey: "no"},
		},
	}
	m.Net = net
	return m, fake, net, dropIn
}

func TestApplyNetworkProfileAndRestore(t *testing.T) {
	m, fake, net, dropIn := newNetworkFixture(t)
	o := opts()
	o.NetworkProfile = true

	res, err := m.Apply(o)
	if err != nil {
		t.Fatalf("Apply: %v", err)
	}
	if res.State.Version != 2 || res.State.Network == nil {
		t.Fatalf("ожидался state v2 с Network, получено %+v", res.State)
	}
	if res.State.Network.DNSProvider != "cloudflare" {
		t.Errorf("DNSProvider=%q", res.State.Network.DNSProvider)
	}
	if fake.mac != "02:11:22:33:44:55" || fake.hostname != "laptop-test" {
		t.Errorf("идентичность не применена: %s %s", fake.mac, fake.hostname)
	}
	if net.ipv6All != 2 || net.ipv6Iface != 2 {
		t.Errorf("IPv6 privacy не применён: %d/%d", net.ipv6All, net.ipv6Iface)
	}
	content, _ := os.ReadFile(dropIn)
	if !strings.Contains(string(content), "1.1.1.1#cloudflare-dns.com") {
		t.Errorf("drop-in без DNS cloudflare:\n%s", content)
	}
	if net.nmConn.Properties[nmRandomKey] != "yes" {
		t.Errorf("NM randomize не применён: %v", net.nmConn.Properties)
	}
	backupPath := res.State.Network.ResolvedDropIn.BackupPath
	if _, err := os.Stat(backupPath); err != nil {
		t.Errorf("бэкап drop-in должен существовать: %v", err)
	}

	if _, err := m.Restore(); err != nil {
		t.Fatalf("Restore: %v", err)
	}
	if fake.mac != "aa:bb:cc:dd:ee:ff" || fake.hostname != "origpc" {
		t.Errorf("идентичность не восстановлена: %s %s", fake.mac, fake.hostname)
	}
	if net.ipv6All != 0 || net.ipv6Iface != 0 {
		t.Errorf("IPv6 privacy не восстановлен: %d/%d", net.ipv6All, net.ipv6Iface)
	}
	content, _ = os.ReadFile(dropIn)
	if string(content) != "# original dropin\n" {
		t.Errorf("drop-in не восстановлен: %q", content)
	}
	if net.nmConn.Properties[nmRandomKey] != "no" {
		t.Errorf("NM не восстановлен: %v", net.nmConn.Properties)
	}
	if _, err := os.Stat(m.StatePath); !os.IsNotExist(err) {
		t.Error("state должен быть удалён после Restore")
	}
	if _, err := os.Stat(backupPath); !os.IsNotExist(err) {
		t.Error("бэкап должен быть удалён после Restore")
	}
}

func TestApplyNetworkRollbackKeepsStateWhenRollbackFails(t *testing.T) {
	m, fake, net, dropIn := newNetworkFixture(t)
	net.failReapply = true
	o := opts()
	o.NetworkProfile = true

	_, err := m.Apply(o)
	if err == nil {
		t.Fatal("Apply должен завершиться ошибкой при отказе NM reapply")
	}
	if !errors.Is(err, ErrNetworkRollbackIncomplete) {
		t.Errorf("ожидался ErrNetworkRollbackIncomplete, получено: %v", err)
	}
	if fake.mac != "aa:bb:cc:dd:ee:ff" {
		t.Errorf("MAC не должен был измениться при сетевом откате, получен %s", fake.mac)
	}
	// Откат resolved и IPv6 успешен, а NM reapply падает и в откате:
	// state обязан сохраниться для повторного restore.
	content, _ := os.ReadFile(dropIn)
	if string(content) != "# original dropin\n" {
		t.Errorf("drop-in должен был откатиться: %q", content)
	}
	if _, err := os.Stat(m.StatePath); err != nil {
		t.Fatalf("state должен сохраниться при неудачном откате: %v", err)
	}

	net.failReapply = false
	if _, err := m.Restore(); err != nil {
		t.Fatalf("повторный Restore после исправления: %v", err)
	}
	if net.nmConn.Properties[nmRandomKey] != "no" {
		t.Errorf("NM после restore: %v", net.nmConn.Properties)
	}
	if _, err := os.Stat(m.StatePath); !os.IsNotExist(err) {
		t.Error("state должен быть удалён после успешного Restore")
	}
}

func TestApplyNetworkDryRunChangesNothing(t *testing.T) {
	m, fake, net, dropIn := newNetworkFixture(t)
	o := opts()
	o.NetworkProfile = true
	o.DryRun = true

	res, err := m.Apply(o)
	if err != nil {
		t.Fatalf("Apply dry-run: %v", err)
	}
	if res.State.Network == nil {
		t.Fatal("dry-run должен строить сетевой план")
	}
	if fake.mac != "aa:bb:cc:dd:ee:ff" || net.ipv6All != 0 || net.nmConn.Properties[nmRandomKey] != "no" {
		t.Error("dry-run изменил состояние")
	}
	content, _ := os.ReadFile(dropIn)
	if string(content) != "# original dropin\n" {
		t.Errorf("dry-run изменил drop-in: %q", content)
	}
	if _, err := os.Stat(res.State.Network.ResolvedDropIn.BackupPath); !os.IsNotExist(err) {
		t.Error("dry-run не должен создавать бэкап")
	}
	if _, err := os.Stat(m.StatePath); !os.IsNotExist(err) {
		t.Error("dry-run не должен создавать state")
	}
}

func TestApplyInvalidDNSProvider(t *testing.T) {
	m, fake, _, _ := newNetworkFixture(t)
	o := opts()
	o.DNS = "bogus"
	if _, err := m.Apply(o); err == nil {
		t.Fatal("неизвестный провайдер должен отклоняться")
	}
	if fake.mac != "aa:bb:cc:dd:ee:ff" {
		t.Error("система не должна меняться при невалидном DNS")
	}
	if _, err := os.Stat(m.StatePath); !os.IsNotExist(err) {
		t.Error("state не должен создаваться при невалидном DNS")
	}
}

func TestApplyNetworkResolvedInactiveSkips(t *testing.T) {
	m, fake, net, _ := newNetworkFixture(t)
	net.resolvedActive = false
	o := opts()
	o.NetworkProfile = true

	res, err := m.Apply(o)
	if err != nil {
		t.Fatalf("Apply при неактивном resolved: %v", err)
	}
	if fake.mac != "02:11:22:33:44:55" {
		t.Error("MAC должен примениться и без resolved")
	}
	if len(res.State.Network.Skipped) == 0 {
		t.Error("пропущенный resolved должен быть записан в Skipped")
	}
	found := false
	for _, w := range res.Warnings {
		if strings.Contains(w, "systemd-resolved не активен") {
			found = true
		}
	}
	if !found {
		t.Errorf("ожидалось предупреждение про resolved, получено %v", res.Warnings)
	}
	if _, err := m.Restore(); err != nil {
		t.Fatalf("Restore: %v", err)
	}
	if fake.hostname != "origpc" {
		t.Error("hostname должен восстановиться")
	}
}
