package state

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestLoadV1(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	v1 := `{"version":1,"applied_at":"2026-01-01T00:00:00Z","interface":"eth0","original_mac":"aa:bb:cc:dd:ee:ff","applied_mac":"02:11:22:33:44:55","original_hostname":"orig","applied_hostname":"new"}` + "\n"
	if err := os.WriteFile(path, []byte(v1), 0o600); err != nil {
		t.Fatal(err)
	}
	s, err := Load(path)
	if err != nil {
		t.Fatalf("Load v1: %v", err)
	}
	if s.Version != 1 || s.Network != nil {
		t.Errorf("v1 должен загрузиться без Network: %+v", s)
	}
}

func TestV2RoundtripAndBackup(t *testing.T) {
	dir := t.TempDir()
	statePath := filepath.Join(dir, "state.json")
	confPath := filepath.Join(dir, "resolved.conf.d", "incabin.conf")
	if err := os.MkdirAll(filepath.Dir(confPath), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(confPath, []byte("# orig\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	backup, err := CreateBackup(confPath, filepath.Join(BackupsDirFor(statePath), "ts"), "resolved-dropin.conf")
	if err != nil {
		t.Fatalf("CreateBackup: %v", err)
	}
	s := sample()
	s.Version = 2
	s.Network = &NetworkState{
		DNSProvider:    "cloudflare",
		DNSValue:       "1.1.1.1#cloudflare-dns.com",
		ResolvedDropIn: backup,
		DisableLLMNR:   true,
		IPv6Privacy:    &IPv6PrivacyState{Interface: "eth0", OriginalAll: 0, OriginalInterface: 0},
		NM:             &NMState{ConnectionID: "Home", ConnectionType: "wifi", Properties: map[string]string{"802-11-wireless.mac-address-randomization": "no"}},
	}
	if err := Save(statePath, s); err != nil {
		t.Fatalf("Save v2: %v", err)
	}
	got, err := Load(statePath)
	if err != nil {
		t.Fatalf("Load v2: %v", err)
	}
	if got.Version != 2 || got.Network == nil || got.Network.DNSValue != s.Network.DNSValue || got.Network.NM.ConnectionID != "Home" {
		t.Errorf("round-trip v2: %+v / %+v", got, got.Network)
	}

	// Меняем и восстанавливаем из бэкапа.
	if err := os.WriteFile(confPath, []byte("# changed\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := RestoreFile(got.Network.ResolvedDropIn); err != nil {
		t.Fatalf("RestoreFile: %v", err)
	}
	data, _ := os.ReadFile(confPath)
	if string(data) != "# orig\n" {
		t.Errorf("после RestoreFile: %q", data)
	}
	if err := RemoveBackup(got.Network.ResolvedDropIn); err != nil {
		t.Fatalf("RemoveBackup: %v", err)
	}
	if _, err := os.Stat(backup.BackupPath); !os.IsNotExist(err) {
		t.Error("бэкап должен быть удалён")
	}
}

func TestBackupNonexistentFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "absent.conf")
	b, err := CreateBackup(path, filepath.Join(dir, "backups"), "x.conf")
	if err != nil {
		t.Fatalf("CreateBackup: %v", err)
	}
	if b.Existed {
		t.Error("файл не существовал, Existed должен быть false")
	}
	// Восстановление несуществовавшего файла = его удаление.
	if err := os.WriteFile(path, []byte("created later\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := RestoreFile(b); err != nil {
		t.Fatalf("RestoreFile: %v", err)
	}
	if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
		t.Error("файл должен быть удалён RestoreFile")
	}
}
