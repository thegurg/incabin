package state

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func sample() *State {
	return &State{
		Version: 1, AppliedAt: "2026-12-26T10:00:00Z", Interface: "eth0",
		OriginalMAC: "aa:bb:cc:dd:ee:ff", AppliedMAC: "02:11:22:33:44:55",
		OriginalHostname: "origpc", AppliedHostname: "laptop-test",
	}
}

func TestSaveLoadClear(t *testing.T) {
	path := filepath.Join(t.TempDir(), "sub", "state.json")

	if _, err := Load(path); !errors.Is(err, ErrNoState) {
		t.Fatalf("Load без файла: ожидался ErrNoState, получен %v", err)
	}
	if err := Save(path, sample()); err != nil {
		t.Fatalf("Save: %v", err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("Stat: %v", err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Errorf("права файла = %o, ожидалось 600", info.Mode().Perm())
	}
	got, err := Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if got.OriginalMAC != sample().OriginalMAC || got.AppliedHostname != sample().AppliedHostname {
		t.Errorf("round-trip исказил состояние: %+v", got)
	}
	if err := Clear(path); err != nil {
		t.Fatalf("Clear: %v", err)
	}
	if _, err := Load(path); !errors.Is(err, ErrNoState) {
		t.Errorf("после Clear ожидался ErrNoState, получен %v", err)
	}
	if err := Clear(path); err != nil {
		t.Errorf("повторный Clear должен быть идемпотентным: %v", err)
	}
}

func TestLoadCorrupt(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	if err := os.WriteFile(path, []byte("{broken"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(path); err == nil || errors.Is(err, ErrNoState) {
		t.Errorf("битый файл должен давать обычную ошибку, получено %v", err)
	}
}
