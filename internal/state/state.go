// Package state хранит исходные MAC/hostname на время работы применённого
// профиля. Благодаря ему `restore` может вернуть устройство к исходному
// состоянию, даже если процесс был завершён по SIGKILL.
package state

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
)

// EnvVar переопределяет путь к файлу состояния (нужно тестам и отладке).
const EnvVar = "INCABIN_STATE_FILE"

// DefaultPath — где живёт состояние при запуске от root.
const DefaultPath = "/var/lib/incabin/state.json"

// ErrNoState означает, что сохранённого состояния нет: профиль не применялся
// либо уже был восстановлен.
var ErrNoState = errors.New("сохранённое состояние не найдено — восстанавливать нечего")

// State — снимок «было → применено» на один интерфейс.
type State struct {
	Version          int    `json:"version"`
	AppliedAt        string `json:"applied_at"` // RFC3339
	Interface        string `json:"interface"`
	OriginalMAC      string `json:"original_mac"`
	AppliedMAC       string `json:"applied_mac"`
	OriginalHostname string `json:"original_hostname"`
	AppliedHostname  string `json:"applied_hostname"`
}

// Path возвращает путь к файлу состояния с учётом переменной окружения.
func Path() string {
	if p := os.Getenv(EnvVar); p != "" {
		return p
	}
	return DefaultPath
}

// Save атомарно записывает состояние (временный файл + rename), права 0600.
func Save(path string, s *State) error {
	if s == nil {
		return fmt.Errorf("state: пустое состояние")
	}
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("state: создать каталог %s: %w", dir, err)
	}
	data, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return fmt.Errorf("state: закодировать: %w", err)
	}
	tmp, err := os.CreateTemp(dir, ".state-*.tmp")
	if err != nil {
		return fmt.Errorf("state: создать временный файл: %w", err)
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName) // после успешного rename файла уже нет — ошибка игнорируется
	if _, err := tmp.Write(append(data, '\n')); err != nil {
		tmp.Close()
		return fmt.Errorf("state: записать: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("state: закрыть: %w", err)
	}
	if err := os.Chmod(tmpName, 0o600); err != nil {
		return fmt.Errorf("state: chmod: %w", err)
	}
	if err := os.Rename(tmpName, path); err != nil {
		return fmt.Errorf("state: сохранить в %s: %w", path, err)
	}
	return nil
}

// Load читает состояние. Отсутствие файла — ErrNoState, битый файл — обычная ошибка.
func Load(path string) (*State, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, ErrNoState
		}
		return nil, fmt.Errorf("state: прочитать %s: %w", path, err)
	}
	var s State
	if err := json.Unmarshal(data, &s); err != nil {
		return nil, fmt.Errorf("state: повреждённый файл %s: %w", path, err)
	}
	if s.Interface == "" || s.OriginalMAC == "" || s.AppliedMAC == "" || s.OriginalHostname == "" || s.AppliedHostname == "" {
		return nil, fmt.Errorf("state: повреждённый файл %s: не все поля заполнены", path)
	}
	return &s, nil
}

// Clear удаляет файл состояния. Отсутствие файла не ошибка (идемпотентно).
func Clear(path string) error {
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("state: удалить %s: %w", path, err)
	}
	return nil
}
