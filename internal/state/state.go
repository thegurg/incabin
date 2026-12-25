// Package state хранит исходные MAC/hostname и снапшоты сетевых настроек на
// время работы применённого профиля. Благодаря ему `restore` может вернуть
// устройство к исходному состоянию, даже если процесс был завершён по SIGKILL.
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

// FileBackup описывает резервную копию одного файла конфигурации.
type FileBackup struct {
	Path       string `json:"path"`
	Existed    bool   `json:"existed"`
	BackupPath string `json:"backup_path,omitempty"`
	Mode       uint32 `json:"mode,omitempty"`
}

// IPv6PrivacyState — исходные значения net.ipv6.conf.*.use_tempaddr.
type IPv6PrivacyState struct {
	Interface         string `json:"interface"`
	OriginalAll       int    `json:"original_all"`
	OriginalInterface int    `json:"original_interface"`
}

// NMState — исходные свойства MAC-рандомизации NetworkManager-подключения.
// Properties хранит пары свойство → исходное значение.
type NMState struct {
	ConnectionID   string            `json:"connection_id"`
	ConnectionType string            `json:"connection_type"`
	Properties     map[string]string `json:"properties"`
}

// NetworkState — снапшот сетевой части профиля (state v2). Пустые поля и nil
// означают, что соответствующий компонент не применялся.
type NetworkState struct {
	DNSProvider    string            `json:"dns_provider,omitempty"`
	DNSValue       string            `json:"dns_value,omitempty"` // готовое значение ключа DNS= из drop-in
	ResolvedDropIn *FileBackup       `json:"resolved_dropin,omitempty"`
	DisableLLMNR   bool              `json:"disable_llmnr,omitempty"`
	DisableMDNS    bool              `json:"disable_mdns,omitempty"`
	IPv6Privacy    *IPv6PrivacyState `json:"ipv6_privacy,omitempty"`
	NM             *NMState          `json:"nm,omitempty"`
	Skipped        []string          `json:"skipped,omitempty"`
}

// State — снимок «было → применено» на один интерфейс.
// Version 1 — только MAC/hostname; Version 2 — дополнительно Network.
type State struct {
	Version          int           `json:"version"`
	AppliedAt        string        `json:"applied_at"` // RFC3339
	Interface        string        `json:"interface"`
	OriginalMAC      string        `json:"original_mac"`
	AppliedMAC       string        `json:"applied_mac"`
	OriginalHostname string        `json:"original_hostname"`
	AppliedHostname  string        `json:"applied_hostname"`
	Network          *NetworkState `json:"network,omitempty"`
}

// Path возвращает путь к файлу состояния с учётом переменной окружения.
func Path() string {
	if p := os.Getenv(EnvVar); p != "" {
		return p
	}
	return DefaultPath
}

// BackupsDirFor возвращает каталог резервных копий для данного state-файла.
func BackupsDirFor(statePath string) string {
	return filepath.Join(filepath.Dir(statePath), "backups")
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
	if err := writeFileAtomic(path, append(data, '\n'), 0o600); err != nil {
		return fmt.Errorf("state: сохранить в %s: %w", path, err)
	}
	return nil
}

// Load читает состояние. Отсутствие файла — ErrNoState, битый файл — обычная ошибка.
// Файлы версии 1 загружаются как есть (Network=nil): restore по ним выполняет
// только восстановление MAC/hostname.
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
	if s.Version != 1 && s.Version != 2 {
		return nil, fmt.Errorf("state: неподдерживаемая версия %d в %s", s.Version, path)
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

// SnapshotFile только проверяет существование файла, ничего не копируя
// (используется в dry-run: план не должен ничего создавать на диске).
func SnapshotFile(path, backupPath string) *FileBackup {
	b := &FileBackup{Path: path, BackupPath: backupPath}
	if info, err := os.Stat(path); err == nil && !info.IsDir() {
		b.Existed = true
		b.Mode = uint32(info.Mode().Perm())
	}
	return b
}

// CreateBackup копирует файл в каталог backupDir под именем name и возвращает
// его описание. Для несуществующего файла копия не создаётся.
func CreateBackup(path, backupDir, name string) (*FileBackup, error) {
	backupPath := filepath.Join(backupDir, name)
	b := &FileBackup{Path: path, BackupPath: backupPath}
	info, err := os.Stat(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return b, nil
		}
		return nil, fmt.Errorf("state: проверить %s: %w", path, err)
	}
	if info.IsDir() {
		return nil, fmt.Errorf("state: %s является каталогом", path)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("state: прочитать %s для бэкапа: %w", path, err)
	}
	if err := os.MkdirAll(backupDir, 0o700); err != nil {
		return nil, fmt.Errorf("state: создать каталог бэкапов %s: %w", backupDir, err)
	}
	if err := os.WriteFile(backupPath, data, 0o600); err != nil {
		return nil, fmt.Errorf("state: записать бэкап %s: %w", backupPath, err)
	}
	b.Existed = true
	b.Mode = uint32(info.Mode().Perm())
	return b, nil
}

// RestoreFile возвращает файл к состоянию из бэкапа: несуществовавший файл
// удаляется, существовавший — перезаписывается содержимым бэкапа.
func RestoreFile(b *FileBackup) error {
	if b == nil {
		return nil
	}
	if !b.Existed {
		if err := os.Remove(b.Path); err != nil && !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("state: удалить %s: %w", b.Path, err)
		}
		return nil
	}
	data, err := os.ReadFile(b.BackupPath)
	if err != nil {
		return fmt.Errorf("state: прочитать бэкап %s: %w", b.BackupPath, err)
	}
	mode := os.FileMode(b.Mode)
	if mode == 0 {
		mode = 0o644
	}
	if err := writeFileAtomic(b.Path, data, mode); err != nil {
		return fmt.Errorf("state: восстановить %s: %w", b.Path, err)
	}
	return nil
}

// RemoveBackup удаляет файл резервной копии. Отсутствие не ошибка.
func RemoveBackup(b *FileBackup) error {
	if b == nil || b.BackupPath == "" {
		return nil
	}
	if err := os.Remove(b.BackupPath); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("state: удалить бэкап %s: %w", b.BackupPath, err)
	}
	return nil
}

func writeFileAtomic(path string, data []byte, perm os.FileMode) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".tmp-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName) // после успешного rename файла уже нет — ошибка игнорируется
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
