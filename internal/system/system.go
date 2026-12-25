// Package system — Linux-реализация чтения/записи идентификаторов устройства:
// hostname, MAC интерфейса, default-route интерфейс, детект NetworkManager.
package system

import (
	"fmt"
	"os"
	"os/exec"
	"strings"
)

// Commander запускает внешние команды. Интерфейс позволяет тестам
// подменять реальное выполнение.
type Commander interface {
	Run(name string, args ...string) error
	Output(name string, args ...string) (string, error)
}

// ExecCommander — Commander на основе os/exec.
type ExecCommander struct{}

// Run выполняет команду, ошибку оборачивает именем и аргументами.
func (ExecCommander) Run(name string, args ...string) error {
	if err := exec.Command(name, args...).Run(); err != nil {
		return fmt.Errorf("%s %s: %w", name, strings.Join(args, " "), err)
	}
	return nil
}

// Output выполняет команду и возвращает stdout.
func (ExecCommander) Output(name string, args ...string) (string, error) {
	out, err := exec.Command(name, args...).Output()
	if err != nil {
		return "", fmt.Errorf("%s %s: %w", name, strings.Join(args, " "), err)
	}
	return string(out), nil
}

// System — операции над идентификаторами. Тесты используют фейк с этим интерфейсом.
type System interface {
	Hostname() (string, error)
	SetHostname(name string) error
	DefaultInterface() (string, error)
	InterfaceMAC(iface string) (string, error)
	SetMAC(iface, mac string) error
	NetworkManaged(iface string) bool
}

// Linux реализует System через /sys, ip(8) и hostname(8)/hostnamectl(8).
type Linux struct {
	Cmd Commander
}

// NewLinux создаёт Linux с реальным исполнением команд.
func NewLinux() *Linux {
	return &Linux{Cmd: ExecCommander{}}
}

func (l *Linux) cmd() Commander {
	if l.Cmd != nil {
		return l.Cmd
	}
	return ExecCommander{}
}

// Hostname возвращает текущий hostname ядра.
func (l *Linux) Hostname() (string, error) {
	return os.Hostname()
}

// SetHostname меняет hostname ядра. Предпочитается временная смена через
// hostname(8) (не переживает перезагрузку), иначе hostnamectl.
func (l *Linux) SetHostname(name string) error {
	if _, err := exec.LookPath("hostname"); err == nil {
		return l.cmd().Run("hostname", name)
	}
	if _, err := exec.LookPath("hostnamectl"); err == nil {
		return l.cmd().Run("hostnamectl", "set-hostname", name)
	}
	return fmt.Errorf("ни hostname, ни hostnamectl не найдены в PATH")
}

// DefaultInterface определяет интерфейс default route из ip route.
func (l *Linux) DefaultInterface() (string, error) {
	out, err := l.cmd().Output("ip", "route", "show", "default")
	if err != nil {
		return "", fmt.Errorf("определить default route: %w", err)
	}
	for _, line := range strings.Split(strings.TrimSpace(out), "\n") {
		fields := strings.Fields(line)
		for i, f := range fields {
			if f == "dev" && i+1 < len(fields) {
				return fields[i+1], nil
			}
		}
	}
	return "", fmt.Errorf("default route не найден (нет сети?)")
}

// InterfaceMAC читает MAC из /sys/class/net/<iface>/address.
func (l *Linux) InterfaceMAC(iface string) (string, error) {
	if err := ValidateInterfaceName(iface); err != nil {
		return "", err
	}
	data, err := os.ReadFile("/sys/class/net/" + iface + "/address")
	if err != nil {
		return "", fmt.Errorf("прочитать MAC %s: %w", iface, err)
	}
	return strings.ToLower(strings.TrimSpace(string(data))), nil
}

// SetMAC меняет MAC через ip link (интерфейс на время операции опускается).
func (l *Linux) SetMAC(iface, mac string) error {
	if err := ValidateInterfaceName(iface); err != nil {
		return err
	}
	steps := [][]string{
		{"link", "set", "dev", iface, "down"},
		{"link", "set", "dev", iface, "address", mac},
		{"link", "set", "dev", iface, "up"},
	}
	for _, step := range steps {
		if err := l.cmd().Run("ip", step...); err != nil {
			return fmt.Errorf("сменить MAC на %s: %w", iface, err)
		}
	}
	return nil
}

// NetworkManaged сообщает, находится ли интерфейс под управлением NetworkManager.
// Если да, NM может со временем вернуть исходный MAC — вызывающий код предупреждает.
func (l *Linux) NetworkManaged(iface string) bool {
	out, err := l.cmd().Output("nmcli", "-t", "-f", "DEVICE,STATE", "device", "status")
	if err != nil {
		return false
	}
	for _, line := range strings.Split(out, "\n") {
		parts := strings.SplitN(line, ":", 2)
		if len(parts) == 2 && parts[0] == iface && strings.HasPrefix(parts[1], "connected") {
			return true
		}
	}
	return false
}

// ValidateInterfaceName отсекает пути и «..», чтобы имя нельзя было использовать
// для выхода за пределы /sys/class/net.
func ValidateInterfaceName(iface string) error {
	if iface == "" || strings.Contains(iface, "/") || strings.Contains(iface, "..") || strings.ContainsAny(iface, " \t\n") {
		return fmt.Errorf("некорректное имя интерфейса %q", iface)
	}
	return nil
}
