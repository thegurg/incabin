// Package profile генерирует и проверяет случайный профиль устройства:
// локально администрируемый MAC-адрес и hostname.
package profile

import (
	"crypto/rand"
	"fmt"
	"io"
	"net"
	"regexp"
	"strings"
)

// Profile — набор идентификаторов, которые применяются вместо настоящих.
type Profile struct {
	MAC      string `json:"mac"`
	Hostname string `json:"hostname"`
}

var hostnameRe = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)

var hostnamePrefixes = []string{"laptop", "notebook", "pc", "workstation", "device"}

// Generate создаёт случайный профиль. Если r равен nil, используется crypto/rand.
func Generate(r io.Reader) (Profile, error) {
	if r == nil {
		r = rand.Reader
	}
	mac, err := RandomMAC(r)
	if err != nil {
		return Profile{}, err
	}
	host, err := RandomHostname(r)
	if err != nil {
		return Profile{}, err
	}
	return Profile{MAC: mac, Hostname: host}, nil
}

// RandomMAC возвращает случайный unicast MAC с битом locally administered,
// чтобы он не принадлежал ни одному реальному производителю и не совпадал
// с MAC настоящего устройства.
func RandomMAC(r io.Reader) (string, error) {
	if r == nil {
		r = rand.Reader
	}
	b := make([]byte, 6)
	if _, err := io.ReadFull(r, b); err != nil {
		return "", fmt.Errorf("генерация MAC: %w", err)
	}
	b[0] = (b[0] | 0x02) & 0xfe // locally administered + unicast
	return net.HardwareAddr(b).String(), nil
}

// RandomHostname возвращает hostname вида "laptop-a7f3".
func RandomHostname(r io.Reader) (string, error) {
	if r == nil {
		r = rand.Reader
	}
	b := make([]byte, 3)
	if _, err := io.ReadFull(r, b); err != nil {
		return "", fmt.Errorf("генерация hostname: %w", err)
	}
	name := fmt.Sprintf("%s-%02x%02x", hostnamePrefixes[int(b[0])%len(hostnamePrefixes)], b[1], b[2])
	if err := ValidateHostname(name); err != nil {
		return "", err
	}
	return name, nil
}

// ValidateMAC проверяет MAC и возвращает нормализованную форму (xx:xx:...).
// Отклоняет multicast, broadcast и нулевой адрес.
func ValidateMAC(s string) (string, error) {
	mac, err := net.ParseMAC(strings.TrimSpace(s))
	if err != nil {
		return "", fmt.Errorf("некорректный MAC %q: %w", s, err)
	}
	if len(mac) != 6 {
		return "", fmt.Errorf("MAC %q должен быть 6-байтным адресом Ethernet", s)
	}
	if mac[0]&0x01 != 0 {
		return "", fmt.Errorf("MAC %q является multicast-адресом", s)
	}
	if mac.String() == "00:00:00:00:00:00" || mac.String() == "ff:ff:ff:ff:ff:ff" {
		return "", fmt.Errorf("MAC %q нельзя использовать", s)
	}
	return mac.String(), nil
}

// ValidateHostname проверяет hostname по упрощённому RFC 952/1123.
func ValidateHostname(s string) error {
	name := strings.ToLower(strings.TrimSpace(s))
	if !hostnameRe.MatchString(name) {
		return fmt.Errorf("некорректный hostname %q", s)
	}
	if name == "localhost" {
		return fmt.Errorf("hostname %q нельзя использовать", s)
	}
	return nil
}
