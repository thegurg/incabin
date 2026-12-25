package profile

import (
	"crypto/rand"
	"net"
	"strings"
	"testing"
)

func TestRandomMACIsLocallyAdministeredUnicast(t *testing.T) {
	seen := map[string]bool{}
	for i := 0; i < 200; i++ {
		mac, err := RandomMAC(rand.Reader)
		if err != nil {
			t.Fatalf("RandomMAC: %v", err)
		}
		parsed, err := net.ParseMAC(mac)
		if err != nil {
			t.Fatalf("ParseMAC(%q): %v", mac, err)
		}
		if parsed[0]&0x01 != 0 {
			t.Errorf("MAC %s не должен быть multicast", mac)
		}
		if parsed[0]&0x02 == 0 {
			t.Errorf("MAC %s должен быть locally administered", mac)
		}
		if seen[mac] {
			t.Errorf("MAC %s повторился", mac)
		}
		seen[mac] = true
		if _, err := ValidateMAC(mac); err != nil {
			t.Errorf("ValidateMAC(%q): %v", mac, err)
		}
	}
}

func TestValidateMACRejectsBad(t *testing.T) {
	for _, bad := range []string{"", "zz:11:22:33:44:55", "01:00:5e:00:00:01", "ff:ff:ff:ff:ff:ff", "00:00:00:00:00:00", "02:11:22:33:44"} {
		if _, err := ValidateMAC(bad); err == nil {
			t.Errorf("ValidateMAC(%q) должен вернуть ошибку", bad)
		}
	}
	if got, err := ValidateMAC("AA:BB:CC:DD:EE:FF"); err != nil || got != "aa:bb:cc:dd:ee:ff" {
		t.Errorf("нормализация: got=%q err=%v", got, err)
	}
}

func TestRandomHostnameAndValidate(t *testing.T) {
	for i := 0; i < 100; i++ {
		h, err := RandomHostname(rand.Reader)
		if err != nil {
			t.Fatalf("RandomHostname: %v", err)
		}
		if err := ValidateHostname(h); err != nil {
			t.Errorf("сгенерированный hostname %q невалиден: %v", h, err)
		}
		if strings.HasPrefix(h, "localhost") {
			t.Errorf("hostname %q не должен использоваться", h)
		}
	}
	for _, bad := range []string{"", "-bad", "bad-", "bad_name", "localhost", strings.Repeat("a", 64)} {
		if err := ValidateHostname(bad); err == nil {
			t.Errorf("ValidateHostname(%q) должен вернуть ошибку", bad)
		}
	}
}
