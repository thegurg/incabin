package system

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"incabin/internal/state"
)

const resolvectlFixture = `Global
       Protocols: -LLMNR -mDNS +DNSOverTLS DNSSEC=yes/supported
resolv.conf mode: stub
       DNS Servers: 1.1.1.1 1.0.0.1
Link 2 (wlo1)
    Current Scopes: DNS
         Protocols: +DefaultRoute +LLMNR -mDNS -DNSOverTLS DNSSEC=no/unsupported
Current DNS Server: 192.168.1.1
       DNS Servers: 192.168.1.1
`

func TestParseResolvectlStatus(t *testing.T) {
	info := parseResolvectlStatus(resolvectlFixture)
	if len(info.Servers) != 2 || info.Servers[0] != "1.1.1.1" {
		t.Errorf("global servers: %v", info.Servers)
	}
	if got := info.LinkServers["wlo1"]; len(got) != 1 || got[0] != "192.168.1.1" {
		t.Errorf("link servers: %v", info.LinkServers)
	}
	if info.LLMNR != "yes" {
		t.Errorf("LLMNR: ожидалось yes (per-link +LLMNR), получено %q", info.LLMNR)
	}
	if info.MulticastDNS != "no" {
		t.Errorf("MulticastDNS: получено %q", info.MulticastDNS)
	}
	if info.DNSOverTLS != "yes" {
		t.Errorf("DNSOverTLS: получено %q", info.DNSOverTLS)
	}
	if info.DNSSEC == "" {
		t.Error("DNSSEC не распарсен")
	}
}

func TestParseResolvectlStatusAllOff(t *testing.T) {
	out := "Global\n       Protocols: -LLMNR -mDNS -DNSOverTLS DNSSEC=no/unsupported\n       DNS Servers: 8.8.8.8\n"
	info := parseResolvectlStatus(out)
	if info.LLMNR != "no" || info.MulticastDNS != "no" || info.DNSOverTLS != "no" {
		t.Errorf("ожидались все no: %+v", info)
	}
}

func TestParseResolvConf(t *testing.T) {
	servers := parseResolvConf("# comment\nnameserver 1.1.1.1\nnameserver 2606:4700:4700::1111\nsearch example.com\n")
	if len(servers) != 2 {
		t.Fatalf("серверы: %v", servers)
	}
}

func TestParseNM(t *testing.T) {
	out := "wlo1:wifi:connected:My\\:Home\neth0:ethernet:disconnected:\n"
	conn, typ, found := parseNMDeviceStatus(out, "wlo1")
	if !found || conn != "My:Home" || typ != "wifi" {
		t.Errorf("device status: conn=%q type=%q found=%v", conn, typ, found)
	}
	props := parseNMProps("802-11-wireless.mac-address-randomization:yes\nother:\n")
	if props["802-11-wireless.mac-address-randomization"] != "yes" || props["other"] != "" {
		t.Errorf("props: %v", props)
	}
}

func TestParseSSConnections(t *testing.T) {
	out := "Netid State Recv-Q Send-Q Local Address:Port Peer Address:Port Process\n" +
		"tcp ESTAB 0 0 192.168.1.4:52344 93.184.216.34:443 users:((\"firefox\",pid=123,fd=45))\n" +
		"tcp LISTEN 0 4096 0.0.0.0:22 0.0.0.0:* users:((\"sshd\",pid=1,fd=3))\n" +
		"udp UNCONN 0 0 0.0.0.0:5353 0.0.0.0:*\n"
	conns := parseSSConnections(out)
	if len(conns) != 1 {
		t.Fatalf("ожидалось 1 ESTAB, получено %d: %+v", len(conns), conns)
	}
	if conns[0].Remote != "93.184.216.34:443" || conns[0].Process != "firefox" {
		t.Errorf("соединение: %+v", conns[0])
	}
}

func TestDNSProviderSpec(t *testing.T) {
	cases := []struct {
		key, addr, tls string
		wantSub        string
		wantErr        bool
	}{
		{"cloudflare", "", "", "1.1.1.1#cloudflare-dns.com", false},
		{"quad9", "", "", "9.9.9.9#dns.quad9.net", false},
		{"custom", "9.9.9.9", "dns.quad9.net", "9.9.9.9#dns.quad9.net", false},
		{"custom", "", "dns.example.com", "", true},
		{"custom", "999.1.1.1", "dns.example.com", "", true},
		{"custom", "9.9.9.9", "", "", true},
		{"bogus", "", "", "", true},
		{"", "", "", "", false},
	}
	for _, tc := range cases {
		prov, err := DNSProviderSpec(tc.key, tc.addr, tc.tls)
		if tc.wantErr && err == nil {
			t.Errorf("%s/%s: ожидалась ошибка, получено %+v", tc.key, tc.addr, prov)
		}
		if !tc.wantErr && err != nil {
			t.Errorf("%s/%s: неожиданная ошибка %v", tc.key, tc.addr, err)
		}
		if tc.wantSub != "" && !strings.Contains(prov.Value, tc.wantSub) {
			t.Errorf("%s: Value=%q, ожидалось подстроку %q", tc.key, prov.Value, tc.wantSub)
		}
	}
}

type recordingCommander struct{ calls []string }

func (r *recordingCommander) Run(name string, args ...string) error {
	r.calls = append(r.calls, name+" "+strings.Join(args, " "))
	return nil
}
func (r *recordingCommander) Output(name string, args ...string) (string, error) {
	r.calls = append(r.calls, name+" "+strings.Join(args, " "))
	return "", nil
}

func TestDropInWriteAndRestore(t *testing.T) {
	dir := t.TempDir()
	dropIn := filepath.Join(dir, "resolved.conf.d", "incabin.conf")
	rec := &recordingCommander{}
	linux := &Linux{Cmd: rec, DropInPath: dropIn}
	if err := os.MkdirAll(filepath.Dir(dropIn), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(dropIn, []byte("# original\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	backup, err := state.CreateBackup(dropIn, filepath.Join(dir, "backups"), "resolved-dropin.conf")
	if err != nil {
		t.Fatalf("CreateBackup: %v", err)
	}
	if err := linux.WriteResolvedDropIn(ResolvedConfig{DNS: "1.1.1.1#cloudflare-dns.com", DisableLLMNR: true, DisableMDNS: true}); err != nil {
		t.Fatalf("WriteResolvedDropIn: %v", err)
	}
	content, _ := os.ReadFile(dropIn)
	for _, want := range []string{"DNS=1.1.1.1#cloudflare-dns.com", "DNSOverTLS=opportunistic", "LLMNR=no", "MulticastDNS=no"} {
		if !strings.Contains(string(content), want) {
			t.Errorf("drop-in не содержит %q:\n%s", want, content)
		}
	}
	if err := linux.RestoreResolvedDropIn(backup); err != nil {
		t.Fatalf("RestoreResolvedDropIn: %v", err)
	}
	content, _ = os.ReadFile(dropIn)
	if string(content) != "# original\n" {
		t.Errorf("после restore ожидался оригинал, получено %q", content)
	}
	joined := strings.Join(rec.calls, "\n")
	if !strings.Contains(joined, "systemctl restart systemd-resolved") {
		t.Errorf("ожидался рестарт resolved, вызовы: %v", rec.calls)
	}
}

func TestIPv6PrivacyReadWriteTempProc(t *testing.T) {
	root := t.TempDir()
	base := filepath.Join(root, "sys/net/ipv6/conf")
	for _, d := range []string{"all", "wlo1"} {
		if err := os.MkdirAll(filepath.Join(base, d), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(base, d, "use_tempaddr"), []byte("0\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.MkdirAll(filepath.Join(root, "net"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "net/if_inet6"),
		[]byte("20010db8000000000000000000000001 02 40 00 ffffffff wlo1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	linux := &Linux{Cmd: ExecCommander{}, ProcRoot: root}
	all, ifaceVal, err := linux.IPv6Privacy("wlo1")
	if err != nil || all != 0 || ifaceVal != 0 {
		t.Fatalf("IPv6Privacy: all=%d iface=%d err=%v", all, ifaceVal, err)
	}
	if err := linux.SetIPv6Privacy("wlo1", 2, 2); err != nil {
		t.Fatalf("SetIPv6Privacy: %v", err)
	}
	all, ifaceVal, _ = linux.IPv6Privacy("wlo1")
	if all != 2 || ifaceVal != 2 {
		t.Errorf("после записи: all=%d iface=%d", all, ifaceVal)
	}
	has, err := linux.HasGlobalIPv6("wlo1")
	if err != nil || !has {
		t.Errorf("HasGlobalIPv6: has=%v err=%v", has, err)
	}
}
