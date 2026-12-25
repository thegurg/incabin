package audit

import (
	"encoding/json"
	"strings"
	"testing"

	"incabin/internal/state"
	"incabin/internal/system"
)

type fakeInspector struct {
	resolved     *system.ResolvedInfo
	resolvedErr  error
	resolvConf   []string
	services     map[string]bool
	ipv6All      int
	ipv6Iface    int
	hasGlobal    bool
	nmConn       *system.NMConnectionInfo
	nmErr        error
	machineHash  string
	machineFound bool
	stableFiles  []string
	conns        []system.Connection
}

func (f *fakeInspector) ResolvedActive() bool {
	if f.services == nil {
		return false
	}
	return f.services["systemd-resolved"]
}
func (f *fakeInspector) ResolvedStatus() (*system.ResolvedInfo, error) {
	return f.resolved, f.resolvedErr
}
func (f *fakeInspector) ResolvConfServers() []string { return f.resolvConf }
func (f *fakeInspector) ServiceActive(name string) bool {
	return f.services != nil && f.services[name]
}
func (f *fakeInspector) IPv6Privacy(string) (int, int, error) {
	return f.ipv6All, f.ipv6Iface, nil
}
func (f *fakeInspector) HasGlobalIPv6(string) (bool, error) { return f.hasGlobal, nil }
func (f *fakeInspector) NMConnection(string) (*system.NMConnectionInfo, error) {
	return f.nmConn, f.nmErr
}
func (f *fakeInspector) MachineIDHash() (string, bool) { return f.machineHash, f.machineFound }
func (f *fakeInspector) StableIDFiles() []string       { return f.stableFiles }
func (f *fakeInspector) Connections() ([]system.Connection, error) {
	return f.conns, nil
}

func findResult(rep *Report, id string) *Result {
	for i := range rep.Results {
		if rep.Results[i].ID == id {
			return &rep.Results[i]
		}
	}
	return nil
}

func goodInspector() *fakeInspector {
	return &fakeInspector{
		resolved: &system.ResolvedInfo{
			Active: true, Servers: []string{"1.1.1.1"},
			LLMNR: "no", MulticastDNS: "no", DNSOverTLS: "yes", DNSOverTLSMod: "opportunistic",
		},
		services:  map[string]bool{"systemd-resolved": true},
		ipv6All:   2,
		ipv6Iface: 2,
		hasGlobal: true,
		nmConn: &system.NMConnectionInfo{
			ID: "Home", Type: "wifi",
			Properties: map[string]string{"802-11-wireless.mac-address-randomization": "yes"},
		},
	}
}

func TestAuditAllPass(t *testing.T) {
	rep := Run(goodInspector(), Env{Interface: "wlo1", MAC: "aa:bb:cc:dd:ee:ff", Hostname: "pc"})
	if rep.Summary.Fail != 0 || rep.Summary.Warn != 0 || rep.Summary.Unknown != 0 {
		t.Errorf("ожидались только pass, summary=%+v results=%+v", rep.Summary, rep.Results)
	}
	if rep.StrictFail() {
		t.Error("StrictFail не должен срабатывать без fail")
	}
}

func TestAuditWarnAndFail(t *testing.T) {
	insp := goodInspector()
	insp.resolved.LLMNR = "yes"
	insp.resolved.DNSOverTLS = "no"
	insp.services["avahi-daemon"] = true
	insp.ipv6All, insp.ipv6Iface = 0, 0
	insp.nmConn.Properties["802-11-wireless.mac-address-randomization"] = "no"
	insp.machineHash, insp.machineFound = "abcd1234", true
	insp.stableFiles = []string{"/var/lib/dhcpcd/eth0.lease"}

	rep := Run(insp, Env{Interface: "wlo1", MAC: "aa:bb:cc:dd:ee:ff", Hostname: "pc"})
	expect := map[string]Status{
		"dns": StatusWarn, "llmnr": StatusWarn, "mdns": StatusWarn,
		"ipv6": StatusFail, "nm-mac-randomize": StatusWarn, "stable-ids": StatusWarn,
	}
	for id, want := range expect {
		res := findResult(rep, id)
		if res == nil {
			t.Errorf("нет проверки %s", id)
			continue
		}
		if res.Status != want {
			t.Errorf("%s: получен %s, ожидался %s (evidence=%v)", id, res.Status, want, res.Evidence)
		}
		if res.Recommendation == "" {
			t.Errorf("%s: должна быть рекомендация", id)
		}
	}
	stable := findResult(rep, "stable-ids")
	if stable != nil && !strings.Contains(strings.Join(stable.Evidence, " "), "abcd1234") {
		t.Errorf("стабильная проверка должна показывать hash machine-id: %v", stable.Evidence)
	}
	if !rep.StrictFail() {
		t.Error("StrictFail должен срабатывать при fail")
	}
	data, err := json.Marshal(rep)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), `"status":"fail"`) {
		t.Errorf("JSON должен содержать fail: %s", data)
	}
}

func TestAuditResolvedInactive(t *testing.T) {
	insp := &fakeInspector{
		services:   map[string]bool{},
		resolvConf: []string{"192.168.1.1"},
		hasGlobal:  false,
	}
	rep := Run(insp, Env{Interface: "eth0"})
	dns := findResult(rep, "dns")
	if dns == nil || dns.Status != StatusWarn || !strings.Contains(strings.Join(dns.Evidence, " "), "192.168.1.1") {
		t.Errorf("dns при неактивном resolved: %+v", dns)
	}
	if llmnr := findResult(rep, "llmnr"); llmnr == nil || llmnr.Status != StatusPass {
		t.Errorf("llmnr при неактивном resolved должен быть pass: %+v", llmnr)
	}
	if ipv6 := findResult(rep, "ipv6"); ipv6 == nil || ipv6.Status != StatusPass {
		t.Errorf("ipv6 без глобального адреса должен быть pass: %+v", ipv6)
	}
}

func TestAuditConnectionsOptIn(t *testing.T) {
	insp := goodInspector()
	insp.conns = []system.Connection{{Proto: "tcp", Remote: "93.184.216.34:443", Process: "firefox"}}
	env := Env{Interface: "wlo1", MAC: "aa:bb:cc:dd:ee:ff", Hostname: "pc"}
	if findResult(Run(insp, env), "connections") != nil {
		t.Error("без флага connections проверка не должна попадать в отчёт")
	}
	env.IncludeConnections = true
	res := findResult(Run(insp, env), "connections")
	if res == nil || res.Status != StatusWarn || !strings.Contains(strings.Join(res.Evidence, " "), "firefox") {
		t.Errorf("connections с флагом: %+v", res)
	}
}

func TestAuditProfileConsistency(t *testing.T) {
	applied := &state.State{
		Version: 1, AppliedAt: "2026-01-01T00:00:00Z", Interface: "eth0",
		OriginalMAC: "aa:bb:cc:dd:ee:ff", AppliedMAC: "02:11:22:33:44:55",
		OriginalHostname: "orig", AppliedHostname: "newhost",
	}
	env := Env{Interface: "eth0", MAC: "aa:bb:cc:dd:ee:ff", Hostname: "orig", Applied: applied}
	res := findResult(Run(goodInspector(), env), "profile")
	if res == nil || res.Status != StatusWarn {
		t.Errorf("несоответствие профиля должно быть warn: %+v", res)
	}
	env.MAC, env.Hostname = applied.AppliedMAC, applied.AppliedHostname
	res = findResult(Run(goodInspector(), env), "profile")
	if res == nil || res.Status != StatusPass {
		t.Errorf("соответствие профиля должно быть pass: %+v", res)
	}
}

func TestAuditNilInspector(t *testing.T) {
	rep := Run(nil, Env{Interface: "eth0"})
	if rep.Summary.Unknown == 0 {
		t.Errorf("при nil inspector все проверки unknown, summary=%+v", rep.Summary)
	}
	text := FormatText(rep)
	if !strings.Contains(text, "Итого:") {
		t.Errorf("текстовый отчёт должен содержать итог:\n%s", text)
	}
}
