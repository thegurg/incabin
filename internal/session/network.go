package session

import (
	"errors"
	"fmt"
	"path/filepath"
	"strings"

	"incabin/internal/state"
	"incabin/internal/system"
)

// ErrNetworkRollbackIncomplete означает, что при ошибке применения откат
// сетевой части тоже не удался: state-файл должен сохраниться для restore.
var ErrNetworkRollbackIncomplete = errors.New("откат сетевого профиля не завершён")

// networkPlan — нормализованные сетевые опции после разворачивания пресета.
type networkPlan struct {
	dnsKey   string
	provider system.DNSProvider
	noLLMNR  bool
	noMDNS   bool
	ipv6     bool
	nm       bool
}

func (p networkPlan) requested() bool {
	return p.dnsKey != "" || p.noLLMNR || p.noMDNS || p.ipv6 || p.nm
}

// buildNetworkPlan приводит Options к плану: пресет --network-profile задаёт
// значения по умолчанию, явные флаги дополняют или уточняют их.
func (o Options) buildNetworkPlan() (networkPlan, error) {
	plan := networkPlan{
		dnsKey:  strings.ToLower(strings.TrimSpace(o.DNS)),
		noLLMNR: o.NoLLMNR,
		noMDNS:  o.NoMDNS,
		ipv6:    o.IPv6Privacy,
		nm:      o.NMRandomize,
	}
	if (o.DNSAddress != "" || o.DNSTLSName != "") && plan.dnsKey != "custom" {
		return plan, fmt.Errorf("--dns-address/--dns-name требуют --dns custom")
	}
	if o.NetworkProfile {
		if plan.dnsKey == "" {
			plan.dnsKey = "cloudflare"
		}
		plan.noLLMNR = true
		plan.noMDNS = true
		plan.ipv6 = true
		plan.nm = true
	}
	if plan.dnsKey != "" {
		prov, err := system.DNSProviderSpec(plan.dnsKey, o.DNSAddress, o.DNSTLSName)
		if err != nil {
			return plan, err
		}
		plan.provider = prov
	}
	return plan, nil
}

func sanitizeTS(ts string) string {
	return strings.NewReplacer(":", "-", "+", "-").Replace(ts)
}

// snapshotNetwork собирает исходные значения сетевых компонентов.
// При writeBackup=false ничего не создаётся на диске (dry-run).
func (m *Manager) snapshotNetwork(plan networkPlan, iface, appliedAt string, writeBackup bool) (*state.NetworkState, []string, error) {
	var warnings []string
	ns := &state.NetworkState{}
	skip := func(reason string) {
		ns.Skipped = append(ns.Skipped, reason)
		warnings = append(warnings, reason)
	}
	if m.Net == nil {
		skip("сетевой профиль пропущен: сетевой конфигуратор недоступен в этой реализации")
		return ns, warnings, nil
	}

	if plan.dnsKey != "" || plan.noLLMNR || plan.noMDNS {
		if !m.Net.ResolvedActive() {
			skip("DNS/LLMNR/mDNS пропущены: systemd-resolved не активен")
		} else {
			ns.DisableLLMNR = plan.noLLMNR
			ns.DisableMDNS = plan.noMDNS
			if plan.dnsKey != "" {
				ns.DNSProvider = plan.dnsKey
				ns.DNSValue = plan.provider.Value
			}
			path := m.Net.ResolvedDropInPath()
			backupPath := filepath.Join(state.BackupsDirFor(m.StatePath), sanitizeTS(appliedAt), "resolved-dropin.conf")
			if writeBackup {
				b, err := state.CreateBackup(path, filepath.Dir(backupPath), filepath.Base(backupPath))
				if err != nil {
					return nil, warnings, fmt.Errorf("снапшот drop-in resolved: %w", err)
				}
				ns.ResolvedDropIn = b
			} else {
				ns.ResolvedDropIn = state.SnapshotFile(path, backupPath)
			}
		}
	}

	if plan.ipv6 {
		all, ifaceVal, err := m.Net.IPv6Privacy(iface)
		if err != nil {
			skip(fmt.Sprintf("IPv6 privacy пропущен: %v", err))
		} else {
			ns.IPv6Privacy = &state.IPv6PrivacyState{Interface: iface, OriginalAll: all, OriginalInterface: ifaceVal}
		}
	}

	if plan.nm {
		conn, err := m.Net.NMConnection(iface)
		switch {
		case err != nil:
			skip(fmt.Sprintf("NetworkManager пропущен: %v", err))
		case conn == nil:
			skip("NetworkManager пропущен: интерфейс не находится под его управлением")
		default:
			desired, ok := system.DesiredNMRandomizeProps(conn.Type)
			if !ok {
				skip(fmt.Sprintf("NetworkManager пропущен: неподдерживаемый тип подключения %q", conn.Type))
				break
			}
			original := make(map[string]string, len(desired))
			for k := range desired {
				original[k] = conn.Properties[k]
			}
			ns.NM = &state.NMState{ConnectionID: conn.ID, ConnectionType: conn.Type, Properties: original}
		}
	}
	return ns, warnings, nil
}

// applyNetwork применяет сетевую часть профиля. При ошибке уже применённые
// компоненты откатываются в обратном порядке.
func (m *Manager) applyNetwork(ns *state.NetworkState, iface string) ([]string, error) {
	var warnings []string
	if ns == nil {
		return warnings, nil
	}
	if m.Net == nil {
		return warnings, fmt.Errorf("сетевой конфигуратор недоступен")
	}
	doneIPv6, doneResolved, doneNM := false, false, false
	rollback := func(err error) ([]string, error) {
		if rerr := m.restoreNetworkParts(ns, iface, doneNM, doneResolved, doneIPv6); rerr != nil {
			return warnings, fmt.Errorf("%w: %w (откат: %v — исходные значения сохранены в state, выполните restore)", ErrNetworkRollbackIncomplete, err, rerr)
		}
		return warnings, err
	}

	if ns.IPv6Privacy != nil {
		if err := m.Net.SetIPv6Privacy(iface, 2, 2); err != nil {
			return rollback(fmt.Errorf("IPv6 privacy: %w", err))
		}
		doneIPv6 = true
		if all, ifaceVal, err := m.Net.IPv6Privacy(iface); err == nil && all != 2 && ifaceVal != 2 {
			warnings = append(warnings, "IPv6 privacy: проверка после применения показала значения, отличные от 2")
		}
	}

	if ns.ResolvedDropIn != nil {
		cfg := system.ResolvedConfig{DNS: ns.DNSValue, DisableLLMNR: ns.DisableLLMNR, DisableMDNS: ns.DisableMDNS}
		if err := m.Net.WriteResolvedDropIn(cfg); err != nil {
			return rollback(fmt.Errorf("drop-in systemd-resolved: %w", err))
		}
		doneResolved = true
		if err := m.Net.RestartResolved(); err != nil {
			return rollback(fmt.Errorf("перезапуск systemd-resolved: %w", err))
		}
		if !m.Net.ResolvedActive() {
			warnings = append(warnings, "systemd-resolved не подтвердился как активный после перезапуска")
		}
	}

	if ns.NM != nil {
		desired, _ := system.DesiredNMRandomizeProps(ns.NM.ConnectionType)
		if err := m.Net.NMSetProperties(ns.NM.ConnectionID, desired); err != nil {
			return rollback(fmt.Errorf("NetworkManager: %w", err))
		}
		doneNM = true
		if err := m.Net.NMReapply(iface); err != nil {
			return rollback(fmt.Errorf("NetworkManager reapply: %w", err))
		}
		if conn, err := m.Net.NMConnection(iface); err == nil && conn != nil {
			for k, want := range desired {
				if got := conn.Properties[k]; got != want {
					warnings = append(warnings, fmt.Sprintf("NetworkManager: свойство %s после применения равно %q, ожидалось %q", k, got, want))
				}
			}
		}
	}
	return warnings, nil
}

// restoreNetwork восстанавливает все применённые сетевые компоненты.
func (m *Manager) restoreNetwork(ns *state.NetworkState, iface string) error {
	return m.restoreNetworkParts(ns, iface, true, true, true)
}

// restoreNetworkParts восстанавливает выбранные компоненты в обратном порядке
// применения: NM → resolved → IPv6. Ошибки собираются и возвращаются вместе.
func (m *Manager) restoreNetworkParts(ns *state.NetworkState, iface string, doNM, doResolved, doIPv6 bool) error {
	if ns == nil {
		return nil
	}
	if m.Net == nil {
		return fmt.Errorf("сетевой конфигуратор недоступен: невозможно восстановить сетевой профиль")
	}
	var errs []error
	if doNM && ns.NM != nil {
		if err := m.Net.NMSetProperties(ns.NM.ConnectionID, system.NMRestoreProps(ns.NM.Properties)); err != nil {
			errs = append(errs, fmt.Errorf("NetworkManager: %w", err))
		} else if err := m.Net.NMReapply(iface); err != nil {
			errs = append(errs, fmt.Errorf("NetworkManager reapply: %w", err))
		}
	}
	if doResolved && ns.ResolvedDropIn != nil {
		if err := m.Net.RestoreResolvedDropIn(ns.ResolvedDropIn); err != nil {
			errs = append(errs, fmt.Errorf("drop-in systemd-resolved: %w", err))
		}
	}
	if doIPv6 && ns.IPv6Privacy != nil {
		if err := m.Net.SetIPv6Privacy(iface, ns.IPv6Privacy.OriginalAll, ns.IPv6Privacy.OriginalInterface); err != nil {
			errs = append(errs, fmt.Errorf("IPv6 privacy: %w", err))
		}
	}
	if len(errs) > 0 {
		return errors.Join(errs...)
	}
	return nil
}

func cleanupNetworkBackups(ns *state.NetworkState) {
	if ns == nil {
		return
	}
	_ = state.RemoveBackup(ns.ResolvedDropIn)
}
