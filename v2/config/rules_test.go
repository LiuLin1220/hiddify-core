package config

import (
	"reflect"
	"strings"
	"testing"

	C "github.com/sagernet/sing-box/constant"
	sdns "github.com/sagernet/sing-box/dns"
	"github.com/sagernet/sing-box/option"
	N "github.com/sagernet/sing/common/network"
)

func TestBuildUserRulesMapsAllSupportedFields(t *testing.T) {
	rules := []Rule{{
		ListOrder:        1,
		Enabled:          true,
		Name:             "all supported fields",
		Outbound:         Outbound_direct,
		PackageNames:     []string{"com.example.one", "com.example.two"},
		ProcessNames:     []string{"one.exe", "two.exe"},
		ProcessPaths:     []string{`C:\Apps\one.exe`, `/opt/two`},
		Network:          Network_tcp,
		PortRanges:       []string{"80", "8000:9000"},
		SourcePortRanges: []string{"53", "1000:2000"},
		Protocols:        []Protocol{Protocol_tls, Protocol_http, Protocol_quic, Protocol_stun, Protocol_dns, Protocol_bittorrent},
		IpCidrs:          []string{"203.0.113.0/24", "2001:db8::/32"},
		SourceIpCidrs:    []string{"192.0.2.0/24"},
		Domains:          []string{"exact.example"},
		DomainSuffixes:   []string{".suffix.example"},
		DomainKeywords:   []string{"keyword"},
		DomainRegexes:    []string{`^regex\.example$`},
	}}
	rule := &rules[0]

	routeRules, dnsRules, err := buildUserRules(rules, DefaultHiddifyOptions())
	if err != nil {
		t.Fatalf("build user rules: %v", err)
	}
	if len(routeRules) != 1 {
		t.Fatalf("built %d route rules, want 1", len(routeRules))
	}
	wantRaw := option.RawDefaultRule{
		PackageName:     []string{"com.example.one", "com.example.two"},
		ProcessName:     []string{"one.exe", "two.exe"},
		ProcessPath:     []string{`C:\Apps\one.exe`, `/opt/two`},
		Network:         []string{N.NetworkTCP},
		Port:            []uint16{80},
		PortRange:       []string{"8000:9000"},
		SourcePort:      []uint16{53},
		SourcePortRange: []string{"1000:2000"},
		Protocol:        []string{C.ProtocolTLS, C.ProtocolHTTP, C.ProtocolQUIC, C.ProtocolSTUN, C.ProtocolDNS, C.ProtocolBitTorrent},
		IPCIDR:          []string{"203.0.113.0/24", "2001:db8::/32"},
		SourceIPCIDR:    []string{"192.0.2.0/24"},
		Domain:          []string{"exact.example"},
		DomainSuffix:    []string{".suffix.example"},
		DomainKeyword:   []string{"keyword"},
		DomainRegex:     []string{`^regex\.example$`},
	}
	if !reflect.DeepEqual(routeRules[0].DefaultOptions.RawDefaultRule, wantRaw) {
		t.Fatalf("route matcher mismatch:\n got: %#v\nwant: %#v", routeRules[0].DefaultOptions.RawDefaultRule, wantRaw)
	}
	if len(dnsRules) != 1 {
		t.Fatalf("built %d DNS rules, want 1", len(dnsRules))
	}
	if !reflect.DeepEqual([]string(dnsRules[0].Domain), rule.Domains) ||
		!reflect.DeepEqual([]string(dnsRules[0].DomainSuffix), rule.DomainSuffixes) ||
		!reflect.DeepEqual([]string(dnsRules[0].DomainKeyword), rule.DomainKeywords) ||
		!reflect.DeepEqual([]string(dnsRules[0].DomainRegex), rule.DomainRegexes) {
		t.Fatalf("DNS domain projection mismatch: %#v", dnsRules[0].RawDefaultDNSRule)
	}
}

func TestBuildUserRulesMapsOutbounds(t *testing.T) {
	previousMainDetour := OutboundMainDetour
	OutboundMainDetour = "dynamic-main-detour"
	t.Cleanup(func() { OutboundMainDetour = previousMainDetour })

	hopt := DefaultHiddifyOptions()
	hopt.RemoteDnsDomainStrategy = option.DomainStrategy(C.DomainStrategyPreferIPv6)
	hopt.DirectDnsDomainStrategy = option.DomainStrategy(C.DomainStrategyPreferIPv4)
	rules := []Rule{
		{ListOrder: 0, Enabled: true, Name: "proxy", Outbound: Outbound_proxy, Domains: []string{"proxy.example"}},
		{ListOrder: 1, Enabled: true, Name: "direct", Outbound: Outbound_direct, Domains: []string{"direct.example"}},
		{ListOrder: 2, Enabled: true, Name: "fragment", Outbound: Outbound_direct_with_fragment, Domains: []string{"fragment.example"}},
		{ListOrder: 3, Enabled: true, Name: "block", Outbound: Outbound_block, Domains: []string{"block.example"}},
	}

	routeRules, dnsRules, err := buildUserRules(rules, hopt)
	if err != nil {
		t.Fatalf("build outbound rules: %v", err)
	}
	if len(routeRules) != 4 || len(dnsRules) != 4 {
		t.Fatalf("built route=%d DNS=%d rules, want 4 each", len(routeRules), len(dnsRules))
	}
	wantOutbounds := []string{"dynamic-main-detour", OutboundDirectTag, OutboundDirectFragmentTag}
	for i, want := range wantOutbounds {
		got := routeRules[i].DefaultOptions.RuleAction
		if got.Action != C.RuleActionTypeRoute || got.RouteOptions.Outbound != want {
			t.Errorf("route action %d = %#v, want route through %q", i, got, want)
		}
	}
	if routeRules[1].DefaultOptions.RouteOptions.TLSFragment {
		t.Error("plain direct route unexpectedly enables TLS fragmentation")
	}
	if !routeRules[2].DefaultOptions.RouteOptions.TLSFragment {
		t.Error("direct_with_fragment route does not enable the sing-box TLS fragment action")
	}
	blockAction := routeRules[3].DefaultOptions.RuleAction
	if blockAction.Action != C.RuleActionTypeReject || blockAction.RejectOptions.Method != C.RuleActionRejectMethodDefault {
		t.Errorf("block route action = %#v, want default reject", blockAction)
	}
	wantDNSServers := []string{DNSMultiRemoteTag, DNSMultiDirectTag, DNSMultiDirectTag}
	wantDNSStrategies := []option.DomainStrategy{hopt.RemoteDnsDomainStrategy, hopt.DirectDnsDomainStrategy, hopt.DirectDnsDomainStrategy}
	for i := range wantDNSServers {
		got := dnsRules[i].DNSRuleAction
		if got.Action != C.RuleActionTypeRoute || got.RouteOptions.Server != wantDNSServers[i] || got.RouteOptions.Strategy != wantDNSStrategies[i] {
			t.Errorf("DNS action %d = %#v, want server=%q strategy=%v", i, got, wantDNSServers[i], wantDNSStrategies[i])
		}
	}
	wantRefused := option.DNSRCode(sdns.RcodeRefused)
	if dnsRules[3].Action != C.RuleActionTypePredefined || dnsRules[3].PredefinedOptions.Rcode == nil || *dnsRules[3].PredefinedOptions.Rcode != wantRefused {
		t.Errorf("block DNS action = %#v, want predefined refused response", dnsRules[3].DNSRuleAction)
	}
}

func TestBuildUserRulesSkipsDisabledAndSortsStably(t *testing.T) {
	rules := []Rule{
		{ListOrder: 5, Enabled: true, Outbound: Outbound_direct, Domains: []string{"last.example"}},
		{ListOrder: 1, Enabled: false, Outbound: Outbound_direct, Domains: []string{"disabled.example"}},
		{ListOrder: 3, Enabled: true, Outbound: Outbound_direct, Domains: []string{"equal-first.example"}},
		{ListOrder: 3, Enabled: true, Outbound: Outbound_direct, Domains: []string{"equal-second.example"}},
		{ListOrder: 2, Enabled: true, Outbound: Outbound_direct, Domains: []string{"first.example"}},
	}

	routeRules, _, err := buildUserRules(rules, DefaultHiddifyOptions())
	if err != nil {
		t.Fatalf("build sorted rules: %v", err)
	}
	got := make([]string, 0, len(routeRules))
	for _, rule := range routeRules {
		got = append(got, rule.DefaultOptions.Domain[0])
	}
	want := []string{"first.example", "equal-first.example", "equal-second.example", "last.example"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("rule order = %v, want %v", got, want)
	}
}

func TestBuildUserRulesNetworkAll(t *testing.T) {
	t.Run("omitted when another matcher exists", func(t *testing.T) {
		routeRules, _, err := buildUserRules([]Rule{{
			Enabled:  true,
			Outbound: Outbound_proxy,
			Network:  Network_all,
			Domains:  []string{"example.com"},
		}}, DefaultHiddifyOptions())
		if err != nil {
			t.Fatalf("build network=all rule: %v", err)
		}
		if len(routeRules[0].DefaultOptions.Network) != 0 {
			t.Fatalf("network=all emitted a sing-box network matcher: %v", routeRules[0].DefaultOptions.Network)
		}
	})

	t.Run("alone is rejected as catch-all", func(t *testing.T) {
		_, _, err := buildUserRules([]Rule{{
			Enabled:  true,
			Name:     "accidental catch-all",
			Outbound: Outbound_direct,
			Network:  Network_all,
		}}, DefaultHiddifyOptions())
		if err == nil || !strings.Contains(err.Error(), "no effective match condition") {
			t.Fatalf("error = %v, want catch-all rejection", err)
		}
	})
}

func TestBuildUserRulesValidatesPortSelectors(t *testing.T) {
	for name, selector := range map[string]string{
		"zero":                "0",
		"non-numeric":         "https",
		"reversed range":      "9000:8000",
		"missing range bound": "80:",
		"surrounding space":   " 443",
	} {
		t.Run(name, func(t *testing.T) {
			_, _, err := buildUserRules([]Rule{{
				Enabled:    true,
				Outbound:   Outbound_direct,
				PortRanges: []string{selector},
			}}, DefaultHiddifyOptions())
			if err == nil || !strings.Contains(err.Error(), "port_range") {
				t.Fatalf("error = %v, want contextual port_range validation error", err)
			}
		})
	}
}

func TestBuildUserRulesRejectsUnsupportedRuleSet(t *testing.T) {
	_, _, err := buildUserRules([]Rule{{
		Enabled:  true,
		Name:     "remote list",
		Outbound: Outbound_direct,
		RuleSets: []string{"https://example.com/rules.srs"},
	}}, DefaultHiddifyOptions())
	if err == nil || !strings.Contains(err.Error(), "unsupported-contract") || !strings.Contains(err.Error(), "rule_set") {
		t.Fatalf("error = %v, want explicit unsupported rule_set contract", err)
	}
}

func TestBuildUserRulesRejectsBlankMatcherValues(t *testing.T) {
	_, _, err := buildUserRules([]Rule{{
		Enabled:        true,
		Name:           "blank domain",
		Outbound:       Outbound_direct,
		DomainSuffixes: []string{"   "},
	}}, DefaultHiddifyOptions())
	if err == nil || !strings.Contains(err.Error(), "domain_suffix[0]") {
		t.Fatalf("error = %v, want contextual blank matcher error", err)
	}
}

func TestBuildUserRulesOnlyProjectsDomainMatchersToDNS(t *testing.T) {
	rules := []Rule{
		{ListOrder: 0, Enabled: true, Outbound: Outbound_direct, IpCidrs: []string{"203.0.113.0/24"}},
		{ListOrder: 1, Enabled: true, Outbound: Outbound_direct, Domains: []string{"dns.example"}, IpCidrs: []string{"192.0.2.0/24"}},
	}

	routeRules, dnsRules, err := buildUserRules(rules, DefaultHiddifyOptions())
	if err != nil {
		t.Fatalf("build IP/domain rules: %v", err)
	}
	if len(routeRules) != 2 {
		t.Fatalf("built %d route rules, want 2", len(routeRules))
	}
	if len(dnsRules) != 1 || !reflect.DeepEqual([]string(dnsRules[0].Domain), []string{"dns.example"}) {
		t.Fatalf("DNS rules = %#v, want only domain-bearing rule", dnsRules)
	}
}

func TestSetRoutingOptionsOrdersSystemUserAndRegionRules(t *testing.T) {
	hopt := DefaultHiddifyOptions()
	hopt.Region = "cn"
	hopt.BlockAds = true
	hopt.BlockQuic = true
	hopt.Rules = []Rule{{
		Enabled:  true,
		Name:     "user exception",
		Outbound: Outbound_proxy,
		Domains:  []string{"user.example"},
	}}
	options := option.Options{DNS: &option.DNSOptions{}}

	if err := setRoutingOptions(&options, hopt); err != nil {
		t.Fatalf("set routing options: %v", err)
	}
	blockQUICIndex := routeRuleIndex(options.Route.Rules, func(rule option.DefaultRule) bool {
		return reflect.DeepEqual([]string(rule.Protocol), []string{C.ProtocolQUIC}) && rule.Action == C.RuleActionTypeReject
	})
	blockAdsIndex := routeRuleIndex(options.Route.Rules, func(rule option.DefaultRule) bool {
		return reflect.DeepEqual([]string(rule.RuleSet), []string{
			"geosite-ads", "geosite-malware", "geosite-phishing", "geosite-cryptominers", "geoip-malware", "geoip-phishing",
		}) && rule.Action == C.RuleActionTypeReject
	})
	userIndex := routeRuleIndex(options.Route.Rules, func(rule option.DefaultRule) bool {
		return reflect.DeepEqual([]string(rule.Domain), []string{"user.example"})
	})
	regionSuffixIndex := routeRuleIndex(options.Route.Rules, func(rule option.DefaultRule) bool {
		return reflect.DeepEqual([]string(rule.DomainSuffix), []string{".cn"})
	})
	regionRuleSetIndex := routeRuleIndex(options.Route.Rules, func(rule option.DefaultRule) bool {
		return reflect.DeepEqual([]string(rule.RuleSet), []string{"geoip-cn", "geosite-cn"})
	})
	for name, index := range map[string]int{
		"BlockAds":      blockAdsIndex,
		"BlockQuic":     blockQUICIndex,
		"user":          userIndex,
		"region suffix": regionSuffixIndex,
		"region sets":   regionRuleSetIndex,
	} {
		if index < 0 {
			t.Fatalf("%s rule not found in %#v", name, options.Route.Rules)
		}
	}
	if !(blockAdsIndex < userIndex && blockQUICIndex < userIndex && userIndex < regionSuffixIndex && userIndex < regionRuleSetIndex) {
		t.Fatalf("unexpected route precedence: BlockAds=%d BlockQuic=%d user=%d region-suffix=%d region-sets=%d", blockAdsIndex, blockQUICIndex, userIndex, regionSuffixIndex, regionRuleSetIndex)
	}

	blockAdsDNSIndex := dnsRuleIndex(options.DNS.Rules, func(rule option.DefaultDNSRule) bool {
		return reflect.DeepEqual([]string(rule.RuleSet), []string{"geosite-ads", "geosite-malware", "geosite-phishing", "geosite-cryptominers"})
	})
	userDNSIndex := dnsRuleIndex(options.DNS.Rules, func(rule option.DefaultDNSRule) bool {
		return reflect.DeepEqual([]string(rule.Domain), []string{"user.example"})
	})
	regionDNSIndex := dnsRuleIndex(options.DNS.Rules, func(rule option.DefaultDNSRule) bool {
		return reflect.DeepEqual([]string(rule.RuleSet), []string{"geosite-cn"})
	})
	if blockAdsDNSIndex < 0 || userDNSIndex < 0 || regionDNSIndex < 0 || !(blockAdsDNSIndex < userDNSIndex && userDNSIndex < regionDNSIndex) {
		t.Fatalf("unexpected DNS precedence: BlockAds=%d user=%d geosite-cn=%d", blockAdsDNSIndex, userDNSIndex, regionDNSIndex)
	}
}

func routeRuleIndex(rules []option.Rule, match func(option.DefaultRule) bool) int {
	for index, rule := range rules {
		if rule.Type == C.RuleTypeDefault && match(rule.DefaultOptions) {
			return index
		}
	}
	return -1
}

func dnsRuleIndex(rules []option.DNSRule, match func(option.DefaultDNSRule) bool) int {
	for index, rule := range rules {
		if rule.Type == C.RuleTypeDefault && match(rule.DefaultOptions) {
			return index
		}
	}
	return -1
}
