package config

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"reflect"
	"strings"
	"testing"

	mDNS "github.com/miekg/dns"
	C "github.com/sagernet/sing-box/constant"
	sdns "github.com/sagernet/sing-box/dns"
	"github.com/sagernet/sing-box/option"
)

func TestBuildUserRulesFromAppValidProtoJSONGolden(t *testing.T) {
	fixture, err := os.ReadFile("testdata/google_via_proxy_route_rule_proto3.json")
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(fixture)
	if got, want := hex.EncodeToString(sum[:]), "779fa39649b7392f69b1e09b27360bf99dcaf067d869a780f28cf41f3a3bf719"; got != want {
		t.Fatalf("fixture SHA-256 = %s, want %s", got, want)
	}
	options := DefaultHiddifyOptions()
	if err := json.Unmarshal([]byte(fmt.Sprintf(`{"route-rule":%s}`, fixture)), options); err != nil {
		t.Fatalf("decode valid App golden: %v", err)
	}
	if err := ValidateHiddifyRouteRules(options); err != nil {
		t.Fatalf("validate valid App golden: %v", err)
	}
	routeRules, dnsRules, err := buildUserRules(options.Rules, options, "dynamic-main")
	if err != nil {
		t.Fatalf("build valid App golden: %v", err)
	}
	wantDomains := []string{"www.gstatic.com", "fonts.googleapis.com", "accounts.google.com", "drive.google.com"}
	if len(routeRules) != 1 || len(dnsRules) != 1 ||
		!reflect.DeepEqual([]string(routeRules[0].DefaultOptions.Domain), wantDomains) ||
		!reflect.DeepEqual([]string(dnsRules[0].Domain), wantDomains) ||
		routeRules[0].DefaultOptions.RouteOptions.Outbound != "dynamic-main" ||
		dnsRules[0].RouteOptions.Server != DNSRemoteTag {
		t.Fatalf("route=%#v dns=%#v", routeRules, dnsRules)
	}
}

func TestExhaustiveAppProtoJSONGoldenFailsAtSemanticBoundary(t *testing.T) {
	fixture, err := os.ReadFile("testdata/route_rule_proto3.json")
	if err != nil {
		t.Fatal(err)
	}
	options := DefaultHiddifyOptions()
	if err := json.Unmarshal([]byte(fmt.Sprintf(`{"route-rule":%s}`, fixture)), options); err != nil {
		t.Fatalf("wire decoder rejected exhaustive App golden: %v", err)
	}
	err = ValidateHiddifyRouteRules(options)
	if err == nil || !strings.Contains(err.Error(), "rule_set") {
		t.Fatalf("semantic validation error = %v, want unsupported rule_set", err)
	}
}

func TestBuildUserRulesWithoutRulesAddsNothing(t *testing.T) {
	for _, rules := range [][]Rule{nil, {}} {
		routeRules, dnsRules, err := buildUserRules(rules, DefaultHiddifyOptions(), "dynamic-main")
		if err != nil {
			t.Fatal(err)
		}
		if len(routeRules) != 0 || len(dnsRules) != 0 {
			t.Fatalf("route=%d dns=%d, want zero additions", len(routeRules), len(dnsRules))
		}
	}
}

func TestBuildUserRulesSkipsDisabledAndSortsStably(t *testing.T) {
	rules := []Rule{
		{ListOrder: 5, Enabled: true, Name: "last", Outbound: Outbound_direct, Domains: []string{"last.example"}},
		{ListOrder: 1, Enabled: false, Name: "disabled-invalid", RuleSets: []string{"unsupported"}},
		{ListOrder: 3, Enabled: true, Name: "equal-first", Outbound: Outbound_direct, Domains: []string{"equal-first.example"}},
		{ListOrder: 3, Enabled: true, Name: "equal-second", Outbound: Outbound_direct, Domains: []string{"equal-second.example"}},
		{ListOrder: 2, Enabled: true, Name: "first", Outbound: Outbound_proxy, Domains: []string{"first.example"}},
	}
	hopt := DefaultHiddifyOptions()
	routeRules, dnsRules, err := buildUserRules(rules, hopt, "dynamic-main")
	if err != nil {
		t.Fatal(err)
	}
	if len(routeRules) != 4 || len(dnsRules) != 4 {
		t.Fatalf("route=%d dns=%d, want 4 each", len(routeRules), len(dnsRules))
	}
	wantDomains := []string{"first.example", "equal-first.example", "equal-second.example", "last.example"}
	for index, want := range wantDomains {
		if got := []string(routeRules[index].DefaultOptions.Domain); !reflect.DeepEqual(got, []string{want}) {
			t.Fatalf("route[%d] domains = %#v, want %q", index, got, want)
		}
	}
	if got := routeRules[0].DefaultOptions.RouteOptions.Outbound; got != "dynamic-main" {
		t.Fatalf("proxy outbound = %q, want dynamic-main", got)
	}
}

func TestBuildUserRulesProjectsOnlyPureDomainRulesToDNS(t *testing.T) {
	rules := []Rule{
		{Enabled: true, Name: "domain", Outbound: Outbound_direct, DomainSuffixes: []string{"example.com"}},
		{Enabled: true, Name: "ip", Outbound: Outbound_direct, IpCidrs: []string{"203.0.113.0/24"}},
	}
	routeRules, dnsRules, err := buildUserRules(rules, DefaultHiddifyOptions(), "dynamic-main")
	if err != nil {
		t.Fatal(err)
	}
	if len(routeRules) != 2 || len(dnsRules) != 1 {
		t.Fatalf("route=%d dns=%d, want route=2 dns=1", len(routeRules), len(dnsRules))
	}
	if !reflect.DeepEqual([]string(dnsRules[0].DomainSuffix), []string{"example.com"}) {
		t.Fatalf("DNS matcher = %#v", dnsRules[0].RawDefaultDNSRule)
	}
	if got := dnsRules[0].RouteOptions.Server; got != DNSDirectTag {
		t.Fatalf("DNS server = %q, want %q", got, DNSDirectTag)
	}
}

func TestBuildUserRulesFakeDNSOrdersAddressQueriesBeforeRemoteFallback(t *testing.T) {
	hopt := DefaultHiddifyOptions()
	hopt.EnableFakeDNS = true
	rules := []Rule{{Enabled: true, Outbound: Outbound_proxy, Domains: []string{"accounts.example"}}}
	_, dnsRules, err := buildUserRules(rules, hopt, "dynamic-main")
	if err != nil {
		t.Fatal(err)
	}
	if len(dnsRules) != 2 {
		t.Fatalf("DNS rules = %d, want 2", len(dnsRules))
	}
	addressTypes := []option.DNSQueryType(dnsRules[0].QueryType)
	wantAddressTypes := []option.DNSQueryType{option.DNSQueryType(mDNS.TypeA), option.DNSQueryType(mDNS.TypeAAAA)}
	if !reflect.DeepEqual(addressTypes, wantAddressTypes) || dnsRules[0].RouteOptions.Server != DNSFakeTag {
		t.Fatalf("first DNS rule = %#v", dnsRules[0])
	}
	if len(dnsRules[1].QueryType) != 0 || dnsRules[1].RouteOptions.Server != DNSRemoteTag {
		t.Fatalf("fallback DNS rule = %#v", dnsRules[1])
	}
	if !reflect.DeepEqual([]string(dnsRules[0].Domain), []string(dnsRules[1].Domain)) {
		t.Fatalf("FakeDNS and fallback matchers differ: %#v / %#v", dnsRules[0].Domain, dnsRules[1].Domain)
	}
	if dnsQueryTypeMatches(dnsRules[0], option.DNSQueryType(mDNS.TypeMX)) || !dnsQueryTypeMatches(dnsRules[1], option.DNSQueryType(mDNS.TypeMX)) {
		t.Fatal("non-A/AAAA query does not fall through to the remote DNS rule")
	}
}

func TestBuildUserRulesMapsAllOutbounds(t *testing.T) {
	rules := []Rule{
		{ListOrder: 0, Enabled: true, Outbound: Outbound_proxy, Domains: []string{"proxy.example"}},
		{ListOrder: 1, Enabled: true, Outbound: Outbound_direct, Domains: []string{"direct.example"}},
		{ListOrder: 2, Enabled: true, Outbound: Outbound_direct_with_fragment, Domains: []string{"fragment.example"}},
		{ListOrder: 3, Enabled: true, Outbound: Outbound_block, Domains: []string{"block.example"}},
	}
	routeRules, dnsRules, err := buildUserRules(rules, DefaultHiddifyOptions(), "warp-dynamic")
	if err != nil {
		t.Fatal(err)
	}
	if len(routeRules) != 4 || len(dnsRules) != 4 {
		t.Fatalf("route=%d dns=%d, want 4 each", len(routeRules), len(dnsRules))
	}
	if routeRules[0].DefaultOptions.RouteOptions.Outbound != "warp-dynamic" {
		t.Fatalf("proxy action = %#v", routeRules[0].DefaultOptions.RuleAction)
	}
	if routeRules[1].DefaultOptions.RouteOptions.Outbound != OutboundDirectTag {
		t.Fatalf("direct action = %#v", routeRules[1].DefaultOptions.RuleAction)
	}
	fragmentAction := routeRules[2].DefaultOptions.RouteOptions
	if fragmentAction.Outbound != OutboundDirectFragmentTag || !fragmentAction.TLSFragment {
		t.Fatalf("fragment action = %#v", routeRules[2].DefaultOptions.RuleAction)
	}
	if routeRules[3].DefaultOptions.Action != C.RuleActionTypeReject {
		t.Fatalf("block action = %#v", routeRules[3].DefaultOptions.RuleAction)
	}
	if dnsRules[0].RouteOptions.Server != DNSRemoteTag || dnsRules[1].RouteOptions.Server != DNSDirectTag || dnsRules[2].RouteOptions.Server != DNSDirectTag {
		t.Fatalf("DNS actions = %#v / %#v / %#v", dnsRules[0].DNSRuleAction, dnsRules[1].DNSRuleAction, dnsRules[2].DNSRuleAction)
	}
	wantRCode := option.DNSRCode(sdns.RcodeRefused)
	if dnsRules[3].Action != C.RuleActionTypePredefined || dnsRules[3].PredefinedOptions.Rcode == nil || *dnsRules[3].PredefinedOptions.Rcode != wantRCode {
		t.Fatalf("block DNS action = %#v", dnsRules[3].DNSRuleAction)
	}
}

func TestBuildUserRulesMapsValidatedNonDomainFields(t *testing.T) {
	rules := []Rule{{
		Enabled:          true,
		Outbound:         Outbound_direct,
		PackageNames:     []string{"com.example.app"},
		ProcessNames:     []string{"example"},
		ProcessPaths:     []string{"/usr/bin/example"},
		Network:          Network_udp,
		PortRanges:       []string{"53", "1000:2000"},
		SourcePortRanges: []string{"5353", "53000:53999"},
		Protocols:        []Protocol{Protocol_dns, Protocol_quic},
		IpCidrs:          []string{"203.0.113.10", "2001:db8::/32"},
		SourceIpCidrs:    []string{"192.0.2.0/24"},
	}}
	routeRules, dnsRules, err := buildUserRules(rules, DefaultHiddifyOptions(), "dynamic-main")
	if err != nil {
		t.Fatal(err)
	}
	if len(routeRules) != 1 || len(dnsRules) != 0 {
		t.Fatalf("route=%d dns=%d, want route=1 dns=0", len(routeRules), len(dnsRules))
	}
	raw := routeRules[0].DefaultOptions.RawDefaultRule
	if !reflect.DeepEqual([]string(raw.PackageName), rules[0].PackageNames) ||
		!reflect.DeepEqual([]string(raw.ProcessName), rules[0].ProcessNames) ||
		!reflect.DeepEqual([]string(raw.ProcessPath), rules[0].ProcessPaths) ||
		!reflect.DeepEqual([]uint16(raw.Port), []uint16{53}) ||
		!reflect.DeepEqual([]string(raw.PortRange), []string{"1000:2000"}) ||
		!reflect.DeepEqual([]uint16(raw.SourcePort), []uint16{5353}) ||
		!reflect.DeepEqual([]string(raw.SourcePortRange), []string{"53000:53999"}) ||
		!reflect.DeepEqual([]string(raw.Network), []string{"udp"}) ||
		!reflect.DeepEqual([]string(raw.Protocol), []string{C.ProtocolDNS, C.ProtocolQUIC}) ||
		!reflect.DeepEqual([]string(raw.IPCIDR), rules[0].IpCidrs) ||
		!reflect.DeepEqual([]string(raw.SourceIPCIDR), rules[0].SourceIpCidrs) {
		t.Fatalf("raw non-domain rule = %#v", raw)
	}
}

func TestBuildUserRulesMapsTCPAndRemainingProtocols(t *testing.T) {
	rules := []Rule{{
		Enabled:   true,
		Outbound:  Outbound_direct,
		Network:   Network_tcp,
		Protocols: []Protocol{Protocol_tls, Protocol_http, Protocol_stun, Protocol_bittorrent},
	}}
	routeRules, dnsRules, err := buildUserRules(rules, DefaultHiddifyOptions(), "dynamic-main")
	if err != nil {
		t.Fatal(err)
	}
	if len(routeRules) != 1 || len(dnsRules) != 0 {
		t.Fatalf("route=%d dns=%d, want route=1 dns=0", len(routeRules), len(dnsRules))
	}
	raw := routeRules[0].DefaultOptions.RawDefaultRule
	if !reflect.DeepEqual([]string(raw.Network), []string{"tcp"}) ||
		!reflect.DeepEqual([]string(raw.Protocol), []string{C.ProtocolTLS, C.ProtocolHTTP, C.ProtocolSTUN, C.ProtocolBitTorrent}) {
		t.Fatalf("raw TCP/protocol rule = %#v", raw)
	}
}

func TestBuildUserRulesMapsDomainKeywordAndRegexToDNSAndRoute(t *testing.T) {
	rules := []Rule{{
		Enabled:        true,
		Outbound:       Outbound_proxy,
		DomainKeywords: []string{"oauth"},
		DomainRegexes:  []string{`^accounts[0-9]+\.example\.com$`},
	}}
	routeRules, dnsRules, err := buildUserRules(rules, DefaultHiddifyOptions(), "dynamic-main")
	if err != nil {
		t.Fatal(err)
	}
	if len(routeRules) != 1 || len(dnsRules) != 1 {
		t.Fatalf("route=%d dns=%d, want one each", len(routeRules), len(dnsRules))
	}
	route := routeRules[0].DefaultOptions
	dnsRule := dnsRules[0]
	if !reflect.DeepEqual([]string(route.DomainKeyword), rules[0].DomainKeywords) ||
		!reflect.DeepEqual([]string(route.DomainRegex), rules[0].DomainRegexes) ||
		!reflect.DeepEqual([]string(dnsRule.DomainKeyword), rules[0].DomainKeywords) ||
		!reflect.DeepEqual([]string(dnsRule.DomainRegex), rules[0].DomainRegexes) ||
		route.RouteOptions.Outbound != "dynamic-main" || dnsRule.RouteOptions.Server != DNSRemoteTag {
		t.Fatalf("route=%#v dns=%#v", route, dnsRule)
	}
}

func TestValidateHiddifyRouteRulesRejectsUnsupportedOrInvalidEnabledRules(t *testing.T) {
	tests := map[string]func(*Rule){
		"catch-all": func(rule *Rule) {
			rule.Enabled = true
		},
		"rule set": func(rule *Rule) {
			rule.Enabled = true
			rule.RuleSets = []string{"geosite-google"}
		},
		"mixed matchers": func(rule *Rule) {
			rule.Enabled = true
			rule.Domains = []string{"example.com"}
			rule.IpCidrs = []string{"203.0.113.0/24"}
		},
		"invalid CIDR": func(rule *Rule) {
			rule.Enabled = true
			rule.IpCidrs = []string{"203.0.113.999/24"}
		},
		"invalid source CIDR": func(rule *Rule) {
			rule.Enabled = true
			rule.SourceIpCidrs = []string{"not-an-ip"}
		},
		"invalid regex": func(rule *Rule) {
			rule.Enabled = true
			rule.DomainRegexes = []string{"["}
		},
		"zero port": func(rule *Rule) {
			rule.Enabled = true
			rule.PortRanges = []string{"0"}
		},
		"large port": func(rule *Rule) {
			rule.Enabled = true
			rule.PortRanges = []string{"65536"}
		},
		"open port range": func(rule *Rule) {
			rule.Enabled = true
			rule.PortRanges = []string{"80:"}
		},
		"reversed range": func(rule *Rule) {
			rule.Enabled = true
			rule.PortRanges = []string{"100:80"}
		},
		"extra colon": func(rule *Rule) {
			rule.Enabled = true
			rule.PortRanges = []string{"1:2:3"}
		},
		"port whitespace": func(rule *Rule) {
			rule.Enabled = true
			rule.PortRanges = []string{" 443"}
		},
		"unknown outbound": func(rule *Rule) {
			rule.Enabled = true
			rule.Outbound = Outbound(99)
			rule.Domains = []string{"example.com"}
		},
		"unknown network": func(rule *Rule) {
			rule.Enabled = true
			rule.Network = Network(99)
			rule.PortRanges = []string{"443"}
		},
		"unknown protocol": func(rule *Rule) {
			rule.Enabled = true
			rule.Protocols = []Protocol{Protocol(99)}
		},
	}
	for name, configure := range tests {
		t.Run(name, func(t *testing.T) {
			options := DefaultHiddifyOptions()
			options.Rules = make([]Rule, 1)
			configure(&options.Rules[0])
			if err := ValidateHiddifyRouteRules(options); err == nil {
				t.Fatalf("expected %#v to fail", &options.Rules[0])
			}
		})
	}
}

func TestValidateHiddifyRouteRulesIgnoresDisabledInvalidRule(t *testing.T) {
	options := DefaultHiddifyOptions()
	options.Rules = []Rule{{Enabled: false, RuleSets: []string{"unsupported"}, DomainRegexes: []string{"["}}}
	if err := ValidateHiddifyRouteRules(options); err != nil {
		t.Fatalf("disabled rule failed validation: %v", err)
	}
}

func TestSetRoutingOptionsPlacesUserRulesBeforeRegionAndLeavesBlockQUICAfterRegion(t *testing.T) {
	previousDetour := OutboundMainDetour
	OutboundMainDetour = "dynamic-main"
	t.Cleanup(func() { OutboundMainDetour = previousDetour })

	hopt := DefaultHiddifyOptions()
	hopt.Region = "cn"
	hopt.BlockQuic = true
	hopt.Rules = []Rule{{Enabled: true, Outbound: Outbound_proxy, Domains: []string{"user.example"}}}
	options := option.Options{DNS: &option.DNSOptions{}}
	if err := setRoutingOptions(&options, hopt); err != nil {
		t.Fatal(err)
	}

	userRouteIndex := routeRuleIndex(options.Route.Rules, func(rule option.DefaultRule) bool {
		return reflect.DeepEqual([]string(rule.Domain), []string{"user.example"})
	})
	regionSuffixIndex := routeRuleIndex(options.Route.Rules, func(rule option.DefaultRule) bool {
		return reflect.DeepEqual([]string(rule.DomainSuffix), []string{".cn"})
	})
	regionSetIndex := routeRuleIndex(options.Route.Rules, func(rule option.DefaultRule) bool {
		return reflect.DeepEqual([]string(rule.RuleSet), []string{"geoip-cn", "geosite-cn"})
	})
	blockQUICIndex := routeRuleIndex(options.Route.Rules, func(rule option.DefaultRule) bool {
		return rule.Action == C.RuleActionTypeReject && reflect.DeepEqual([]string(rule.Protocol), []string{C.ProtocolQUIC})
	})
	if userRouteIndex < 0 || regionSuffixIndex < 0 || regionSetIndex < 0 || blockQUICIndex < 0 || !(userRouteIndex < regionSuffixIndex && userRouteIndex < regionSetIndex && blockQUICIndex > regionSetIndex) {
		t.Fatalf("route order user=%d region-suffix=%d region-set=%d BlockQuic=%d", userRouteIndex, regionSuffixIndex, regionSetIndex, blockQUICIndex)
	}

	userDNSIndex := dnsRuleIndex(options.DNS.Rules, func(rule option.DefaultDNSRule) bool {
		return reflect.DeepEqual([]string(rule.Domain), []string{"user.example"})
	})
	regionDNSIndex := dnsRuleIndex(options.DNS.Rules, func(rule option.DefaultDNSRule) bool {
		return reflect.DeepEqual([]string(rule.RuleSet), []string{"geosite-cn"})
	})
	if userDNSIndex < 0 || regionDNSIndex < 0 || userDNSIndex >= regionDNSIndex {
		t.Fatalf("DNS order user=%d region=%d", userDNSIndex, regionDNSIndex)
	}
}

func dnsQueryTypeMatches(rule option.DefaultDNSRule, queryType option.DNSQueryType) bool {
	if len(rule.QueryType) == 0 {
		return true
	}
	for _, candidate := range rule.QueryType {
		if candidate == queryType {
			return true
		}
	}
	return false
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

func TestValidationErrorsIncludeRuleContext(t *testing.T) {
	options := DefaultHiddifyOptions()
	options.Rules = []Rule{{ListOrder: 9, Enabled: true, Name: "broken", DomainRegexes: []string{"["}}}
	err := ValidateHiddifyRouteRules(options)
	if err == nil || !strings.Contains(err.Error(), `route rule "broken" (list_order=9)`) {
		t.Fatalf("error = %v", err)
	}
}
