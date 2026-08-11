package config

import (
	"context"
	"reflect"
	"testing"

	mDNS "github.com/miekg/dns"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/option"
)

func TestSetRoutingOptionsRoutesGstaticProxyBeforeCNRules(t *testing.T) {
	previousDetour := OutboundMainDetour
	OutboundMainDetour = "dynamic-main"
	t.Cleanup(func() { OutboundMainDetour = previousDetour })

	hopt := DefaultHiddifyOptions()
	hopt.Region = "cn"
	hopt.Rules = []Rule{{
		Enabled:  true,
		Outbound: Outbound_proxy,
		Domains:  []string{"www.gstatic.com"},
	}}
	options := option.Options{DNS: &option.DNSOptions{}}
	if err := setRoutingOptions(&options, hopt); err != nil {
		t.Fatal(err)
	}

	userRouteIndex := routeRuleIndex(options.Route.Rules, func(rule option.DefaultRule) bool {
		return reflect.DeepEqual([]string(rule.Domain), []string{"www.gstatic.com"}) && rule.Action == C.RuleActionTypeRoute && rule.RouteOptions.Outbound == "dynamic-main"
	})
	regionSuffixRouteIndex := routeRuleIndex(options.Route.Rules, func(rule option.DefaultRule) bool {
		return reflect.DeepEqual([]string(rule.DomainSuffix), []string{".cn"})
	})
	regionSetRouteIndex := routeRuleIndex(options.Route.Rules, func(rule option.DefaultRule) bool {
		return reflect.DeepEqual([]string(rule.RuleSet), []string{"geoip-cn", "geosite-cn"})
	})
	if userRouteIndex < 0 || regionSuffixRouteIndex < 0 || regionSetRouteIndex < 0 || userRouteIndex >= regionSuffixRouteIndex || userRouteIndex >= regionSetRouteIndex {
		t.Fatalf("route order user=%d suffix=%d set=%d", userRouteIndex, regionSuffixRouteIndex, regionSetRouteIndex)
	}

	userDNSIndex := dnsRuleIndex(options.DNS.Rules, func(rule option.DefaultDNSRule) bool {
		return reflect.DeepEqual([]string(rule.Domain), []string{"www.gstatic.com"}) && rule.Action == C.RuleActionTypeRoute && rule.RouteOptions.Server == DNSRemoteTag
	})
	regionSuffixDNSIndex := dnsRuleIndex(options.DNS.Rules, func(rule option.DefaultDNSRule) bool {
		return reflect.DeepEqual([]string(rule.DomainSuffix), []string{".cn"})
	})
	regionSetDNSIndex := dnsRuleIndex(options.DNS.Rules, func(rule option.DefaultDNSRule) bool {
		return reflect.DeepEqual([]string(rule.RuleSet), []string{"geosite-cn"})
	})
	if userDNSIndex < 0 || regionSuffixDNSIndex < 0 || regionSetDNSIndex < 0 || userDNSIndex >= regionSuffixDNSIndex || userDNSIndex >= regionSetDNSIndex {
		t.Fatalf("DNS order user=%d suffix=%d set=%d", userDNSIndex, regionSuffixDNSIndex, regionSetDNSIndex)
	}
}

func TestBuildConfigWarpRoutesProxyUserRuleThroughGeneratedWarp(t *testing.T) {
	previousMainDetour := OutboundMainDetour
	previousWARPDetour := OutboundWARPConfigDetour
	t.Cleanup(func() {
		OutboundMainDetour = previousMainDetour
		OutboundWARPConfigDetour = previousWARPDetour
	})

	hopt := DefaultHiddifyOptions()
	hopt.EnableClashApi = false
	hopt.ConnectionTestUrls = []string{"https://example.invalid/generate_204"}
	hopt.Warp.EnableWarp = true
	hopt.Warp.Mode = "warp_over_proxy"
	hopt.Rules = []Rule{{
		Enabled:  true,
		Outbound: Outbound_proxy,
		Domains:  []string{"warp-user.example"},
	}}
	input := &option.Options{Outbounds: []option.Outbound{{
		Type:    C.TypeDirect,
		Tag:     "upstream",
		Options: &option.DirectOutboundOptions{},
	}}}

	built, err := BuildConfig(context.Background(), hopt, &ReadOptions{Options: input})
	if err != nil {
		t.Fatal(err)
	}
	generatedWARP := false
	for _, endpoint := range built.Endpoints {
		if endpoint.Tag == WARPConfigTag && endpoint.Type == C.TypeWARP {
			warpOptions, ok := endpoint.Options.(*option.WARPEndpointOptions)
			generatedWARP = ok && warpOptions.UniqueIdentifier == "p1"
			break
		}
	}
	if !generatedWARP {
		t.Fatalf("generated endpoints lack %q: %#v", WARPConfigTag, built.Endpoints)
	}
	userRouteIndex := routeRuleIndex(built.Route.Rules, func(rule option.DefaultRule) bool {
		return reflect.DeepEqual([]string(rule.Domain), []string{"warp-user.example"}) &&
			rule.Action == C.RuleActionTypeRoute &&
			rule.RouteOptions.Outbound == WARPConfigTag
	})
	if userRouteIndex < 0 || built.Route.Final != WARPConfigTag || OutboundMainDetour != WARPConfigTag {
		t.Fatalf("userRouteIndex=%d final=%q active=%q", userRouteIndex, built.Route.Final, OutboundMainDetour)
	}
}

func TestSetRoutingOptionsRepresentativeTotalOrder(t *testing.T) {
	previousDetour := OutboundMainDetour
	OutboundMainDetour = "dynamic-main"
	t.Cleanup(func() { OutboundMainDetour = previousDetour })

	hopt := DefaultHiddifyOptions()
	hopt.Region = "cn"
	hopt.BlockAds = true
	hopt.BlockQuic = true
	hopt.EnableFakeDNS = true
	hopt.ConnectionTestUrls = []string{"https://force.example/generate_204"}
	hopt.Rules = []Rule{{
		Enabled:  true,
		Outbound: Outbound_proxy,
		Domains:  []string{"ordered-user.example"},
	}}
	options := option.Options{DNS: &option.DNSOptions{}}
	setNTP(&options)
	if err := setRoutingOptions(&options, hopt); err != nil {
		t.Fatal(err)
	}

	selfProtectionIndex := routeRuleIndex(options.Route.Rules, func(rule option.DefaultRule) bool {
		return contains([]string(rule.IPCIDR), "10.10.34.0/24")
	})
	ntpRouteIndex := routeRuleIndex(options.Route.Rules, func(rule option.DefaultRule) bool {
		return reflect.DeepEqual([]string(rule.Domain), []string{"time.apple.com"})
	})
	blockAdsRouteIndex := routeRuleIndex(options.Route.Rules, func(rule option.DefaultRule) bool {
		return rule.Action == C.RuleActionTypeReject && contains([]string(rule.RuleSet), "geosite-ads")
	})
	userRouteIndex := routeRuleIndex(options.Route.Rules, func(rule option.DefaultRule) bool {
		return reflect.DeepEqual([]string(rule.Domain), []string{"ordered-user.example"})
	})
	regionRouteIndex := routeRuleIndex(options.Route.Rules, func(rule option.DefaultRule) bool {
		return reflect.DeepEqual([]string(rule.RuleSet), []string{"geoip-cn", "geosite-cn"})
	})
	blockQUICIndex := routeRuleIndex(options.Route.Rules, func(rule option.DefaultRule) bool {
		return rule.Action == C.RuleActionTypeReject && reflect.DeepEqual([]string(rule.Protocol), []string{C.ProtocolQUIC})
	})
	if !strictlyIncreasing(selfProtectionIndex, ntpRouteIndex, blockAdsRouteIndex, userRouteIndex, regionRouteIndex, blockQUICIndex) {
		t.Fatalf("route order self=%d ntp=%d ads=%d user=%d region=%d quic=%d", selfProtectionIndex, ntpRouteIndex, blockAdsRouteIndex, userRouteIndex, regionRouteIndex, blockQUICIndex)
	}

	forceDirectDNSIndex := dnsRuleIndex(options.DNS.Rules, func(rule option.DefaultDNSRule) bool {
		return reflect.DeepEqual([]string(rule.Domain), []string{"api.cloudflareclient.com"}) && rule.RouteOptions.Server == DNSRemoteNoWarpTag
	})
	connectionTestDNSIndex := dnsRuleIndex(options.DNS.Rules, func(rule option.DefaultDNSRule) bool {
		return contains([]string(rule.Domain), "force.example") && rule.RouteOptions.Server == DNSDirectTag
	})
	ntpDNSIndex := dnsRuleIndex(options.DNS.Rules, func(rule option.DefaultDNSRule) bool {
		return reflect.DeepEqual([]string(rule.Domain), []string{"time.apple.com"}) && rule.RouteOptions.Server == DNSDirectTag
	})
	blockAdsDNSIndex := dnsRuleIndex(options.DNS.Rules, func(rule option.DefaultDNSRule) bool {
		return rule.Action == C.RuleActionTypePredefined && contains([]string(rule.RuleSet), "geosite-ads")
	})
	userFakeDNSIndex := dnsRuleIndex(options.DNS.Rules, func(rule option.DefaultDNSRule) bool {
		return reflect.DeepEqual([]string(rule.Domain), []string{"ordered-user.example"}) && rule.RouteOptions.Server == DNSFakeTag
	})
	userRemoteDNSIndex := dnsRuleIndex(options.DNS.Rules, func(rule option.DefaultDNSRule) bool {
		return reflect.DeepEqual([]string(rule.Domain), []string{"ordered-user.example"}) && rule.RouteOptions.Server == DNSRemoteTag
	})
	regionDNSIndex := dnsRuleIndex(options.DNS.Rules, func(rule option.DefaultDNSRule) bool {
		return reflect.DeepEqual([]string(rule.RuleSet), []string{"geosite-cn"})
	})
	globalFakeDNSIndex := len(options.DNS.Rules) - 2
	globalRemoteDNSIndex := len(options.DNS.Rules) - 1
	if !strictlyIncreasing(forceDirectDNSIndex, connectionTestDNSIndex, ntpDNSIndex, blockAdsDNSIndex, userFakeDNSIndex, userRemoteDNSIndex, regionDNSIndex, globalFakeDNSIndex, globalRemoteDNSIndex) {
		t.Fatalf("DNS order force-direct=%d connection-test=%d ntp=%d ads=%d user-fake=%d user-remote=%d region=%d global-fake=%d global-remote=%d", forceDirectDNSIndex, connectionTestDNSIndex, ntpDNSIndex, blockAdsDNSIndex, userFakeDNSIndex, userRemoteDNSIndex, regionDNSIndex, globalFakeDNSIndex, globalRemoteDNSIndex)
	}
	wantAddressTypes := []option.DNSQueryType{option.DNSQueryType(mDNS.TypeA), option.DNSQueryType(mDNS.TypeAAAA)}
	globalFake := options.DNS.Rules[globalFakeDNSIndex].DefaultOptions
	globalRemote := options.DNS.Rules[globalRemoteDNSIndex].DefaultOptions
	if !reflect.DeepEqual([]option.DNSQueryType(globalFake.QueryType), wantAddressTypes) || globalFake.RouteOptions.Server != DNSFakeTag {
		t.Fatalf("global FakeDNS rule = %#v", globalFake)
	}
	if len(globalRemote.QueryType) != 0 || globalRemote.RouteOptions.Server != DNSRemoteTag || len(globalRemote.Domain) != 0 || len(globalRemote.RuleSet) != 0 {
		t.Fatalf("global remote fallback = %#v", globalRemote)
	}
}

func strictlyIncreasing(indexes ...int) bool {
	for index, value := range indexes {
		if value < 0 || index > 0 && indexes[index-1] >= value {
			return false
		}
	}
	return true
}
