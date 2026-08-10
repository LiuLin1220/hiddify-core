package config

import (
	"context"
	"reflect"
	"testing"

	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/include"
	"github.com/sagernet/sing-box/option"
)

const directFragmentStartupDomain = "fragment-startup.example"

func TestBuildConfigStartsWithDirectFragmentUserRuleAndDirectDoH(t *testing.T) {
	options := buildDirectFragmentRuleStartupConfig(t)

	assertDirectFragmentUserRuleConfig(t, options)
	assertNoDNSDetourTargetsEmptyDirectOutbound(t, options)
	if err := startConfig(t, options); err != nil {
		t.Fatalf("start generated config: %v", err)
	}
	assertDirectFragmentUserRuleConfig(t, options)
	assertNoDNSDetourTargetsEmptyDirectOutbound(t, options)
}

func buildDirectFragmentRuleStartupConfig(t *testing.T) *option.Options {
	t.Helper()

	hiddifyOptions := DefaultHiddifyOptions()
	hiddifyOptions.DirectDnsAddress = "https://1.1.1.1/dns-query"
	hiddifyOptions.EnableClashApi = false
	hiddifyOptions.EnableNTP = false
	hiddifyOptions.LogFile = ""
	hiddifyOptions.Rules = []Rule{{
		Enabled:  true,
		Name:     "direct fragment startup",
		Outbound: Outbound_direct_with_fragment,
		Domains:  []string{directFragmentStartupDomain},
	}}
	if hiddifyOptions.Warp.EnableWarp || hiddifyOptions.Warp2.EnableWarp {
		t.Fatal("direct fragment startup test requires WARP to remain disabled")
	}

	input := &option.Options{
		Outbounds: []option.Outbound{{
			Type: C.TypeSOCKS,
			Tag:  "test-proxy",
			Options: &option.SOCKSOutboundOptions{
				ServerOptions: option.ServerOptions{
					Server:     "127.0.0.1",
					ServerPort: 9,
				},
			},
		}},
	}

	ctx, cancel := context.WithTimeout(include.Context(context.Background()), dnsStartupTimeout)
	defer cancel()
	options, err := BuildConfig(ctx, hiddifyOptions, &ReadOptions{Options: input})
	if err != nil {
		t.Fatalf("BuildConfig: %v", err)
	}
	options.Inbounds = nil
	options.Log = &option.LogOptions{Disabled: true}
	options.Experimental = &option.ExperimentalOptions{
		Monitoring: &option.MonitoringOptions{
			URLs: []string{dnsStartupMonitoringURL},
		},
	}
	return options
}

func assertDirectFragmentUserRuleConfig(t *testing.T, options *option.Options) {
	t.Helper()

	directFragmentOutbounds := 0
	for _, outbound := range options.Outbounds {
		if outbound.Tag != OutboundDirectFragmentTag {
			continue
		}
		directFragmentOutbounds++
		if outbound.Type != C.TypeDirect {
			t.Errorf("outbound %q type = %q, want %q", outbound.Tag, outbound.Type, C.TypeDirect)
		}
	}
	if directFragmentOutbounds != 1 {
		t.Fatalf("generated config has %d outbounds tagged %q, want 1", directFragmentOutbounds, OutboundDirectFragmentTag)
	}

	matchingRoutes := 0
	if options.Route == nil {
		t.Fatal("generated config has no route options")
	}
	for _, rule := range options.Route.Rules {
		if rule.Type != C.RuleTypeDefault || !reflect.DeepEqual([]string(rule.DefaultOptions.Domain), []string{directFragmentStartupDomain}) {
			continue
		}
		matchingRoutes++
		action := rule.DefaultOptions.RouteOptions
		if rule.DefaultOptions.Action != C.RuleActionTypeRoute || action.Outbound != OutboundDirectFragmentTag || !action.TLSFragment {
			t.Errorf("direct fragment user route action = %#v", rule.DefaultOptions.RuleAction)
		}
	}
	if matchingRoutes != 1 {
		t.Fatalf("generated config has %d route rules for %q, want 1", matchingRoutes, directFragmentStartupDomain)
	}

	matchingDNSRules := 0
	if options.DNS == nil {
		t.Fatal("generated config has no DNS options")
	}
	for _, rule := range options.DNS.Rules {
		if rule.Type != C.RuleTypeDefault || !reflect.DeepEqual([]string(rule.DefaultOptions.Domain), []string{directFragmentStartupDomain}) {
			continue
		}
		matchingDNSRules++
		if rule.DefaultOptions.Action != C.RuleActionTypeRoute || rule.DefaultOptions.RouteOptions.Server != DNSDirectTag {
			t.Errorf("direct fragment user DNS action = %#v", rule.DefaultOptions.DNSRuleAction)
		}
	}
	if matchingDNSRules != 1 {
		t.Fatalf("generated config has %d DNS rules for %q, want 1", matchingDNSRules, directFragmentStartupDomain)
	}
}
