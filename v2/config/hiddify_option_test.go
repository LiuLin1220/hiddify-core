package config

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"

	"google.golang.org/protobuf/proto"
)

func TestHiddifyOptionsUnmarshalAppProtoJSON(t *testing.T) {
	wantRules := []*Rule{{
		ListOrder:        7,
		Enabled:          true,
		Name:             "app payload",
		Outbound:         Outbound_direct_with_fragment,
		PackageNames:     []string{"com.example.app"},
		ProcessNames:     []string{"example.exe"},
		ProcessPaths:     []string{`C:\Program Files\Example\example.exe`},
		Network:          Network_udp,
		PortRanges:       []string{"443", "8000:9000"},
		SourcePortRanges: []string{"10000:11000"},
		Protocols:        []Protocol{Protocol_quic, Protocol_dns},
		IpCidrs:          []string{"203.0.113.0/24"},
		SourceIpCidrs:    []string{"192.0.2.0/24"},
		Domains:          []string{"login.example.com"},
		DomainSuffixes:   []string{".example.org"},
		DomainKeywords:   []string{"captcha"},
		DomainRegexes:    []string{`^assets\d+\.example\.net$`},
	}, {
		Enabled:   true,
		Name:      "default enums",
		Protocols: []Protocol{Protocol_tls},
		Domains:   []string{"default.example"},
	}, {
		Name:    "disabled default",
		Domains: []string{"disabled.example"},
	}}
	// Frozen from the Dart RouteRule.toProto3Json contract: singular json_name
	// fields and string enum names. Do not construct this fixture with the Go
	// descriptor, or synchronized descriptor drift could make the test pass
	// without remaining compatible with the app payload shape.
	payload := []byte(`{
		"region": "cn",
		"route-rule": {
			"rules": [{
				"list_order": 7,
				"enabled": true,
				"name": "app payload",
				"outbound": "direct_with_fragment",
				"package_name": ["com.example.app"],
				"process_name": ["example.exe"],
				"process_path": ["C:\\Program Files\\Example\\example.exe"],
				"network": "udp",
				"port_range": ["443", "8000:9000"],
				"source_port_range": ["10000:11000"],
				"protocol": ["quic", "dns"],
				"ip_cidr": ["203.0.113.0/24"],
				"source_ip_cidr": ["192.0.2.0/24"],
				"domain": ["login.example.com"],
				"domain_suffix": [".example.org"],
				"domain_keyword": ["captcha"],
				"domain_regex": ["^assets\\d+\\.example\\.net$"]
			}, {
				"enabled": true,
				"name": "default enums",
				"protocol": ["tls"],
				"domain": ["default.example"]
			}, {
				"name": "disabled default",
				"domain": ["disabled.example"]
			}]
		}
	}`)

	var got HiddifyOptions
	if err := json.Unmarshal(payload, &got); err != nil {
		t.Fatalf("unmarshal app settings payload: %v\npayload: %s", err, payload)
	}
	if got.Region != "cn" {
		t.Fatalf("region = %q, want cn", got.Region)
	}
	if len(got.Rules) != len(wantRules) {
		t.Fatalf("decoded %d rules, want %d", len(got.Rules), len(wantRules))
	}
	for index, wantRule := range wantRules {
		if !proto.Equal(&got.Rules[index], wantRule) {
			t.Fatalf("decoded rule %d mismatch:\n got: %#v\nwant: %#v", index, &got.Rules[index], wantRule)
		}
	}
}

func TestHiddifyOptionsRouteRuleSetReachesUnsupportedContractBoundary(t *testing.T) {
	payload := []byte(`{
		"route-rule": {"rules": [{
			"enabled": true,
			"name": "remote list",
			"rule_set": ["https://example.com/rules.srs"],
			"domain": ["example.com"]
		}]}
	}`)
	var got HiddifyOptions
	if err := json.Unmarshal(payload, &got); err != nil {
		t.Fatalf("decode route-rule rule_set ProtoJSON: %v", err)
	}
	if len(got.Rules) != 1 || !reflect.DeepEqual(got.Rules[0].RuleSets, []string{"https://example.com/rules.srs"}) {
		t.Fatalf("rule_set did not reach the config boundary: %#v", got.Rules)
	}
	_, _, err := buildUserRules(got.Rules, DefaultHiddifyOptions())
	if err == nil || !strings.Contains(err.Error(), "unsupported-contract") {
		t.Fatalf("error = %v, want explicit unsupported rule_set contract", err)
	}
}

func TestHiddifyOptionsRouteRuleTakesPrecedenceOverLegacyRules(t *testing.T) {
	payload := []byte(`{
		"rules": "stale legacy data that must not be decoded",
		"route-rule": {
			"rules": [{
				"list_order": 2,
				"enabled": true,
				"name": "modern",
				"outbound": "direct",
				"domain": ["modern.example"]
			}]
		}
	}`)

	var got HiddifyOptions
	if err := json.Unmarshal(payload, &got); err != nil {
		t.Fatalf("unmarshal settings with authoritative route-rule: %v", err)
	}
	if len(got.Rules) != 1 || got.Rules[0].Name != "modern" || got.Rules[0].Outbound != Outbound_direct {
		t.Fatalf("route-rule did not replace legacy rules: %#v", got.Rules)
	}
}

func TestHiddifyOptionsKeepsGeneratedTopLevelRulesCompatibility(t *testing.T) {
	want := HiddifyOptions{
		Region: "us",
		Rules: []Rule{{
			ListOrder:      4,
			Enabled:        true,
			Name:           "legacy",
			Outbound:       Outbound_direct,
			DomainSuffixes: []string{".legacy.example"},
		}},
	}
	payload, err := json.Marshal(want)
	if err != nil {
		t.Fatalf("marshal legacy settings: %v", err)
	}

	var got HiddifyOptions
	if err := json.Unmarshal(payload, &got); err != nil {
		t.Fatalf("unmarshal legacy settings: %v", err)
	}
	if got.Region != want.Region || len(got.Rules) != 1 || !proto.Equal(&got.Rules[0], &want.Rules[0]) {
		t.Fatalf("legacy settings mismatch:\n got: %#v\nwant: %#v", got, want)
	}
}

func TestHiddifyOptionsGeneratedTopLevelRuleShapeEdges(t *testing.T) {
	var emptyObject HiddifyOptions
	if err := json.Unmarshal([]byte(`{"rules":[{}]}`), &emptyObject); err != nil {
		t.Fatalf("decode empty generated rule: %v", err)
	}
	if len(emptyObject.Rules) != 1 || emptyObject.Rules[0].Enabled {
		t.Fatalf("empty generated rule was not preserved as disabled: %#v", emptyObject.Rules)
	}

	for name, payload := range map[string]string{
		"null element":  `{"rules":[null]}`,
		"mixed schemas": `{"rules":[{"domains":"full:legacy.example"},{"enabled":true,"domains":["generated.example"]}]}`,
	} {
		t.Run(name, func(t *testing.T) {
			var got HiddifyOptions
			if err := json.Unmarshal([]byte(payload), &got); err == nil {
				t.Fatalf("payload unexpectedly decoded: %#v", got.Rules)
			}
		})
	}
}

func TestHiddifyOptionsDecodesHistoricalLegacyRules(t *testing.T) {
	payload := []byte(`{
		"rules": [{
			"rule-set-url": "",
			"domains": "full:Login.Example.COM,domain:.Example.ORG,regexp:^Assets[0-9]+\\.Example\\.NET$,keyword:CAPTCHA",
			"ip": "203.0.113.0/24",
			"port": "443,8000:9000",
			"network": "tcp",
			"protocol": "tls,http",
			"outbound": "bypass"
		}]
	}`)

	var got HiddifyOptions
	if err := json.Unmarshal(payload, &got); err != nil {
		t.Fatalf("unmarshal historical legacy rules: %v", err)
	}
	if len(got.Rules) != 1 {
		t.Fatalf("decoded %d legacy rules, want 1", len(got.Rules))
	}
	rule := &got.Rules[0]
	if !rule.Enabled || rule.ListOrder != 0 || rule.Name != "legacy rule 1" || rule.Outbound != Outbound_direct || rule.Network != Network_tcp {
		t.Fatalf("legacy metadata mismatch: %#v", rule)
	}
	if !reflect.DeepEqual(rule.Domains, []string{"login.example.com"}) ||
		!reflect.DeepEqual(rule.DomainSuffixes, []string{".example.org"}) ||
		!reflect.DeepEqual(rule.DomainRegexes, []string{`^assets[0-9]+\.example\.net$`}) ||
		!reflect.DeepEqual(rule.DomainKeywords, []string{"captcha"}) ||
		!reflect.DeepEqual(rule.IpCidrs, []string{"203.0.113.0/24"}) ||
		!reflect.DeepEqual(rule.PortRanges, []string{"443", "8000:9000"}) ||
		!reflect.DeepEqual(rule.Protocols, []Protocol{Protocol_tls, Protocol_http}) {
		t.Fatalf("legacy selector conversion mismatch: %#v", rule)
	}
}

func TestHiddifyOptionsEmptyHistoricalRulesClearExistingRules(t *testing.T) {
	got := HiddifyOptions{Rules: []Rule{{Enabled: true, Name: "stale"}}}
	if err := json.Unmarshal([]byte(`{"rules":[]}`), &got); err != nil {
		t.Fatalf("unmarshal empty historical rules: %v", err)
	}
	if len(got.Rules) != 0 {
		t.Fatalf("historical rules did not clear existing values: %#v", got.Rules)
	}
}

func TestHiddifyOptionsRejectsUnsupportedHistoricalSelectors(t *testing.T) {
	for name, payload := range map[string]string{
		"rule set URL": `{"rules":[{"rule-set-url":"https://example.com/rules.srs","outbound":"proxy"}]}`,
		"geosite":      `{"rules":[{"domains":"geosite:google","outbound":"proxy"}]}`,
		"geoip":        `{"rules":[{"ip":"geoip:cn","outbound":"bypass"}]}`,
	} {
		t.Run(name, func(t *testing.T) {
			var got HiddifyOptions
			err := json.Unmarshal([]byte(payload), &got)
			if err == nil || !strings.Contains(err.Error(), "unsupported-contract") {
				t.Fatalf("error = %v, want explicit unsupported legacy contract", err)
			}
		})
	}
}

func TestHiddifyOptionsRouteRulePreservesDefaults(t *testing.T) {
	got := DefaultHiddifyOptions()
	if err := json.Unmarshal([]byte(`{"region":"cn","route-rule":{}}`), got); err != nil {
		t.Fatalf("unmarshal settings over defaults: %v", err)
	}
	if got.Region != "cn" || got.MixedPort != 12334 || got.DirectDnsAddress != "1.1.1.1" || !got.EnableNTP {
		t.Fatalf("default fields were not preserved: %#v", got)
	}
}

func TestHiddifyOptionsEmptyRouteRuleClearsExistingRules(t *testing.T) {
	for _, payload := range []string{
		`{"route-rule": {}}`,
		`{"route-rule": {"rules": []}}`,
	} {
		t.Run(payload, func(t *testing.T) {
			got := HiddifyOptions{Rules: []Rule{{Enabled: true, Name: "stale", Domains: []string{"stale.example"}}}}
			if err := json.Unmarshal([]byte(payload), &got); err != nil {
				t.Fatalf("unmarshal empty route-rule: %v", err)
			}
			if len(got.Rules) != 0 {
				t.Fatalf("rules were not cleared: %#v", got.Rules)
			}
		})
	}
}

func TestHiddifyOptionsRejectsMalformedRouteRule(t *testing.T) {
	tests := map[string]string{
		"null route-rule":           `{"route-rule": null}`,
		"non-object route-rule":     `{"route-rule": []}`,
		"unknown envelope field":    `{"route-rule": {"unknown": true}}`,
		"null rules":                `{"route-rule": {"rules": null}}`,
		"non-array rules":           `{"route-rule": {"rules": {}}}`,
		"null rule":                 `{"route-rule": {"rules": [null]}}`,
		"unknown rule field":        `{"route-rule": {"rules": [{"enabled": true, "domain": ["example.com"], "mystery": true}]}}`,
		"unknown outbound name":     `{"route-rule": {"rules": [{"enabled": true, "outbound": "tunnel", "domain": ["example.com"]}]}}`,
		"unknown outbound number":   `{"route-rule": {"rules": [{"enabled": true, "outbound": 99, "domain": ["example.com"]}]}}`,
		"unknown network number":    `{"route-rule": {"rules": [{"enabled": true, "network": 99, "domain": ["example.com"]}]}}`,
		"unknown protocol number":   `{"route-rule": {"rules": [{"enabled": true, "protocol": [99], "domain": ["example.com"]}]}}`,
		"wrong repeated field type": `{"route-rule": {"rules": [{"enabled": true, "domain": "example.com"}]}}`,
	}

	for name, payload := range tests {
		t.Run(name, func(t *testing.T) {
			var got HiddifyOptions
			err := json.Unmarshal([]byte(payload), &got)
			if err == nil {
				t.Fatalf("expected malformed route-rule to fail, got %#v", got.Rules)
			}
			if !strings.Contains(err.Error(), "route-rule") {
				t.Fatalf("error lacks route-rule context: %v", err)
			}
		})
	}
}
