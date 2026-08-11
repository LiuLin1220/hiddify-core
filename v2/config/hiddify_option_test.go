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
)

func TestHiddifyOptionsDecodesAppRouteRuleProtoJSONGolden(t *testing.T) {
	fixture, err := os.ReadFile("testdata/route_rule_proto3.json")
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(fixture)
	if got, want := hex.EncodeToString(sum[:]), "e932a74d1f1dd6883b8f40c5dc97a407829435caf955eaf2e258fa164cfa6e37"; got != want {
		t.Fatalf("fixture SHA-256 = %s, want %s", got, want)
	}

	options := DefaultHiddifyOptions()
	payload := fmt.Sprintf(`{"region":"cn","route-rule":%s}`, fixture)
	if err := json.Unmarshal([]byte(payload), options); err != nil {
		t.Fatalf("decode app ProtoJSON golden: %v", err)
	}
	if options.Region != "cn" {
		t.Fatalf("region = %q, want cn", options.Region)
	}
	if len(options.Rules) != 4 {
		t.Fatalf("decoded %d rules, want 4", len(options.Rules))
	}

	complete := &options.Rules[0]
	if complete.ListOrder != 7 || !complete.Enabled || complete.Name != "complete-rule" || complete.Outbound != Outbound_direct_with_fragment || complete.Network != Network_udp {
		t.Fatalf("complete scalar fields = %#v", complete)
	}
	if !reflect.DeepEqual(complete.RuleSets, []string{"geosite-google", "geoip-private"}) ||
		!reflect.DeepEqual(complete.PackageNames, []string{"com.example.browser"}) ||
		!reflect.DeepEqual(complete.ProcessNames, []string{"browser"}) ||
		!reflect.DeepEqual(complete.ProcessPaths, []string{"/usr/bin/browser"}) ||
		!reflect.DeepEqual(complete.PortRanges, []string{"443", "1000:2000"}) ||
		!reflect.DeepEqual(complete.SourcePortRanges, []string{"53000:53999"}) ||
		!reflect.DeepEqual(complete.Protocols, []Protocol{Protocol_tls, Protocol_http, Protocol_quic, Protocol_stun, Protocol_dns, Protocol_bittorrent}) ||
		!reflect.DeepEqual(complete.IpCidrs, []string{"203.0.113.0/24", "2001:db8::/32"}) ||
		!reflect.DeepEqual(complete.SourceIpCidrs, []string{"192.0.2.10/32"}) ||
		!reflect.DeepEqual(complete.Domains, []string{"accounts.example.com"}) ||
		!reflect.DeepEqual(complete.DomainSuffixes, []string{"example.net"}) ||
		!reflect.DeepEqual(complete.DomainKeywords, []string{"telemetry"}) ||
		!reflect.DeepEqual(complete.DomainRegexes, []string{`^api[0-9]+\.example\.org$`}) {
		t.Fatalf("complete repeated fields = %#v", complete)
	}

	explicitDefaults := &options.Rules[1]
	if explicitDefaults.ListOrder != 0 || explicitDefaults.Enabled || explicitDefaults.Name != "" || explicitDefaults.Outbound != Outbound_proxy || explicitDefaults.Network != Network_all || !reflect.DeepEqual(explicitDefaults.Protocols, []Protocol{Protocol_tls}) {
		t.Fatalf("explicit defaults = %#v", explicitDefaults)
	}
	if options.Rules[2].Name != "omitted-defaults" || options.Rules[2].Outbound != Outbound_proxy || options.Rules[2].Network != Network_all {
		t.Fatalf("omitted defaults rule = %#v", &options.Rules[2])
	}
	if options.Rules[3].Outbound != Outbound_proxy || options.Rules[3].Network != Network_all {
		t.Fatalf("empty rule defaults = %#v", &options.Rules[3])
	}
}

func TestHiddifyOptionsKeepsGeneratedGoRulesShape(t *testing.T) {
	for _, field := range []string{"rules", "Rules", "RULES", "rUlEs"} {
		t.Run(field, func(t *testing.T) {
			var options HiddifyOptions
			payload := fmt.Sprintf(`{"%s":[{"list_order":4,"enabled":true,"outbound":1,"network":0,"protocols":[0],"domains":["generated.example"]}]}`, field)
			if err := json.Unmarshal([]byte(payload), &options); err != nil {
				t.Fatalf("decode generated-Go rules: %v", err)
			}
			if len(options.Rules) != 1 {
				t.Fatalf("decoded %d rules, want 1", len(options.Rules))
			}
			rule := &options.Rules[0]
			if rule.ListOrder != 4 || !rule.Enabled || rule.Outbound != Outbound_direct || rule.Network != Network_all || !reflect.DeepEqual(rule.Protocols, []Protocol{Protocol_tls}) || !reflect.DeepEqual(rule.Domains, []string{"generated.example"}) {
				t.Fatalf("generated-Go rule = %#v", rule)
			}
		})
	}
}

func TestHiddifyOptionsWithoutRouteRuleKeepsExistingRulesOverlay(t *testing.T) {
	options := DefaultHiddifyOptions()
	options.Region = "other"
	options.Rules = []Rule{{Enabled: true, Name: "existing", Domains: []string{"existing.example"}}}
	beforeRule := &options.Rules[0]

	if err := json.Unmarshal([]byte(`{"region":"cn"}`), options); err != nil {
		t.Fatal(err)
	}
	if options.Region != "cn" {
		t.Fatalf("region = %q, want cn", options.Region)
	}
	if len(options.Rules) != 1 || &options.Rules[0] != beforeRule || options.Rules[0].Name != "existing" || !reflect.DeepEqual(options.Rules[0].Domains, []string{"existing.example"}) {
		t.Fatalf("existing rules overlay changed: %#v", options.Rules)
	}
}

func TestHiddifyOptionsRejectsConflictingRuleRepresentations(t *testing.T) {
	for _, field := range []string{"rules", "Rules", "RULES", "rUlEs"} {
		t.Run(field, func(t *testing.T) {
			options := DefaultHiddifyOptions()
			payload := fmt.Sprintf(`{"%s":[],"route-rule":{}}`, field)
			err := json.Unmarshal([]byte(payload), options)
			if err == nil || !strings.Contains(err.Error(), "conflicts") {
				t.Fatalf("conflict error = %v", err)
			}
		})
	}
}

func TestHiddifyOptionsEmptyRouteRuleClearsRules(t *testing.T) {
	for _, payload := range []string{
		`{"route-rule":{}}`,
		`{"route-rule":{"rules":[]}}`,
	} {
		t.Run(payload, func(t *testing.T) {
			options := DefaultHiddifyOptions()
			options.Rules = []Rule{{Enabled: true, Domains: []string{"stale.example"}}}
			if err := json.Unmarshal([]byte(payload), options); err != nil {
				t.Fatal(err)
			}
			if options.Rules == nil || len(options.Rules) != 0 {
				t.Fatalf("rules = %#v, want a non-nil empty slice", options.Rules)
			}
			if options.MixedPort != 12334 {
				t.Fatalf("default mixed port changed to %d", options.MixedPort)
			}
		})
	}
}

func TestHiddifyOptionsRejectsNonCanonicalRouteRuleJSON(t *testing.T) {
	tests := map[string]string{
		"null envelope":           `{"route-rule":null}`,
		"array envelope":          `{"route-rule":[]}`,
		"unknown envelope field":  `{"route-rule":{"unknown":true}}`,
		"null rules":              `{"route-rule":{"rules":null}}`,
		"object rules":            `{"route-rule":{"rules":{}}}`,
		"null rule":               `{"route-rule":{"rules":[null]}}`,
		"camelCase alias":         `{"route-rule":{"rules":[{"listOrder":1}]}}`,
		"plural generated-Go key": `{"route-rule":{"rules":[{"domains":["example.com"]}]}}`,
		"unknown rule field":      `{"route-rule":{"rules":[{"mystery":true}]}}`,
		"numeric outbound":        `{"route-rule":{"rules":[{"outbound":1}]}}`,
		"numeric network":         `{"route-rule":{"rules":[{"network":1}]}}`,
		"numeric protocol":        `{"route-rule":{"rules":[{"protocol":[0]}]}}`,
		"unknown outbound":        `{"route-rule":{"rules":[{"outbound":"tunnel"}]}}`,
		"unknown network":         `{"route-rule":{"rules":[{"network":"icmp"}]}}`,
		"unknown protocol":        `{"route-rule":{"rules":[{"protocol":["smtp"]}]}}`,
		"null canonical field":    `{"route-rule":{"rules":[{"domain":null}]}}`,
	}
	for name, payload := range tests {
		t.Run(name, func(t *testing.T) {
			original := DefaultHiddifyOptions()
			original.Region = "unchanged"
			original.Rules = []Rule{{Enabled: true, Name: "unchanged", Domains: []string{"unchanged.example"}}}
			beforeRegion := original.Region
			beforeRule := &original.Rules[0]
			err := json.Unmarshal([]byte(payload), original)
			if err == nil {
				t.Fatalf("expected %s to fail", payload)
			}
			if !strings.Contains(err.Error(), "route-rule") {
				t.Fatalf("error lacks route-rule context: %v", err)
			}
			if original.Region != beforeRegion || len(original.Rules) != 1 || &original.Rules[0] != beforeRule || original.Rules[0].Name != "unchanged" {
				t.Fatalf("receiver changed after error: %#v", original)
			}
		})
	}
}

func TestHiddifyOptionsRouteRuleWireErrorsIncludeRuleName(t *testing.T) {
	tests := map[string]string{
		"unknown field":      `{"name":"named-rule","mystery":true}`,
		"null field":         `{"name":"named-rule","domain":null}`,
		"numeric enum":       `{"name":"named-rule","outbound":1}`,
		"unknown enum":       `{"name":"named-rule","outbound":"tunnel"}`,
		"repeated type":      `{"name":"named-rule","domain":"example.com"}`,
		"enum repeated type": `{"name":"named-rule","protocol":"tls"}`,
	}
	for name, ruleJSON := range tests {
		t.Run(name, func(t *testing.T) {
			payload := fmt.Sprintf(`{"route-rule":{"rules":[%s]}}`, ruleJSON)
			err := json.Unmarshal([]byte(payload), DefaultHiddifyOptions())
			if err == nil {
				t.Fatalf("expected %s to fail", payload)
			}
			for _, expected := range []string{"route-rule.rules[0]", "named-rule"} {
				if !strings.Contains(err.Error(), expected) {
					t.Fatalf("error %q lacks %q", err, expected)
				}
			}
		})
	}
}

func TestHiddifyOptionsRepeatedStringElementErrorsIncludeIndexAndPreserveReceiver(t *testing.T) {
	fields := []string{
		"rule_set",
		"package_name",
		"process_name",
		"process_path",
		"port_range",
		"source_port_range",
		"ip_cidr",
		"source_ip_cidr",
		"domain",
		"domain_suffix",
		"domain_keyword",
		"domain_regex",
	}
	invalidElements := map[string]string{
		"null":   "null",
		"number": "42",
	}

	for _, field := range fields {
		for name, invalidElement := range invalidElements {
			t.Run(field+"/"+name, func(t *testing.T) {
				options := DefaultHiddifyOptions()
				options.Region = "unchanged"
				options.Rules = []Rule{{Enabled: true, Name: "unchanged", Domains: []string{"unchanged.example"}}}
				beforeRule := &options.Rules[0]
				payload := fmt.Sprintf(`{"region":"changed","route-rule":{"rules":[{"name":"named-rule","%s":["valid",%s]}]}}`, field, invalidElement)

				err := json.Unmarshal([]byte(payload), options)
				if err == nil {
					t.Fatalf("expected %s to fail", payload)
				}
				for _, expected := range []string{"route-rule.rules[0]", "named-rule", field + "[1]"} {
					if !strings.Contains(err.Error(), expected) {
						t.Fatalf("error %q lacks %q", err, expected)
					}
				}
				if options.Region != "unchanged" || len(options.Rules) != 1 || &options.Rules[0] != beforeRule || options.Rules[0].Name != "unchanged" {
					t.Fatalf("receiver changed after error: %#v", options)
				}
			})
		}
	}
}

func TestHiddifyOptionsProtocolElementErrorsIncludeIndexAndPreserveReceiver(t *testing.T) {
	tests := map[string]string{
		"null":         "null",
		"number":       "42",
		"unknown enum": `"smtp"`,
	}
	for name, invalidElement := range tests {
		t.Run(name, func(t *testing.T) {
			options := DefaultHiddifyOptions()
			options.Region = "unchanged"
			options.Rules = []Rule{{Enabled: true, Name: "unchanged", Domains: []string{"unchanged.example"}}}
			beforeRule := &options.Rules[0]
			payload := fmt.Sprintf(`{"region":"changed","route-rule":{"rules":[{"name":"named-rule","protocol":["tls",%s]}]}}`, invalidElement)

			err := json.Unmarshal([]byte(payload), options)
			if err == nil {
				t.Fatalf("expected %s to fail", payload)
			}
			for _, expected := range []string{"route-rule.rules[0]", "named-rule", "protocol[1]"} {
				if !strings.Contains(err.Error(), expected) {
					t.Fatalf("error %q lacks %q", err, expected)
				}
			}
			if options.Region != "unchanged" || len(options.Rules) != 1 || &options.Rules[0] != beforeRule || options.Rules[0].Name != "unchanged" {
				t.Fatalf("receiver changed after error: %#v", options)
			}
		})
	}
}

func TestHiddifyOptionsRepeatedFieldsMustBeArrays(t *testing.T) {
	for _, field := range append(append([]string{}, canonicalRouteRuleRepeatedStringFields...), "protocol") {
		t.Run(field, func(t *testing.T) {
			payload := fmt.Sprintf(`{"route-rule":{"rules":[{"name":"named-rule","%s":"not-an-array"}]}}`, field)
			err := json.Unmarshal([]byte(payload), DefaultHiddifyOptions())
			if err == nil {
				t.Fatalf("expected %s to fail", payload)
			}
			for _, expected := range []string{"route-rule.rules[0]", "named-rule", field, "array"} {
				if !strings.Contains(err.Error(), expected) {
					t.Fatalf("error %q lacks %q", err, expected)
				}
			}
		})
	}
}
