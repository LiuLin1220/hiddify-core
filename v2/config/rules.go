package config

import (
	"fmt"
	"sort"
	"strconv"
	"strings"

	C "github.com/sagernet/sing-box/constant"
	sdns "github.com/sagernet/sing-box/dns"
	"github.com/sagernet/sing-box/option"
	N "github.com/sagernet/sing/common/network"
)

func validateRuleEnums(rule *Rule) error {
	if _, known := Outbound_name[int32(rule.Outbound)]; !known {
		return fmt.Errorf("unknown outbound enum value %d", rule.Outbound)
	}
	if _, known := Network_name[int32(rule.Network)]; !known {
		return fmt.Errorf("unknown network enum value %d", rule.Network)
	}
	for index, protocol := range rule.Protocols {
		if _, known := Protocol_name[int32(protocol)]; !known {
			return fmt.Errorf("unknown protocol enum value %d at protocol[%d]", protocol, index)
		}
	}
	return nil
}

func buildUserRules(rules []Rule, hopt *HiddifyOptions) ([]option.Rule, []option.DefaultDNSRule, error) {
	enabledRules := make([]*Rule, 0, len(rules))
	for index := range rules {
		if rules[index].Enabled {
			enabledRules = append(enabledRules, &rules[index])
		}
	}
	sort.SliceStable(enabledRules, func(i, j int) bool {
		return enabledRules[i].ListOrder < enabledRules[j].ListOrder
	})

	routeRules := make([]option.Rule, 0, len(enabledRules))
	dnsRules := make([]option.DefaultDNSRule, 0, len(enabledRules))
	for _, rule := range enabledRules {
		context := userRuleContext(rule)
		if err := validateRuleEnums(rule); err != nil {
			return nil, nil, fmt.Errorf("%s: %w", context, err)
		}
		if len(rule.RuleSets) > 0 {
			return nil, nil, fmt.Errorf("%s: unsupported-contract: rule_set is ambiguous between a URL and a rule-set name", context)
		}

		rawRouteRule, err := makeRawUserRouteRule(rule)
		if err != nil {
			return nil, nil, fmt.Errorf("%s: %w", context, err)
		}
		if !hasUserRuleMatcher(rawRouteRule) {
			return nil, nil, fmt.Errorf("%s: enabled rule has no effective match condition", context)
		}

		routeAction, dnsAction, err := makeUserRuleActions(rule.Outbound, hopt)
		if err != nil {
			return nil, nil, fmt.Errorf("%s: %w", context, err)
		}
		routeRules = append(routeRules, option.Rule{
			Type: C.RuleTypeDefault,
			DefaultOptions: option.DefaultRule{
				RawDefaultRule: rawRouteRule,
				RuleAction:     routeAction,
			},
		})

		if hasDomainMatcher(rawRouteRule) {
			dnsRules = append(dnsRules, option.DefaultDNSRule{
				RawDefaultDNSRule: option.RawDefaultDNSRule{
					Domain:        cloneStrings(rawRouteRule.Domain),
					DomainSuffix:  cloneStrings(rawRouteRule.DomainSuffix),
					DomainKeyword: cloneStrings(rawRouteRule.DomainKeyword),
					DomainRegex:   cloneStrings(rawRouteRule.DomainRegex),
				},
				DNSRuleAction: dnsAction,
			})
		}
	}

	return routeRules, dnsRules, nil
}

func userRuleContext(rule *Rule) string {
	if rule.Name != "" {
		return fmt.Sprintf("route rule %q (list_order=%d)", rule.Name, rule.ListOrder)
	}
	return fmt.Sprintf("route rule at list_order=%d", rule.ListOrder)
}

func makeRawUserRouteRule(rule *Rule) (option.RawDefaultRule, error) {
	rawRule := option.RawDefaultRule{}
	stringFields := []struct {
		name   string
		values []string
		target func([]string)
	}{
		{"package_name", rule.PackageNames, func(values []string) { rawRule.PackageName = values }},
		{"process_name", rule.ProcessNames, func(values []string) { rawRule.ProcessName = values }},
		{"process_path", rule.ProcessPaths, func(values []string) { rawRule.ProcessPath = values }},
		{"ip_cidr", rule.IpCidrs, func(values []string) { rawRule.IPCIDR = values }},
		{"source_ip_cidr", rule.SourceIpCidrs, func(values []string) { rawRule.SourceIPCIDR = values }},
		{"domain", rule.Domains, func(values []string) { rawRule.Domain = values }},
		{"domain_suffix", rule.DomainSuffixes, func(values []string) { rawRule.DomainSuffix = values }},
		{"domain_keyword", rule.DomainKeywords, func(values []string) { rawRule.DomainKeyword = values }},
		{"domain_regex", rule.DomainRegexes, func(values []string) { rawRule.DomainRegex = values }},
	}
	for _, field := range stringFields {
		values, err := validateAndCloneStrings(field.name, field.values)
		if err != nil {
			return option.RawDefaultRule{}, err
		}
		field.target(values)
	}
	ports, portRanges, err := parsePortSelectors("port_range", rule.PortRanges)
	if err != nil {
		return option.RawDefaultRule{}, err
	}
	rawRule.Port = ports
	rawRule.PortRange = portRanges
	sourcePorts, sourcePortRanges, err := parsePortSelectors("source_port_range", rule.SourcePortRanges)
	if err != nil {
		return option.RawDefaultRule{}, err
	}
	rawRule.SourcePort = sourcePorts
	rawRule.SourcePortRange = sourcePortRanges

	switch rule.Network {
	case Network_all:
		// An omitted network condition means both TCP and UDP in sing-box.
	case Network_tcp:
		rawRule.Network = []string{N.NetworkTCP}
	case Network_udp:
		rawRule.Network = []string{N.NetworkUDP}
	default:
		return option.RawDefaultRule{}, fmt.Errorf("unknown network enum value %d", rule.Network)
	}

	for _, protocol := range rule.Protocols {
		switch protocol {
		case Protocol_tls:
			rawRule.Protocol = append(rawRule.Protocol, C.ProtocolTLS)
		case Protocol_http:
			rawRule.Protocol = append(rawRule.Protocol, C.ProtocolHTTP)
		case Protocol_quic:
			rawRule.Protocol = append(rawRule.Protocol, C.ProtocolQUIC)
		case Protocol_stun:
			rawRule.Protocol = append(rawRule.Protocol, C.ProtocolSTUN)
		case Protocol_dns:
			rawRule.Protocol = append(rawRule.Protocol, C.ProtocolDNS)
		case Protocol_bittorrent:
			rawRule.Protocol = append(rawRule.Protocol, C.ProtocolBitTorrent)
		default:
			return option.RawDefaultRule{}, fmt.Errorf("unknown protocol enum value %d", protocol)
		}
	}

	return rawRule, nil
}

func hasUserRuleMatcher(rule option.RawDefaultRule) bool {
	return len(rule.PackageName) > 0 ||
		len(rule.ProcessName) > 0 ||
		len(rule.ProcessPath) > 0 ||
		len(rule.Network) > 0 ||
		len(rule.Port) > 0 ||
		len(rule.PortRange) > 0 ||
		len(rule.SourcePort) > 0 ||
		len(rule.SourcePortRange) > 0 ||
		len(rule.Protocol) > 0 ||
		len(rule.IPCIDR) > 0 ||
		len(rule.SourceIPCIDR) > 0 ||
		len(rule.Domain) > 0 ||
		len(rule.DomainSuffix) > 0 ||
		len(rule.DomainKeyword) > 0 ||
		len(rule.DomainRegex) > 0
}

func hasDomainMatcher(rule option.RawDefaultRule) bool {
	return len(rule.Domain) > 0 ||
		len(rule.DomainSuffix) > 0 ||
		len(rule.DomainKeyword) > 0 ||
		len(rule.DomainRegex) > 0
}

func makeUserRuleActions(outbound Outbound, hopt *HiddifyOptions) (option.RuleAction, option.DNSRuleAction, error) {
	var outboundTag string
	var dnsServer string
	var dnsStrategy option.DomainStrategy
	var tlsFragment bool

	switch outbound {
	case Outbound_proxy:
		outboundTag = OutboundMainDetour
		dnsServer = DNSMultiRemoteTag
		dnsStrategy = hopt.RemoteDnsDomainStrategy
	case Outbound_direct:
		outboundTag = OutboundDirectTag
		dnsServer = DNSMultiDirectTag
		dnsStrategy = hopt.DirectDnsDomainStrategy
	case Outbound_direct_with_fragment:
		outboundTag = OutboundDirectFragmentTag
		dnsServer = DNSMultiDirectTag
		dnsStrategy = hopt.DirectDnsDomainStrategy
		tlsFragment = true
	case Outbound_block:
		rejectRCode := option.DNSRCode(sdns.RcodeRefused)
		return option.RuleAction{
				Action: C.RuleActionTypeReject,
				RejectOptions: option.RejectActionOptions{
					Method: C.RuleActionRejectMethodDefault,
				},
			}, option.DNSRuleAction{
				Action: C.RuleActionTypePredefined,
				PredefinedOptions: option.DNSRouteActionPredefined{
					Rcode: &rejectRCode,
				},
			}, nil
	default:
		return option.RuleAction{}, option.DNSRuleAction{}, fmt.Errorf("unknown outbound enum value %d", outbound)
	}

	return option.RuleAction{
			Action: C.RuleActionTypeRoute,
			RouteOptions: option.RouteActionOptions{
				Outbound: outboundTag,
				RawRouteOptionsActionOptions: option.RawRouteOptionsActionOptions{
					TLSFragment: tlsFragment,
				},
			},
		}, option.DNSRuleAction{
			Action: C.RuleActionTypeRoute,
			RouteOptions: option.DNSRouteActionOptions{
				Server:         dnsServer,
				Strategy:       dnsStrategy,
				RewriteTTL:     &DEFAULT_DNS_TTL,
				BypassIfFailed: false,
			},
		}, nil
}

func cloneStrings(values []string) []string {
	if len(values) == 0 {
		return nil
	}
	return append([]string(nil), values...)
}

func validateAndCloneStrings(field string, values []string) ([]string, error) {
	for index, value := range values {
		if strings.TrimSpace(value) == "" {
			return nil, fmt.Errorf("%s[%d] must not be empty", field, index)
		}
	}
	return cloneStrings(values), nil
}

func parsePortSelectors(field string, values []string) ([]uint16, []string, error) {
	ports := make([]uint16, 0, len(values))
	ranges := make([]string, 0, len(values))
	for index, value := range values {
		if strings.TrimSpace(value) != value || value == "" {
			return nil, nil, fmt.Errorf("%s[%d] must be a port or start:end range without surrounding whitespace", field, index)
		}
		if !strings.Contains(value, ":") {
			port, err := parseRulePort(value)
			if err != nil {
				return nil, nil, fmt.Errorf("%s[%d]: %w", field, index, err)
			}
			ports = append(ports, port)
			continue
		}
		if strings.Count(value, ":") != 1 {
			return nil, nil, fmt.Errorf("%s[%d]: invalid port range %q", field, index, value)
		}
		bounds := strings.SplitN(value, ":", 2)
		start, err := parseRulePort(bounds[0])
		if err != nil {
			return nil, nil, fmt.Errorf("%s[%d] range start: %w", field, index, err)
		}
		end, err := parseRulePort(bounds[1])
		if err != nil {
			return nil, nil, fmt.Errorf("%s[%d] range end: %w", field, index, err)
		}
		if start > end {
			return nil, nil, fmt.Errorf("%s[%d]: range start %d exceeds end %d", field, index, start, end)
		}
		ranges = append(ranges, value)
	}
	return ports, ranges, nil
}

func parseRulePort(value string) (uint16, error) {
	parsed, err := strconv.ParseUint(value, 10, 16)
	if err != nil || parsed == 0 {
		return 0, fmt.Errorf("invalid port %q", value)
	}
	return uint16(parsed), nil
}
