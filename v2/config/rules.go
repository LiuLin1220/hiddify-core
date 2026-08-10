package config

import (
	"fmt"
	"net/netip"
	"regexp"
	"sort"
	"strconv"
	"strings"

	mDNS "github.com/miekg/dns"
	C "github.com/sagernet/sing-box/constant"
	sdns "github.com/sagernet/sing-box/dns"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/json/badoption"
	N "github.com/sagernet/sing/common/network"
)

type userRuleKind uint8

const (
	userRuleDomain userRuleKind = iota
	userRuleNonDomain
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

// ValidateHiddifyRouteRules validates the enabled app rules without depending on
// an input profile or mutating the supplied options.
func ValidateHiddifyRouteRules(options *HiddifyOptions) error {
	if options == nil {
		return fmt.Errorf("hiddify options must not be nil")
	}
	for _, rule := range sortedEnabledUserRules(options.Rules) {
		if _, _, err := makeRawUserRouteRule(rule); err != nil {
			return fmt.Errorf("%s: %w", userRuleContext(rule), err)
		}
	}
	return nil
}

func buildUserRules(rules []Rule, hopt *HiddifyOptions, mainDetour string) ([]option.Rule, []option.DefaultDNSRule, error) {
	routeRules := make([]option.Rule, 0, len(rules))
	dnsRules := make([]option.DefaultDNSRule, 0, len(rules))
	for _, rule := range sortedEnabledUserRules(rules) {
		rawRouteRule, kind, err := makeRawUserRouteRule(rule)
		if err != nil {
			return nil, nil, fmt.Errorf("%s: %w", userRuleContext(rule), err)
		}
		routeAction, err := makeUserRouteAction(rule.Outbound, mainDetour)
		if err != nil {
			return nil, nil, fmt.Errorf("%s: %w", userRuleContext(rule), err)
		}
		routeRules = append(routeRules, option.Rule{
			Type: C.RuleTypeDefault,
			DefaultOptions: option.DefaultRule{
				RawDefaultRule: rawRouteRule,
				RuleAction:     routeAction,
			},
		})

		if kind == userRuleDomain {
			domainDNSRules, err := makeUserDomainDNSRules(rawRouteRule, rule.Outbound, hopt)
			if err != nil {
				return nil, nil, fmt.Errorf("%s: %w", userRuleContext(rule), err)
			}
			dnsRules = append(dnsRules, domainDNSRules...)
		}
	}
	return routeRules, dnsRules, nil
}

func sortedEnabledUserRules(rules []Rule) []*Rule {
	enabled := make([]*Rule, 0, len(rules))
	for index := range rules {
		if rules[index].Enabled {
			enabled = append(enabled, &rules[index])
		}
	}
	sort.SliceStable(enabled, func(i, j int) bool {
		return enabled[i].ListOrder < enabled[j].ListOrder
	})
	return enabled
}

func userRuleContext(rule *Rule) string {
	if rule.Name != "" {
		return fmt.Sprintf("route rule %q (list_order=%d)", rule.Name, rule.ListOrder)
	}
	return fmt.Sprintf("route rule at list_order=%d", rule.ListOrder)
}

func makeRawUserRouteRule(rule *Rule) (option.RawDefaultRule, userRuleKind, error) {
	if err := validateRuleEnums(rule); err != nil {
		return option.RawDefaultRule{}, 0, err
	}
	if len(rule.RuleSets) > 0 {
		return option.RawDefaultRule{}, 0, fmt.Errorf("unsupported-contract: rule_set is not supported")
	}

	rawRule := option.RawDefaultRule{}
	var err error
	if rawRule.PackageName, err = validateAndCloneStrings("package_name", rule.PackageNames); err != nil {
		return option.RawDefaultRule{}, 0, err
	}
	if rawRule.ProcessName, err = validateAndCloneStrings("process_name", rule.ProcessNames); err != nil {
		return option.RawDefaultRule{}, 0, err
	}
	if rawRule.ProcessPath, err = validateAndCloneStrings("process_path", rule.ProcessPaths); err != nil {
		return option.RawDefaultRule{}, 0, err
	}
	if rawRule.IPCIDR, err = validateIPSelectors("ip_cidr", rule.IpCidrs); err != nil {
		return option.RawDefaultRule{}, 0, err
	}
	if rawRule.SourceIPCIDR, err = validateIPSelectors("source_ip_cidr", rule.SourceIpCidrs); err != nil {
		return option.RawDefaultRule{}, 0, err
	}
	if rawRule.Domain, err = validateAndCloneStrings("domain", rule.Domains); err != nil {
		return option.RawDefaultRule{}, 0, err
	}
	if rawRule.DomainSuffix, err = validateAndCloneStrings("domain_suffix", rule.DomainSuffixes); err != nil {
		return option.RawDefaultRule{}, 0, err
	}
	if rawRule.DomainKeyword, err = validateAndCloneStrings("domain_keyword", rule.DomainKeywords); err != nil {
		return option.RawDefaultRule{}, 0, err
	}
	if rawRule.DomainRegex, err = validateDomainRegexes(rule.DomainRegexes); err != nil {
		return option.RawDefaultRule{}, 0, err
	}
	rawRule.Port, rawRule.PortRange, err = parsePortSelectors("port_range", rule.PortRanges)
	if err != nil {
		return option.RawDefaultRule{}, 0, err
	}
	rawRule.SourcePort, rawRule.SourcePortRange, err = parsePortSelectors("source_port_range", rule.SourcePortRanges)
	if err != nil {
		return option.RawDefaultRule{}, 0, err
	}

	switch rule.Network {
	case Network_all:
	case Network_tcp:
		rawRule.Network = []string{N.NetworkTCP}
	case Network_udp:
		rawRule.Network = []string{N.NetworkUDP}
	default:
		return option.RawDefaultRule{}, 0, fmt.Errorf("unknown network enum value %d", rule.Network)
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
			return option.RawDefaultRule{}, 0, fmt.Errorf("unknown protocol enum value %d", protocol)
		}
	}

	hasDomain := hasDomainMatcher(rawRule)
	hasNonDomain := hasNonDomainMatcher(rawRule)
	switch {
	case hasDomain && hasNonDomain:
		return option.RawDefaultRule{}, 0, fmt.Errorf("unsupported-contract: domain and non-domain matchers cannot be mixed")
	case hasDomain:
		return rawRule, userRuleDomain, nil
	case hasNonDomain:
		return rawRule, userRuleNonDomain, nil
	default:
		return option.RawDefaultRule{}, 0, fmt.Errorf("unsupported-contract: catch-all rules are not supported")
	}
}

func hasDomainMatcher(rule option.RawDefaultRule) bool {
	return len(rule.Domain) > 0 ||
		len(rule.DomainSuffix) > 0 ||
		len(rule.DomainKeyword) > 0 ||
		len(rule.DomainRegex) > 0
}

func hasNonDomainMatcher(rule option.RawDefaultRule) bool {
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
		len(rule.SourceIPCIDR) > 0
}

func makeUserRouteAction(outbound Outbound, mainDetour string) (option.RuleAction, error) {
	if outbound == Outbound_block {
		return option.RuleAction{
			Action: C.RuleActionTypeReject,
			RejectOptions: option.RejectActionOptions{
				Method: C.RuleActionRejectMethodDefault,
			},
		}, nil
	}

	var outboundTag string
	var tlsFragment bool
	switch outbound {
	case Outbound_proxy:
		if mainDetour == "" {
			return option.RuleAction{}, fmt.Errorf("proxy outbound has no active main detour")
		}
		outboundTag = mainDetour
	case Outbound_direct:
		outboundTag = OutboundDirectTag
	case Outbound_direct_with_fragment:
		outboundTag = OutboundDirectFragmentTag
		tlsFragment = true
	default:
		return option.RuleAction{}, fmt.Errorf("unknown outbound enum value %d", outbound)
	}
	return option.RuleAction{
		Action: C.RuleActionTypeRoute,
		RouteOptions: option.RouteActionOptions{
			Outbound: outboundTag,
			RawRouteOptionsActionOptions: option.RawRouteOptionsActionOptions{
				TLSFragment: tlsFragment,
			},
		},
	}, nil
}

func makeUserDomainDNSRules(routeRule option.RawDefaultRule, outbound Outbound, hopt *HiddifyOptions) ([]option.DefaultDNSRule, error) {
	matcher := option.RawDefaultDNSRule{
		Domain:        cloneStrings(routeRule.Domain),
		DomainSuffix:  cloneStrings(routeRule.DomainSuffix),
		DomainKeyword: cloneStrings(routeRule.DomainKeyword),
		DomainRegex:   cloneStrings(routeRule.DomainRegex),
	}

	switch outbound {
	case Outbound_proxy:
		rules := make([]option.DefaultDNSRule, 0, 2)
		if hopt.EnableFakeDNS {
			fakeMatcher := matcher
			fakeMatcher.QueryType = badoption.Listable[option.DNSQueryType]{
				option.DNSQueryType(mDNS.TypeA),
				option.DNSQueryType(mDNS.TypeAAAA),
			}
			rules = append(rules, option.DefaultDNSRule{
				RawDefaultDNSRule: fakeMatcher,
				DNSRuleAction:     makeUserDNSRouteAction(DNSFakeTag, hopt.RemoteDnsDomainStrategy, true),
			})
		}
		rules = append(rules, option.DefaultDNSRule{
			RawDefaultDNSRule: matcher,
			DNSRuleAction:     makeUserDNSRouteAction(DNSRemoteTag, hopt.RemoteDnsDomainStrategy, false),
		})
		return rules, nil
	case Outbound_direct, Outbound_direct_with_fragment:
		return []option.DefaultDNSRule{{
			RawDefaultDNSRule: matcher,
			DNSRuleAction:     makeUserDNSRouteAction(DNSDirectTag, hopt.DirectDnsDomainStrategy, false),
		}}, nil
	case Outbound_block:
		rcode := option.DNSRCode(sdns.RcodeRefused)
		return []option.DefaultDNSRule{{
			RawDefaultDNSRule: matcher,
			DNSRuleAction: option.DNSRuleAction{
				Action: C.RuleActionTypePredefined,
				PredefinedOptions: option.DNSRouteActionPredefined{
					Rcode: &rcode,
				},
			},
		}}, nil
	default:
		return nil, fmt.Errorf("unknown outbound enum value %d", outbound)
	}
}

func makeUserDNSRouteAction(server string, strategy option.DomainStrategy, disableCache bool) option.DNSRuleAction {
	return option.DNSRuleAction{
		Action: C.RuleActionTypeRoute,
		RouteOptions: option.DNSRouteActionOptions{
			Server:         server,
			Strategy:       strategy,
			DisableCache:   disableCache,
			RewriteTTL:     &DEFAULT_DNS_TTL,
			BypassIfFailed: false,
		},
	}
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
			return nil, fmt.Errorf("%s[%d] must not be blank", field, index)
		}
		if strings.TrimSpace(value) != value {
			return nil, fmt.Errorf("%s[%d] must not contain surrounding whitespace", field, index)
		}
	}
	return cloneStrings(values), nil
}

func validateIPSelectors(field string, values []string) ([]string, error) {
	for index, value := range values {
		if strings.TrimSpace(value) != value || value == "" {
			return nil, fmt.Errorf("%s[%d] must be an IP address or CIDR without surrounding whitespace", field, index)
		}
		if _, err := netip.ParsePrefix(value); err == nil {
			continue
		}
		if _, err := netip.ParseAddr(value); err != nil {
			return nil, fmt.Errorf("%s[%d] is not a valid IP address or CIDR: %q", field, index, value)
		}
	}
	return cloneStrings(values), nil
}

func validateDomainRegexes(values []string) ([]string, error) {
	for index, value := range values {
		if strings.TrimSpace(value) != value || value == "" {
			return nil, fmt.Errorf("domain_regex[%d] must not be blank or contain surrounding whitespace", index)
		}
		if _, err := regexp.Compile(value); err != nil {
			return nil, fmt.Errorf("domain_regex[%d] is invalid: %w", index, err)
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
