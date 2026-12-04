// Package acl implements Community Traffic Control ACL policies.
//
// A policy applies to a set of hosts and blocks a request when any of its block
// criteria (country, URL path or client IP) matches. Criteria are evaluated in
// country, URL and IP order and the first blocking criterion decides the
// reason. Policies are evaluated in list order and the first block wins.
//
// Exceptions are scoped to the criterion that fired: an entry listed under
// exceptions.countries is only consulted for a country block, and likewise for
// URLs and IPs. Each exception entry may combine countries, URLs and IPs and
// matches when any non-empty field matches. Country evaluation fails open when
// the client geography is unknown, so URL and IP criteria still run.
package acl

import (
	"fmt"
	"net"
	"path"
	"strings"

	"github.com/divinelabio/aegis/internal/infra/pathmatch"
)

const (
	maxPolicies          = 100
	maxHostsPerPolicy    = 64
	maxEntriesPerList    = 256
	maxURLLength         = 512
	maxIDLength          = 64
	maxNameLength        = 128
	maxDescriptionLength = 512
)

// Reason values reported in Decision for blocked requests.
const (
	ReasonCountry = "acl_country_blocked"
	ReasonURL     = "acl_url_blocked"
	ReasonIP      = "acl_ip_blocked"
)

// Config is the persisted "acl_policies" subsection of Traffic Control.
type Config struct {
	Enabled  bool     `json:"enabled" mapstructure:"enabled"`
	Policies []Policy `json:"policies" mapstructure:"policies"`
}

// Policy is a single ACL policy. Hosts is required and accepts "*", exact
// hostnames, or "*.domain" subdomain patterns.
type Policy struct {
	ID          string       `json:"id" mapstructure:"id"`
	Name        string       `json:"name,omitempty" mapstructure:"name"`
	Description string       `json:"description,omitempty" mapstructure:"description"`
	Enabled     bool         `json:"enabled" mapstructure:"enabled"`
	Hosts       []string     `json:"hosts" mapstructure:"hosts"`
	Block       Criteria     `json:"block" mapstructure:"block"`
	Exceptions  ExceptionSet `json:"exceptions,omitempty" mapstructure:"exceptions"`
}

// Criteria is a set of block conditions.
type Criteria struct {
	Countries []string `json:"countries,omitempty" mapstructure:"countries"`
	URLs      []string `json:"urls,omitempty" mapstructure:"urls"`
	IPs       []string `json:"ips,omitempty" mapstructure:"ips"`
}

// ExceptionSet holds the exceptions for each block criterion. A list is only
// consulted when the criterion it belongs to fires.
type ExceptionSet struct {
	Countries []ExceptionEntry `json:"countries,omitempty" mapstructure:"countries"`
	URLs      []ExceptionEntry `json:"urls,omitempty" mapstructure:"urls"`
	IPs       []ExceptionEntry `json:"ips,omitempty" mapstructure:"ips"`
}

// ExceptionEntry combines country, URL and IP conditions. It matches when any
// of its non-empty fields matches.
type ExceptionEntry struct {
	Countries []string `json:"countries,omitempty" mapstructure:"countries"`
	URLs      []string `json:"urls,omitempty" mapstructure:"urls"`
	IPs       []string `json:"ips,omitempty" mapstructure:"ips"`
}

// Decision is the outcome of evaluating the compiled policies for one request.
type Decision struct {
	Blocked    bool
	PolicyID   string
	PolicyName string
	Reason     string
	// GeoUnavailable reports that a policy with a country criterion could not
	// evaluate it because the client geography is unknown.
	GeoUnavailable bool
}

// Matcher is an immutable, precompiled set of ACL policies.
type Matcher struct {
	enabled  bool
	policies []compiledPolicy
}

type compiledPolicy struct {
	id          string
	name        string
	enabled     bool
	matchAll    bool
	exactHosts  map[string]struct{}
	suffixHosts []string

	blockCountries map[string]struct{}
	blockURLs      []string
	blockIPs       map[string]struct{}
	blockNets      []*net.IPNet

	exceptCountries []compiledExceptionEntry
	exceptURLs      []compiledExceptionEntry
	exceptIPs       []compiledExceptionEntry
}

type compiledExceptionEntry struct {
	countries map[string]struct{}
	urls      []string
	ips       map[string]struct{}
	nets      []*net.IPNet
}

// New compiles cfg into a Matcher. Invalid entries are ignored; callers are
// expected to run Validate before persisting a configuration.
func New(cfg Config) *Matcher {
	matcher := &Matcher{enabled: cfg.Enabled, policies: make([]compiledPolicy, 0, len(cfg.Policies))}
	for _, policy := range cfg.Policies {
		compiled := compiledPolicy{
			id:             strings.TrimSpace(policy.ID),
			name:           strings.TrimSpace(policy.Name),
			enabled:        policy.Enabled,
			exactHosts:     map[string]struct{}{},
			blockCountries: map[string]struct{}{},
			blockIPs:       map[string]struct{}{},
		}
		for _, raw := range policy.Hosts {
			if strings.TrimSpace(raw) == "*." {
				continue
			}
			host := NormalizeHost(raw)
			switch {
			case host == "":
				continue
			case host == "*":
				compiled.matchAll = true
			case strings.HasPrefix(host, "*.") && len(host) > 2:
				compiled.suffixHosts = append(compiled.suffixHosts, host[1:])
			default:
				compiled.exactHosts[host] = struct{}{}
			}
		}
		compileCriteria(policy.Block, &compiled.blockCountries, &compiled.blockURLs, &compiled.blockIPs, &compiled.blockNets)
		compiled.exceptCountries = compileExceptionEntries(policy.Exceptions.Countries)
		compiled.exceptURLs = compileExceptionEntries(policy.Exceptions.URLs)
		compiled.exceptIPs = compileExceptionEntries(policy.Exceptions.IPs)
		matcher.policies = append(matcher.policies, compiled)
	}
	return matcher
}

func compileCriteria(criteria Criteria, countries *map[string]struct{}, urls *[]string, ipSet *map[string]struct{}, nets *[]*net.IPNet) {
	for _, raw := range criteria.Countries {
		code := strings.ToUpper(strings.TrimSpace(raw))
		if validCountry(code) {
			(*countries)[code] = struct{}{}
		}
	}
	for _, raw := range criteria.URLs {
		if url := strings.TrimSpace(raw); url != "" {
			*urls = append(*urls, url)
		}
	}
	compileIPs(criteria.IPs, ipSet, nets)
}

func compileExceptionEntries(entries []ExceptionEntry) []compiledExceptionEntry {
	if len(entries) == 0 {
		return nil
	}
	compiled := make([]compiledExceptionEntry, 0, len(entries))
	for _, entry := range entries {
		item := compiledExceptionEntry{
			countries: map[string]struct{}{},
			ips:       map[string]struct{}{},
		}
		for _, raw := range entry.Countries {
			code := strings.ToUpper(strings.TrimSpace(raw))
			if validCountry(code) {
				item.countries[code] = struct{}{}
			}
		}
		for _, raw := range entry.URLs {
			if url := strings.TrimSpace(raw); url != "" {
				item.urls = append(item.urls, url)
			}
		}
		compileIPs(entry.IPs, &item.ips, &item.nets)
		compiled = append(compiled, item)
	}
	return compiled
}

func compileIPs(values []string, ipSet *map[string]struct{}, nets *[]*net.IPNet) {
	for _, raw := range values {
		value := strings.TrimSpace(raw)
		if ip := net.ParseIP(value); ip != nil {
			(*ipSet)[ip.String()] = struct{}{}
			continue
		}
		if _, network, err := net.ParseCIDR(value); err == nil {
			*nets = append(*nets, network)
		}
	}
}

// Validate checks an ACL policies configuration.
func Validate(cfg Config) error {
	if len(cfg.Policies) > maxPolicies {
		return fmt.Errorf("at most %d policies are supported", maxPolicies)
	}
	seenIDs := make(map[string]struct{}, len(cfg.Policies))
	for index, policy := range cfg.Policies {
		id := strings.TrimSpace(policy.ID)
		if id == "" {
			return fmt.Errorf("policy %d: id is required", index)
		}
		if len(policy.ID) > maxIDLength {
			return fmt.Errorf("policy %d: id must be at most %d characters", index, maxIDLength)
		}
		if _, duplicate := seenIDs[id]; duplicate {
			return fmt.Errorf("policy %d: id %q is duplicated", index, id)
		}
		seenIDs[id] = struct{}{}
		if len(policy.Hosts) == 0 {
			return fmt.Errorf("policy %d: hosts is required", index)
		}
		if len(policy.Hosts) > maxHostsPerPolicy {
			return fmt.Errorf("policy %d: at most %d hosts are supported", index, maxHostsPerPolicy)
		}
		for _, raw := range policy.Hosts {
			if err := validateHost(raw); err != nil {
				return fmt.Errorf("policy %d: %w", index, err)
			}
		}
		if len(policy.Name) > maxNameLength {
			return fmt.Errorf("policy %d: name must be at most %d characters", index, maxNameLength)
		}
		if len(policy.Description) > maxDescriptionLength {
			return fmt.Errorf("policy %d: description must be at most %d characters", index, maxDescriptionLength)
		}
		if err := validateCriteria(policy.Block, index); err != nil {
			return err
		}
		if err := validateExceptionSet(policy.Exceptions, index); err != nil {
			return err
		}
	}
	return nil
}

// validateHost enforces the same host grammar as the admin UI: "*", an exact
// hostname, or "*.domain" for subdomains. IPv4/IPv6 literals are accepted.
func validateHost(raw string) error {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "*." {
		return fmt.Errorf("invalid hosts entry %q", raw)
	}
	host := NormalizeHost(raw)
	if host == "" {
		return fmt.Errorf("hosts entries must not be empty")
	}
	if host == "*" {
		return nil
	}
	if net.ParseIP(host) != nil {
		return nil
	}
	if strings.HasPrefix(host, "*.") {
		host = strings.TrimPrefix(host, "*.")
	}
	if host == "" || len(host) > 253 {
		return fmt.Errorf("invalid hosts entry %q", raw)
	}
	for _, label := range strings.Split(host, ".") {
		if label == "" || len(label) > 63 {
			return fmt.Errorf("invalid hosts entry %q", raw)
		}
		if label[0] == '-' || label[len(label)-1] == '-' {
			return fmt.Errorf("invalid hosts entry %q", raw)
		}
		for _, char := range label {
			if (char < 'a' || char > 'z') && (char < '0' || char > '9') && char != '-' {
				return fmt.Errorf("invalid hosts entry %q", raw)
			}
		}
	}
	return nil
}

func validateCriteria(criteria Criteria, index int) error {
	if len(criteria.Countries) > maxEntriesPerList {
		return fmt.Errorf("policy %d: at most %d countries are supported", index, maxEntriesPerList)
	}
	for _, raw := range criteria.Countries {
		code := strings.ToUpper(strings.TrimSpace(raw))
		if !validCountry(code) {
			return fmt.Errorf("policy %d: countries entries must be two-letter country codes", index)
		}
	}
	if len(criteria.URLs) > maxEntriesPerList {
		return fmt.Errorf("policy %d: at most %d URLs are supported", index, maxEntriesPerList)
	}
	for _, raw := range criteria.URLs {
		url := strings.TrimSpace(raw)
		if !strings.HasPrefix(url, "/") {
			return fmt.Errorf("policy %d: URL entries must start with '/'", index)
		}
		if len(url) > maxURLLength {
			return fmt.Errorf("policy %d: URL entries must be at most %d characters", index, maxURLLength)
		}
		if !pathmatch.ValidGlob(url) {
			return fmt.Errorf("policy %d: invalid URL glob %q", index, url)
		}
	}
	if len(criteria.IPs) > maxEntriesPerList {
		return fmt.Errorf("policy %d: at most %d IP/CIDR entries are supported", index, maxEntriesPerList)
	}
	for _, raw := range criteria.IPs {
		value := strings.TrimSpace(raw)
		if net.ParseIP(value) != nil {
			continue
		}
		if _, _, err := net.ParseCIDR(value); err != nil {
			return fmt.Errorf("policy %d: invalid IP/CIDR entry", index)
		}
	}
	return nil
}

func validateExceptionSet(set ExceptionSet, index int) error {
	if err := validateExceptionEntries(set.Countries, "countries", index); err != nil {
		return err
	}
	if err := validateExceptionEntries(set.URLs, "urls", index); err != nil {
		return err
	}
	return validateExceptionEntries(set.IPs, "ips", index)
}

func validateExceptionEntries(entries []ExceptionEntry, criterion string, index int) error {
	if len(entries) > maxEntriesPerList {
		return fmt.Errorf("policy %d: at most %d exception %s entries are supported", index, maxEntriesPerList, criterion)
	}
	for entryIndex, entry := range entries {
		if len(entry.Countries) == 0 && len(entry.URLs) == 0 && len(entry.IPs) == 0 {
			return fmt.Errorf("policy %d: exception %s entry %d must have at least one field", index, criterion, entryIndex)
		}
		if err := validateCriteria(Criteria{
			Countries: entry.Countries,
			URLs:      entry.URLs,
			IPs:       entry.IPs,
		}, index); err != nil {
			return err
		}
	}
	return nil
}

// Evaluate returns the first blocking decision for the request. geoKnown
// reports whether country was resolved from a known geo result.
func (m *Matcher) Evaluate(host, requestPath, clientIP, country string, geoKnown bool) Decision {
	var decision Decision
	if m == nil || !m.enabled {
		return decision
	}
	requestHost := NormalizeHost(host)
	ip := net.ParseIP(strings.TrimSpace(clientIP))
	countryCode := strings.ToUpper(strings.TrimSpace(country))

	for index := range m.policies {
		policy := &m.policies[index]
		if !policy.enabled || !policy.matchesHost(requestHost) {
			continue
		}

		if len(policy.blockCountries) > 0 {
			if !geoKnown || countryCode == "" {
				decision.GeoUnavailable = true
				if decision.PolicyID == "" {
					decision.PolicyID = policy.id
					decision.PolicyName = policy.name
				}
			} else if _, blocked := policy.blockCountries[countryCode]; blocked {
				if !matchesExceptionEntry(policy.exceptCountries, countryCode, geoKnown, requestPath, ip) {
					return policy.blockedDecision(ReasonCountry, decision.GeoUnavailable)
				}
			}
		}

		if len(policy.blockURLs) > 0 && matchesAnyGlob(policy.blockURLs, requestPath) {
			if !matchesExceptionEntry(policy.exceptURLs, countryCode, geoKnown, requestPath, ip) {
				return policy.blockedDecision(ReasonURL, decision.GeoUnavailable)
			}
		}

		if len(policy.blockIPs) > 0 || len(policy.blockNets) > 0 {
			if policy.matchesIP(ip) && !matchesExceptionEntry(policy.exceptIPs, countryCode, geoKnown, requestPath, ip) {
				return policy.blockedDecision(ReasonIP, decision.GeoUnavailable)
			}
		}
	}
	return decision
}

func (p *compiledPolicy) blockedDecision(reason string, geoUnavailable bool) Decision {
	return Decision{
		Blocked:        true,
		PolicyID:       p.id,
		PolicyName:     p.name,
		Reason:         reason,
		GeoUnavailable: geoUnavailable,
	}
}

func (p *compiledPolicy) matchesHost(host string) bool {
	if p.matchAll {
		return true
	}
	if host == "" {
		return false
	}
	if _, ok := p.exactHosts[host]; ok {
		return true
	}
	for _, suffix := range p.suffixHosts {
		if strings.HasSuffix(host, suffix) {
			return true
		}
	}
	return false
}

func (p *compiledPolicy) matchesIP(ip net.IP) bool {
	if ip == nil {
		return false
	}
	if _, ok := p.blockIPs[ip.String()]; ok {
		return true
	}
	for _, network := range p.blockNets {
		if network.Contains(ip) {
			return true
		}
	}
	return false
}

func matchesExceptionEntry(entries []compiledExceptionEntry, country string, geoKnown bool, requestPath string, ip net.IP) bool {
	for index := range entries {
		if entries[index].matches(country, geoKnown, requestPath, ip) {
			return true
		}
	}
	return false
}

func (e *compiledExceptionEntry) matches(country string, geoKnown bool, requestPath string, ip net.IP) bool {
	if len(e.countries) > 0 && geoKnown && country != "" {
		if _, ok := e.countries[country]; ok {
			return true
		}
	}
	if len(e.urls) > 0 && matchesAnyGlob(e.urls, requestPath) {
		return true
	}
	return e.matchesIP(ip)
}

func (e *compiledExceptionEntry) matchesIP(ip net.IP) bool {
	if ip == nil {
		return false
	}
	if _, ok := e.ips[ip.String()]; ok {
		return true
	}
	for _, network := range e.nets {
		if network.Contains(ip) {
			return true
		}
	}
	return false
}

func matchesAnyGlob(patterns []string, requestPath string) bool {
	if matchesGlobList(patterns, requestPath) {
		return true
	}
	// Evaluate the cleaned path as well so rules cannot be bypassed with dot
	// segments or duplicate slashes when the origin normalizes the request.
	// The literal path is always tried first to preserve existing semantics.
	cleaned := path.Clean(requestPath)
	if cleaned == requestPath {
		return false
	}
	return matchesGlobList(patterns, cleaned)
}

func matchesGlobList(patterns []string, requestPath string) bool {
	// URL matching is case-insensitive: both the configured pattern and the
	// request path are folded before applying the glob semantics.
	foldedPath := strings.ToLower(requestPath)
	for _, pattern := range patterns {
		if pathmatch.MatchGlob(strings.ToLower(pattern), foldedPath) {
			return true
		}
	}
	return false
}

func validCountry(code string) bool {
	return len(code) == 2 && code[0] >= 'A' && code[0] <= 'Z' && code[1] >= 'A' && code[1] <= 'Z'
}

// NormalizeHost trims, lowercases, removes an optional port and a trailing dot
// from a host value. If the value cannot be split, it is returned trimmed and
// lowercased as-is.
func NormalizeHost(host string) string {
	host = strings.ToLower(strings.TrimSpace(host))
	if host == "" {
		return ""
	}
	if withoutPort, _, err := net.SplitHostPort(host); err == nil {
		host = withoutPort
	}
	host = strings.TrimSuffix(host, ".")
	if len(host) >= 2 && host[0] == '[' && host[len(host)-1] == ']' {
		host = host[1 : len(host)-1]
	}
	return host
}
