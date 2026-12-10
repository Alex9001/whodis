package whodis

import (
	"context"
	"fmt"
	"strings"
	"time"

	mdns "github.com/miekg/dns"
)

// These SHA-256 DS records are the current IANA-published root trust anchor
// set. Keeping both KSK-2017 and pre-published KSK-2024 covers the scheduled
// October 2026 rollover without relying on the host resolver's AD bit.
var rootTrustAnchors = []mdns.DS{
	{Hdr: mdns.RR_Header{Name: ".", Rrtype: mdns.TypeDS, Class: mdns.ClassINET}, KeyTag: 20326, Algorithm: 8, DigestType: 2, Digest: "E06D44B80B8F1D39A95C0B0D7C65D08458E880409BBC683457104237C7F8EC8D"},
	{Hdr: mdns.RR_Header{Name: ".", Rrtype: mdns.TypeDS, Class: mdns.ClassINET}, KeyTag: 38696, Algorithm: 8, DigestType: 2, Digest: "683D2D0ACB8C9B712A1948B27F741219298D0A450D612C483AF444A4C0FB2B16"},
}

type dnssecKeyResult struct {
	keys  []*mdns.DNSKEY
	state string
	err   error
}

type dnssecValidator struct {
	provider *nativeDNSProvider
	resolver resolverSpec
	options  DNSOptions
	zones    map[string]dnssecKeyResult
	now      time.Time
}

func (provider *nativeDNSProvider) validateDNSSEC(ctx context.Context, question mdns.Question, response *mdns.Msg, resolver resolverSpec, options DNSOptions) (string, string) {
	if response == nil {
		return "indeterminate", "no DNS response to validate"
	}
	if response.Rcode == mdns.RcodeServerFailure {
		for _, extended := range extendedDNSErrors(response) {
			if strings.HasPrefix(extended, "6 ") {
				return "bogus", "resolver reported DNSSEC Bogus"
			}
		}
	}
	validator := &dnssecValidator{provider: provider, resolver: resolver, options: options, zones: make(map[string]dnssecKeyResult), now: time.Now().UTC()}
	rrsets, signatures := signedAnswerSets(response)
	if len(rrsets) == 0 || len(signatures) == 0 {
		return "indeterminate", "response contains no locally verifiable signed answer set"
	}
	if response.Rcode != mdns.RcodeSuccess || !bindAnswerSets(question, rrsets, signatures) {
		return "indeterminate", "signed answer does not resolve the original DNS question"
	}
	for key, records := range rrsets {
		state, detail := validator.validateAnswerSet(ctx, records, signatures[key])
		if state != "secure" {
			return state, detail
		}
	}
	return "secure", "validated locally to an IANA root trust anchor"
}

func signerCovers(signature *mdns.RRSIG) bool {
	signer, owner := signature.SignerName, signature.Hdr.Name
	if signer == "" || !mdns.IsSubDomain(signer, owner) {
		return false
	}
	switch signature.TypeCovered {
	case mdns.TypeDS:
		return !strings.EqualFold(owner, signer)
	case mdns.TypeDNSKEY:
		return strings.EqualFold(owner, signer)
	default:
		return true
	}
}

// An expanded wildcard needs an authenticated denial of a closer match.
// This positive-answer validator can verify only the literal signed owner.
func signedOwnerMatches(sig *mdns.RRSIG) bool {
	labels := mdns.CountLabel(sig.Hdr.Name)
	if strings.HasPrefix(sig.Hdr.Name, "*.") {
		labels--
	}
	return int(sig.Labels) == labels
}

func (validator *dnssecValidator) validateAnswerSet(ctx context.Context, records []mdns.RR, signatures []*mdns.RRSIG) (string, string) {
	uncertain := false
	for _, sig := range signatures {
		if !signerCovers(sig) || !dnssecSignatureCurrent(sig, validator.now) {
			continue
		}
		if !signedOwnerMatches(sig) {
			uncertain = true
			continue
		}
		keys, state, err := validator.authenticatedKeys(ctx, sig.SignerName, 0)
		if state == "indeterminate" {
			uncertain = true
		}
		if err != nil || state != "secure" {
			continue
		}
		if verifyRRSetWithKeys(records, []*mdns.RRSIG{sig}, keys, validator.now) {
			return "secure", ""
		}
	}
	if uncertain {
		return "indeterminate", "signer does not have a verifiable chain to the root"
	}
	return "bogus", "no authenticated DNSKEY verified an authorized answer signature"
}

// Bind every answer set to the original question. A DNAME can generate an
// unsigned CNAME whose owner and target are determined by the signed DNAME.
func bindAnswerSets(q mdns.Question, sets map[string][]mdns.RR, sigs map[string][]*mdns.RRSIG) bool {
	for _, records := range sets {
		for _, rr := range records {
			if rr.Header().Class != q.Qclass {
				return false
			}
		}
	}
	used := make(map[string]bool)
	name := mdns.CanonicalName(q.Name)
	for hop := 0; hop < 32; hop++ {
		targetKey := rrsetKey(name, q.Qtype)
		aliasKey := rrsetKey(name, mdns.TypeCNAME)
		alias := sets[aliasKey]
		dnameKey, next := dnameRewrite(name, sets)
		if dnameKey != "" {
			used[dnameKey] = true
			if len(alias) > 0 {
				if len(alias) != 1 || !strings.EqualFold(alias[0].(*mdns.CNAME).Target, next) {
					return false
				}
				if len(sigs[aliasKey]) == 0 {
					delete(sets, aliasKey)
				} else {
					used[aliasKey] = true
				}
			}
			if q.Qtype == mdns.TypeCNAME && len(alias) > 0 {
				return len(used) == len(sets)
			}
			name = next
			continue
		}
		if len(sets[targetKey]) > 0 {
			used[targetKey] = true
			return len(used) == len(sets)
		}
		if q.Qtype == mdns.TypeANY {
			for key, records := range sets {
				if strings.EqualFold(records[0].Header().Name, name) {
					used[key] = true
				}
			}
			return len(used) > 0 && len(used) == len(sets)
		}
		if len(alias) != 1 || used[aliasKey] {
			return false
		}
		used[aliasKey] = true
		name = mdns.CanonicalName(alias[0].(*mdns.CNAME).Target)
	}
	return false
}

func dnameRewrite(name string, sets map[string][]mdns.RR) (string, string) {
	for _, offset := range mdns.Split(name) {
		if offset == 0 {
			continue
		}
		key := rrsetKey(name[offset:], mdns.TypeDNAME)
		if records := sets[key]; len(records) == 1 {
			target := mdns.CanonicalName(records[0].(*mdns.DNAME).Target)
			next := mdns.Fqdn(name[:offset] + strings.TrimSuffix(target, "."))
			if _, valid := mdns.IsDomainName(next); valid {
				return key, next
			}
		}
	}
	return "", ""
}

func signedAnswerSets(message *mdns.Msg) (map[string][]mdns.RR, map[string][]*mdns.RRSIG) {
	rrsets := make(map[string][]mdns.RR)
	signatures := make(map[string][]*mdns.RRSIG)
	for _, record := range message.Answer {
		if signature, ok := record.(*mdns.RRSIG); ok {
			key := rrsetKey(signature.Hdr.Name, signature.TypeCovered)
			signatures[key] = append(signatures[key], signature)
			continue
		}
		if record.Header().Rrtype == mdns.TypeOPT {
			continue
		}
		key := rrsetKey(record.Header().Name, record.Header().Rrtype)
		rrsets[key] = append(rrsets[key], record)
	}
	return rrsets, signatures
}

func rrsetKey(name string, recordType uint16) string {
	return strings.ToLower(mdns.Fqdn(name)) + "\x00" + fmt.Sprint(recordType)
}

func (validator *dnssecValidator) authenticatedKeys(ctx context.Context, zone string, depth int) ([]*mdns.DNSKEY, string, error) {
	zone = strings.ToLower(mdns.Fqdn(zone))
	if depth > 24 {
		return nil, "indeterminate", fmt.Errorf("DNSSEC chain exceeded delegation limit")
	}
	if result, ok := validator.zones[zone]; ok {
		return result.keys, result.state, result.err
	}
	keys, state, err := validator.loadKeys(ctx, zone, depth)
	validator.zones[zone] = dnssecKeyResult{keys, state, err}
	return keys, state, err
}

func (validator *dnssecValidator) loadKeys(ctx context.Context, zone string, depth int) ([]*mdns.DNSKEY, string, error) {
	response, err := validator.query(ctx, zone, mdns.TypeDNSKEY)
	if err != nil {
		return nil, "indeterminate", err
	}
	keys, signatures := dnskeyRecords(response, zone)
	if zone == "." {
		for _, key := range keys {
			if !matchesAnyDS(key, rootTrustAnchors) {
				continue
			}
			if verifiesDNSKEYSet(key, keys, signatures, validator.now) {
				return keys, "secure", nil
			}
		}
		return nil, "bogus", fmt.Errorf("root DNSKEY set did not match and verify with an IANA trust anchor")
	}

	dsResponse, err := validator.query(ctx, zone, mdns.TypeDS)
	if err != nil {
		return nil, "indeterminate", err
	}
	dsRecords, dsSignatures := dsRecords(dsResponse, zone)
	if len(dsRecords) == 0 {
		return keys, "indeterminate", nil
	}
	if state, err := validator.authenticatedDS(ctx, dsRecords, dsSignatures, depth); state != "secure" {
		return nil, state, err
	}
	for _, key := range keys {
		if matchesAnyDS(key, dsRecords) && verifiesDNSKEYSet(key, keys, signatures, validator.now) {
			return keys, "secure", nil
		}
	}
	return nil, "bogus", fmt.Errorf("DNSKEY set for %s did not match its authenticated DS records", zone)
}

func (validator *dnssecValidator) authenticatedDS(ctx context.Context, ds []mdns.DS, signatures []*mdns.RRSIG, depth int) (string, error) {
	if len(signatures) == 0 {
		return "indeterminate", fmt.Errorf("no DS signature identifies a parent zone")
	}
	records := dsRRs(ds)
	var uncertain error
	for _, sig := range signatures {
		if !signerCovers(sig) || !dnssecSignatureCurrent(sig, validator.now) {
			continue
		}
		keys, state, err := validator.authenticatedKeys(ctx, sig.SignerName, depth+1)
		if state == "indeterminate" {
			uncertain = err
			if uncertain == nil {
				uncertain = fmt.Errorf("no authenticated parent keys for %s", sig.SignerName)
			}
			continue
		}
		if err == nil && state == "secure" && verifyRRSetWithKeys(records, []*mdns.RRSIG{sig}, keys, validator.now) {
			return "secure", nil
		}
	}
	if uncertain != nil {
		return "indeterminate", uncertain
	}
	return "bogus", fmt.Errorf("no DS signature verified with authenticated parent keys")
}

func (validator *dnssecValidator) query(ctx context.Context, name string, recordType uint16) (*mdns.Msg, error) {
	message := new(mdns.Msg)
	message.SetQuestion(mdns.Fqdn(name), recordType)
	message.RecursionDesired = true
	message.CheckingDisabled = true
	edns := validator.options.EDNS
	edns.DNSSEC = true
	applyEDNS(message, edns)
	response, _, err := validator.provider.exchangeMessage(ctx, message, validator.resolver)
	if err == nil && response.Rcode != mdns.RcodeSuccess && response.Rcode != mdns.RcodeNameError {
		return nil, fmt.Errorf("%s lookup for %s returned %s", dnsTypeName(recordType), name, mdns.RcodeToString[response.Rcode])
	}
	return response, err
}

func dnskeyRecords(message *mdns.Msg, zone string) ([]*mdns.DNSKEY, []*mdns.RRSIG) {
	var keys []*mdns.DNSKEY
	var signatures []*mdns.RRSIG
	if message == nil || message.Rcode != mdns.RcodeSuccess {
		return keys, signatures
	}
	for _, record := range message.Answer {
		if record.Header().Class != mdns.ClassINET {
			continue
		}
		switch value := record.(type) {
		case *mdns.DNSKEY:
			if strings.EqualFold(value.Hdr.Name, zone) {
				keys = append(keys, value)
			}
		case *mdns.RRSIG:
			if value.TypeCovered == mdns.TypeDNSKEY && strings.EqualFold(value.Hdr.Name, zone) {
				signatures = append(signatures, value)
			}
		}
	}
	return keys, signatures
}

func dsRecords(message *mdns.Msg, zone string) ([]mdns.DS, []*mdns.RRSIG) {
	var records []mdns.DS
	var signatures []*mdns.RRSIG
	if message == nil || message.Rcode != mdns.RcodeSuccess {
		return records, signatures
	}
	for _, record := range message.Answer {
		if record.Header().Class != mdns.ClassINET {
			continue
		}
		switch value := record.(type) {
		case *mdns.DS:
			if strings.EqualFold(value.Hdr.Name, zone) {
				records = append(records, *value)
			}
		case *mdns.RRSIG:
			if value.TypeCovered == mdns.TypeDS && strings.EqualFold(value.Hdr.Name, zone) {
				signatures = append(signatures, value)
			}
		}
	}
	return records, signatures
}

func dsRRs(records []mdns.DS) []mdns.RR {
	result := make([]mdns.RR, len(records))
	for index := range records {
		copy := records[index]
		result[index] = &copy
	}
	return result
}

func dnskeyRRs(records []*mdns.DNSKEY) []mdns.RR {
	result := make([]mdns.RR, len(records))
	for index, record := range records {
		result[index] = record
	}
	return result
}

func matchesAnyDS(key *mdns.DNSKEY, records []mdns.DS) bool {
	for _, record := range records {
		if key.KeyTag() != record.KeyTag || key.Algorithm != record.Algorithm {
			continue
		}
		calculated := key.ToDS(record.DigestType)
		if calculated != nil && strings.EqualFold(calculated.Digest, record.Digest) {
			return true
		}
	}
	return false
}

// Verify checks the cryptographic signature only. DNSSEC also requires the
// validation time to be within the RRSIG inception and expiration interval.
func dnssecSignatureCurrent(signature *mdns.RRSIG, now time.Time) bool {
	return signature.ValidityPeriod(now)
}

func verifiesDNSKEYSet(key *mdns.DNSKEY, records []*mdns.DNSKEY, signatures []*mdns.RRSIG, now time.Time) bool {
	return verifyRRSetWithKeys(dnskeyRRs(records), signatures, []*mdns.DNSKEY{key}, now)
}

func verifyRRSetWithKeys(records []mdns.RR, signatures []*mdns.RRSIG, keys []*mdns.DNSKEY, now time.Time) bool {
	for _, signature := range signatures {
		if !signerCovers(signature) || !signedOwnerMatches(signature) || !dnssecSignatureCurrent(signature, now) {
			continue
		}
		for _, key := range keys {
			if signature.KeyTag == key.KeyTag() && signature.Algorithm == key.Algorithm && signature.Verify(key, records) == nil {
				return true
			}
		}
	}
	return false
}

func parentDNSZone(zone string) string {
	zone = mdns.CanonicalName(zone)
	off, end := mdns.NextLabel(zone, 0)
	if end {
		return "."
	}
	return zone[off:]
}
