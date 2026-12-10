package audit

import (
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/Alex9001/whodis/v2"
)

func snapshotFixture(t *testing.T, ttl uint32, records []whodis.DNSRecord) Snapshot {
	t.Helper()
	if records == nil {
		records = []whodis.DNSRecord{{Name: "example.test", Type: "NS", TTL: ttl, Value: "ns1.example.test"}}
	}
	request := whodis.Request{Operation: whodis.OperationInspect, Target: "example.test", Timeout: 20 * time.Second, DNS: whodis.DNSOptions{Transfer: whodis.TransferOptions{TSIGSecret: "secret"}}}
	batch := whodis.BatchReport{SchemaVersion: whodis.ReportSchemaVersion, Reports: []whodis.Report{{
		SchemaVersion: whodis.ReportSchemaVersion, RequestID: "transient", Operation: whodis.OperationInspect,
		Subject: whodis.Subject{Original: "example.test", Canonical: "example.test", Kind: whodis.SubjectRegistrableDomain, RegistrationDomain: "example.test"}, ObservedAt: time.Now().UTC(),
		Registration: &whodis.RegistrationResult{Object: whodis.Object{Events: []whodis.Event{{Action: "expiration", Date: time.Now().Add(10 * 24 * time.Hour).UTC().Format(time.RFC3339)}}}},
		DNS:          &whodis.DNSOperationResult{Mode: "inventory", Inventory: &whodis.DNSResult{Records: records}, Messages: []whodis.DNSMessage{{ID: 123, Duration: time.Second, Raw: []byte("wire")}}},
	}}}
	snapshot, err := NewSnapshot([]whodis.Request{request}, batch, GeneratorInfo{Name: "whodis", Version: "test"}, "baseline")
	if err != nil {
		t.Fatal(err)
	}
	return snapshot
}

func TestSnapshotSanitizesSecretsAndTransientDNSData(t *testing.T) {
	snapshot := snapshotFixture(t, 300, nil)
	if snapshot.Requests[0].DNS.Transfer.TSIGSecret != "" {
		t.Fatal("TSIG secret was retained")
	}
	message := snapshot.Batch.Reports[0].DNS.Messages[0]
	if message.ID != 0 || message.Duration != 0 || len(message.Raw) != 0 || snapshot.Batch.Reports[0].RequestID != "" {
		t.Fatalf("transient data retained: %#v", message)
	}
}

func TestFileStoreRoundTripAndPermissions(t *testing.T) {
	store, err := NewFileStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	snapshot := snapshotFixture(t, 300, nil)
	path, err := store.Put(snapshot)
	if err != nil {
		t.Fatal(err)
	}
	loaded, err := store.Get("baseline")
	if err != nil || loaded.ID != snapshot.ID {
		t.Fatalf("loaded = %#v, err = %v", loaded, err)
	}
	if runtime.GOOS != "windows" {
		info, err := os.Stat(path)
		if err != nil || info.Mode().Perm() != 0o600 {
			t.Fatalf("snapshot mode = %v, err = %v", info.Mode().Perm(), err)
		}
	}
}

func TestFileStoreRejectsUnsafeSnapshotIdentity(t *testing.T) {
	store, err := NewFileStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	snapshot := snapshotFixture(t, 300, nil)
	snapshot.ID = "../../outside"
	if _, err := store.Put(snapshot); err == nil {
		t.Fatal("Put accepted a path-traversing snapshot ID")
	}
	if _, err := os.Stat(filepath.Join(filepath.Dir(store.Directory), "outside.whodis.json")); !os.IsNotExist(err) {
		t.Fatalf("unexpected file outside snapshot store: %v", err)
	}
}

func TestSnapshotRejectsUnsafeReplayOperations(t *testing.T) {
	for name, mutate := range map[string]func(*Snapshot){
		"zone transfer": func(snapshot *Snapshot) {
			snapshot.Requests[0].Operation = whodis.OperationDNSTransfer
			snapshot.Batch.Reports[0].Operation = whodis.OperationDNSTransfer
		},
		"remote diagnosis": func(snapshot *Snapshot) {
			snapshot.Requests[0].Diagnose.Remote = true
		},
		"path trace": func(snapshot *Snapshot) {
			snapshot.Requests[0].Diagnose.Trace = true
		},
	} {
		t.Run(name, func(t *testing.T) {
			snapshot := snapshotFixture(t, 300, nil)
			mutate(&snapshot)
			if _, err := snapshot.RequestsForReplay(); err == nil || !strings.Contains(err.Error(), "unsafe replay") {
				t.Fatalf("RequestsForReplay error = %v", err)
			}
		})
	}
}

func TestSnapshotInvestigationReplayIsLocalAndSchemaV4RemainsReadable(t *testing.T) {
	base := snapshotFixture(t, 300, nil)
	base.Requests[0].Operation = whodis.OperationInvestigate
	base.Requests[0].Investigation = ReplayInvestigationOptions{RelatedLimit: 40, LinkProviders: []string{"otx", "virustotal"}}
	base.Batch.Reports[0].Operation = whodis.OperationInvestigate
	requests, err := base.RequestsForReplay()
	if err != nil || len(requests) != 1 || requests[0].Investigation.RelatedLimit != 40 || strings.Join(requests[0].Investigation.LinkProviders, ",") != "otx,virustotal" || len(requests[0].Investigation.Enrichments) != 0 || requests[0].Investigation.OTXEndpoint != "" || requests[0].Investigation.OTXToken != "" {
		t.Fatalf("local investigation replay = %#v, %v", requests, err)
	}

	legacy := snapshotFixture(t, 300, nil)
	legacy.Batch.SchemaVersion = 4
	legacy.Batch.Reports[0].SchemaVersion = 4
	if _, err := legacy.RequestsForReplay(); err != nil {
		t.Fatalf("schema-v4 snapshot no longer replays: %v", err)
	}
}

func TestSnapshotRejectsThirdPartyInvestigationEnrichment(t *testing.T) {
	request := whodis.Request{Operation: whodis.OperationInvestigate, Target: "example.test", Investigation: whodis.InvestigationOptions{Enrichments: []string{"otx"}}}
	batch := snapshotFixture(t, 300, nil).Batch
	batch.Reports[0].Operation = whodis.OperationInvestigate
	if _, err := NewSnapshot([]whodis.Request{request}, batch, GeneratorInfo{Name: "whodis", Version: "test"}, ""); err == nil || !strings.Contains(err.Error(), "third-party") {
		t.Fatalf("NewSnapshot enrichment error = %v", err)
	}
}

func TestSnapshotRejectsMismatchedReportSubject(t *testing.T) {
	snapshot := snapshotFixture(t, 300, nil)
	snapshot.Batch.Reports[0].Subject.Canonical = "other.test"
	if _, err := snapshot.RequestsForReplay(); err == nil || !strings.Contains(err.Error(), "subject does not match") {
		t.Fatalf("RequestsForReplay error = %v", err)
	}
}

func TestSnapshotReplayRequiresTrustForCustomEndpoints(t *testing.T) {
	snapshot := snapshotFixture(t, 300, nil)
	snapshot.Requests[0].DNS.Resolvers = []string{"https://127.0.0.1/dns-query"}
	if _, err := snapshot.RequestsForReplay(); err == nil || !strings.Contains(err.Error(), "custom network endpoints") {
		t.Fatalf("safe replay error = %v", err)
	}
	requests, err := snapshot.RequestsForReplayWithOptions(ReplayOptions{AllowCustomEndpoints: true})
	if err != nil || len(requests) != 1 || len(requests[0].DNS.Resolvers) != 1 {
		t.Fatalf("trusted replay = %#v, %v", requests, err)
	}
}

func TestSnapshotSanitizesEndpointCredentials(t *testing.T) {
	request := whodis.Request{
		Operation: whodis.OperationInspect,
		Target:    "example.test",
		Registration: whodis.LookupOptions{
			Protocol: whodis.ProtocolRDAP,
			Server:   "https://user:secret@rdap.example.test/base?token=secret#fragment",
		},
		DNS: whodis.DNSOptions{Resolvers: []string{"https://user:secret@dns.example.test/dns-query?token=secret"}},
	}
	batch := snapshotFixture(t, 300, nil).Batch
	snapshot, err := NewSnapshot([]whodis.Request{request}, batch, GeneratorInfo{Name: "whodis", Version: "test"}, "")
	if err != nil {
		t.Fatal(err)
	}
	encoded, _ := json.Marshal(snapshot.Requests[0])
	if strings.Contains(string(encoded), "secret") || strings.Contains(string(encoded), "token=") {
		t.Fatalf("credentials retained in %s", encoded)
	}
	if got := request.DNS.Resolvers[0]; got != "https://user:secret@dns.example.test/dns-query?token=secret" {
		t.Fatalf("NewSnapshot mutated the caller's request resolver: %q", got)
	}
}

func TestDiffIgnoresTTLAndOrderByDefault(t *testing.T) {
	before := snapshotFixture(t, 100, []whodis.DNSRecord{
		{Name: "example.test", Type: "NS", TTL: 100, Value: "ns1.example.test"},
		{Name: "example.test", Type: "A", TTL: 100, Value: "192.0.2.1"},
	})
	after := snapshotFixture(t, 200, []whodis.DNSRecord{
		{Name: "example.test", Type: "A", TTL: 200, Value: "192.0.2.1"},
		{Name: "example.test", Type: "NS", TTL: 200, Value: "ns1.example.test"},
	})
	changes, err := Diff(before, after, DiffOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if len(changes.Changes) != 0 {
		t.Fatalf("TTL/order produced changes: %#v", changes.Changes)
	}
	changes, err = Diff(before, after, DiffOptions{IncludeTTL: true})
	if err != nil || len(changes.Changes) == 0 {
		t.Fatalf("TTL-aware diff = %#v, %v", changes, err)
	}
}

func TestDiffCanonicalizesEquivalentRequestScope(t *testing.T) {
	before := snapshotFixture(t, 300, nil)
	after := snapshotFixture(t, 300, nil)
	before.Requests[0].Target = "EXAMPLE.TEST"
	before.Requests[0].DNS.Strategy = whodis.ResolverAll
	after.Requests[0].DNS.Strategy = whodis.ResolverAll
	before.Requests[0].DNS.Types = []string{"mx", "A"}
	before.Requests[0].DNS.Resolvers = []string{"system://z", "system://a"}
	after.Requests[0].DNS.Types = []string{"A", "MX"}
	after.Requests[0].DNS.Resolvers = []string{"system://a", "system://z"}
	changes, err := Diff(before, after, DiffOptions{})
	if err != nil || len(changes.Warnings) != 0 {
		t.Fatalf("equivalent scope diff = %#v, %v", changes, err)
	}
	if got := before.Requests[0].DNS.Types; len(got) != 2 || got[0] != "mx" || got[1] != "A" {
		t.Fatalf("Diff mutated the caller's DNS types: %#v", got)
	}
	if got := before.Requests[0].DNS.Resolvers; len(got) != 2 || got[0] != "system://z" || got[1] != "system://a" {
		t.Fatalf("Diff mutated the caller's DNS resolvers: %#v", got)
	}
}

func TestDiffRefusesIncompatibleRequestScope(t *testing.T) {
	before := snapshotFixture(t, 300, nil)
	after := snapshotFixture(t, 300, nil)
	before.Requests[0].DNS.Types = []string{"A"}
	after.Requests[0].DNS.Types = []string{"MX"}
	after.Batch.Reports[0].DNS.Inventory.Records = nil
	changes, err := Diff(before, after, DiffOptions{})
	if err != nil || len(changes.Changes) != 0 || len(changes.Warnings) != 1 {
		t.Fatalf("incompatible scope diff = %#v, %v", changes, err)
	}
}

func TestDiffDoesNotReportRemovalFromIncompleteProvider(t *testing.T) {
	before := snapshotFixture(t, 300, nil)
	after := snapshotFixture(t, 300, nil)
	after.Batch.Reports[0].DNS = nil
	after.Batch.Reports[0].Errors = []whodis.OperationError{{Operation: whodis.OperationDNSInventory, Provider: "dns", Kind: whodis.ErrorUnavailable, Message: "resolver timed out"}}
	changes, err := Diff(before, after, DiffOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if len(changes.Changes) != 0 || len(changes.Warnings) == 0 {
		t.Fatalf("incomplete-provider diff = %#v", changes)
	}
}

func TestScrutinyPromotesApproachingExpiration(t *testing.T) {
	snapshot := snapshotFixture(t, 300, nil)
	standard, err := Evaluate(snapshot.Batch, nil, EvaluateOptions{Scrutiny: ScrutinyStandard})
	if err != nil {
		t.Fatal(err)
	}
	strict, err := Evaluate(snapshot.Batch, nil, EvaluateOptions{Scrutiny: ScrutinyStrict})
	if err != nil {
		t.Fatal(err)
	}
	if standard.Summary.Failed != 0 || standard.Summary.Warnings == 0 {
		t.Fatalf("standard summary = %#v", standard.Summary)
	}
	if strict.Summary.Failed == 0 {
		t.Fatalf("strict summary = %#v", strict.Summary)
	}
}

func TestEvaluateAcceptsTopLevelFindingsWithoutDiagnosisDetails(t *testing.T) {
	snapshot := snapshotFixture(t, 300, nil)
	report := &snapshot.Batch.Reports[0]
	report.Findings = []whodis.Finding{{ID: "custom", Severity: whodis.SeverityError, Summary: "custom check failed"}}
	report.Diagnosis = nil
	result, err := Evaluate(snapshot.Batch, nil, EvaluateOptions{Scrutiny: ScrutinyStandard})
	if err != nil {
		t.Fatal(err)
	}
	if result.Summary.Failed == 0 {
		t.Fatalf("top-level finding was not evaluated: %#v", result)
	}
}

func TestEvaluateAttributesEveryPerReportResult(t *testing.T) {
	first := snapshotFixture(t, 300, nil).Batch.Reports[0]
	second := first
	second.Subject.Canonical = "second.example.test"
	second.Subject.Original = "second.example.test"
	second.Subject.RegistrationDomain = "example.test"
	batch := whodis.BatchReport{SchemaVersion: whodis.ReportSchemaVersion, Reports: []whodis.Report{first, second}}
	result, err := Evaluate(batch, nil, EvaluateOptions{Scrutiny: ScrutinyStandard})
	if err != nil {
		t.Fatal(err)
	}
	seen := map[int]string{}
	for _, rule := range result.Results {
		if rule.ReportIndex == nil || rule.Subject == nil {
			t.Fatalf("unattributed rule = %#v", rule)
		}
		seen[*rule.ReportIndex] = rule.Subject.Canonical
	}
	if seen[0] != "example.test" || seen[1] != "second.example.test" {
		t.Fatalf("attribution = %#v", seen)
	}
}

func TestPolicyRejectsInvalidRuleConfiguration(t *testing.T) {
	policy := Policy{SchemaVersion: PolicySchemaVersion, Rules: []Rule{{
		ID: "expiry", Type: "minimum_registration_days", Severity: whodis.SeverityWarning,
		Config: json.RawMessage(`{"days":"thirty","typo":true}`),
	}}}
	if err := ValidatePolicy(policy); err == nil {
		t.Fatal("ValidatePolicy accepted invalid typed config")
	}
}

func TestEveryCustomPolicyRuleEvaluatesDeterministically(t *testing.T) {
	report := snapshotFixture(t, 300, []whodis.DNSRecord{
		{Name: "example.test", Type: "NS", Value: "ns1.example.test"},
		{Name: "example.test", Type: "MX", Value: "10 mail.example.test"},
		{Name: "example.test", Type: "A", Value: "192.0.2.10"},
	}).Batch.Reports[0]
	report.Registration.Object.Status = []string{"client transfer prohibited"}
	report.Registration.Object.DNSSEC = "signed"
	report.Diagnosis = &whodis.DiagnosisReport{
		DNS:      report.DNS,
		TLS:      []whodis.TLSProbe{{ServerName: "example.test", NotAfter: time.Now().Add(30 * 24 * time.Hour)}},
		Findings: []whodis.Finding{{ID: "notice", Severity: whodis.SeverityWarning, Summary: "review"}},
	}
	config := func(value string) json.RawMessage { return json.RawMessage(value) }
	policy := Policy{SchemaVersion: PolicySchemaVersion, Rules: []Rule{
		{ID: "registration-days", Type: "minimum_registration_days", Severity: whodis.SeverityWarning, Config: config(`{"days":5}`)},
		{ID: "status-required", Type: "required_status", Severity: whodis.SeverityError, Config: config(`{"value":"client transfer prohibited"}`)},
		{ID: "status-forbidden", Type: "forbidden_status", Severity: whodis.SeverityError, Config: config(`{"value":"server hold"}`)},
		{ID: "record-required", Type: "required_dns_record", Severity: whodis.SeverityError, Config: config(`{"type":"A","value":"192.0.2.10"}`)},
		{ID: "nameserver", Type: "expected_nameserver", Severity: whodis.SeverityError, Config: config(`{"value":"ns1.example.test"}`)},
		{ID: "mail", Type: "expected_mx", Severity: whodis.SeverityWarning, Config: config(`{"value":"mail.example.test"}`)},
		{ID: "dnssec", Type: "required_dnssec", Severity: whodis.SeverityWarning, Config: config(`{"state":"signed"}`)},
		{ID: "tls-days", Type: "minimum_tls_days", Severity: whodis.SeverityError, Config: config(`{"days":5}`)},
		{ID: "finding-level", Type: "maximum_finding_severity", Severity: whodis.SeverityError, Config: config(`{"severity":"warning"}`)},
		{ID: "allowed-change", Type: "allow_diff_path", Severity: whodis.SeverityInfo, Config: config(`{"path":"/reports/0/dns/*"}`)},
	}}
	result, err := Evaluate(whodis.BatchReport{SchemaVersion: whodis.ReportSchemaVersion, Reports: []whodis.Report{report}}, nil, EvaluateOptions{Scrutiny: ScrutinyBasic, Policy: &policy})
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]CheckStatus{}
	for _, item := range result.Results {
		if strings.HasPrefix(item.RuleID, "registration.") || strings.HasPrefix(item.RuleID, "dns.") || strings.HasPrefix(item.RuleID, "diagnose.") || strings.HasPrefix(item.RuleID, "tls.") {
			continue
		}
		seen[item.RuleID] = item.Status
	}
	for _, id := range []string{"registration-days", "status-required", "status-forbidden", "record-required", "nameserver", "mail", "dnssec", "tls-days", "finding-level"} {
		if seen[id] != CheckPass {
			t.Fatalf("rule %s = %s; all results = %#v", id, seen[id], result.Results)
		}
	}
	if _, ok := seen["allowed-change"]; ok {
		t.Fatal("allow_diff_path produced a per-report result")
	}
}

func TestLoadPolicyRejectsUnknownYAMLFieldsAndAcceptsValidFile(t *testing.T) {
	directory := t.TempDir()
	validPath := filepath.Join(directory, "valid.yaml")
	valid := "policy_schema_version: 1\nname: production\nrules:\n  - id: expiry\n    type: minimum_registration_days\n    severity: warning\n    config:\n      days: 30\n"
	if err := os.WriteFile(validPath, []byte(valid), 0o600); err != nil {
		t.Fatal(err)
	}
	policy, err := LoadPolicy(validPath)
	if err != nil || len(policy.Rules) != 1 || policy.Rules[0].ID != "expiry" {
		t.Fatalf("LoadPolicy = %#v, %v", policy, err)
	}
	invalidPath := filepath.Join(directory, "invalid.yaml")
	if err := os.WriteFile(invalidPath, []byte(valid+"unexpected: true\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadPolicy(invalidPath); err == nil {
		t.Fatal("unknown top-level policy field was accepted")
	}
}

func TestAllowedDiffPathUsesExactAndPrefixPatterns(t *testing.T) {
	if !pathAllowed("/reports/0/dns/records/1", []string{"/reports/0/dns/*"}) {
		t.Fatal("prefix pattern did not allow matching path")
	}
	if pathAllowed("/reports/1/dns/records/1", []string{"/reports/0/dns/*"}) {
		t.Fatal("prefix pattern allowed unrelated path")
	}
}

func TestStoreRejectsExternalAndMismatchedSnapshots(t *testing.T) {
	store := FileStore{Directory: t.TempDir()}
	snapshot := snapshotFixture(t, 300, nil)
	original, err := store.Put(snapshot)
	if err != nil {
		t.Fatal(err)
	}
	payload, err := os.ReadFile(original)
	if err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{filepath.Join(t.TempDir(), "explicit.json"), filepath.Join(store.Directory, "snap_20010101T000000Z_00000000.whodis.json")} {
		if err := os.WriteFile(path, payload, 0600); err != nil {
			t.Fatal(err)
		}
		explicit, err := ReadSnapshotFile(path)
		if err != nil || explicit.ID != snapshot.ID {
			t.Fatalf("explicit read %q: %v", path, err)
		}
		for _, ref := range []string{path, filepath.Base(path)} {
			if _, err := store.Get(ref); err == nil {
				t.Errorf("Get accepted %q", ref)
			}
			if err := store.Remove(ref); err == nil {
				t.Errorf("Remove accepted %q", ref)
			}
		}
	}
	items, err := store.List()
	if err != nil || len(items) != 1 || items[0].Path != original {
		t.Fatalf("list: %#v, %v", items, err)
	}
	if err := store.Remove(snapshot.Label); err != nil {
		t.Fatal(err)
	}
}

func TestConcurrentSnapshotPublication(t *testing.T) {
	store := FileStore{Directory: t.TempDir()}
	snapshot := snapshotFixture(t, 300, nil)
	results := make(chan error, 2)
	for _, label := range []string{"first", "second"} {
		value := snapshot
		value.Label = label
		go func() { _, err := store.Put(value); results <- err }()
	}
	first, second := <-results, <-results
	if (first == nil) == (second == nil) {
		t.Fatalf("publication errors = %v, %v", first, second)
	}
}

func TestStoreRejectsSymlinks(t *testing.T) {
	store := FileStore{Directory: t.TempDir()}
	snapshot := snapshotFixture(t, 300, nil)
	path := filepath.Join(store.Directory, snapshot.ID+".whodis.json")
	target := filepath.Join(t.TempDir(), "target.json")
	if err := os.Symlink(target, path); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	if _, err := store.Put(snapshot); err == nil {
		t.Fatal("replaced dangling symlink")
	}
	payload, err := json.Marshal(snapshot)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(target, payload, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadSnapshotFile(path); err == nil {
		t.Fatal("read through symlink")
	}
	if _, err := store.Get(snapshot.ID); err == nil {
		t.Fatal("Get followed symlink")
	}
	if err := store.Remove(snapshot.ID); err == nil {
		t.Fatal("removed symlink")
	}
	if items, err := store.List(); err != nil || len(items) != 0 {
		t.Fatalf("list %#v: %v", items, err)
	}
}

func TestBoundedAuditFileReads(t *testing.T) {
	snapshot := snapshotFixture(t, 300, nil)
	data, err := json.Marshal(snapshot)
	if err != nil {
		t.Fatal(err)
	}
	store := FileStore{Directory: t.TempDir()}
	path := filepath.Join(store.Directory, snapshot.ID+".whodis.json")
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Truncate(path, maxSnapshotBytes+1); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Get(snapshot.ID); err == nil || !strings.Contains(err.Error(), "bytes") {
		t.Fatalf("oversized snapshot: %v", err)
	}
	if _, err := LoadPolicy(path); err == nil || !strings.Contains(err.Error(), "2097152") {
		t.Fatalf("oversized policy: %v", err)
	}
	if _, err := LoadPolicy(store.Directory); err == nil {
		t.Fatal("accepted directory policy")
	}
	if _, err := decodePolicy([]byte("policy_schema_version: 1\n---\npolicy_schema_version: 1\n")); err == nil {
		t.Fatal("accepted trailing YAML document")
	}
}

func TestSnapshotSanitizesEmbeddedErrorURLs(t *testing.T) {
	original := snapshotFixture(t, 300, nil)
	const message = `Get "https://private-user:password@resolver.test/query?key=secret": request failed`
	report := &original.Batch.Reports[0]
	report.Errors = []whodis.OperationError{{Message: message}}
	report.DNS.Messages[0].Error = message
	report.DNS.Warnings = []string{message}
	report.Diagnosis = &whodis.DiagnosisReport{HTTP: []whodis.HTTPProbe{{Error: message}}}
	requests, err := original.RequestsForReplay()
	if err != nil {
		t.Fatal(err)
	}
	saved, err := NewSnapshot(requests, original.Batch, GeneratorInfo{}, "")
	if err != nil {
		t.Fatal(err)
	}
	for _, snapshot := range []Snapshot{original.Sanitized(), saved} {
		data, err := json.Marshal(snapshot)
		if err != nil {
			t.Fatal(err)
		}
		for _, secret := range []string{"private-user", "password", "key=secret"} {
			if strings.Contains(string(data), secret) {
				t.Fatalf("snapshot retained %q", secret)
			}
		}
		if !strings.Contains(snapshot.Batch.Reports[0].Errors[0].Message, "https://resolver.test/query") {
			t.Fatal("lost sanitized endpoint")
		}
	}
	if report.Errors[0].Message != message {
		t.Fatal("mutated source error")
	}
}

func TestCustomPolicyMatchesOwnerAndRData(t *testing.T) {
	report := snapshotFixture(t, 300, []whodis.DNSRecord{
		{Name: "sub.example.test", Type: "NS", Value: "ns.sub.test"},
		{Name: "EXAMPLE.TEST.", Type: "NS", Value: "ns.test.example."},
		{Name: "sub.example.test", Type: "MX", Value: "10 other.test."},
		{Name: "example.test", Type: "MX", Value: "bad invalid.test."},
		{Name: "example.test", Type: "MX", Value: "10 mail.test."},
		{Name: "sub.example.test", Type: "A", Value: "192.0.2.1"},
		{Name: "example.test", Type: "TXT", Value: "Abc"},
	}).Batch.Reports[0]
	report.Findings = []whodis.Finding{{Severity: whodis.SeverityWarning}}
	for _, tc := range []struct {
		kind, config string
		want         CheckStatus
	}{
		{"expected_nameserver", `{"value":"NS.TEST.EXAMPLE"}`, CheckPass},
		{"expected_nameserver", `{"value":"ns.test"}`, CheckFail},
		{"expected_nameserver", `{"value":"ns.sub.test"}`, CheckFail},
		{"expected_mx", `{"value":"MAIL.TEST"}`, CheckPass},
		{"expected_mx", `{"value":"other.test"}`, CheckFail},
		{"expected_mx", `{"value":"invalid.test"}`, CheckFail},
		{"required_dns_record", `{"type":"mx","value":"20 mail.test"}`, CheckFail},
		{"required_dns_record", `{"type":"mx","value":"010 MAIL.TEST"}`, CheckPass},
		{"required_dns_record", `{"type":"A"}`, CheckFail},
		{"required_dns_record", `{"type":"TXT","value":"abc"}`, CheckFail},
		{"maximum_finding_severity", `{"severity":" WARNING "}`, CheckPass},
	} {
		rule := Rule{ID: "test", Type: tc.kind, Severity: whodis.SeverityError, Config: json.RawMessage(tc.config)}
		if err := validateRuleConfig(rule); err != nil {
			t.Fatal(err)
		}
		if got := evaluateCustomRule(report, rule); got.Status != tc.want {
			t.Errorf("%s %s = %s", tc.kind, tc.config, got.Status)
		}
	}
	if err := validateRuleConfig(Rule{Type: "required_dns_record", Config: json.RawMessage(`{"type":"A","value":123}`)}); err == nil {
		t.Fatal("accepted non-string value")
	}
}

func TestScopeDefaultsAndOrdering(t *testing.T) {
	left := snapshotFixture(t, 300, nil).Requests[0]
	right := left
	on := true
	right.DNS.Recursive = &on
	right.Timeout = "1s"
	right.DNS.Strategy = whodis.ResolverFirst
	left.DNS.Resolvers = []string{"first", "second"}
	right.DNS.Resolvers = []string{"first", "second"}
	assertSame := func(want bool) {
		t.Helper()
		a, err := canonicalRequestScope(left)
		if err != nil {
			t.Fatal(err)
		}
		b, err := canonicalRequestScope(right)
		if err != nil {
			t.Fatal(err)
		}
		if (a == b) != want {
			t.Fatalf("scopes: %s / %s", a, b)
		}
	}
	assertSame(true)
	right.DNS.Resolvers = []string{"second", "first"}
	assertSame(false)
	left.DNS.Resolvers, right.DNS.Resolvers = nil, nil
	left.Operation, right.Operation = whodis.OperationDNSTrace, whodis.OperationDNSTrace
	left.DNS.Types, right.DNS.Types = []string{"a", "mx"}, []string{"MX", "A"}
	assertSame(false)
}

func TestWholeInspectFailureIsUncertain(t *testing.T) {
	before := snapshotFixture(t, 300, nil)
	after := before.Sanitized()
	report := &after.Batch.Reports[0]
	report.Registration, report.DNS = nil, nil
	report.Errors = []whodis.OperationError{{Provider: "inspect", Operation: whodis.OperationInspect, Message: "incomplete"}}
	diff, err := Diff(before, after, DiffOptions{})
	if err != nil || len(diff.Changes) != 0 || len(diff.Warnings) == 0 {
		t.Fatalf("diff %#v, %v", diff, err)
	}
}
