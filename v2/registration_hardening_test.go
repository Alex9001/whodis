package whodis

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestRegistrationRejectsScopedAddressesAndControlCharacters(t *testing.T) {
	for _, value := range []string{"fe80::1%eth0", "::1%test\r\nnext"} {
		if _, err := ParseSubject(value, OperationRegistration); err == nil {
			t.Fatal("accepted scoped subject")
		}
		if _, err := ParseTarget(value); err == nil {
			t.Fatal("accepted scoped target")
		}
	}
	if _, err := ParseSubject("https://[fe80::1%25eth0]/", OperationRegistration); err == nil {
		t.Fatal("accepted scoped URL")
	}
	for _, value := range []string{"test\n", "test\r", "test\x00", "test\x7f", "test\u0085"} {
		if _, err := (whoisAdapter{}).query(t.Context(), "", value, false); err == nil {
			t.Fatal("accepted control in WHOIS line")
		}
		if _, err := (rwhoisAdapter{}).queryConnection(t.Context(), nil, value); err == nil {
			t.Fatal("accepted control in RWhois line")
		}
		if _, err := (rwhoisAdapter{}).query(t.Context(), "rwhois://127.0.0.1:4321", value, false); err == nil {
			t.Fatal("accepted control before dialing RWhois")
		}
	}
}

func TestRegistrationFieldDeduplication(t *testing.T) {
	record := rdapRecord{Nameservers: []rdapNS{{LDHName: "NS1"}, {LDHName: "ns1"}, {LDHName: "ns2"}}}
	merged := mergeObjects(normalizeRDAP(KindDomain, record), Object{Nameservers: []string{"NS2", "ns3"}})
	if !slices.Equal(merged.Nameservers, []string{"NS1", "ns2", "ns3"}) {
		t.Fatal(merged)
	}
	whois := normalizeWHOIS(Target{Kind: KindDomain}, parseWHOIS("Name Server: NS1\nName Server: ns1\nName Server: ns2\n"))
	if !slices.Equal(whois.Nameservers, []string{"NS1", "ns2"}) {
		t.Fatal(whois)
	}
	rw := normalizeRWHOIS(Target{Kind: KindIP, Canonical: "192.0.2.3"}, parseRWHOIS("network:IP-Network:192.0.2.0/24\nnetwork:Status:active\nnetwork:Status:ACTIVE\n\nnetwork:Status:Active\n"))
	if !slices.Equal(rw.Status, []string{"active"}) || !slices.Equal(rw.Extras["network.status"], rw.Status) {
		t.Fatal(rw)
	}
}

func TestRDAPRelatedLinkAndIdentity(t *testing.T) {
	target := Target{Kind: KindDomain, Canonical: "example.test"}
	for _, path := range []string{"/?next=/domain/example.test", "/domain/example.test/other", "/domain/other.test", "/foo%2fdomain/example.test"} {
		if relatedRDAPResource("https://rdap.test"+path, target) {
			t.Fatal(path)
		}
	}
	if !relatedRDAPResource("https://rdap.test/service/domain/EXAMPLE.TEST", target) {
		t.Fatal("valid link")
	}
	primary := rdapRecord{LDHName: "example.test", ObjectClassName: "domain"}
	for _, other := range []rdapRecord{{LDHName: "else.test", ObjectClassName: "domain"}, {LDHName: "example.test", ObjectClassName: "entity"}, {ObjectClassName: "domain"}} {
		if sameRDAPObject(target, primary, other) {
			t.Fatal(other)
		}
	}
	ip := Target{Kind: KindIP, Canonical: "192.0.2.0/24"}
	network := rdapRecord{ObjectClassName: "ip network", StartAddress: "192.0.2.0", EndAddress: "192.0.2.255"}
	if !matchesRDAPTarget(ip, network) {
		t.Fatal("matching range")
	}
	network.EndAddress = "192.0.2.127"
	if matchesRDAPTarget(ip, network) {
		t.Fatal("partial range")
	}
	low, high := uint64(123), uint64(125)
	as := rdapRecord{ObjectClassName: "autnum", StartAutnum: &low, EndAutnum: &high}
	if !matchesRDAPTarget(Target{Kind: KindASN, Canonical: "124"}, as) || matchesRDAPTarget(Target{Kind: KindASN, Canonical: "126"}, as) {
		t.Fatal("autnum range")
	}
}

func TestRDAPStatusBeforeReadingBody(t *testing.T) {
	for status, kind := range map[int]ErrorKind{404: ErrorNotFound, 429: ErrorRateLimited} {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Length", "65536")
			w.WriteHeader(status)
			w.(http.Flusher).Flush()
			<-r.Context().Done()
		}))
		client := NewClient(ClientOptions{Timeout: time.Second})
		_, _, err := (rdapAdapter{client: client}).fetchOnce(t.Context(), server.URL, false)
		client.Close()
		server.Close()
		var lookup *LookupError
		if !errors.As(err, &lookup) || lookup.Kind != kind {
			t.Fatalf("%d: %v", status, err)
		}
	}
}

func TestRWHOISRejectsMalformedCodesAndUnmatchedNetwork(t *testing.T) {
	for _, line := range []string{"%error", "%error xyz", "%error 000", "%error 20", "%error +23", "%error 1234", "%error230 230"} {
		if got := parseRWHOIS(line); got.ErrorCode != -1 {
			t.Fatal(line, got.ErrorCode)
		}
	}
	if parseRWHOIS("%error 230 No objects found").ErrorCode != 230 {
		t.Fatal("valid error")
	}
	records := parseRWHOIS("network:IP-Network:192.0.2.0/25\ncontact:ID:test\n").Records
	for _, value := range []string{"192.0.2.129", "192.0.2.0/24"} {
		if got := chooseRWHOISRecord(Target{Kind: KindIP, Canonical: value}, records); got != nil {
			t.Fatal(got)
		}
	}
}

func TestRWHOISReferralLimit(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	endpoint := "rwhois://" + listener.Addr().String()
	done := make(chan struct{})
	go func() {
		defer close(done)
		for i := 0; i < 4; i++ {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
			io.WriteString(conn, "%rwhois V-1.5\r\n")
			_, _ = bufio.NewReader(conn).ReadString('\n')
			fmt.Fprintf(conn, "%%referral %s/hop%d\r\n%%ok\r\n", endpoint, i)
			conn.Close()
		}
	}()
	a := rwhoisAdapter{client: &Client{timeout: time.Second, networkPolicy: NetworkPolicy{AllowPrivate: true}}}
	_, sources, err := a.Lookup(t.Context(), Target{Kind: KindIP, Canonical: "192.0.2.1"}, RouteDecision{Endpoint: endpoint, DiscoverySource: "command line"})
	if err == nil || len(sources) != 4 {
		t.Fatal(sources, err)
	}
	<-done
}

func TestOTXCredentialRedirectPolicy(t *testing.T) {
	for _, dest := range []string{"https://else.test", "https://otx.test:444", "http://otx.test", "https://otx.test/next", "https://otx.test:443/next"} {
		calls := 0
		client := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			calls++
			if calls == 1 {
				return &http.Response{StatusCode: 302, Header: http.Header{"Location": {dest}}, Body: http.NoBody}, nil
			}
			if r.Header.Get("X-OTX-API-KEY") != "test-key" {
				t.Error("same-origin key missing")
			}
			return bootstrapResponse(200, "{}", nil), nil
		})}
		_, err := (&otxEnrichmentProvider{}).query(t.Context(), client, "https://otx.test", "8.8.8.8", 1, "test-key")
		allowed := strings.HasSuffix(dest, "/next")
		if (err == nil) != allowed || (calls == 2) != allowed || client.CheckRedirect != nil {
			t.Fatal(dest, calls, err)
		}
	}
}

func TestSTSPolicyFieldsAndRedirect(t *testing.T) {
	for _, policy := range []string{
		"version: STSv1\nmode: testing\nmx: *.test\nmax_age: 1",
		"version: STSv1\r\nmode: none\r\nmax_age: 0",
	} {
		if err := validateSTSPolicy(policy); err != nil {
			t.Fatal(err)
		}
	}
	for _, policy := range []string{
		"other: version: STSv1\nmode: none\nmax_age: 1",
		"version: STSv1\nmax_age: 0",
		"version: STSv1\nmode: none",
		"version: STSv1\nmode: none\nmax_age: -1",
		"version: STSv1\nmode: other\nmax_age: 1",
		"version: STSv1\nmode: testing\nmax_age: 1",
		"version: STSv1\nmode: none\nmode: none\nmax_age: 1",
	} {
		if validateSTSPolicy(policy) == nil {
			t.Fatal(policy)
		}
	}
	sts := newSTSClient(NetworkPolicy{AllowPrivate: true})
	if sts.CheckRedirect(&http.Request{URL: &url.URL{Scheme: "http", Host: "127.0.0.1"}}, nil) == nil {
		t.Fatal("accepted insecure redirect")
	}
	for _, client := range []*http.Client{sts, safeInvestigationHTTPClient(NetworkPolicy{})} {
		if !client.Transport.(*http.Transport).DisableKeepAlives {
			t.Fatal("short-lived transport keeps idle sockets")
		}
	}
}

func TestBootstrapCacheBoundsAndSymlink(t *testing.T) {
	cache := newBootstrapCache(t.TempDir())
	path := cache.path(bootstrapDNS)
	file, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	// A valid JSON envelope followed by whitespace must still obey the cap.
	if _, err = file.WriteString("{\"payload\":{}}" + strings.Repeat(" ", 6<<20)); err != nil {
		t.Fatal(err)
	}
	if err = file.Close(); err != nil {
		t.Fatal(err)
	}
	if _, ok := cache.read(bootstrapDNS); ok {
		t.Fatal("accepted oversized cache")
	}
	if err = os.Remove(path); err != nil {
		t.Fatal(err)
	}
	real := filepath.Join(cache.dir, "regular")
	if err = os.WriteFile(real, []byte("{\"payload\":{}}"), 0600); err != nil {
		t.Fatal(err)
	}
	if err = os.Symlink(real, path); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	if _, ok := cache.read(bootstrapDNS); ok {
		t.Fatal("accepted symlink")
	}
}

type reverseDNSFixture struct {
	engineDNSFixture
	name  string
	types []string
}

func (f *reverseDNSFixture) Query(_ context.Context, name string, o DNSOptions) (*DNSOperationResult, error) {
	f.name = name
	f.types = o.Types
	return &DNSOperationResult{}, nil
}
func (f *reverseDNSFixture) Compare(ctx context.Context, name string, o DNSOptions) (*DNSOperationResult, error) {
	return f.Query(ctx, name, o)
}

func TestReverseQueryAndCompareDefaults(t *testing.T) {
	f := &reverseDNSFixture{}
	e := NewEngine(EngineOptions{DNS: f})
	defer e.Close()
	for _, op := range []Operation{OperationDNSQuery, OperationDNSCompare} {
		for _, target := range []string{"1.2.3.4", "4.3.2.1.IN-ADDR.ARPA", "4.3.2.1.in-addr.arpa."} {
			_, err := e.Run(t.Context(), Request{Target: target, Operation: op})
			if err != nil || !slices.Equal(f.types, []string{"PTR"}) || f.name != "4.3.2.1.in-addr.arpa." {
				t.Fatal(f, err)
			}
		}
	}
}

func TestPlainRendererSanitizesFieldLabels(t *testing.T) {
	got := renderPlain(LookupResult{Object: Object{Extras: map[string][]string{"remote\x1b\nlabel": {"data"}}}})
	if strings.Contains(got, "\x1b") || !strings.Contains(got, "Extra remote label: data") {
		t.Fatal(got)
	}
}

func TestRDAPSingleASNOmittedEnd(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if req.URL.Path == "/autnum/123" {
			fmt.Fprintf(w, `{"objectClassName":"autnum","startAutnum":123,"links":[{"rel":"related","href":"http://%s/registrar/autnum/123"}]}`, req.Host)
			return
		}
		fmt.Fprint(w, `{"objectClassName":"autnum","startAutnum":123,"name":"example"}`)
	}))
	defer server.Close()
	client := NewClient(ClientOptions{NetworkPolicy: NetworkPolicy{AllowPrivate: true, AllowInsecureHTTP: true}})
	defer client.Close()
	result, err := client.Lookup(t.Context(), "AS123", LookupOptions{Protocol: ProtocolRDAP, Server: server.URL})
	if err != nil || result.Object.ASN != "AS123" || len(result.Sources) != 2 {
		t.Fatalf("single-ASN lookup = %+v, %v", result, err)
	}
	start, next := uint64(123), uint64(124)
	single := rdapRecord{ObjectClassName: "autnum", StartAutnum: &start}
	explicit := single
	explicit.EndAutnum = &start
	target := Target{Kind: KindASN, Canonical: "123"}
	if !sameRDAPObject(target, single, explicit) || !sameRDAPObject(target, explicit, single) {
		t.Fatal("explicit and implicit singleton bounds must match")
	}
	explicit.EndAutnum = &next
	if sameRDAPObject(target, single, explicit) || matchesRDAPTarget(Target{Kind: KindASN, Canonical: "124"}, single) {
		t.Fatal("missing endAutnum matched another ASN")
	}
}

func TestRDAPRejectsScopedRangeEndpoints(t *testing.T) {
	target := Target{Kind: KindIP, Canonical: "2001:db8::42"}
	for _, bounds := range [][2]string{{"2001:db8::1%eth0", "2001:db8::ff"}, {"2001:db8::1", "2001:db8::ff%eth0"}} {
		if matchesRDAPTarget(target, rdapRecord{ObjectClassName: "ip network", StartAddress: bounds[0], EndAddress: bounds[1]}) {
			t.Fatalf("accepted scoped range %v", bounds)
		}
	}
}
