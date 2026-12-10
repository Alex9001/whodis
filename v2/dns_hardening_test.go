package whodis

import (
	"bytes"
	"context"
	"crypto"
	"errors"
	"io"
	"net"
	"net/http"
	"runtime/pprof"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ameshkov/dnscrypt/v2"
	mdns "github.com/miekg/dns"
)

func TestReplyMustMatchQuery(t *testing.T) {
	query := new(mdns.Msg).SetQuestion("example.test.", mdns.TypeA)
	for name, mutate := range map[string]func(*mdns.Msg){
		"qr":     func(r *mdns.Msg) { r.Response = false },
		"id":     func(r *mdns.Msg) { r.Id++ },
		"opcode": func(r *mdns.Msg) { r.Opcode = mdns.OpcodeUpdate },
		"name":   func(r *mdns.Msg) { r.Question[0].Name = "elsewhere.test." },
		"type":   func(r *mdns.Msg) { r.Question[0].Qtype = mdns.TypeTXT },
		"class":  func(r *mdns.Msg) { r.Question[0].Qclass = mdns.ClassCHAOS },
		"count":  func(r *mdns.Msg) { r.Question = nil },
	} {
		t.Run(name, func(t *testing.T) {
			reply := new(mdns.Msg).SetReply(query)
			mutate(reply)
			if validateDNSReply(query, reply) == nil {
				t.Fatal("accepted mismatched response")
			}
		})
	}
	reply := new(mdns.Msg).SetReply(query)
	reply.Question[0].Name = "EXAMPLE.test."
	if err := validateDNSReply(query, reply); err != nil {
		t.Fatal(err)
	}
}

func TestDoHContentType(t *testing.T) {
	query := new(mdns.Msg).SetQuestion("example.test.", mdns.TypeA)
	raw, err := new(mdns.Msg).SetReply(query).Pack()
	if err != nil {
		t.Fatal(err)
	}
	for _, mime := range []string{"", "text/html", "application/dns-message; foo=bar"} {
		client := &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
			return &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": {mime}}, Body: io.NopCloser(bytes.NewReader(raw))}, nil
		})}
		_, _, err := exchangeDoH(t.Context(), query, "https://resolver.test/query", client)
		if (err == nil) != strings.HasPrefix(mime, "application/dns-message") {
			t.Fatalf("%q: %v", mime, err)
		}
	}
}

func TestResolverStrategiesWaitForUsableResults(t *testing.T) {
	for _, strategy := range []ResolverStrategy{ResolverFirst, ResolverFastest} {
		for _, code := range []int{mdns.RcodeRefused, mdns.RcodeServerFailure, mdns.RcodeSuccess} {
			started := make(chan struct{})
			provider := &nativeDNSProvider{exchangeFunc: func(ctx context.Context, q *mdns.Msg, r resolverSpec) (*mdns.Msg, []byte, error) {
				reply := new(mdns.Msg).SetReply(q)
				if r.original == "first.test" {
					reply.Rcode = code
					close(started)
				} else {
					<-started
					reply.Authoritative = true
					reply.Rcode = mdns.RcodeNameError
				}
				return reply, nil, nil
			}}
			result, err := provider.Query(t.Context(), "example.test", DNSOptions{Types: []string{"A"}, Resolvers: []string{"first.test", "second.test"}, Strategy: strategy, AuthoritativeOnly: true})
			if err != nil || result.Messages[len(result.Messages)-1].Rcode != "NXDOMAIN" {
				t.Fatalf("%s %d: %v, %v", strategy, code, result, err)
			}
		}
	}
}

func TestInventoryDoesNotCollectFailedAnswers(t *testing.T) {
	provider := &nativeDNSProvider{exchangeFunc: func(_ context.Context, q *mdns.Msg, _ resolverSpec) (*mdns.Msg, []byte, error) {
		r := new(mdns.Msg).SetRcode(q, mdns.RcodeRefused)
		r.Answer = []mdns.RR{testA("example.test.", "8.8.8.8")}
		return r, nil, nil
	}}
	result, err := provider.Inventory(t.Context(), "example.test", DNSOptions{Resolvers: []string{"127.0.0.1"}})
	if err == nil || len(result.Inventory.Records) != 0 || len(result.Messages) == 0 {
		t.Fatalf("%v, %v", result, err)
	}
}

func TestCompareEnclosingAuthorityAndPrivatePolicy(t *testing.T) {
	for _, allow := range []bool{false, true} {
		engine := NewEngine(EngineOptions{NetworkPolicy: NetworkPolicy{AllowPrivate: allow}})
		provider := engine.dns.(*nativeDNSProvider)
		provider.exchangeFunc = func(_ context.Context, q *mdns.Msg, r resolverSpec) (*mdns.Msg, []byte, error) {
			reply := new(mdns.Msg).SetReply(q)
			question := q.Question[0]
			switch {
			case question.Name == "example.test." && question.Qtype == mdns.TypeNS:
				reply.Answer = []mdns.RR{testNS(question.Name, "ns.example.test.")}
			case question.Name == "ns.example.test." && question.Qtype == mdns.TypeA:
				reply.Answer = []mdns.RR{testA(question.Name, "127.0.0.2")}
			case question.Name == "www.example.test." && question.Qtype == mdns.TypeA:
				if r.address == "127.0.0.2:53" && (!allow || r.serverName != "ns.example.test") {
					t.Errorf("discovered authority = %+v", r)
				}
				reply.Answer = []mdns.RR{testA(question.Name, "8.8.8.8")}
			}
			return reply, nil, nil
		}
		report, err := provider.Compare(t.Context(), "www.example.test", DNSOptions{Types: []string{"A"}, Resolvers: []string{"127.0.0.1"}})
		engine.Close()
		if err != nil {
			t.Fatal(err)
		}
		if allow && (len(report.Messages) != 2 || len(report.Warnings) != 0) {
			t.Fatal(report)
		}
		if !allow && (len(report.Messages) != 1 || len(report.Warnings) == 0) {
			t.Fatal(report)
		}
	}
}

func TestTraceUsesAdvancingReferralAndPermittedGlue(t *testing.T) {
	p := &nativeDNSProvider{exchangeFunc: func(_ context.Context, q *mdns.Msg, r resolverSpec) (*mdns.Msg, []byte, error) {
		reply := new(mdns.Msg).SetReply(q)
		if r.address == rootServerAddresses[0] {
			reply.Ns = []mdns.RR{testNS("unrelated.", "ns.unrelated."), testNS("test.", "ns.parent."), testNS("example.test.", "ns.example.test."), testNS("example.test.", "outside.test."), testNS("example.test.", "private.example.test."), &mdns.DS{Hdr: testHeader("example.test.", mdns.TypeDS)}}
			reply.Extra = []mdns.RR{testA("ns.example.test.", "8.8.8.8"), testA("private.example.test.", "127.0.0.1"), testA("outside.test.", "1.1.1.1")}
		} else {
			if r.address != "8.8.8.8:53" {
				t.Fatalf("unexpected trace destination %s", r.address)
			}
			reply.Authoritative = true
			reply.Ns = []mdns.RR{&mdns.SOA{Hdr: testHeader("example.test.", mdns.TypeSOA)}}
		}
		return reply, nil, nil
	}}
	result, err := p.Trace(t.Context(), "www.example.test", DNSOptions{Resolvers: []string{"127.0.0.1"}})
	if err != nil || len(result.Trace) != 2 || result.Trace[1].Lame || result.Trace[0].DNSSEC == "secure" || !slices.Equal(result.Trace[0].Addresses, []string{"8.8.8.8"}) {
		t.Fatalf("%#v, %v", result, err)
	}
}

func TestLegacyNameserverPolicy(t *testing.T) {
	for _, ip := range []string{"127.0.0.1", "192.168.1.2", "fe80::1", "::1", "::ffff:127.0.0.1"} {
		for _, allow := range []bool{true, false} {
			scanner := dnsScanner{networkPolicy: NetworkPolicy{AllowPrivate: allow}, queryFunc: func(_ context.Context, name string, typ uint16) ([]mdns.RR, error) {
				if strings.Contains(ip, ":") && typ == mdns.TypeAAAA {
					return []mdns.RR{&mdns.AAAA{Hdr: testHeader(name, typ), AAAA: net.ParseIP(ip)}}, nil
				}
				if !strings.Contains(ip, ":") && typ == mdns.TypeA {
					return []mdns.RR{testA(name, ip)}, nil
				}
				return nil, nil
			}}
			_, err := scanner.nameserverAddresses(t.Context(), "ns.test")
			if (err == nil) != allow {
				t.Fatalf("%s allow=%t error=%v", ip, allow, err)
			}
		}
	}
}

func TestTransferClientUsesDiscoveredTLSName(t *testing.T) {
	client, addr, err := transferClient(resolverSpec{address: "[2001:db8::53]:53", serverName: "ns.test"}, true, time.Second)
	if err != nil || client.Net != "tcp-tls" || client.TLSConfig.ServerName != "ns.test" || addr != "[2001:db8::53]:853" {
		t.Fatalf("transfer to %s with TLS %v", addr, client.TLSConfig)
	}
	for _, invalid := range []string{"missing-port", ":53"} {
		if _, _, err := transferClient(resolverSpec{address: invalid}, true, time.Second); err == nil {
			t.Errorf("accepted TLS transfer address %q", invalid)
		}
	}
}

func TestTransferBudgetsAndIXFROrder(t *testing.T) {
	soa := &mdns.SOA{Hdr: testHeader("zone.test.", mdns.TypeSOA), Ns: "ns.zone.test.", Mbox: "admin.zone.test.", Serial: 9}
	records := []mdns.RR{soa, testA("outside.test.", "8.8.8.8"), soa}
	feed := func() chan *mdns.Envelope {
		ch := make(chan *mdns.Envelope, len(records))
		for _, rr := range records {
			ch <- &mdns.Envelope{RR: []mdns.RR{rr}}
		}
		close(ch)
		return ch
	}
	for _, legacy := range []bool{true, false} {
		for _, limit := range [][2]int{{2, 65536}, {100, mdns.Len(soa) + 1}} {
			if _, err := consumeTransfer(t.Context(), feed(), "zone.test", legacy, false, limit[0], limit[1]); err == nil {
				t.Fatal("transfer exceeded cumulative budget")
			}
		}
	}
	got, err := consumeTransfer(t.Context(), feed(), "zone.test", false, true, 3, 65536)
	if err != nil || len(got) != 3 || got[0].Type != "SOA" || got[1].Type != "A" || got[2] != got[0] {
		t.Fatalf("%v, %v", got, err)
	}
}

func TestTransferClosesPeerOnCancelAndStartError(t *testing.T) {
	for _, badKey := range []bool{false, true} {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		peer := make(chan error, 1)
		go func() {
			conn, err := ln.Accept()
			if err != nil {
				peer <- err
				return
			}
			defer conn.Close()
			_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
			if !badKey {
				if _, err := (&mdns.Conn{Conn: conn}).ReadMsg(); err != nil {
					peer <- err
					return
				}
				cancel()
			}
			_, err = conn.Read(make([]byte, 1))
			peer <- err
		}()
		var options TransferOptions
		if badKey {
			options.TSIGName = "key.test."
			options.TSIGSecret = "invalid base64"
		}
		_, err = transferDNSZone(ctx, "test", resolverSpec{address: ln.Addr().String()}, options)
		cancel()
		ln.Close()
		if err == nil {
			t.Fatal("expected transfer failure")
		}
		if peerErr := <-peer; peerErr != io.EOF {
			t.Fatalf("peer read = %v, expected EOF", peerErr)
		}
	}
}

func TestDNSCryptRefreshesExpiredCertificate(t *testing.T) {
	now := uint32(time.Now().Unix())
	info := &dnscrypt.ResolverInfo{ResolverCert: &dnscrypt.Cert{NotBefore: now - 60, NotAfter: now + 60}}
	p := nativeDNSProvider{dnscryptInfo: map[string]*dnscrypt.ResolverInfo{"invalid stamp": info}}
	if got, err := p.dnscryptResolverInfo(&dnscrypt.Client{}, "invalid stamp"); err != nil || got != info {
		t.Fatal(got, err)
	}
	info.ResolverCert.NotAfter = now - 1
	if _, err := p.dnscryptResolverInfo(&dnscrypt.Client{}, "invalid stamp"); err == nil {
		t.Fatal("reused expired certificate")
	}
}

func TestDNSSECSignerAuthority(t *testing.T) {
	for _, tc := range []struct {
		signer, owner string
		typ           uint16
		ok            bool
	}{
		{"example.", "badexample.", mdns.TypeA, false}, {"example.", "example.", mdns.TypeA, true},
		{".", "test.", mdns.TypeDS, true}, {"test.", "child.mid.test.", mdns.TypeDS, true},
		{"test.", "test.", mdns.TypeDS, false}, {"other.", "test.", mdns.TypeDS, false},
		{"test.", "child.test.", mdns.TypeDNSKEY, false},
	} {
		sig := mdns.RRSIG{SignerName: tc.signer, Hdr: testHeader(tc.owner, mdns.TypeRRSIG), TypeCovered: tc.typ}
		if signerCovers(&sig) != tc.ok {
			t.Fatal(tc)
		}
	}
}

func TestWildcardExpansionNeedsAnAuthenticatedDenial(t *testing.T) {
	sig := mdns.RRSIG{Hdr: testHeader("*.test.", mdns.TypeRRSIG), Labels: 1}
	if !signedOwnerMatches(&sig) {
		t.Fatal("literal wildcard rejected")
	}
	sig.Hdr.Name = "www.test."
	if signedOwnerMatches(&sig) {
		t.Fatal("wildcard expansion accepted as exact name")
	}
}

func TestAuthenticatedDSAcrossZoneCut(t *testing.T) {
	parent := &mdns.DNSKEY{Hdr: testHeader("test.", mdns.TypeDNSKEY), Protocol: 3, Flags: 257, Algorithm: mdns.ECDSAP256SHA256}
	private, err := parent.Generate(256)
	if err != nil {
		t.Fatal(err)
	}
	child := &mdns.DNSKEY{Hdr: testHeader("delegated.mid.test.", mdns.TypeDNSKEY), Protocol: 3, Flags: 257, Algorithm: mdns.ECDSAP256SHA256}
	if _, err = child.Generate(256); err != nil {
		t.Fatal(err)
	}
	ds := child.ToDS(mdns.SHA256)
	now := time.Now()
	sig := &mdns.RRSIG{Algorithm: parent.Algorithm, KeyTag: parent.KeyTag(), SignerName: parent.Hdr.Name, Inception: uint32(now.Add(-time.Hour).Unix()), Expiration: uint32(now.Add(time.Hour).Unix())}
	if err := sig.Sign(private.(crypto.Signer), []mdns.RR{ds}); err != nil {
		t.Fatal(err)
	}
	v := dnssecValidator{now: now, zones: map[string]dnssecKeyResult{"test.": {keys: []*mdns.DNSKEY{parent}, state: "secure"}}}
	if state, err := v.authenticatedDS(t.Context(), []mdns.DS{*ds}, []*mdns.RRSIG{sig}, 0); state != "secure" || err != nil {
		t.Fatalf("delegated DS = %s, %v", state, err)
	}
	v.zones["test."] = dnssecKeyResult{state: "indeterminate", err: context.DeadlineExceeded}
	if state, err := v.authenticatedDS(t.Context(), []mdns.DS{*ds}, []*mdns.RRSIG{sig}, 0); state != "indeterminate" || !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("parent lookup timed out: %s, %v", state, err)
	}
	sig.SignerName = child.Hdr.Name
	if state, err := v.authenticatedDS(t.Context(), []mdns.DS{*ds}, []*mdns.RRSIG{sig}, 0); state != "bogus" || err == nil {
		t.Fatalf("self-signed DS = %s, %v", state, err)
	}
}

func TestDNSSECQuestionBinding(t *testing.T) {
	q := mdns.Question{Name: "a.old.test.", Qtype: mdns.TypeA, Qclass: mdns.ClassINET}
	answer := testA("a.new.test.", "8.8.8.8")
	alias := testCNAME(q.Name, "a.new.test.")
	dname := &mdns.DNAME{Hdr: testHeader("old.test.", mdns.TypeDNAME), Target: "new.test."}
	wrongClass := mdns.Copy(answer)
	wrongClass.Header().Class = mdns.ClassCHAOS
	for _, tc := range []struct {
		want bool
		rrs  []mdns.RR
	}{
		{false, []mdns.RR{answer}}, {true, []mdns.RR{alias, answer}},
		{true, []mdns.RR{dname, alias, answer}}, {false, []mdns.RR{alias, wrongClass}},
		{false, []mdns.RR{alias, testNS("a.new.test.", "ns.new.test.")}},
		{false, []mdns.RR{dname, testCNAME(q.Name, "else.test."), answer}},
		{false, []mdns.RR{alias, testCNAME("a.new.test.", q.Name)}},
	} {
		sets, sigs := signedAnswerSets(&mdns.Msg{Answer: tc.rrs})
		if bindAnswerSets(q, sets, sigs) != tc.want {
			t.Fatal(tc.rrs)
		}
	}
}

func TestDNSSECUnsignedParentIsIndeterminate(t *testing.T) {
	now := time.Now()
	sig := func(owner, signer string, typ uint16) *mdns.RRSIG {
		return &mdns.RRSIG{
			Hdr: testHeader(owner, mdns.TypeRRSIG), TypeCovered: typ,
			SignerName: signer, Labels: uint8(mdns.CountLabel(owner)),
			Inception: uint32(now.Add(-time.Hour).Unix()), Expiration: uint32(now.Add(time.Hour).Unix()),
		}
	}
	const child = "child.test."
	const parent = "test."
	question := mdns.Question{Name: child, Qtype: mdns.TypeA, Qclass: mdns.ClassINET}
	answer := &mdns.Msg{Answer: []mdns.RR{testA(child, "192.0.2.1"), sig(child, child, mdns.TypeA)}}
	for _, parentCode := range []int{mdns.RcodeSuccess, mdns.RcodeServerFailure} {
		queriedParent := false
		p := &nativeDNSProvider{exchangeFunc: func(_ context.Context, req *mdns.Msg, _ resolverSpec) (*mdns.Msg, []byte, error) {
			reply := new(mdns.Msg).SetReply(req)
			switch q := req.Question[0]; {
			case q.Name == child && q.Qtype == mdns.TypeDNSKEY:
				reply.Answer = []mdns.RR{&mdns.DNSKEY{Hdr: testHeader(child, mdns.TypeDNSKEY)}}
			case q.Name == child && q.Qtype == mdns.TypeDS:
				reply.Answer = []mdns.RR{&mdns.DS{Hdr: testHeader(child, mdns.TypeDS)}, sig(child, parent, mdns.TypeDS)}
			case q.Name == parent:
				queriedParent = true
				reply.Rcode = parentCode
			default:
				t.Fatalf("unexpected DNSSEC lookup %+v", q)
			}
			return reply, nil, nil
		}}
		state, detail := p.validateDNSSEC(t.Context(), question, answer, resolverSpec{}, DNSOptions{})
		if !queriedParent || state != "indeterminate" {
			t.Fatalf("parent rcode %d: %s (%s)", parentCode, state, detail)
		}
	}
}

func TestDiscoveryDeduplicatesAddressesAndPreservesTLSNames(t *testing.T) {
	p := &nativeDNSProvider{exchangeFunc: func(_ context.Context, req *mdns.Msg, _ resolverSpec) (*mdns.Msg, []byte, error) {
		reply := new(mdns.Msg).SetReply(req)
		if q := req.Question[0]; q.Qtype == mdns.TypeA {
			rr := testA(q.Name, "8.8.8.8")
			reply.Answer = []mdns.RR{rr, rr}
		}
		return reply, nil, nil
	}}
	for _, tls := range []bool{false, true} {
		options := DNSOptions{Resolvers: []string{"127.0.0.1"}, Transfer: TransferOptions{TLS: tls}}
		specs, err := p.resolveNameserverAddresses(t.Context(), []string{"ns.test.", "NS.TEST", "backup.test"}, options)
		if err != nil || len(specs) == 0 {
			t.Fatal(specs, err)
		}
		if tls && (len(specs) != 2 || specs[0].serverName == specs[1].serverName) || !tls && len(specs) != 1 {
			t.Fatalf("TLS %t: %+v", tls, specs)
		}
	}
}

func TestCompareRejectsInvalidResolver(t *testing.T) {
	_, err := (&nativeDNSProvider{}).Compare(t.Context(), "example.test", DNSOptions{Resolvers: []string{"invalid://resolver.test"}})
	var typed *LookupError
	if !errors.As(err, &typed) || typed.Kind != ErrorInvalidInput {
		t.Fatalf("invalid resolver: %v", err)
	}
}

func TestTraceSkipsEmptyNSHost(t *testing.T) {
	msg := DNSMessage{Authority: []DNSRecord{
		{Name: "www.test", Type: "NS", Value: "."},
		{Name: "test", Type: "NS", Value: "."},
		{Name: "test", Type: "NS", Value: "ns.test."},
	}}
	var hop DNSTraceHop
	zone := traceReferral("www.test", ".", msg, &hop, NetworkPolicy{})
	if zone != "test" || !slices.Equal(hop.Nameservers, []string{"ns.test"}) {
		t.Fatalf("selected %q: %+v", zone, hop)
	}
}

func TestTransferCapClosesPeerAndDrainsReader(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	done := make(chan error, 1)
	go func() {
		conn, err := listener.Accept()
		if err != nil {
			done <- err
			return
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
		dnsConn := &mdns.Conn{Conn: conn}
		request, err := dnsConn.ReadMsg()
		if err != nil {
			done <- err
			return
		}
		reply := new(mdns.Msg).SetReply(request)
		reply.Answer = []mdns.RR{&mdns.SOA{Hdr: testHeader("zone.test.", mdns.TypeSOA), Ns: "ns.zone.test.", Mbox: "admin.zone.test."}}
		if err := dnsConn.WriteMsg(reply); err != nil {
			done <- err
			return
		}
		reply.Answer = make([]mdns.RR, 1000)
		rr := testA("zone.test.", "192.0.2.1")
		for i := range reply.Answer {
			reply.Answer[i] = rr
		}
		for sent := 1; sent <= maximumAXFRRecords; sent += len(reply.Answer) {
			if err := dnsConn.WriteMsg(reply); err != nil {
				done <- err
				return
			}
		}
		// Leave the transfer unfinished. Only the client can close it.
		_, err = conn.Read(make([]byte, 1))
		done <- err
	}()
	_, err = transferDNSZone(t.Context(), "zone.test", resolverSpec{address: listener.Addr().String()}, TransferOptions{})
	if err == nil || !strings.Contains(err.Error(), "safety limit") {
		t.Fatalf("over-limit transfer returned %v", err)
	}
	if err := <-done; err != io.EOF {
		t.Fatalf("transfer peer expected EOF, got %v", err)
	}
	// Closing the socket alone leaves the reader blocked sending its final
	// error envelope. Check for that specific worker, independent of other tests.
	deadline := time.Now().Add(time.Second)
	for {
		var stacks bytes.Buffer
		if err := pprof.Lookup("goroutine").WriteTo(&stacks, 2); err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(stacks.String(), "github.com/miekg/dns.(*Transfer).inAxfr(") {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("AXFR envelope reader is still running after return")
		}
		time.Sleep(time.Millisecond)
	}
}
