package whodis

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"fmt"
	"io"
	"net/http/httptest"
	"testing"
	"time"

	mdns "github.com/miekg/dns"
	"github.com/quic-go/quic-go"
)

func TestDoQStreamCancellationAndResponseID(t *testing.T) {
	certServer := httptest.NewTLSServer(nil)
	cert := certServer.TLS.Certificates[0]
	roots := x509.NewCertPool()
	roots.AddCert(certServer.Certificate())
	certServer.Close()
	listener, err := quic.ListenAddr("127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{cert}, NextProtos: []string{"doq"}, MinVersion: tls.VersionTLS13}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	conn, err := quic.DialAddr(ctx, listener.Addr().String(), &tls.Config{RootCAs: roots, ServerName: "127.0.0.1", NextProtos: []string{"doq"}, MinVersion: tls.VersionTLS13}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.CloseWithError(0, "done")
	peer, err := listener.Accept(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer peer.CloseWithError(0, "done")
	resolver := resolverSpec{transport: "doq", address: listener.Addr().String(), serverName: "ns.test"}
	p := nativeDNSProvider{doqConnections: map[string]*quic.Conn{resolver.address + "|" + resolver.serverName: conn}}
	for _, scenario := range []string{"cancel", "wrong ID", "success"} {
		queryCtx, stop := context.WithCancel(ctx)
		done := make(chan error, 1)
		go func() {
			query := new(mdns.Msg).SetQuestion("test.", mdns.TypeA)
			query.Id = 42
			_, _, err := p.exchangeMessage(queryCtx, query, resolver)
			if query.Id != 42 {
				t.Error("mutated caller DNS ID")
			}
			done <- err
		}()
		stream, err := peer.AcceptStream(ctx)
		if err != nil {
			stop()
			t.Fatal(err)
		}
		if err = stream.SetDeadline(time.Now().Add(3 * time.Second)); err != nil {
			stop()
			t.Fatal(err)
		}
		query, err := readDoQTestFrame(stream)
		if err != nil || query.Id != 0 {
			stop()
			t.Fatalf("wire query %v, %v", query, err)
		}
		if scenario == "cancel" {
			stop()
			select {
			case <-stream.Context().Done():
			case <-ctx.Done():
				t.Fatal("peer stream remained open after cancellation")
			}
		} else {
			reply := new(mdns.Msg).SetReply(query)
			if scenario == "wrong ID" {
				reply.Id = 42
			}
			raw, packErr := reply.Pack()
			if packErr != nil {
				stop()
				t.Fatal(packErr)
			}
			frame := binary.BigEndian.AppendUint16(nil, uint16(len(raw)))
			if _, err = stream.Write(append(frame, raw...)); err != nil {
				stop()
				t.Fatal(err)
			}
			if err = stream.Close(); err != nil {
				stop()
				t.Fatal(err)
			}
		}
		select {
		case err = <-done:
		case <-ctx.Done():
			stop()
			t.Fatal("client stream blocked")
		}
		stop()
		if (err == nil) != (scenario == "success") || conn.Context().Err() != nil {
			t.Fatalf("%s: %v", scenario, err)
		}
	}
}

func readDoQTestFrame(r io.Reader) (*mdns.Msg, error) {
	var length uint16
	if err := binary.Read(r, binary.BigEndian, &length); err != nil {
		return nil, err
	}
	raw := make([]byte, int(length))
	if _, err := io.ReadFull(r, raw); err != nil {
		return nil, err
	}
	q := new(mdns.Msg)
	if err := q.Unpack(raw); err != nil {
		return nil, fmt.Errorf("test peer: %w", err)
	}
	return q, nil
}
