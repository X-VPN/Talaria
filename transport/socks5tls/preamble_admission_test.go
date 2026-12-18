// Copyright (C) 2026 LIGHTNINGLINK NETWORKS PTE. LTD.
// SPDX-License-Identifier: AGPL-3.0-only

package socks5tls

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"math/rand/v2"
	"net"
	"testing"
	"testing/synctest"
	"time"

	coretransport "github.com/X-VPN/Talaria/transport"
)

func TestServerEvictsOldestPreamble(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		serverTLS, clientTLS := testTLSConfigs(t)
		listener := newPipeListener()
		server, err := NewServer(ServerConfig{
			Listener:     listener,
			TLSConfig:    serverTLS,
			WireIdentity: "vpn.test",
			WireSecret:   testTalariaTCPWireSecret,
			AdmissionLimits: AdmissionLimits{
				MaxPendingPreambles:            3,
				MaxPendingPreamblesPerSourceIP: 2,
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		defer server.Close()
		done := make(chan error, 1)
		go func() {
			done <- server.Serve(t.Context(), coretransport.ControlHandlerFunc(echoControl), coretransport.StreamHandlerFunc(openEchoStream))
		}()
		dial := func(ip byte) net.Conn {
			t.Helper()
			raw, peer := net.Pipe()
			t.Cleanup(func() { peer.Close() })
			listener.accept <- &remoteAddrConn{Conn: raw, remote: &net.TCPAddr{IP: net.IPv4(192, 0, 2, ip)}}
			synctest.Wait()
			return peer
		}
		start := time.Now()
		// This connection has already left the preamble queue.
		wire := wrapClientWire(dial(1), testWireKey(t))
		if err := wire.initializeClient(rand.IntN); err != nil {
			t.Fatal(err)
		}
		synctest.Wait()
		invalid := dial(1)
		if _, err := invalid.Write([]byte{0, 0}); err != nil {
			t.Fatal(err)
		}
		partial := dial(2)
		if _, err := partial.Write([]byte{1}); err != nil {
			t.Fatal(err)
		}
		dial(2)
		dial(2) // Both limits apply. Only source 2 can be displaced.
		if _, err := partial.Read(make([]byte, 1)); !errors.Is(err, io.EOF) {
			t.Fatalf("oldest connection from source 2: %v, want EOF", err)
		}
		if err := invalid.SetReadDeadline(time.Time{}); err != nil {
			t.Fatalf("source 2 displaced source 1: %v", err)
		}
		replacement := dial(3) // Global FIFO now selects the invalid preamble.
		if _, err := invalid.Read(make([]byte, 1)); !errors.Is(err, io.EOF) {
			t.Fatalf("oldest global connection: %v, want EOF", err)
		}
		if time.Since(start) != 0 {
			t.Fatal("eviction waited for a deadline")
		}
		if got := server.admission.total; got != (admissionUsage{connections: 4, preambles: 3, handshakes: 1}) {
			t.Fatalf("usage after replacement = %+v", got)
		}
		for _, conn := range []net.Conn{wire, wrapClientWire(replacement, testWireKey(t))} {
			if err := writeConnectionRole(tls.Client(conn, clientTLS), connectionRoleControl); err != nil {
				t.Fatalf("control negotiation after eviction: %v", err)
			}
		}
		server.Close()
		if err := <-done; err != nil {
			t.Fatal(err)
		}
		synctest.Wait()
		l := server.admission
		if l.total != (admissionUsage{}) || len(l.bySource) != 0 || l.preambles.Len() != 0 || len(l.preamblesBySource) != 0 {
			t.Fatalf("admission state leaked after shutdown: %+v", l.total)
		}
	})
}

func TestPreambleEvictionTransfersSlotOnce(t *testing.T) {
	for _, running := range []bool{false, true} {
		old := testAdmissionLease(t)
		l := old.limiter
		l.limits.MaxPendingPreamblesPerSourceIP = 1
		l.limits.MaxConnectionsPerSourceIP = 2
		if running && !old.startWorker() {
			t.Fatal("cannot start preamble worker")
		}
		next, ok := l.acquire(nil)
		if !ok {
			t.Fatal("preamble slot was not reused")
		}
		select {
		case <-old.evicted:
		default:
			t.Fatal("old connection was not notified")
		}
		if old.startWorker() || old.beginHandshake() {
			t.Fatal("evicted connection continued negotiating")
		}
		if got := l.total; got != (admissionUsage{connections: 2, preambles: 1}) {
			t.Fatalf("usage before old connection closed = %+v", got)
		}
		old.release()
		if running {
			if _, ok := l.acquire(nil); ok {
				t.Fatal("evicted reader bypassed the total connection limit")
			}
			old.finishWorker()
		}
		want := admissionUsage{connections: 1, preambles: 1}
		if l.total != want || l.bySource[next.source] != want || !next.beginHandshake() {
			t.Fatal("old connection cleanup affected the replacement")
		}
		next.release()
		if l.total != (admissionUsage{}) || len(l.bySource) != 0 || len(l.preamblesBySource) != 0 {
			t.Fatal("admission state leaked after replacement")
		}
	}
}

func TestServerRejectsNewHandshakeAtSourceAndGlobalLimits(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		limits, err := normalizeAdmissionLimits(AdmissionLimits{
			MaxPendingPreambles:            2,
			MaxPendingPreamblesPerSourceIP: 1,
			MaxPendingHandshakes:           2,
			MaxPendingPerSourceIP:          1,
		})
		if err != nil {
			t.Fatal(err)
		}
		limiter := newAdmissionLimiter(limits)
		serverTLS, clientTLS := testNegotiationTLSConfigs(t)
		key := testWireKey(t)
		server := &Server{
			tlsConfig:        serverTLS,
			wireKey:          key,
			wireReplay:       newWireReplayCache(5, 3),
			now:              time.Now,
			handshakeTimeout: defaultHandshakeTimeout,
		}
		control := coretransport.ControlHandlerFunc(func(context.Context, net.Conn) error { return nil })
		sendPreamble := func(ip byte) (*tls.Conn, <-chan error) {
			t.Helper()
			lease, ok := limiter.acquire(&net.TCPAddr{IP: net.IPv4(192, 0, 2, ip)})
			if !ok {
				t.Fatal("expected a free preamble slot")
			}
			raw, peer := net.Pipe()
			t.Cleanup(func() { peer.Close() })
			done := make(chan error, 1)
			go func() {
				err := server.serveConn(t.Context(), raw, control, lease, rand.N[time.Duration])
				raw.Close()
				lease.release()
				done <- err
			}()
			wire := wrapClientWire(peer, key)
			if err := wire.initializeClient(rand.IntN); err != nil {
				t.Fatalf("send valid preamble: %v", err)
			}
			synctest.Wait()
			return tls.Client(wire, clientTLS), done
		}
		complete := func(client *tls.Conn, done <-chan error) {
			t.Helper()
			if err := writeConnectionRole(client, connectionRoleControl); err != nil {
				t.Fatalf("negotiate control connection: %v", err)
			}
			if err := <-done; err != nil {
				t.Fatal(err)
			}
		}

		reject := func(ip byte, active int) {
			t.Helper()
			_, done := sendPreamble(ip)
			select {
			case err := <-done:
				if !errors.Is(err, errHandshakeCapacity) {
					t.Fatalf("new connection: got %v, want handshake capacity error", err)
				}
			default:
				t.Fatal("new connection was not rejected immediately")
			}
			if got := limiter.total; got != (admissionUsage{connections: active, handshakes: active}) {
				t.Fatalf("usage after rejection = %+v, want only %d existing handshakes", got, active)
			}
		}

		first, firstDone := sendPreamble(1)
		reject(1, 1) // Only the source limit is full.
		second, secondDone := sendPreamble(2)
		reject(3, 2) // A new source hits the global limit.
		complete(first, firstDone)
		synctest.Wait()
		complete(sendPreamble(3))
		complete(second, secondDone)
	})
}
