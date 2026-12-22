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
	gosocks5 "github.com/things-go/go-socks5"
)

func testAdmissionLease(t *testing.T) *admissionLease {
	t.Helper()
	limits, err := normalizeAdmissionLimits(AdmissionLimits{})
	if err != nil {
		t.Fatal(err)
	}
	lease, ok := newAdmissionLimiter(limits).acquire(nil)
	if !ok {
		t.Fatal("failed to acquire preamble slot")
	}
	t.Cleanup(lease.release)
	return lease
}

func checkAdmissionUsage(t *testing.T, lease *admissionLease, want admissionUsage) {
	t.Helper()
	synctest.Wait()
	lease.limiter.mu.Lock()
	got := lease.limiter.total
	lease.limiter.mu.Unlock()
	if got != want {
		t.Fatalf("admission usage = %+v, want %+v", got, want)
	}
}

func TestServerClosesUnverifiedConnectionAtPreambleDeadline(t *testing.T) {
	for _, tt := range []struct {
		name      string
		handshake time.Duration
		jitter    time.Duration
		early     func(net.Conn) error
		wantErr   error
	}{
		{"incomplete", 10 * time.Second, 500 * time.Millisecond, nil, nil},
		{"early EOF", 10 * time.Second, 1250 * time.Millisecond, net.Conn.Close, io.EOF},
		{"wrong wire key", 10 * time.Second, 1750 * time.Millisecond, func(c net.Conn) error {
			return wrapClientWire(c, &wireKey{1}).initializeClient(rand.IntN)
		}, errInvalidWirePreamble},
		{"handshake deadline within jitter window", 3 * time.Second, 750 * time.Millisecond, nil, nil},
		{"shorter handshake deadline", time.Second, 0, nil, nil},
	} {
		t.Run(tt.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				conn, peer := net.Pipe()
				defer peer.Close()
				raw := &lingerRecordingConn{Conn: conn}
				server := &Server{
					wireKey:          &wireKey{},
					wireReplay:       newWireReplayCache(1, 1),
					now:              time.Now,
					handshakeTimeout: tt.handshake,
				}
				lease := testAdmissionLease(t)
				start := time.Now()
				minWait := min(2*time.Second, tt.handshake)
				maxWait := min(4*time.Second, tt.handshake)
				randN := func(n time.Duration) time.Duration {
					if want := maxWait - minWait + time.Nanosecond; n != want {
						t.Errorf("jitter bound = %v, want %v", n, want)
					}
					return tt.jitter
				}
				done := make(chan error, 1)
				go func() {
					defer conn.Close()
					done <- server.serveConn(t.Context(), raw, nil, lease, randN)
				}()
				if tt.early != nil {
					time.Sleep(100 * time.Millisecond)
					if err := tt.early(peer); err != nil {
						t.Fatalf("client setup: %v", err)
					}
				}
				checkAdmissionUsage(t, lease, admissionUsage{connections: 1, preambles: 1})
				err := <-done
				checkAdmissionUsage(t, lease, admissionUsage{connections: 1})
				if err == nil {
					t.Fatal("accepted connection without a preamble")
				}
				if tt.wantErr != nil && !errors.Is(err, tt.wantErr) {
					t.Fatalf("serve connection error = %v, want %v", err, tt.wantErr)
				}
				if raw.lingerSet {
					t.Fatal("server changed TCP linger before closing")
				}
				want := start.Add(minWait + tt.jitter)
				if !raw.deadline.Equal(want) || !raw.closedAt.Equal(want) {
					t.Fatalf("socket deadline = %v, closed at %v, want both %v", raw.deadline, raw.closedAt, want)
				}
			})
		})
	}
}

func TestServerCompletesTLSAfterPreambleDeadline(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		serverTLS, clientTLS := testNegotiationTLSConfigs(t)
		key := testWireKey(t)
		server := &Server{
			tlsConfig:        serverTLS,
			wireKey:          key,
			wireReplay:       newWireReplayCache(1, 1),
			now:              time.Now,
			handshakeTimeout: 10 * time.Second,
		}
		lease := testAdmissionLease(t)
		conn, peer := net.Pipe()
		defer peer.Close()
		done := make(chan error, 1)
		go func() {
			defer conn.Close()
			done <- server.serveConn(t.Context(), conn, coretransport.ControlHandlerFunc(func(context.Context, net.Conn) error {
				return nil
			}), lease, rand.N[time.Duration])
		}()

		wire := wrapClientWire(peer, key)
		if err := wire.initializeClient(rand.IntN); err != nil {
			t.Fatalf("send valid preamble: %v", err)
		}
		time.Sleep(5 * time.Second)
		checkAdmissionUsage(t, lease, admissionUsage{connections: 1, handshakes: 1})
		client := tls.Client(wire, clientTLS)
		if err := client.Handshake(); err != nil {
			t.Fatalf("TLS handshake after preamble deadline: %v", err)
		}
		if err := writeConnectionRole(client, connectionRoleControl); err != nil {
			t.Fatal(err)
		}
		if err := <-done; err != nil {
			t.Fatal(err)
		}
	})
}

type lingerRecordingConn struct {
	net.Conn
	lingerSet bool
	deadline  time.Time
	closedAt  time.Time
}

func (c *lingerRecordingConn) SetDeadline(deadline time.Time) error {
	c.deadline = deadline
	return c.Conn.SetDeadline(deadline)
}

func (c *lingerRecordingConn) SetLinger(int) error {
	c.lingerSet = true
	return nil
}

func (c *lingerRecordingConn) Close() error {
	c.closedAt = time.Now()
	return c.Conn.Close()
}

func TestServerRejectsNegotiationDeadlineSetupFailureBeforeHandshake(t *testing.T) {
	want := errors.New("synthetic negotiation deadline failure")
	raw := &deadlineFailureConn{setDeadline: func(time.Time) error { return want }}
	serverTLS, _ := testTLSConfigs(t)
	server := &Server{tlsConfig: serverTLS, handshakeTimeout: time.Second}

	err := server.serveConn(context.Background(), raw, nil, testAdmissionLease(t), rand.N[time.Duration])
	if !errors.Is(err, want) {
		t.Fatalf("serve connection error = %v, want %v", err, want)
	}
	if raw.readCalled {
		t.Fatal("TLS handshake read after deadline setup failed")
	}
}

func TestServerRejectsControlDeadlineResetFailure(t *testing.T) {
	want := errors.New("synthetic control deadline reset failure")
	serverTLS, clientTLS := testNegotiationTLSConfigs(t)
	serverRaw, clientRaw := net.Pipe()
	defer serverRaw.Close()
	defer clientRaw.Close()
	serverConn := &deadlineFailureConn{
		Conn: serverRaw,
		setDeadline: func(deadline time.Time) error {
			if deadline.IsZero() {
				return want
			}
			return serverRaw.SetDeadline(deadline)
		},
	}
	handlerCalled := false
	lease := testAdmissionLease(t)
	server := &Server{
		tlsConfig:        serverTLS,
		wireKey:          testWireKey(t),
		wireReplay:       newWireReplayCache(1, 1),
		handshakeTimeout: time.Second,
		now:              time.Now,
	}
	done := make(chan error, 1)
	go func() {
		done <- server.serveConn(context.Background(), serverConn, coretransport.ControlHandlerFunc(func(context.Context, net.Conn) error {
			handlerCalled = true
			return nil
		}), lease, rand.N[time.Duration])
	}()

	clientConn := tls.Client(wrapClientWire(clientRaw, testWireKey(t)), clientTLS)
	if err := clientConn.Handshake(); err != nil {
		t.Fatal(err)
	}
	if err := writeConnectionRole(clientConn, connectionRoleControl); err != nil {
		t.Fatal(err)
	}
	if err := <-done; !errors.Is(err, want) {
		t.Fatalf("serve connection error = %v, want %v", err, want)
	}
	if handlerCalled {
		t.Fatal("control handler called after deadline reset failed")
	}
}

func TestServerRejectsStreamDeadlineResetFailure(t *testing.T) {
	want := errors.New("synthetic stream deadline reset failure")
	server := &Server{}
	err := server.handleConnect(context.Background(), &deadlineFailureConn{
		setDeadline: func(time.Time) error { return want },
	}, &gosocks5.Request{})
	if !errors.Is(err, want) {
		t.Fatalf("stream connection error = %v, want %v", err, want)
	}
}

func TestClientRejectsRoleWriteDeadlineFailures(t *testing.T) {
	serverTLS, clientTLS := testNegotiationTLSConfigs(t)
	for _, reset := range []bool{false, true} {
		name := "setup"
		if reset {
			name = "reset"
		}
		t.Run(name, func(t *testing.T) {
			want := errors.New("synthetic role write deadline failure")
			clientRaw, serverRaw := net.Pipe()
			serverWire := wrapServerWire(serverRaw, testWireKey(t), newWireReplayCache(1, 1), "source-a", time.Now)
			serverDone := make(chan struct{})
			go func() {
				defer close(serverDone)
				defer serverRaw.Close()
				conn := tls.Server(serverWire, serverTLS)
				if conn.Handshake() == nil {
					_, _ = readConnectionRole(conn)
				}
			}()

			client, err := NewClient(ClientConfig{WireIdentity: "vpn.test", WireSecret: testTalariaTCPWireSecret,
				Address:   "example.invalid:443",
				TLSConfig: clientTLS,
				DialContext: func(context.Context, string, string) (net.Conn, error) {
					return &writeDeadlineFailureConn{Conn: clientRaw, err: want, reset: reset}, nil
				},
			})
			if err != nil {
				t.Fatal(err)
			}
			defer client.Close()

			conn, err := client.DialControl(context.Background())
			if conn != nil {
				_ = conn.Close()
			}
			if !errors.Is(err, want) {
				t.Fatalf("dial control error = %v, want %v", err, want)
			}
			<-serverDone
		})
	}
}

func testNegotiationTLSConfigs(t *testing.T) (*tls.Config, *tls.Config) {
	t.Helper()
	serverTLS, clientTLS := testTLSConfigs(t)
	var err error
	serverTLS, err = normalizeServerTLSConfig(serverTLS)
	if err != nil {
		t.Fatal(err)
	}
	clientTLS, err = normalizeClientTLSConfig(clientTLS)
	if err != nil {
		t.Fatal(err)
	}
	serverTLS.NextProtos = nil
	clientTLS.NextProtos = nil
	serverTLS.GetConfigForClient = func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
		disableAES128GCM(hello)
		return nil, nil
	}
	return serverTLS, clientTLS
}

type deadlineFailureConn struct {
	net.Conn
	setDeadline func(time.Time) error
	readCalled  bool
}

func (c *deadlineFailureConn) Read(p []byte) (int, error) {
	c.readCalled = true
	if c.Conn == nil {
		return 0, io.EOF
	}
	return c.Conn.Read(p)
}
func (c *deadlineFailureConn) Write(p []byte) (int, error) {
	if c.Conn == nil {
		return len(p), nil
	}
	return c.Conn.Write(p)
}
func (c *deadlineFailureConn) Close() error {
	if c.Conn == nil {
		return nil
	}
	return c.Conn.Close()
}
func (c *deadlineFailureConn) LocalAddr() net.Addr {
	if c.Conn == nil {
		return nil
	}
	return c.Conn.LocalAddr()
}
func (c *deadlineFailureConn) RemoteAddr() net.Addr {
	if c.Conn == nil {
		return nil
	}
	return c.Conn.RemoteAddr()
}
func (c *deadlineFailureConn) SetDeadline(deadline time.Time) error {
	return c.setDeadline(deadline)
}
func (c *deadlineFailureConn) SetReadDeadline(deadline time.Time) error {
	if c.Conn == nil {
		return nil
	}
	return c.Conn.SetReadDeadline(deadline)
}
func (c *deadlineFailureConn) SetWriteDeadline(deadline time.Time) error {
	if c.Conn == nil {
		return nil
	}
	return c.Conn.SetWriteDeadline(deadline)
}

type writeDeadlineFailureConn struct {
	net.Conn
	err   error
	reset bool
}

func (c *writeDeadlineFailureConn) SetWriteDeadline(deadline time.Time) error {
	if deadline.IsZero() == c.reset {
		return c.err
	}
	return c.Conn.SetWriteDeadline(deadline)
}
