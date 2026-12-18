// Copyright (C) 2026 LIGHTNINGLINK NETWORKS PTE. LTD.
// SPDX-License-Identifier: AGPL-3.0-only

package socks5tls

import (
	"context"
	"errors"
	"io"
	"math/rand/v2"
	"net"
	"testing"
	"testing/synctest"
	"time"

	coretransport "github.com/X-VPN/Talaria/transport"
)

// Hold the old reader after the socket closes so its exit cannot free a slot.
type delayedPreambleReadConn struct {
	net.Conn
	resume <-chan struct{}
}

func (c *delayedPreambleReadConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if err != nil {
		<-c.resume
	}
	return n, err
}

func TestServerReusesPreambleSlotBeforeEvictedReaderExits(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		serverTLS, _ := testTLSConfigs(t)
		listener := newPipeListener()
		server, err := NewServer(ServerConfig{
			Listener:        listener,
			TLSConfig:       serverTLS,
			WireIdentity:    "vpn.test",
			WireSecret:      testTalariaTCPWireSecret,
			AdmissionLimits: AdmissionLimits{MaxPendingPreamblesPerSourceIP: 1},
		})
		if err != nil {
			t.Fatal(err)
		}
		defer server.Close()
		ctx, cancel := context.WithTimeout(t.Context(), time.Second)
		defer cancel()
		go func() {
			if err := server.Serve(ctx, coretransport.ControlHandlerFunc(echoControl), coretransport.StreamHandlerFunc(openEchoStream)); err != nil {
				t.Error(err)
			}
		}()

		resume := make(chan struct{}, 1)
		defer close(resume)
		raw, old := net.Pipe()
		defer old.Close()
		select {
		case listener.accept <- &delayedPreambleReadConn{Conn: raw, resume: resume}:
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		}
		synctest.Wait()
		start := time.Now()
		next, err := listener.DialContext(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer next.Close()
		if err := next.SetDeadline(start.Add(time.Second)); err != nil {
			t.Fatal(err)
		}
		if _, err := old.Read(make([]byte, 1)); !errors.Is(err, io.EOF) {
			t.Fatalf("evicted socket: got %v, want EOF", err)
		}
		if err := wrapClientWire(next, testWireKey(t)).initializeClient(rand.IntN); err != nil {
			t.Fatalf("replacement preamble: %v", err)
		}
		synctest.Wait()
		if elapsed := time.Since(start); elapsed != 0 {
			t.Fatalf("replacement waited %v for the old reader", elapsed)
		}
		resume <- struct{}{}
		synctest.Wait()
		if got := server.admission.total; got != (admissionUsage{connections: 1, handshakes: 1}) {
			t.Fatalf("usage after evicted reader exited = %+v", got)
		}
	})
}
