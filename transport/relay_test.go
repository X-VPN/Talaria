// Copyright (C) 2026 LIGHTNINGLINK NETWORKS PTE. LTD.
// SPDX-License-Identifier: AGPL-3.0-only

package transport

import (
	"context"
	"errors"
	"io"
	"net"
	"testing"
	"testing/synctest"
	"time"

	"github.com/X-VPN/Talaria/internal/extension"
)

func TestRelayConvertsConnectionPanicToError(t *testing.T) {
	left, leftPeer := net.Pipe()
	right, rightPeer := net.Pipe()
	defer leftPeer.Close()
	defer rightPeer.Close()

	done := make(chan error, 1)
	go func() {
		done <- Relay(context.Background(), panicReadConn{Conn: left}, right)
	}()
	select {
	case err := <-done:
		if !errors.Is(err, extension.ErrPanic) {
			t.Fatalf("Relay panic error = %v, want extension panic", err)
		}
	case <-time.After(time.Second):
		t.Fatal("Relay did not terminate after a connection panic")
	}
}

func TestRelayRejectsTypedNilConnection(t *testing.T) {
	var left *panicReadConn
	right, peer := net.Pipe()
	defer right.Close()
	defer peer.Close()
	if err := Relay(context.Background(), left, right); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("Relay typed-nil error = %v, want net.ErrClosed", err)
	}
}

func TestRelayDoesNotHideCopyErrorBehindCloseWriteError(t *testing.T) {
	copyErr := errors.New("read failed")
	left := &scriptedRelayConn{readErr: copyErr}
	right := &scriptedRelayConn{readErr: io.EOF, closeWriteErr: net.ErrClosed}

	if err := Relay(context.Background(), left, right); !errors.Is(err, copyErr) {
		t.Fatalf("Relay error = %v, want %v", err, copyErr)
	}
}

func TestRelayClosesAfterHalfCloseTimeout(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		conn, peer := net.Pipe()
		defer peer.Close()
		ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
		defer cancel()

		start := time.Now()
		if err := Relay(ctx, &scriptedRelayConn{readErr: io.EOF}, conn); err != nil {
			t.Fatal(err)
		}
		if elapsed := time.Since(start); elapsed != 5*time.Second {
			t.Fatalf("half-close lasted %v, want 5s", elapsed)
		}
	})
}

func TestRelayClosesAfterOneMinuteIdle(t *testing.T) {
	for _, tt := range []struct {
		name     string
		transfer bool
	}{
		{"idle from start", false},
		{"idle after traffic", true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				left, leftPeer := net.Pipe()
				right, rightPeer := net.Pipe()
				defer leftPeer.Close()
				defer rightPeer.Close()
				ctx, cancel := context.WithTimeout(t.Context(), 5*time.Minute)
				defer cancel()
				done := make(chan error, 1)
				go func() { done <- Relay(ctx, left, right) }()

				var buf [1]byte
				if tt.transfer {
					for _, peers := range [][2]net.Conn{{leftPeer, rightPeer}, {rightPeer, leftPeer}} {
						time.Sleep(40 * time.Second)
						if _, err := peers[0].Write([]byte{42}); err != nil {
							t.Fatal(err)
						}
						// Delay the receiver so the relay's read and write finish 40s apart.
						time.Sleep(40 * time.Second)
						if _, err := io.ReadFull(peers[1], buf[:]); err != nil || buf[0] != 42 {
							t.Fatalf("forwarded byte = %d, error = %v", buf[0], err)
						}
					}
				}
				lastActivity := time.Now()
				if err := <-done; err != nil {
					t.Fatal(err)
				}
				if elapsed := time.Since(lastActivity); elapsed != time.Minute {
					t.Fatalf("idle duration = %v, want 1m", elapsed)
				}
				for _, peer := range []net.Conn{leftPeer, rightPeer} {
					if _, err := peer.Read(buf[:]); err != io.EOF {
						t.Fatalf("peer read after idle timeout = %v, want EOF", err)
					}
				}
			})
		})
	}
}

type panicReadConn struct {
	net.Conn
}

func (panicReadConn) Read([]byte) (int, error) {
	panic("boom")
}

type scriptedRelayConn struct {
	readErr       error
	closeWriteErr error
}

func (c *scriptedRelayConn) Read([]byte) (int, error)       { return 0, c.readErr }
func (*scriptedRelayConn) Write(p []byte) (int, error)      { return len(p), nil }
func (*scriptedRelayConn) Close() error                     { return nil }
func (*scriptedRelayConn) LocalAddr() net.Addr              { return nil }
func (*scriptedRelayConn) RemoteAddr() net.Addr             { return nil }
func (*scriptedRelayConn) SetDeadline(time.Time) error      { return nil }
func (*scriptedRelayConn) SetReadDeadline(time.Time) error  { return nil }
func (*scriptedRelayConn) SetWriteDeadline(time.Time) error { return nil }
func (c *scriptedRelayConn) CloseWrite() error              { return c.closeWriteErr }
