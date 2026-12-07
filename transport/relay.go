// Copyright (C) 2026 LIGHTNINGLINK NETWORKS PTE. LTD.
// SPDX-License-Identifier: AGPL-3.0-only

package transport

import (
	"context"
	"errors"
	"io"
	"net"
	"sync"
	"time"

	"github.com/X-VPN/Talaria/internal/extension"
)

const (
	relayHalfCloseTimeout = 5 * time.Second
	relayIdleTimeout      = time.Minute
)

type closeWriter interface {
	CloseWrite() error
}

type relayResult struct {
	err error
}

// Relay forwards data in both directions. A minute without read or write
// progress, or five seconds after a clean half-close, triggers closure of both ends.
func Relay(ctx context.Context, left, right net.Conn) error {
	if extension.IsNil(left) || extension.IsNil(right) {
		return net.ErrClosed
	}
	if ctx == nil {
		ctx = context.Background()
	}

	closeBoth := sync.OnceFunc(func() { closeRelayConnections(left, right) })
	stopOnCancel := context.AfterFunc(ctx, closeBoth)
	defer stopOnCancel()

	idleTimer := time.NewTimer(relayIdleTimeout)
	defer idleTimer.Stop()
	var halfCloseOnce sync.Once
	var halfCloseTimer *time.Timer
	results := make(chan relayResult, 2)
	copyOneWay := func(dst, src net.Conn) {
		err := extension.Do("transport relay connection", func() error {
			_, copyErr := io.Copy(relayActivityConn{dst, idleTimer}, relayActivityConn{src, idleTimer})
			copyErr = normalizeRelayError(copyErr)
			if copyErr == nil {
				// CloseWrite can block, so start the grace period before forwarding EOF.
				halfCloseOnce.Do(func() {
					halfCloseTimer = time.AfterFunc(relayHalfCloseTimeout, closeBoth)
				})
			}
			if closeWrite, ok := dst.(closeWriter); ok {
				copyErr = errors.Join(copyErr, normalizeRelayError(closeWrite.CloseWrite()))
			}
			return copyErr
		})
		results <- relayResult{err: normalizeRelayError(err)}
	}
	go copyOneWay(left, right)
	go copyOneWay(right, left)

	waitResult := func() relayResult {
		select {
		case result := <-results:
			return result
		case <-idleTimer.C:
			closeBoth()
			return <-results
		}
	}
	first := waitResult()
	if first.err != nil {
		closeBoth()
	}
	second := waitResult()
	if halfCloseTimer != nil {
		halfCloseTimer.Stop()
	}
	if first.err != nil {
		return first.err
	}
	return second.err
}

// Track read and write progress even when forwarding is delayed by backpressure.
type relayActivityConn struct {
	net.Conn
	idle *time.Timer
}

func (c relayActivityConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if n > 0 {
		c.idle.Reset(relayIdleTimeout)
	}
	return n, err
}

func (c relayActivityConn) Write(p []byte) (int, error) {
	n, err := c.Conn.Write(p)
	if n > 0 {
		c.idle.Reset(relayIdleTimeout)
	}
	return n, err
}

func closeRelayConnections(left, right net.Conn) {
	_ = extension.Do("transport relay left connection close", left.Close)
	_ = extension.Do("transport relay right connection close", right.Close)
}

func normalizeRelayError(err error) error {
	if err == nil || errors.Is(err, io.EOF) || errors.Is(err, net.ErrClosed) || errors.Is(err, io.ErrClosedPipe) {
		return nil
	}
	return err
}
