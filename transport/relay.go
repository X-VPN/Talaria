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

const relayHalfCloseTimeout = 5 * time.Second

type closeWriter interface {
	CloseWrite() error
}

type relayResult struct {
	err error
}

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

	var halfCloseOnce sync.Once
	var halfCloseTimer *time.Timer
	results := make(chan relayResult, 2)
	copyOneWay := func(dst, src net.Conn) {
		err := extension.Do("transport relay connection", func() error {
			_, copyErr := io.Copy(dst, src)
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

	first := <-results
	if first.err != nil {
		closeBoth()
	}
	second := <-results
	if halfCloseTimer != nil {
		halfCloseTimer.Stop()
	}
	if first.err != nil {
		return first.err
	}
	return second.err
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
