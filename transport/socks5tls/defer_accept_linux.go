// Copyright (C) 2026 LIGHTNINGLINK NETWORKS PTE. LTD.
// SPDX-License-Identifier: AGPL-3.0-only

//go:build linux

package socks5tls

import (
	"net"

	"golang.org/x/sys/unix"
)

// Linux rounds the requested delay to a TCP retransmission interval.
// Accepted connections still need the Wire preamble deadline.
const deferAcceptSeconds = 2

func configureDeferAccept(listener net.Listener) error {
	tcp, ok := listener.(*net.TCPListener)
	if !ok {
		return nil
	}
	raw, err := tcp.SyscallConn()
	if err != nil {
		return err
	}
	var optionErr error
	if err := raw.Control(func(fd uintptr) {
		optionErr = unix.SetsockoptInt(int(fd), unix.IPPROTO_TCP, unix.TCP_DEFER_ACCEPT, deferAcceptSeconds)
	}); err != nil {
		return err
	}
	if optionErr == unix.ENOPROTOOPT || optionErr == unix.EOPNOTSUPP {
		return nil
	}
	return optionErr
}
