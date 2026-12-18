// Copyright (C) 2026 LIGHTNINGLINK NETWORKS PTE. LTD.
// SPDX-License-Identifier: AGPL-3.0-only

//go:build linux

package socks5tls

import (
	"net"
	"testing"

	"golang.org/x/sys/unix"
)

func TestServerEnablesTCPDeferAccept(t *testing.T) {
	serverTLS, _ := testTLSConfigs(t)
	for _, name := range []string{"builtin", "provided"} {
		t.Run(name, func(t *testing.T) {
			cfg := ServerConfig{
				TLSConfig:    serverTLS,
				WireIdentity: "vpn.test",
				WireSecret:   testTalariaTCPWireSecret,
			}
			if name == "provided" {
				ln, err := net.Listen("tcp", "127.0.0.1:0")
				if err != nil {
					t.Fatal(err)
				}
				defer ln.Close()
				cfg.Listener = ln
			}
			server, err := NewServer(cfg)
			if err != nil {
				t.Fatal(err)
			}
			defer server.Close()
			raw, err := server.listener.(*net.TCPListener).SyscallConn()
			if err != nil {
				t.Fatal(err)
			}
			var seconds int
			if controlErr := raw.Control(func(fd uintptr) {
				seconds, err = unix.GetsockoptInt(int(fd), unix.IPPROTO_TCP, unix.TCP_DEFER_ACCEPT)
			}); controlErr != nil {
				t.Fatal(controlErr)
			}
			if err == unix.ENOPROTOOPT || err == unix.EOPNOTSUPP {
				t.Skip("kernel does not support TCP_DEFER_ACCEPT")
			}
			if err != nil {
				t.Fatal(err)
			}
			if seconds < deferAcceptSeconds {
				t.Fatalf("TCP_DEFER_ACCEPT = %d, want at least %d", seconds, deferAcceptSeconds)
			}
		})
	}
}
