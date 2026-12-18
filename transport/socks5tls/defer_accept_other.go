// Copyright (C) 2026 LIGHTNINGLINK NETWORKS PTE. LTD.
// SPDX-License-Identifier: AGPL-3.0-only

//go:build !linux

package socks5tls

import "net"

func configureDeferAccept(net.Listener) error {
	return nil
}
