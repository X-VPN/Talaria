// Copyright (C) 2026 LIGHTNINGLINK NETWORKS PTE. LTD.
// SPDX-License-Identifier: AGPL-3.0-only

//go:build goexperiment.runtimesecret && linux && !android && (amd64 || arm64)

package udptls

import (
	"crypto/cipher"
	"crypto/tls"
	"net"
	"runtime/secret"
	"testing"
	"time"
)

func TestRuntimeSecretScopes(t *testing.T) {
	for _, enabled := range []bool{true, false} {
		l := &Listener{useRuntimeSecret: enabled, handshakeWorkerSlots: make(chan struct{}, 1)}
		conn, peer := net.Pipe()
		defer peer.Close()
		defer conn.Close()
		_, err := l.awaitServerHandshake(conn, handshakeSourceKey{}, time.Second, func() (net.Conn, error) {
			if secret.Enabled() != enabled {
				t.Errorf("handshake worker: want secret.Enabled() = %v", enabled)
			}
			return conn, nil
		})
		if err != nil {
			t.Fatal(err)
		}

		spec, err := cipherSpecFromSuite(tls.TLS_AES_256_GCM_SHA384)
		if err != nil {
			t.Fatal(err)
		}
		c := &udptlsConn{useRuntimeSecret: enabled, spec: spec, sendKey: make([]byte, spec.keyLen)}
		c.spec.newAEAD = func(key []byte) (cipher.AEAD, error) {
			if secret.Enabled() != enabled {
				t.Errorf("epoch key update: want secret.Enabled() = %v", enabled)
			}
			return spec.newAEAD(key)
		}
		if err := c.advanceSendEpochLocked(); err != nil {
			t.Fatal(err)
		}
		if secret.Enabled() {
			t.Fatal("secret scope leaked past key update")
		}
	}
}
