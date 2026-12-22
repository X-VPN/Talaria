// Copyright (C) 2026 LIGHTNINGLINK NETWORKS PTE. LTD.
// SPDX-License-Identifier: AGPL-3.0-only

//go:build goexperiment.runtimesecret && linux && !android && (amd64 || arm64)

package secretmem

import "runtime/secret"

// Do applies runtime-assisted erasure to f on the calling goroutine.
func Do(enabled bool, f func()) {
	if enabled {
		secret.Do(f)
		return
	}
	f()
}
