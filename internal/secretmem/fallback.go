// Copyright (C) 2026 LIGHTNINGLINK NETWORKS PTE. LTD.
// SPDX-License-Identifier: AGPL-3.0-only

//go:build !goexperiment.runtimesecret || !linux || android || (!amd64 && !arm64)

package secretmem

// Do calls f directly on builds without runtime-assisted erasure.
func Do(_ bool, f func()) { f() }
