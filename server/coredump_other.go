// Copyright (C) 2026 LIGHTNINGLINK NETWORKS PTE. LTD.
// SPDX-License-Identifier: AGPL-3.0-only

//go:build !linux || android

package server

func applyCoreDumpPolicy(_ bool) error { return nil }
