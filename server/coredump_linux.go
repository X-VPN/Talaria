// Copyright (C) 2026 LIGHTNINGLINK NETWORKS PTE. LTD.
// SPDX-License-Identifier: AGPL-3.0-only

//go:build linux && !android

package server

import (
	"os"

	"golang.org/x/sys/unix"
)

func applyCoreDumpPolicy(skip bool) error {
	if skip {
		return nil
	}
	if err := unix.Prctl(unix.PR_SET_DUMPABLE, 0, 0, 0, 0); err != nil {
		return os.NewSyscallError("prctl(PR_SET_DUMPABLE)", err)
	}
	err := unix.Setrlimit(unix.RLIMIT_CORE, &unix.Rlimit{Cur: 0, Max: 0})
	return os.NewSyscallError("setrlimit(RLIMIT_CORE)", err)
}
