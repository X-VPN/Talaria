// Copyright (C) 2026 LIGHTNINGLINK NETWORKS PTE. LTD.
// SPDX-License-Identifier: AGPL-3.0-only

package socks5tls

import (
	"container/list"
	"errors"
	"net"
	"strings"
	"sync"

	"github.com/X-VPN/Talaria/internal/sourceip"
)

const (
	defaultMaxConnections            = 4096
	defaultMaxConnectionsPerSourceIP = 1024
	defaultMaxPendingPreambles       = 512
	defaultMaxPendingHandshakes      = 512
	defaultMaxPendingPerSourceIP     = 32
	maxAdmissionLimit                = 1 << 20
)

type admissionUsage struct {
	connections int
	preambles   int
	handshakes  int
}

type admissionLimiter struct {
	mu       sync.Mutex
	limits   AdmissionLimits
	total    admissionUsage
	bySource map[string]admissionUsage

	// Only preambles still eligible for promotion are in the two FIFOs.
	preambles         list.List
	preamblesBySource map[string]*list.List
}

type admissionSlotState uint8

const (
	slotReleased admissionSlotState = iota
	slotPending
	slotDraining
)

type admissionLease struct {
	limiter *admissionLimiter
	source  string
	evicted chan struct{}

	// A timed-out worker retains its slot until exit. Eviction transfers
	// the preamble slot immediately, even if the old worker is still running.
	// All state below is guarded by limiter.mu.
	handshake     bool
	slot          admissionSlotState
	workerRunning bool
	connDone      bool
	globalEntry   *list.Element
	sourceEntry   *list.Element
}

func normalizeAdmissionLimits(limits AdmissionLimits) (AdmissionLimits, error) {
	values := []*int{
		&limits.MaxConnections,
		&limits.MaxConnectionsPerSourceIP,
		&limits.MaxPendingPreambles,
		&limits.MaxPendingPreamblesPerSourceIP,
		&limits.MaxPendingHandshakes,
		&limits.MaxPendingPerSourceIP,
	}
	for _, value := range values {
		if *value < 0 {
			return AdmissionLimits{}, errors.New("SOCKS5 TLS admission limits cannot be negative")
		}
		if *value > maxAdmissionLimit {
			return AdmissionLimits{}, errors.New("SOCKS5 TLS admission limit is too large")
		}
	}
	if limits.MaxConnections == 0 {
		limits.MaxConnections = defaultMaxConnections
	}
	if limits.MaxConnectionsPerSourceIP == 0 {
		limits.MaxConnectionsPerSourceIP = min(defaultMaxConnectionsPerSourceIP, limits.MaxConnections/2)
	}
	if limits.MaxConnectionsPerSourceIP == 0 || limits.MaxConnectionsPerSourceIP >= limits.MaxConnections {
		return AdmissionLimits{}, errors.New("SOCKS5 TLS source connection limit must be less than global limit")
	}
	if limits.MaxPendingHandshakes == 0 {
		limits.MaxPendingHandshakes = defaultMaxPendingHandshakes
	}
	if limits.MaxPendingPerSourceIP == 0 {
		limits.MaxPendingPerSourceIP = min(defaultMaxPendingPerSourceIP, limits.MaxPendingHandshakes/2)
	}
	if limits.MaxPendingPerSourceIP == 0 || limits.MaxPendingPerSourceIP >= limits.MaxPendingHandshakes {
		return AdmissionLimits{}, errors.New("SOCKS5 TLS source pending handshake limit must be less than global limit")
	}
	// Keep existing deployments' tighter limits when no preamble limits are set.
	if limits.MaxPendingPreambles == 0 && limits.MaxPendingPreamblesPerSourceIP == 0 {
		limits.MaxPendingPreambles = min(defaultMaxPendingPreambles, limits.MaxPendingHandshakes)
		limits.MaxPendingPreamblesPerSourceIP = min(defaultMaxPendingPerSourceIP, limits.MaxPendingPerSourceIP)
	}
	if limits.MaxPendingPreambles == 0 {
		limits.MaxPendingPreambles = defaultMaxPendingPreambles
	}
	if limits.MaxPendingPreamblesPerSourceIP == 0 {
		limits.MaxPendingPreamblesPerSourceIP = min(defaultMaxPendingPerSourceIP, limits.MaxPendingPreambles/2)
	}
	if limits.MaxPendingPreamblesPerSourceIP == 0 || limits.MaxPendingPreamblesPerSourceIP >= limits.MaxPendingPreambles {
		return AdmissionLimits{}, errors.New("SOCKS5 TLS source pending preamble limit must be less than global limit")
	}
	var err error
	limits.IPv6SourcePrefixBits, err = sourceip.NormalizePrefixBits(limits.IPv6SourcePrefixBits)
	if err != nil {
		return AdmissionLimits{}, err
	}
	return limits, nil
}

func newAdmissionLimiter(limits AdmissionLimits) *admissionLimiter {
	return &admissionLimiter{
		limits:            limits,
		bySource:          make(map[string]admissionUsage),
		preamblesBySource: make(map[string]*list.List),
	}
}

func (l *admissionLimiter) acquire(addr net.Addr) (*admissionLease, bool) {
	if l == nil {
		return nil, false
	}
	source := admissionSourceKey(addr, l.limits.IPv6SourcePrefixBits)
	l.mu.Lock()
	defer l.mu.Unlock()
	usage := l.bySource[source]
	if l.total.connections >= l.limits.MaxConnections ||
		usage.connections >= l.limits.MaxConnectionsPerSourceIP {
		return nil, false
	}
	sourceFull := usage.preambles >= l.limits.MaxPendingPreamblesPerSourceIP
	if sourceFull || l.total.preambles >= l.limits.MaxPendingPreambles {
		queue := &l.preambles
		if sourceFull {
			// A source at its own limit cannot displace another source.
			queue = l.preamblesBySource[source]
		}
		if queue == nil || queue.Len() == 0 {
			return nil, false
		}
		victim := queue.Front().Value.(*admissionLease)
		victim.removePreambleLocked()
		victim.releaseSlotLocked()
		// The connection handler closes the socket outside the admission lock.
		close(victim.evicted)
		usage = l.bySource[source]
	}
	lease := &admissionLease{limiter: l, source: source, slot: slotPending, evicted: make(chan struct{})}
	queue := l.preamblesBySource[source]
	if queue == nil {
		queue = new(list.List)
		l.preamblesBySource[source] = queue
	}
	lease.globalEntry = l.preambles.PushBack(lease)
	lease.sourceEntry = queue.PushBack(lease)
	l.total.connections++
	l.total.preambles++
	usage.connections++
	usage.preambles++
	l.bySource[source] = usage
	return lease, true
}

func (l *admissionLease) removePreambleLocked() {
	if l.globalEntry == nil {
		return
	}
	a := l.limiter
	a.preambles.Remove(l.globalEntry)
	queue := a.preamblesBySource[l.source]
	queue.Remove(l.sourceEntry)
	if queue.Len() == 0 {
		delete(a.preamblesBySource, l.source)
	}
	l.globalEntry, l.sourceEntry = nil, nil
}

// beginHandshake transfers the preamble slot only after Wire verification.
func (l *admissionLease) beginHandshake() bool {
	a := l.limiter
	a.mu.Lock()
	defer a.mu.Unlock()
	usage := a.bySource[l.source]
	if l.globalEntry == nil ||
		a.total.handshakes >= a.limits.MaxPendingHandshakes ||
		usage.handshakes >= a.limits.MaxPendingPerSourceIP {
		return false
	}
	l.removePreambleLocked()
	a.total.preambles--
	a.total.handshakes++
	usage.preambles--
	usage.handshakes++
	a.bySource[l.source] = usage
	l.handshake = true
	return true
}

func (l *admissionLease) startWorker() bool {
	l.limiter.mu.Lock()
	defer l.limiter.mu.Unlock()
	if l.slot != slotPending || l.workerRunning {
		return false
	}
	l.workerRunning = true
	return true
}

func (l *admissionLease) finishWorker() {
	l.limiter.mu.Lock()
	defer l.limiter.mu.Unlock()
	if !l.workerRunning {
		return
	}
	l.workerRunning = false
	if l.slot == slotDraining {
		l.releaseSlotLocked()
	} else if l.connDone {
		l.releaseConnectionLocked()
	}
}

func (l *admissionLease) releasePending() {
	l.limiter.mu.Lock()
	defer l.limiter.mu.Unlock()
	if l.slot != slotPending {
		return
	}
	l.removePreambleLocked()
	if l.workerRunning {
		l.slot = slotDraining
		return
	}
	l.releaseSlotLocked()
}

func (l *admissionLease) releaseSlotLocked() {
	l.slot = slotReleased
	a := l.limiter
	usage := a.bySource[l.source]
	if l.handshake {
		a.total.handshakes--
		usage.handshakes--
	} else {
		a.total.preambles--
		usage.preambles--
	}
	a.storeSourceUsageLocked(l.source, usage)
}

func (l *admissionLease) release() {
	l.releasePending()
	a := l.limiter
	a.mu.Lock()
	defer a.mu.Unlock()
	if l.connDone {
		return
	}
	l.connDone = true
	// Evicted workers no longer occupy a preamble slot. Keep them bounded
	// by the connection limits until their reads actually return.
	if l.workerRunning && l.slot == slotReleased {
		return
	}
	l.releaseConnectionLocked()
}

func (l *admissionLease) releaseConnectionLocked() {
	a := l.limiter
	usage := a.bySource[l.source]
	a.total.connections--
	usage.connections--
	a.storeSourceUsageLocked(l.source, usage)
}

func (l *admissionLimiter) storeSourceUsageLocked(source string, usage admissionUsage) {
	if usage == (admissionUsage{}) {
		delete(l.bySource, source)
		return
	}
	l.bySource[source] = usage
}

func admissionSourceKey(addr net.Addr, ipv6PrefixBits int) string {
	if addr == nil {
		return "unknown"
	}
	raw := strings.TrimSpace(addr.String())
	host, _, err := net.SplitHostPort(raw)
	if err != nil {
		return raw
	}
	if zone := strings.LastIndexByte(host, '%'); zone >= 0 {
		host = host[:zone]
	}
	if ip := net.ParseIP(host); ip != nil {
		return sourceip.Key(ip.String(), ipv6PrefixBits)
	}
	return strings.ToLower(host)
}

type admittedConn struct {
	net.Conn
	lease *admissionLease
}

func (c *admittedConn) finishAdmission() {
	if c != nil && c.lease != nil {
		c.lease.releasePending()
	}
}

func (c *admittedConn) CloseWrite() error {
	closeWrite, ok := c.Conn.(interface{ CloseWrite() error })
	if !ok {
		return nil
	}
	return closeWrite.CloseWrite()
}
