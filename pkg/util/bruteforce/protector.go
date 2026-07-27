// Copyright 2024 The frp Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package bruteforce

import (
	"fmt"
	"net"
	"strings"
	"sync"
	"time"

	"k8s.io/utils/clock"
)

// Config configures the brute force protector.
type Config struct {
	// Enable enables brute force protection.
	Enable bool `json:"enable,omitempty"`
	// PerIPLimit is the maximum number of connections allowed per IP within the window.
	PerIPLimit int `json:"perIPLimit,omitempty"`
	// Window is the time window for counting connections.
	Window time.Duration `json:"window,omitempty"`
	// BanDuration is how long to ban an IP that exceeds the limit.
	BanDuration time.Duration `json:"banDuration,omitempty"`
	// MaxIPs is the maximum number of IPs to track. Oldest entries are evicted when full.
	MaxIPs int `json:"maxIPs,omitempty"`
	// Whitelist is a list of IPs or CIDRs that are always allowed.
	Whitelist []string `json:"whitelist,omitempty"`
}

// DefaultConfig returns a sensible default configuration.
func DefaultConfig() *Config {
	return &Config{
		Enable:      false,
		PerIPLimit:  10,
		Window:      time.Minute,
		BanDuration: 10 * time.Minute,
		MaxIPs:      10000,
		Whitelist:   []string{},
	}
}

// visitor tracks connection count and ban state for a single IP.
type visitor struct {
	count       int
	windowStart time.Time
	bannedUntil time.Time
	// order is used for LRU eviction.
	order int64
}

// Protector provides brute force protection by tracking connection rates per IP.
type Protector struct {
	cfg       Config
	mu        sync.Mutex
	visitors  map[string]*visitor
	whitelist []*net.IPNet
	clock     clock.WithTicker
	stopCh    chan struct{}
	// orderCounter is a monotonically increasing counter for LRU eviction.
	orderCounter int64
}

// NewProtector creates a new Protector with the given configuration.
func NewProtector(cfg *Config) (*Protector, error) {
	if cfg == nil {
		return nil, nil
	}
	if !cfg.Enable {
		return nil, nil
	}

	p := &Protector{
		cfg:       *cfg,
		visitors:  make(map[string]*visitor, cfg.MaxIPs),
		clock:     clock.RealClock{},
		stopCh:    make(chan struct{}),
	}

	// Apply defaults for zero values.
	if cfg.MaxIPs <= 0 {
		p.cfg.MaxIPs = 10000
	}
	if cfg.PerIPLimit <= 0 {
		p.cfg.PerIPLimit = 10
	}
	if cfg.Window <= 0 {
		p.cfg.Window = time.Minute
	}
	if cfg.BanDuration <= 0 {
		p.cfg.BanDuration = 10 * time.Minute
	}

	// Parse whitelist CIDRs.
	for _, w := range cfg.Whitelist {
		if w == "" {
			continue
		}
		if !strings.Contains(w, "/") {
			ip := net.ParseIP(w)
			if ip == nil {
				return nil, fmt.Errorf("invalid whitelist IP: %s", w)
			}
			if ip.To4() != nil {
				w = w + "/32"
			} else {
				w = w + "/128"
			}
		}
		_, ipnet, err := net.ParseCIDR(w)
		if err != nil {
			return nil, fmt.Errorf("invalid whitelist CIDR %q: %v", w, err)
		}
		p.whitelist = append(p.whitelist, ipnet)
	}

	go p.cleanupLoop()
	return p, nil
}

// Allow checks whether a connection from the given IP should be allowed.
// Returns true if the connection is permitted, false if it should be rejected.
func (p *Protector) Allow(ipStr string) bool {
	ip := net.ParseIP(ipStr)
	if ip == nil {
		// If we can't parse the IP, allow it (fail open).
		return true
	}

	// Check whitelist.
	for _, ipnet := range p.whitelist {
		if ipnet.Contains(ip) {
			return true
		}
	}

	p.mu.Lock()
	defer p.mu.Unlock()

	now := p.clock.Now()
	v, exists := p.visitors[ipStr]

	if !exists {
		// Evict oldest if at capacity.
		if len(p.visitors) >= p.cfg.MaxIPs {
			p.evictOldestLocked()
		}
		p.orderCounter++
		p.visitors[ipStr] = &visitor{
			count:       1,
			windowStart: now,
			order:       p.orderCounter,
		}
		return true
	}

	// Update order for LRU.
	p.orderCounter++
	v.order = p.orderCounter

	// Check if currently banned.
	if !v.bannedUntil.IsZero() {
		if now.Before(v.bannedUntil) {
			return false
		}
		// Ban expired, reset state.
		v.bannedUntil = time.Time{}
		v.count = 0
		v.windowStart = now
	}

	// Reset window if expired.
	if now.Sub(v.windowStart) > p.cfg.Window {
		v.count = 0
		v.windowStart = now
	}

	v.count++

	// Exceeded limit, ban the IP.
	if v.count > p.cfg.PerIPLimit {
		v.bannedUntil = now.Add(p.cfg.BanDuration)
		v.count = 0
		v.windowStart = now
		return false
	}

	return true
}

// evictOldestLocked removes the least recently used entry. p.mu must be held.
func (p *Protector) evictOldestLocked() {
	var oldestIP string
	var oldestOrder int64 = -1
	for ip, v := range p.visitors {
		if oldestOrder == -1 || v.order < oldestOrder {
			oldestOrder = v.order
			oldestIP = ip
		}
	}
	if oldestIP != "" {
		delete(p.visitors, oldestIP)
	}
}

// cleanupLoop periodically removes stale entries.
func (p *Protector) cleanupLoop() {
	ticker := p.clock.NewTicker(p.cfg.Window)
	defer ticker.Stop()
	for {
		select {
		case <-ticker.C():
			p.cleanup()
		case <-p.stopCh:
			return
		}
	}
}

func (p *Protector) cleanup() {
	p.mu.Lock()
	defer p.mu.Unlock()

	now := p.clock.Now()
	for ip, v := range p.visitors {
		// Unban if ban expired.
		if !v.bannedUntil.IsZero() {
			if now.After(v.bannedUntil) {
				v.bannedUntil = time.Time{}
			}
		}
		// Remove if window expired and not banned.
		if v.bannedUntil.IsZero() && now.Sub(v.windowStart) > p.cfg.Window {
			delete(p.visitors, ip)
		}
	}
}

// Stop terminates the cleanup goroutine.
func (p *Protector) Stop() {
	close(p.stopCh)
}

// IsBanned checks if an IP is currently banned (for testing and metrics).
func (p *Protector) IsBanned(ipStr string) bool {
	p.mu.Lock()
	defer p.mu.Unlock()

	v, exists := p.visitors[ipStr]
	if !exists {
		return false
	}
	if v.bannedUntil.IsZero() {
		return false
	}
	return p.clock.Now().Before(v.bannedUntil)
}
