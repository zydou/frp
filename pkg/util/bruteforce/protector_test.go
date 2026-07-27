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
	"testing"
	"time"

	clockapi "k8s.io/utils/clock/testing"
)

func TestNewProtector(t *testing.T) {
	// nil config returns nil protector.
	p, err := NewProtector(nil)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if p != nil {
		t.Fatal("expected nil protector for nil config")
	}

	// Disabled config returns nil protector.
	p, err = NewProtector(&Config{Enable: false})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if p != nil {
		t.Fatal("expected nil protector for disabled config")
	}

	// Invalid whitelist IP.
	_, err = NewProtector(&Config{
		Enable:    true,
		Whitelist: []string{"not-an-ip"},
	})
	if err == nil {
		t.Fatal("expected error for invalid whitelist IP")
	}

	// Invalid whitelist CIDR.
	_, err = NewProtector(&Config{
		Enable:    true,
		Whitelist: []string{"1.2.3.4/99"},
	})
	if err == nil {
		t.Fatal("expected error for invalid whitelist CIDR")
	}
}

func TestProtectorAllowBasicLimit(t *testing.T) {
	p, err := NewProtector(&Config{
		Enable:      true,
		PerIPLimit:  3,
		Window:      time.Minute,
		BanDuration: time.Minute,
		MaxIPs:      100,
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	defer p.Stop()

	ip := "1.2.3.4"

	// First 3 connections should be allowed.
	for i := 0; i < 3; i++ {
		if !p.Allow(ip) {
			t.Fatalf("connection %d should be allowed", i+1)
		}
	}

	// 4th connection should trigger ban.
	if p.Allow(ip) {
		t.Fatal("4th connection should be rejected (triggers ban)")
	}

	// Subsequent connections should be rejected (banned).
	if p.Allow(ip) {
		t.Fatal("connection while banned should be rejected")
	}

	if !p.IsBanned(ip) {
		t.Fatal("IP should be banned")
	}
}

func TestProtectorWhitelist(t *testing.T) {
	p, err := NewProtector(&Config{
		Enable:      true,
		PerIPLimit:  1,
		Window:      time.Minute,
		BanDuration: time.Minute,
		MaxIPs:      100,
		Whitelist:   []string{"10.0.0.1", "192.168.0.0/24"},
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	defer p.Stop()

	// Whitelisted single IP.
	for i := 0; i < 100; i++ {
		if !p.Allow("10.0.0.1") {
			t.Fatalf("whitelisted IP connection %d should be allowed", i+1)
		}
	}

	// Whitelisted CIDR range.
	for i := 0; i < 100; i++ {
		if !p.Allow("192.168.0.55") {
			t.Fatalf("whitelisted CIDR connection %d should be allowed", i+1)
		}
	}

	// Non-whitelimited IP should still be limited.
	if !p.Allow("1.2.3.4") {
		t.Fatal("first non-whitelisted connection should be allowed")
	}
	if p.Allow("1.2.3.4") {
		t.Fatal("second non-whitelisted connection should be rejected")
	}
}

func TestProtectorBanExpiry(t *testing.T) {
	fakeClock := clockapi.NewFakeClock(time.Now())
	p, err := NewProtector(&Config{
		Enable:      true,
		PerIPLimit:  2,
		Window:      time.Minute,
		BanDuration: 5 * time.Minute,
		MaxIPs:      100,
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	// Replace clock with fake clock.
	p.clock = fakeClock
	defer p.Stop()

	ip := "5.6.7.8"

	// Exceed limit to trigger ban.
	p.Allow(ip)
	p.Allow(ip)
	if p.Allow(ip) {
		t.Fatal("3rd connection should trigger ban")
	}
	if !p.IsBanned(ip) {
		t.Fatal("IP should be banned")
	}

	// Advance time past ban duration.
	fakeClock.SetTime(fakeClock.Now().Add(6 * time.Minute))

	// Should be allowed again.
	if !p.Allow(ip) {
		t.Fatal("connection after ban expiry should be allowed")
	}
}

func TestProtectorWindowReset(t *testing.T) {
	fakeClock := clockapi.NewFakeClock(time.Now())
	p, err := NewProtector(&Config{
		Enable:      true,
		PerIPLimit:  2,
		Window:      time.Minute,
		BanDuration: 5 * time.Minute,
		MaxIPs:      100,
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	p.clock = fakeClock
	defer p.Stop()

	ip := "5.6.7.8"

	// Use up the limit.
	p.Allow(ip)
	p.Allow(ip)
	if p.Allow(ip) {
		t.Fatal("3rd connection should trigger ban")
	}

	// Advance past ban duration.
	fakeClock.SetTime(fakeClock.Now().Add(6 * time.Minute))

	// Window should be reset, allow again.
	if !p.Allow(ip) {
		t.Fatal("first connection after window reset should be allowed")
	}
	if !p.Allow(ip) {
		t.Fatal("second connection after window reset should be allowed")
	}
	if p.Allow(ip) {
		t.Fatal("third connection should trigger ban again")
	}
}

func TestProtectorMultipleIPs(t *testing.T) {
	p, err := NewProtector(&Config{
		Enable:      true,
		PerIPLimit:  2,
		Window:      time.Minute,
		BanDuration: time.Minute,
		MaxIPs:      100,
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	defer p.Stop()

	// Each IP has its own counter.
	if !p.Allow("1.1.1.1") || !p.Allow("1.1.1.1") {
		t.Fatal("IP1 first 2 connections should be allowed")
	}
	if p.Allow("1.1.1.1") {
		t.Fatal("IP1 3rd connection should be rejected")
	}

	// Different IP should not be affected.
	if !p.Allow("2.2.2.2") {
		t.Fatal("IP2 first connection should be allowed")
	}
}

func TestProtectorInvalidIP(t *testing.T) {
	p, err := NewProtector(&Config{
		Enable:      true,
		PerIPLimit:  1,
		Window:      time.Minute,
		BanDuration: time.Minute,
		MaxIPs:      100,
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	defer p.Stop()

	// Invalid IP should be allowed (fail open).
	if !p.Allow("not-an-ip") {
		t.Fatal("invalid IP should be allowed (fail open)")
	}
	if !p.Allow("") {
		t.Fatal("empty IP should be allowed (fail open)")
	}
}

func TestProtectorLRUEviction(t *testing.T) {
	p, err := NewProtector(&Config{
		Enable:      true,
		PerIPLimit:  1,
		Window:      time.Hour, // Long window so entries don't expire.
		BanDuration: time.Hour,
		MaxIPs:      3, // Very small for testing.
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	defer p.Stop()

	// Fill up the map.
	p.Allow("1.1.1.1")
	p.Allow("2.2.2.2")
	p.Allow("3.3.3.3")

	// This should evict the oldest (1.1.1.1).
	p.Allow("4.4.4.4")

	// 1.1.1.1 should have been evicted, so it should be allowed again.
	// (Its previous count was forgotten.)
	if !p.Allow("1.1.1.1") {
		t.Fatal("evicted IP should be allowed again (count reset)")
	}
}

func TestProtectorIPv6(t *testing.T) {
	p, err := NewProtector(&Config{
		Enable:      true,
		PerIPLimit:  2,
		Window:      time.Minute,
		BanDuration: time.Minute,
		MaxIPs:      100,
		Whitelist:   []string{"2001:db8::/32"},
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	defer p.Stop()

	// Whitelisted IPv6.
	for i := 0; i < 100; i++ {
		if !p.Allow("2001:db8::1") {
			t.Fatal("whitelisted IPv6 should be allowed")
		}
	}

	// Non-whitelisted IPv6.
	if !p.Allow("fe80::1") || !p.Allow("fe80::1") {
		t.Fatal("IPv6 first 2 connections should be allowed")
	}
	if p.Allow("fe80::1") {
		t.Fatal("IPv6 3rd connection should be rejected")
	}
}

func TestDefaultConfig(t *testing.T) {
	cfg := DefaultConfig()
	if cfg.Enable {
		t.Fatal("default should be disabled")
	}
	if cfg.PerIPLimit != 10 {
		t.Fatalf("default PerIPLimit should be 10, got %d", cfg.PerIPLimit)
	}
	if cfg.Window != time.Minute {
		t.Fatalf("default Window should be 1m, got %v", cfg.Window)
	}
	if cfg.BanDuration != 10*time.Minute {
		t.Fatalf("default BanDuration should be 10m, got %v", cfg.BanDuration)
	}
	if cfg.MaxIPs != 10000 {
		t.Fatalf("default MaxIPs should be 10000, got %d", cfg.MaxIPs)
	}
}

func TestProtectorCleanup(t *testing.T) {
	fakeClock := clockapi.NewFakeClock(time.Now())
	p, err := NewProtector(&Config{
		Enable:      true,
		PerIPLimit:  1,
		Window:      time.Minute,
		BanDuration: 2 * time.Minute,
		MaxIPs:      100,
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	p.clock = fakeClock
	defer p.Stop()

	// Add a connection.
	p.Allow("1.1.1.1")

	// Advance past window but before ban.
	fakeClock.SetTime(fakeClock.Now().Add(90 * time.Second))

	// Cleanup should remove the expired entry.
	p.cleanup()

	// IP should be allowed again (entry cleaned up).
	if !p.Allow("1.1.1.1") {
		t.Fatal("after cleanup, IP should be allowed again")
	}
}

func TestProtectorStop(t *testing.T) {
	p, err := NewProtector(&Config{
		Enable:      true,
		PerIPLimit:  10,
		Window:      time.Minute,
		BanDuration: time.Minute,
		MaxIPs:      100,
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	// Stop should not panic.
	p.Stop()

	// Allow should still work after stop (just no cleanup).
	if !p.Allow("1.1.1.1") {
		t.Fatal("Allow should work after Stop")
	}
}

func TestProtectorDefaultsApplied(t *testing.T) {
	// Config with zero values should get defaults.
	p, err := NewProtector(&Config{
		Enable: true,
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	defer p.Stop()

	if p.cfg.PerIPLimit != 10 {
		t.Fatalf("expected default PerIPLimit 10, got %d", p.cfg.PerIPLimit)
	}
	if p.cfg.Window != time.Minute {
		t.Fatalf("expected default Window 1m, got %v", p.cfg.Window)
	}
	if p.cfg.BanDuration != 10*time.Minute {
		t.Fatalf("expected default BanDuration 10m, got %v", p.cfg.BanDuration)
	}
	if p.cfg.MaxIPs != 10000 {
		t.Fatalf("expected default MaxIPs 10000, got %d", p.cfg.MaxIPs)
	}
}

func TestProtectorConcurrentAccess(t *testing.T) {
	p, err := NewProtector(&Config{
		Enable:      true,
		PerIPLimit:  1000,
		Window:      time.Minute,
		BanDuration: time.Minute,
		MaxIPs:      1000,
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	defer p.Stop()

	// Concurrent access from multiple IPs should not race.
	done := make(chan struct{})
	for i := 0; i < 10; i++ {
		go func(i int) {
			ip := fmt.Sprintf("10.0.0.%d", i)
			for j := 0; j < 100; j++ {
				p.Allow(ip)
			}
			done <- struct{}{}
		}(i)
	}

	for i := 0; i < 10; i++ {
		<-done
	}
}
