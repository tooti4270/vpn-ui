package controller

import (
	"testing"
	"time"
)

func TestLoginRateLimiterLocksAfterMaxFailures(t *testing.T) {
	l := newLoginRateLimiter()
	base := time.Unix(1_700_000_000, 0)
	now := base
	l.now = func() time.Time { return now }

	ip := "203.0.113.7"
	for i := 0; i < maxLoginFailures-1; i++ {
		l.recordFailure(ip)
		if l.locked(ip) {
			t.Fatalf("locked after %d failures; want lock only at %d", i+1, maxLoginFailures)
		}
	}
	l.recordFailure(ip)
	if !l.locked(ip) {
		t.Fatalf("not locked after %d failures", maxLoginFailures)
	}

	// Still locked just before the lockout expires, free after.
	now = base.Add(loginLockoutDuration - time.Second)
	if !l.locked(ip) {
		t.Fatal("lockout ended early")
	}
	now = base.Add(loginLockoutDuration + time.Second)
	if l.locked(ip) {
		t.Fatal("lockout did not expire")
	}
}

func TestLoginRateLimiterWindowAndSuccessReset(t *testing.T) {
	l := newLoginRateLimiter()
	base := time.Unix(1_700_000_000, 0)
	now := base
	l.now = func() time.Time { return now }

	ip := "203.0.113.8"
	for i := 0; i < maxLoginFailures-1; i++ {
		l.recordFailure(ip)
	}
	// Failures older than the window no longer count.
	now = base.Add(loginFailureWindow + time.Second)
	l.recordFailure(ip)
	if l.locked(ip) {
		t.Fatal("stale failures outside the window still counted")
	}

	// A success clears the record entirely.
	for i := 0; i < maxLoginFailures-1; i++ {
		l.recordFailure(ip)
	}
	l.recordSuccess(ip)
	for i := 0; i < maxLoginFailures-1; i++ {
		l.recordFailure(ip)
	}
	if l.locked(ip) {
		t.Fatal("success did not reset the failure count")
	}
}

func TestLoginRateLimiterPerIP(t *testing.T) {
	l := newLoginRateLimiter()
	for i := 0; i < maxLoginFailures; i++ {
		l.recordFailure("203.0.113.9")
	}
	if !l.locked("203.0.113.9") {
		t.Fatal("offending IP not locked")
	}
	if l.locked("203.0.113.10") {
		t.Fatal("unrelated IP locked")
	}
}
