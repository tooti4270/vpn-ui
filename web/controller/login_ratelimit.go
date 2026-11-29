package controller

import (
	"sync"
	"time"
)

// loginRateLimiter throttles online password guessing against POST /login.
// The panel is normally internet-facing and the login endpoint previously
// had no attempt limit at all — the only brake was bcrypt's cost, which
// parallel requests largely defeat.
//
// Policy: after maxLoginFailures failed attempts from one IP inside
// loginFailureWindow, that IP is locked out for loginLockoutDuration.
// A successful login clears the IP's record. State is in-memory only: a
// panel restart resets it, which is acceptable for a throttle (it is not
// an audit log), and keeps the limiter free of DB writes on the hot path.
const (
	maxLoginFailures     = 5
	loginFailureWindow   = 10 * time.Minute
	loginLockoutDuration = 5 * time.Minute
	loginLimiterMaxIPs   = 10000
)

type loginAttempt struct {
	failures    int
	windowStart time.Time
	lockedUntil time.Time
}

type loginRateLimiter struct {
	mu       sync.Mutex
	attempts map[string]*loginAttempt
	now      func() time.Time
}

func newLoginRateLimiter() *loginRateLimiter {
	return &loginRateLimiter{
		attempts: make(map[string]*loginAttempt),
		now:      time.Now,
	}
}

var loginLimiter = newLoginRateLimiter()

// locked reports whether ip is currently locked out.
func (l *loginRateLimiter) locked(ip string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	a, ok := l.attempts[ip]
	if !ok {
		return false
	}
	now := l.now()
	if !a.lockedUntil.IsZero() {
		if now.Before(a.lockedUntil) {
			return true
		}
		delete(l.attempts, ip)
	}
	return false
}

// recordFailure counts one failed login attempt from ip.
func (l *loginRateLimiter) recordFailure(ip string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	a, ok := l.attempts[ip]
	if !ok {
		if len(l.attempts) >= loginLimiterMaxIPs {
			l.pruneLocked(now)
		}
		a = &loginAttempt{windowStart: now}
		l.attempts[ip] = a
	}
	if !a.lockedUntil.IsZero() && now.Before(a.lockedUntil) {
		return
	}
	if now.Sub(a.windowStart) > loginFailureWindow {
		a.failures = 0
		a.windowStart = now
		a.lockedUntil = time.Time{}
	}
	a.failures++
	if a.failures >= maxLoginFailures {
		a.lockedUntil = now.Add(loginLockoutDuration)
	}
}

// recordSuccess clears ip's failure record after a successful login.
func (l *loginRateLimiter) recordSuccess(ip string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	delete(l.attempts, ip)
}

// pruneLocked drops expired entries; caller must hold l.mu.
func (l *loginRateLimiter) pruneLocked(now time.Time) {
	for ip, a := range l.attempts {
		if !a.lockedUntil.IsZero() && now.After(a.lockedUntil) {
			delete(l.attempts, ip)
		} else if a.lockedUntil.IsZero() && now.Sub(a.windowStart) > loginFailureWindow {
			delete(l.attempts, ip)
		}
	}
}
