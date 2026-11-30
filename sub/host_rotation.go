package sub

import (
	"crypto/rand"
	"hash/fnv"
	"math/big"
	"strconv"
	"strings"
	"time"

	"github.com/mhsanaei/3x-ui/v2/database/model"
)

// Rotation pools (inbound phase 1.3).
//
// A host's Address, SNI and HostHeader may each hold a comma-separated
// POOL of values in the existing single field (no schema change for the
// lists). Delivery resolves ONE element per field before any format
// sees the host: resolveHost returns a copy of the host with the picks
// folded in, and every delivery loop resolves its host once, so links,
// JSON and Clash generated from that copy agree.
//
// Modes (model.InboundHost.RotationMode):
//   - "random": a fresh pick per RESPONSE. The pick is memoized in the
//     per-response scope (keyed by client + host + field), so all
//     formats and generators inside one response use the same element.
//     Across separate format endpoints (links vs JSON vs Clash are
//     separate HTTP responses, hence separate scopes) random picks may
//     differ — that is inherent to random rotation.
//   - "sticky": deterministic, no stored state —
//     pick = hash(client identity + host id + time bucket) % count,
//     where the bucket is now / RotationTTLMinutes. A client keeps the
//     same element within the bucket, on every format and every
//     response, by construction. TTL 0 = bucket 0 = the same element
//     for that client forever.
//
// A single-value field is not a pool: it is returned untouched, so
// pre-1.3 hosts render byte-identically.

// splitPool splits a comma-separated pool field, trimming spaces and
// dropping empty elements.
func splitPool(raw string) []string {
	if !strings.Contains(raw, ",") {
		if v := strings.TrimSpace(raw); v != "" {
			return []string{v}
		}
		return nil
	}
	var out []string
	for _, p := range strings.Split(raw, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

// stickyPoolIndex is the sticky pick: FNV-1a over the normalized client
// identity, the host id and the TTL time bucket.
func stickyPoolIndex(email string, hostId, ttlMinutes, count int, now time.Time) int {
	if count <= 1 {
		return 0
	}
	var bucket int64
	if ttlMinutes > 0 {
		bucket = now.Unix() / int64(ttlMinutes*60)
	}
	h := fnv.New64a()
	_, _ = h.Write([]byte(identityKey(email)))
	_, _ = h.Write([]byte("|"))
	_, _ = h.Write([]byte(strconv.Itoa(hostId)))
	_, _ = h.Write([]byte("|"))
	_, _ = h.Write([]byte(strconv.FormatInt(bucket, 10)))
	return int(h.Sum64() % uint64(count))
}

func randomPoolIndex(count int) int {
	n, err := rand.Int(rand.Reader, big.NewInt(int64(count)))
	if err != nil {
		return int(time.Now().UnixNano() % int64(count))
	}
	return int(n.Int64())
}

// pickPool resolves one element of a pool field for one client.
func (s *SubService) pickPool(h *model.InboundHost, email, field, raw string) string {
	vals := splitPool(raw)
	switch {
	case len(vals) == 0:
		return raw // "" stays ""
	case len(vals) == 1:
		return vals[0]
	}
	if h.RotationMode == "sticky" {
		return vals[stickyPoolIndex(email, h.Id, h.RotationTTLMinutes, len(vals), time.Now())]
	}
	if s.scope != nil {
		if v, ok := s.scope.poolPick(email, h.Id, field); ok {
			return v
		}
	}
	v := vals[randomPoolIndex(len(vals))]
	if s.scope != nil {
		s.scope.setPoolPick(email, h.Id, field, v)
	}
	return v
}

// resolveHost folds this client's pool picks into a copy of the host.
// The Address pick stays a RAW template — hostAddress expands it (1.2)
// at read time — while SNI/HostHeader picks are final values the
// applyHost* helpers consume verbatim. The resolved copy is memoized
// in the response scope, so resolving the same host again in the same
// response returns the very same copy.
func (s *SubService) resolveHost(h *model.InboundHost, email string) *model.InboundHost {
	if h == nil {
		return nil
	}
	if s.scope != nil {
		if rh, ok := s.scope.resolvedHost(email, h.Id); ok {
			return rh
		}
	}
	rh := *h
	rh.Address = s.pickPool(h, email, "address", h.Address)
	rh.SNI = s.pickPool(h, email, "sni", h.SNI)
	rh.HostHeader = s.pickPool(h, email, "host", h.HostHeader)
	if s.scope != nil {
		s.scope.setResolvedHost(email, h.Id, &rh)
	}
	return &rh
}
