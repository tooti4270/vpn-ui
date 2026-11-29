package service

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"strings"
	"time"

	"github.com/mhsanaei/3x-ui/v2/database"
	"github.com/mhsanaei/3x-ui/v2/database/model"
	"github.com/mhsanaei/3x-ui/v2/util/common"
)

// ApiKeyService owns personal API keys (phase 2.3): generation, the owner's
// own list/revoke, and authentication of a presented key.
//
// A key authenticates AS its owner — there is no scope of its own. Every
// permission gate, ownership check and reseller limit downstream reads the
// owner row the key resolves to, so a reseller's key is exactly as powerful
// as the reseller and no more, and an admin's key follows the admin's mask.
//
// Only the SHA-256 of a key is ever stored. The plaintext exists in exactly
// two places: the Generate return value (shown to the owner once) and the
// request header of a caller presenting it. It is never logged here.
type ApiKeyService struct{}

// apiKeyPrefix is the human-recognisable head of every key, so a key pasted
// into a script or leaked into a log is identifiable as one of ours.
const apiKeyPrefix = "vk_"

// apiKeyDisplayPrefixLen is how many leading characters of a key are kept on
// the row for identification: enough to tell keys apart, far too few to be
// usable as a credential (the remaining 54 hex chars stay secret).
const apiKeyDisplayPrefixLen = 10

// lastUsedThrottle is the minimum age of LastUsedAt before Authenticate
// writes it again. Last-used is display bookkeeping, not accounting, so one
// write per minute per key is plenty — a write per request would put a DB
// write on the hot path of every API call a script makes.
const lastUsedThrottle = time.Minute

// HashApiKey is the at-rest form of a plaintext key: SHA-256, hex encoded.
func HashApiKey(plain string) string {
	sum := sha256.Sum256([]byte(plain))
	return hex.EncodeToString(sum[:])
}

// Generate creates a new key for userId and returns the PLAINTEXT — the one
// and only time it exists outside the caller's hands — alongside the stored
// row (which carries only the hash and the display prefix).
func (s *ApiKeyService) Generate(userId int, name string) (string, *model.ApiKey, error) {
	name = strings.TrimSpace(name)
	if name == "" {
		return "", nil, common.NewError("api key name is required")
	}
	// The owner must exist and be enabled: minting a key for a deleted or
	// disabled account would create a credential that can never work (see
	// Authenticate), which reads as a bug rather than a refusal.
	owner := &model.User{}
	if err := database.GetDB().Model(model.User{}).Where("id = ?", userId).First(owner).Error; err != nil {
		return "", nil, err
	}
	if !owner.Enable {
		return "", nil, common.NewError("api key owner is disabled")
	}
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return "", nil, err
	}
	plain := apiKeyPrefix + hex.EncodeToString(raw)
	key := &model.ApiKey{
		UserId:    userId,
		Name:      name,
		KeyHash:   HashApiKey(plain),
		Prefix:    plain[:apiKeyDisplayPrefixLen],
		CreatedAt: time.Now().Unix(),
	}
	if err := database.GetDB().Create(key).Error; err != nil {
		return "", nil, err
	}
	return plain, key, nil
}

// List returns userId's OWN keys, oldest first. There is deliberately no
// list-everyone variant: a key is a personal credential, and even an admin
// manages only their own from here.
func (s *ApiKeyService) List(userId int) ([]*model.ApiKey, error) {
	var keys []*model.ApiKey
	err := database.GetDB().Model(model.ApiKey{}).
		Where("user_id = ?", userId).Order("id ASC").Find(&keys).Error
	if err != nil {
		return nil, err
	}
	return keys, nil
}

// Revoke marks one of userId's OWN keys revoked. A key belonging to someone
// else is reported exactly like a key that does not exist: distinguishing
// them would confirm that a key with that id exists under another owner.
func (s *ApiKeyService) Revoke(userId, id int) error {
	res := database.GetDB().Model(model.ApiKey{}).
		Where("id = ? AND user_id = ?", id, userId).
		Update("revoked", true)
	if res.Error != nil {
		return res.Error
	}
	if res.RowsAffected == 0 {
		return common.NewError("api key not found")
	}
	return nil
}

// Authenticate resolves a presented plaintext key to its owner, or nil when
// the key must not authenticate: unknown, revoked, or its owner has been
// deleted or disabled since it was minted. Checking the owner on EVERY call
// (rather than trusting the key row) is what makes disabling an account —
// including the reseller cutoff, which disables via User.Enable — kill its
// keys immediately.
//
// On success it also stamps LastUsedAt, throttled to one write per minute.
func (s *ApiKeyService) Authenticate(plain string) *model.User {
	plain = strings.TrimSpace(plain)
	if plain == "" || !strings.HasPrefix(plain, apiKeyPrefix) {
		return nil
	}
	db := database.GetDB()
	if db == nil {
		return nil
	}
	key := &model.ApiKey{}
	if err := db.Model(model.ApiKey{}).Where("key_hash = ?", HashApiKey(plain)).First(key).Error; err != nil {
		return nil
	}
	if key.Revoked {
		return nil
	}
	owner := &model.User{}
	if err := db.Model(model.User{}).Where("id = ?", key.UserId).First(owner).Error; err != nil {
		return nil // owner deleted
	}
	if !owner.Enable {
		return nil // owner disabled (an admin, or the reseller cutoff worker)
	}
	if now := time.Now().Unix(); key.LastUsedAt == 0 || now-key.LastUsedAt >= int64(lastUsedThrottle/time.Second) {
		// Best-effort: a failed stamp must never fail the authentication it
		// describes. A targeted column update, never Save: the row carries
		// no form-bound copy here and Save would be free to zero fields this
		// path did not load with intent.
		_ = db.Model(model.ApiKey{}).Where("id = ?", key.Id).
			UpdateColumn("last_used_at", now).Error
	}
	return owner
}
