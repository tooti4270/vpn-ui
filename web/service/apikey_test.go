package service

import (
	"strings"
	"testing"

	"github.com/mhsanaei/3x-ui/v2/database"
	"github.com/mhsanaei/3x-ui/v2/database/model"
)

// Personal API keys: the credential itself, against the shared sqlite harness.
//
// The properties that matter are all negative ones — the plaintext is never
// what is stored, a revoked key is dead, a disabled owner's key is dead, and
// one user's key list/revoke can never reach another user's keys — plus the
// one positive: a freshly generated key authenticates as its owner.

func apikeyUser(t *testing.T, username string) *model.User {
	t.Helper()
	u := &model.User{Username: username, Password: "x", Enable: true}
	if err := database.GetDB().Create(u).Error; err != nil {
		t.Fatalf("create user: %v", err)
	}
	return u
}

func TestApiKeyGenerateAuthenticateRoundtrip(t *testing.T) {
	newInboundDB(t)
	var svc ApiKeyService
	owner := apikeyUser(t, "key-owner")

	plain, key, err := svc.Generate(owner.Id, "script")
	if err != nil {
		t.Fatalf("Generate: %v", err)
	}
	if !strings.HasPrefix(plain, "vk_") {
		t.Errorf("plaintext = %q; want the vk_ prefix", plain)
	}
	if len(plain) != len("vk_")+64 {
		t.Errorf("plaintext length = %d; want vk_ + 32 random bytes hex (67)", len(plain))
	}
	if key.Prefix != plain[:10] {
		t.Errorf("stored prefix = %q; want the key's first 10 chars %q", key.Prefix, plain[:10])
	}
	if key.UserId != owner.Id || key.Name != "script" || key.Revoked || key.CreatedAt == 0 {
		t.Errorf("stored row = %+v; want an unrevoked key for the owner, stamped", key)
	}

	got := svc.Authenticate(plain)
	if got == nil || got.Id != owner.Id {
		t.Fatalf("Authenticate(fresh key) = %v; want the owner", got)
	}
	// LastUsedAt was stamped by that authentication.
	row := &model.ApiKey{}
	if err := database.GetDB().Where("id = ?", key.Id).First(row).Error; err != nil {
		t.Fatalf("reload key: %v", err)
	}
	if row.LastUsedAt == 0 {
		t.Error("LastUsedAt stayed 0 after a successful Authenticate")
	}
	// A second immediate authentication must NOT rewrite it (the throttle),
	// and garbage keys must not authenticate at all.
	stamp := row.LastUsedAt
	_ = svc.Authenticate(plain)
	row2 := &model.ApiKey{}
	database.GetDB().Where("id = ?", key.Id).First(row2)
	if row2.LastUsedAt != stamp {
		t.Errorf("LastUsedAt moved within the throttle window: %d -> %d", stamp, row2.LastUsedAt)
	}
	for _, bad := range []string{"", "vk_", "vk_deadbeef", plain + "x", strings.ToUpper(plain)} {
		if u := svc.Authenticate(bad); u != nil {
			t.Errorf("Authenticate(%q) = user %d; want nil", bad, u.Id)
		}
	}
}

func TestApiKeyHashAtRestIsNotPlaintext(t *testing.T) {
	newInboundDB(t)
	var svc ApiKeyService
	owner := apikeyUser(t, "hash-owner")

	plain, key, err := svc.Generate(owner.Id, "at-rest")
	if err != nil {
		t.Fatalf("Generate: %v", err)
	}
	row := &model.ApiKey{}
	if err := database.GetDB().Where("id = ?", key.Id).First(row).Error; err != nil {
		t.Fatalf("reload key: %v", err)
	}
	if row.KeyHash == plain || strings.Contains(row.KeyHash, plain) {
		t.Fatal("the stored hash IS (or contains) the plaintext key")
	}
	if row.KeyHash != HashApiKey(plain) {
		t.Errorf("stored hash = %q; want SHA-256 hex of the key", row.KeyHash)
	}
	// Nothing else on the row may carry the secret either.
	if strings.Contains(row.Prefix, plain[10:]) || len(row.Prefix) != 10 {
		t.Errorf("prefix = %q; want exactly the first 10 chars, no more of the key", row.Prefix)
	}
}

func TestApiKeyRevokedFails(t *testing.T) {
	newInboundDB(t)
	var svc ApiKeyService
	owner := apikeyUser(t, "revoke-owner")

	plain, key, err := svc.Generate(owner.Id, "doomed")
	if err != nil {
		t.Fatalf("Generate: %v", err)
	}
	if svc.Authenticate(plain) == nil {
		t.Fatal("the key did not authenticate before revocation")
	}
	if err := svc.Revoke(owner.Id, key.Id); err != nil {
		t.Fatalf("Revoke: %v", err)
	}
	if u := svc.Authenticate(plain); u != nil {
		t.Errorf("a revoked key authenticated as user %d", u.Id)
	}
	// The row survives, marked — the list shows it was killed, not vanished.
	keys, err := svc.List(owner.Id)
	if err != nil || len(keys) != 1 || !keys[0].Revoked {
		t.Errorf("List after revoke = %+v, %v; want the one key, revoked", keys, err)
	}
}

func TestApiKeyDisabledOrDeletedOwnerFails(t *testing.T) {
	newInboundDB(t)
	var svc ApiKeyService
	db := database.GetDB()
	owner := apikeyUser(t, "cutoff-owner")

	plain, _, err := svc.Generate(owner.Id, "cutoff")
	if err != nil {
		t.Fatalf("Generate: %v", err)
	}
	// The Phase 1 cutoff path: the owner is disabled via User.Enable.
	if err := db.Model(model.User{}).Where("id = ?", owner.Id).Update("enable", false).Error; err != nil {
		t.Fatalf("disable owner: %v", err)
	}
	if u := svc.Authenticate(plain); u != nil {
		t.Errorf("a disabled owner's key authenticated as user %d", u.Id)
	}
	// And a deleted owner's key is dead too, key row notwithstanding.
	if err := db.Model(model.User{}).Where("id = ?", owner.Id).Update("enable", true).Error; err != nil {
		t.Fatalf("re-enable owner: %v", err)
	}
	if svc.Authenticate(plain) == nil {
		t.Fatal("the key did not come back when the owner was re-enabled")
	}
	if err := db.Delete(model.User{}, owner.Id).Error; err != nil {
		t.Fatalf("delete owner: %v", err)
	}
	if u := svc.Authenticate(plain); u != nil {
		t.Errorf("a deleted owner's key authenticated as user %d", u.Id)
	}
}

func TestApiKeyListAndRevokeAreOwnerScoped(t *testing.T) {
	newInboundDB(t)
	var svc ApiKeyService
	alice := apikeyUser(t, "key-alice")
	bob := apikeyUser(t, "key-bob")

	plainA, keyA, err := svc.Generate(alice.Id, "alice's")
	if err != nil {
		t.Fatalf("Generate (alice): %v", err)
	}
	_, keyB, err := svc.Generate(bob.Id, "bob's")
	if err != nil {
		t.Fatalf("Generate (bob): %v", err)
	}

	// Bob's list shows only Bob's key.
	bobKeys, err := svc.List(bob.Id)
	if err != nil || len(bobKeys) != 1 || bobKeys[0].Id != keyB.Id {
		t.Fatalf("Bob's List = %+v, %v; want exactly his own key", bobKeys, err)
	}
	if bobKeys[0].UserId != bob.Id {
		t.Errorf("Bob's list carried a key owned by user %d", bobKeys[0].UserId)
	}

	// Bob cannot revoke Alice's key, and the attempt changes nothing.
	if err := svc.Revoke(bob.Id, keyA.Id); err == nil {
		t.Error("Bob revoked Alice's key without an error")
	}
	if svc.Authenticate(plainA) == nil {
		t.Error("Alice's key stopped working after Bob's revoke attempt")
	}
	row := &model.ApiKey{}
	database.GetDB().Where("id = ?", keyA.Id).First(row)
	if row.Revoked {
		t.Error("Alice's key row is marked revoked after Bob's attempt")
	}
	// A nonexistent id fails the same way, so the two are indistinguishable.
	if err := svc.Revoke(alice.Id, 999999); err == nil {
		t.Error("revoking a nonexistent key did not error")
	}
}
