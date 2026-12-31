package github

import (
	"fmt"
	"strings"
	"testing"
)

func TestRedactorBoundsEphemeralAndPreservesPermanent(t *testing.T) {
	t.Parallel()

	r := newRedactor()
	permLine := strings.Repeat("P", 28)
	permPEM := "-----" + "BEGIN PRIVATE KEY-----\n" + permLine + "\n-----" + "END PRIVATE KEY-----"
	r.add(permPEM)

	// Attempting to register an already-permanent secret as ephemeral must not
	// enqueue or evict it.
	r.addEphemeral(permLine)
	if len(r.ephemeralQueue) != 0 {
		t.Fatalf("ephemeralQueue len = %d after permanent secret, want 0", len(r.ephemeralQueue))
	}

	// Promote one ephemeral secret to permanent and confirm it survives eviction.
	promoted := "promoted-ephemeral-secret"
	r.addEphemeral(promoted)
	r.add(promoted)
	if len(r.ephemeralQueue) != 0 || len(r.ephemeral) != 0 {
		t.Fatalf("promoted secret still in ephemeral queue/map: q=%d m=%d", len(r.ephemeralQueue), len(r.ephemeral))
	}

	evictedJWT := "eyJ" + strings.Repeat("a", 12) + "." + strings.Repeat("b", 12) + "." + strings.Repeat("c", 12)
	evictedTok := "ghs" + "_" + strings.Repeat("z", 24)
	r.addEphemeral(evictedJWT)
	r.addEphemeral(evictedTok)

	for i := range maxEphemeralSecrets + 16 {
		r.addEphemeral(fmt.Sprintf("ephemeral-secret-%03d", i))
	}

	if len(r.ephemeral) != maxEphemeralSecrets {
		t.Fatalf("len(ephemeral) = %d, want %d", len(r.ephemeral), maxEphemeralSecrets)
	}
	if len(r.ephemeralQueue) != maxEphemeralSecrets {
		t.Fatalf("len(ephemeralQueue) = %d, want %d", len(r.ephemeralQueue), maxEphemeralSecrets)
	}

	// Permanent secrets must still be redacted.
	if got := r.sanitize("leak " + permLine + " " + promoted); strings.Contains(got, permLine) || strings.Contains(got, promoted) {
		t.Fatalf("permanent secret leaked after ephemeral eviction: %q", got)
	}

	// Most recent ephemeral secret must still be redacted by literal match.
	newest := fmt.Sprintf("ephemeral-secret-%03d", maxEphemeralSecrets+15)
	if got := r.sanitize("leak " + newest); strings.Contains(got, newest) {
		t.Fatalf("newest ephemeral secret leaked: %q", got)
	}

	// Evicted non-pattern literal is no longer stored.
	if _, stillTracked := r.ephemeral["ephemeral-secret-000"]; stillTracked {
		t.Fatalf("oldest ephemeral secret was not evicted")
	}

	// Evicted JWT and GitHub token shapes remain redacted via regex.
	if got := r.sanitize("leak " + evictedJWT + " " + evictedTok); strings.Contains(got, evictedJWT) || strings.Contains(got, evictedTok) {
		t.Fatalf("evicted JWT/token leaked despite regex redaction: %q", got)
	}
}
