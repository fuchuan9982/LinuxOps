package secure

import (
	"strings"
	"testing"
)

func TestRedactCommonCredentialForms(t *testing.T) {
	input := "password=hunter2 token:abc123 Authorization: Bearer eyJhbGci https://alice:secret@example.com"
	got := Redact(input)
	for _, secret := range []string{"hunter2", "abc123", "eyJhbGci", "alice:secret"} {
		if strings.Contains(got, secret) {
			t.Fatalf("secret %q was not redacted: %s", secret, got)
		}
	}
	if !strings.Contains(got, "[REDACTED]") {
		t.Fatalf("expected redaction markers: %s", got)
	}
}
