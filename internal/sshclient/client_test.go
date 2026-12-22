package sshclient

import (
	"context"
	"errors"
	"testing"
)

func TestRunContextHonorsAlreadyCancelledContextBeforeSessionCreation(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	var client *Client
	_, code, err := client.RunContext(ctx, "hostname")
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("got error %v, want context.Canceled", err)
	}
	if code != -1 {
		t.Fatalf("got exit code %d, want -1", code)
	}
}