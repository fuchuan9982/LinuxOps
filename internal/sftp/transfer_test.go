package sftptransfer

import (
	"bytes"
	"context"
	"errors"
	"io"
	"testing"
)

type cancelReader struct {
	cancel context.CancelFunc
	sent   bool
}

func (r *cancelReader) Read(p []byte) (int, error) {
	if !r.sent {
		r.sent = true
		n := copy(p, []byte("partial"))
		r.cancel()
		return n, nil
	}
	return 0, io.EOF
}

type memoryWriter struct{ bytes.Buffer }

func TestCopyWithContextCopiesAndReportsProgress(t *testing.T) {
	var dst memoryWriter
	var last int64
	err := copyWithContext(context.Background(), &dst, bytes.NewBufferString("hello"), 5, func(done, total int64) {
		last = done
		if total != 5 {
			t.Errorf("total=%d", total)
		}
	})
	if err != nil {
		t.Fatal(err)
	}
	if dst.String() != "hello" || last != 5 {
		t.Fatalf("data=%q progress=%d", dst.String(), last)
	}
}
func TestCopyWithContextHonorsCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	r := &cancelReader{cancel: cancel}
	var dst memoryWriter
	err := copyWithContext(ctx, &dst, r, 100, nil)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("expected cancellation, got %v", err)
	}
	if dst.String() != "partial" {
		t.Fatalf("unexpected partial data %q", dst.String())
	}
}
