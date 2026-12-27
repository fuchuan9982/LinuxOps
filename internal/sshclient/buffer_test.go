package sshclient

import (
	"strings"
	"sync"
	"testing"
)

func TestLockedBufferSupportsConcurrentWriters(t *testing.T) {
	var b lockedBuffer
	const writers = 32
	const repeats = 100
	var wg sync.WaitGroup
	for i := 0; i < writers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for n := 0; n < repeats; n++ {
				_, _ = b.Write([]byte("x"))
			}
		}()
	}
	wg.Wait()
	if got, want := len(b.String()), writers*repeats; got != want {
		t.Fatalf("buffer length = %d, want %d", got, want)
	}
	if strings.Count(b.String(), "x") != writers*repeats {
		t.Fatal("concurrent writes were lost")
	}
}
