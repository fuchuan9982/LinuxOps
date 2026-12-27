package batch

import (
	"context"
	"errors"
	"sync"
	"time"

	"github.com/fuchuan9982/LinuxOps/internal/model"
	"github.com/fuchuan9982/LinuxOps/internal/sshclient"
)

// DialFunc matches sshclient.DialContext; tests can replace it.
type DialFunc func(ctx context.Context, server model.Server, passphrase string, timeout time.Duration) (*sshclient.Client, error)

// Runner executes one command on multiple servers with bounded concurrency.
// Results are returned in the same order as the input slice.
type Runner struct {
	Concurrency int
	Timeout     time.Duration
	Dial        DialFunc
}

// Execute runs command on enabled servers. Disabled servers keep an empty
// result slot. prepare (optional) loads/refreshes in-memory credentials for a
// copy of the server before connecting.
func (r Runner) Execute(ctx context.Context, servers []model.Server, command string, prepare func(*model.Server) error) []model.TaskResult {
	n := r.Concurrency
	if n < 1 {
		n = 5
	}
	if n > 64 {
		n = 64
	}
	timeout := r.Timeout
	if timeout <= 0 {
		timeout = 15 * time.Second
	}
	dial := r.Dial
	if dial == nil {
		dial = sshclient.DialContext
	}
	sem := make(chan struct{}, n)
	out := make([]model.TaskResult, len(servers))
	var wg sync.WaitGroup
	for i, sv := range servers {
		if !sv.Enabled {
			continue
		}
		wg.Add(1)
		go func(i int, s model.Server) {
			defer wg.Done()
			res := model.TaskResult{ServerID: s.ID, ServerName: s.Name, Address: s.Address, Status: "running", StartedAt: time.Now()}
			select {
			case sem <- struct{}{}:
			case <-ctx.Done():
				res.Status = statusForError(ctx.Err())
				res.Error = ctx.Err().Error()
				res.FinishedAt = time.Now()
				out[i] = res
				return
			}
			defer func() { <-sem }()
			if ctx.Err() != nil {
				res.Status = statusForError(ctx.Err())
				res.Error = ctx.Err().Error()
				res.FinishedAt = time.Now()
				out[i] = res
				return
			}
			// Timeout bounds one whole server attempt: prepare, TCP dial, SSH
			// handshake, authentication, remote command and session cleanup.
			hostCtx, cancel := context.WithTimeout(ctx, timeout)
			if prepare != nil {
				if err := prepare(&s); err != nil {
					res.Status = "failed"
					res.Error = err.Error()
					cancel()
					res.FinishedAt = time.Now()
					out[i] = res
					return
				}
			}
			c, e := dial(hostCtx, s, s.KeyPassphrase, timeout)
			if e != nil {
				res.Status = statusForContext(ctx, hostCtx)
				res.Error = e.Error()
			} else {
				res.Output, res.ExitCode, e = c.RunContext(hostCtx, command)
				_ = c.Close()
				if e != nil {
					res.Status = statusForContext(ctx, hostCtx)
					res.Error = e.Error()
				} else {
					res.Status = "success"
				}
			}
			cancel()
			res.FinishedAt = time.Now()
			out[i] = res
		}(i, sv)
	}
	wg.Wait()
	return out
}

func statusForError(err error) string {
	if errors.Is(err, context.Canceled) {
		return "cancelled"
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return "timeout"
	}
	return "failed"
}

func statusForContext(parent, host context.Context) string {
	if errors.Is(parent.Err(), context.Canceled) || errors.Is(host.Err(), context.Canceled) {
		return "cancelled"
	}
	if errors.Is(parent.Err(), context.DeadlineExceeded) || errors.Is(host.Err(), context.DeadlineExceeded) {
		return "timeout"
	}
	return "failed"
}
