package batch

import (
	"context"
	"errors"
	"github.com/fuchuan9982/LinuxOps/internal/model"
	"github.com/fuchuan9982/LinuxOps/internal/sshclient"
	"sync"
	"time"
)

type Runner struct {
	Concurrency int
	Timeout     time.Duration
}

func (r Runner) Execute(ctx context.Context, servers []model.Server, command string, passphrase func(model.Server) string) []model.TaskResult {
	n := r.Concurrency
	if n < 1 {
		n = 5
	}
	if n > 64 {
		n = 64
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
				res.Status = "cancelled"
				res.Error = ctx.Err().Error()
				res.FinishedAt = time.Now()
				out[i] = res
				return
			}
			defer func() { <-sem }()
			if ctx.Err() != nil {
				res.Status = "cancelled"
				res.Error = ctx.Err().Error()
			} else {
				s.Password = passphrase(s)
				c, e := sshclient.Dial(s, s.KeyPassphrase, r.Timeout)
				if e != nil {
					res.Status = "failed"
					res.Error = e.Error()
				} else {
					res.Output, res.ExitCode, e = c.RunContext(ctx, command)
					_ = c.Close()
					if e != nil {
						res.Status = statusForError(e)
						res.Error = e.Error()
					} else {
						res.Status = "success"
					}
				}
			}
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
