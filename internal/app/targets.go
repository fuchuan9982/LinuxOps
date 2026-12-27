package app

import (
	"fmt"
	"strings"

	"github.com/fuchuan9982/LinuxOps/internal/model"
)

// TargetOptions controls how target tokens are matched.
type TargetOptions struct {
	MatchName     bool
	MatchAddress  bool
	AllowDisabled bool
	Max           int
}

// ResolveTargets parses a comma-separated target list and resolves it against
// local assets. ID matches always take priority, followed by optional name and
// address matching. Duplicate tokens are collapsed while preserving order.
func ResolveTargets(raw string, servers []model.Server, opts TargetOptions) ([]model.Server, error) {
	seenTokens := map[string]bool{}
	seenServers := map[string]bool{}
	out := make([]model.Server, 0)
	for _, token := range strings.Split(raw, ",") {
		token = strings.TrimSpace(token)
		if token == "" || seenTokens[token] {
			continue
		}
		seenTokens[token] = true
		server, ok := findTarget(servers, token, opts)
		if !ok {
			if opts.MatchName || opts.MatchAddress {
				return nil, fmt.Errorf("找不到服务器：%s", token)
			}
			return nil, fmt.Errorf("找不到服务器资产 ID：%s", token)
		}
		if seenServers[server.ID] {
			continue
		}
		seenServers[server.ID] = true
		if !server.Enabled && !opts.AllowDisabled {
			return nil, fmt.Errorf("服务器已停用：%s", token)
		}
		out = append(out, server)
		if opts.Max > 0 && len(out) > opts.Max {
			return nil, fmt.Errorf("目标数量超过上限 %d 台", opts.Max)
		}
	}
	if len(out) == 0 {
		if opts.MatchName || opts.MatchAddress {
			return nil, fmt.Errorf("请填写至少一个目标服务器")
		}
		return nil, fmt.Errorf("请填写至少一个服务器资产 ID")
	}
	return out, nil
}

func findTarget(servers []model.Server, token string, opts TargetOptions) (model.Server, bool) {
	for _, s := range servers {
		if s.ID == token {
			return s, true
		}
	}
	if opts.MatchName {
		for _, s := range servers {
			if s.Name == token {
				return s, true
			}
		}
	}
	if opts.MatchAddress {
		for _, s := range servers {
			if s.Address == token {
				return s, true
			}
		}
	}
	return model.Server{}, false
}

// FindServer resolves one target using ID, then name, then address.
func FindServer(servers []model.Server, token string) (model.Server, bool) {
	token = strings.TrimSpace(token)
	if token == "" {
		return model.Server{}, false
	}
	return findTarget(servers, token, TargetOptions{MatchName: true, MatchAddress: true})
}
