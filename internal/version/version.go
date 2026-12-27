// Package version provides build metadata injected at compile time.
package version

import (
	"fmt"
	"runtime"
	"strings"
)

var (
	// Version is the release/application version, set with -ldflags -X.
	Version = "dev"
	// Commit is the short git revision, set with -ldflags -X.
	Commit = "unknown"
	// BuildDate is the UTC build timestamp, set with -ldflags -X.
	BuildDate = "unknown"
)

// String returns a compact human-readable build identifier for the UI.
func String() string {
	parts := []string{"LinuxOps", Version}
	if c := strings.TrimSpace(Commit); c != "" && c != "unknown" {
		parts = append(parts, "commit "+c)
	}
	if d := strings.TrimSpace(BuildDate); d != "" && d != "unknown" {
		parts = append(parts, "built "+d)
	}
	return strings.Join(parts, " · ")
}

// Detail returns a multi-line build and platform summary with no credentials.
func Detail() string {
	return fmt.Sprintf("版本：%s\n提交：%s\n构建时间：%s\n运行平台：%s/%s\nGo 版本：%s", Version, Commit, BuildDate, runtime.GOOS, runtime.GOARCH, runtime.Version())
}
