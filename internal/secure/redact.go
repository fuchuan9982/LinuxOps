package secure

import "regexp"

var (
	assignmentSecret = regexp.MustCompile(`(?i)(password|passwd|token|secret|api[_-]?key|authorization)(\s*[:=]\s*)([^\s;&]+)`)
	bearerSecret     = regexp.MustCompile(`(?i)(bearer\s+)[A-Za-z0-9._~+/=-]+`)
	urlCredentials   = regexp.MustCompile(`(://[^:/\s]+:)[^@/\s]+(@)`)
)

// Redact masks common credential forms before task data is persisted.
func Redact(s string) string {
	s = bearerSecret.ReplaceAllString(s, "$1[REDACTED]")
	s = assignmentSecret.ReplaceAllString(s, "$1$2[REDACTED]")
	return urlCredentials.ReplaceAllString(s, "$1[REDACTED]$2")
}
