package app

import (
	"fmt"
	"sort"
	"strconv"
	"strings"

	"github.com/fuchuan9982/LinuxOps/internal/model"
)

// AssetRow combines a server with non-secret credential status for display.
type AssetRow struct {
	Server      model.Server
	Credentials CredentialState
}

// Sort column indices shared by the asset table and pure sorting tests.
const (
	AssetColumnName = iota
	AssetColumnID
	AssetColumnAddress
	AssetColumnPort
	AssetColumnUsername
	AssetColumnGroup
	AssetColumnEnabled
	AssetColumnPassword
	AssetColumnPassphrase
)

// ServerInput is raw form input for creating or editing a server.
type ServerInput struct {
	ID, Name, Address, Username, PortText, KeyPath, Group string
}

// ParsePort accepts only a complete decimal port in 1..65535.
func ParsePort(text string) (int, error) {
	text = strings.TrimSpace(text)
	if text == "" {
		return 22, nil
	}
	port, err := strconv.Atoi(text)
	if err != nil || port < 1 || port > 65535 {
		return 0, fmt.Errorf("SSH 端口必须为 1–65535 的整数")
	}
	return port, nil
}

// ParseMonitorInterval accepts 5..300 seconds and defaults to 10.
func ParseMonitorInterval(text string) (int, error) {
	text = strings.TrimSpace(text)
	if text == "" {
		return 10, nil
	}
	seconds, err := strconv.Atoi(text)
	if err != nil || seconds < 5 || seconds > 300 {
		return 0, fmt.Errorf("自动采样间隔必须为 5–300 秒的整数")
	}
	return seconds, nil
}

// BuildServer validates form input and preserves metadata from an existing row.
func BuildServer(input ServerInput, existing *model.Server) (model.Server, error) {
	port, err := ParsePort(input.PortText)
	if err != nil {
		return model.Server{}, err
	}
	s := model.Server{
		ID:       strings.TrimSpace(input.ID),
		Name:     strings.TrimSpace(input.Name),
		Address:  strings.TrimSpace(input.Address),
		Username: strings.TrimSpace(input.Username),
		Port:     port,
		KeyPath:  strings.TrimSpace(input.KeyPath),
		Group:    strings.TrimSpace(input.Group),
		Enabled:  true,
	}
	if existing != nil {
		s.Enabled = existing.Enabled
		s.Tags = append([]string(nil), existing.Tags...)
	}
	if s.ID == "" {
		return model.Server{}, fmt.Errorf("服务器 ID 不能为空")
	}
	if len(s.ID) > 128 || strings.ContainsAny(s.ID, "\\\x00") {
		return model.Server{}, fmt.Errorf("服务器 ID 过长或包含不支持字符（反斜杠、NUL）")
	}
	if s.Name == "" || s.Address == "" || s.Username == "" {
		return model.Server{}, fmt.Errorf("名称、地址和用户名不能为空")
	}
	if strings.ContainsAny(s.Address, " \t\r\n") {
		return model.Server{}, fmt.Errorf("服务器地址不能包含空白字符")
	}
	if strings.ContainsAny(s.Username, " \t\r\n") {
		return model.Server{}, fmt.Errorf("用户名不能包含空白字符")
	}
	return s, nil
}

// FilterServers filters by group (exact, case-insensitive) and keyword across
// ID, name, address, username and group.
func FilterServers(servers []model.Server, keyword, group string) []model.Server {
	keyword = strings.ToLower(strings.TrimSpace(keyword))
	group = strings.TrimSpace(group)
	out := make([]model.Server, 0, len(servers))
	for _, s := range servers {
		if group != "" && !strings.EqualFold(strings.TrimSpace(s.Group), group) {
			continue
		}
		if keyword != "" && !strings.Contains(strings.ToLower(s.ID+" "+s.Name+" "+s.Address+" "+s.Username+" "+s.Group), keyword) {
			continue
		}
		out = append(out, s)
	}
	return out
}

// SortAssetRows sorts rows in place using the visible table column index.
func SortAssetRows(rows []AssetRow, column int, descending bool) {
	sort.SliceStable(rows, func(i, j int) bool {
		cmp := compareAssetRow(rows[i], rows[j], column)
		if cmp == 0 {
			cmp = strings.Compare(rows[i].Server.ID, rows[j].Server.ID)
		}
		if descending {
			return cmp > 0
		}
		return cmp < 0
	})
}

func boolCompare(a, b bool) int {
	if a == b {
		return 0
	}
	if a {
		return 1
	}
	return -1
}

func compareAssetRow(a, b AssetRow, column int) int {
	switch column {
	case AssetColumnName:
		return strings.Compare(strings.ToLower(a.Server.Name), strings.ToLower(b.Server.Name))
	case AssetColumnID:
		return strings.Compare(a.Server.ID, b.Server.ID)
	case AssetColumnAddress:
		return strings.Compare(strings.ToLower(a.Server.Address), strings.ToLower(b.Server.Address))
	case AssetColumnPort:
		if a.Server.Port < b.Server.Port {
			return -1
		}
		if a.Server.Port > b.Server.Port {
			return 1
		}
		return 0
	case AssetColumnUsername:
		return strings.Compare(strings.ToLower(a.Server.Username), strings.ToLower(b.Server.Username))
	case AssetColumnGroup:
		return strings.Compare(strings.ToLower(a.Server.Group), strings.ToLower(b.Server.Group))
	case AssetColumnEnabled:
		return boolCompare(a.Server.Enabled, b.Server.Enabled)
	case AssetColumnPassword:
		return boolCompare(a.Credentials.PasswordSet, b.Credentials.PasswordSet)
	case AssetColumnPassphrase:
		return boolCompare(a.Credentials.KeyPassphraseSet, b.Credentials.KeyPassphraseSet)
	default:
		return 0
	}
}

// StateLabel returns the enable/disable display text.
func StateLabel(enabled bool) string {
	if enabled {
		return "启用"
	}
	return "停用"
}

// BoolLabel returns a compact set/not-set label.
func BoolLabel(set bool) string {
	if set {
		return "已设置"
	}
	return "未设置"
}
