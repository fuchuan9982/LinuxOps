// Package hosts 解析服务器清单 CSV。
//
// 格式（首行为表头，列顺序可任意，group/name/port 可缺省）：
//
//	group,name,host,port,user
//	Ubuntu生产,web-01,192.0.2.10,22,ubuntu
package hosts

import (
	"bufio"
	"bytes"
	"encoding/csv"
	"fmt"
	"io"
	"net"
	"os"
	"strconv"
	"strings"

	"github.com/fuchuan9982/LinuxOps/internal/model"
	"github.com/fuchuan9982/LinuxOps/internal/pathutil"
)

// Target 是一台目标服务器。
type Target struct {
	Host string
	Port int
	User string
}

// Addr returns host:port with IPv6 bracketing.
func (t Target) Addr() string {
	port := t.Port
	if port <= 0 {
		port = 22
	}
	return net.JoinHostPort(t.Host, strconv.Itoa(port))
}

// Host 是清单中的一台服务器。
type Host struct {
	Group string
	Name  string
	Target
}

var sensitiveColumns = map[string]bool{
	"password": true, "login_password": true, "ssh_password": true, "root_password": true,
	"passwd": true, "pwd": true, "pass": true, "secret": true, "secret_key": true,
	"private_key": true, "privatekey": true, "ssh_private_key": true,
	"token": true, "access_token": true, "refresh_token": true,
	"api_key": true, "apikey": true, "authorization": true,
	"credential": true, "credentials": true, "passphrase": true, "key_passphrase": true,
}

// IsSensitiveColumn reports whether a CSV header name looks like a credential
// column that LinuxOps must never import or accept in inventory files.
func IsSensitiveColumn(column string) bool {
	k := strings.ToLower(strings.TrimSpace(column))
	normalized := strings.NewReplacer("-", "_", " ", "_").Replace(k)
	return sensitiveColumns[k] || sensitiveColumns[normalized]
}

// Label 返回便于展示的名称：优先 name，其次 host。
func (h Host) Label() string {
	if h.Name != "" {
		if h.Group != "" {
			return h.Group + "/" + h.Name
		}
		return h.Name
	}
	return h.Host
}

// Parse 从 CSV 读取服务器清单。空行与 # 开头的注释行会被跳过。
func Parse(r io.Reader) ([]Host, error) {
	br := bufio.NewReader(r)
	if prefix, err := br.Peek(3); err == nil && bytes.Equal(prefix, []byte{0xEF, 0xBB, 0xBF}) {
		_, _ = br.Discard(3)
	}
	reader := csv.NewReader(br)
	reader.TrimLeadingSpace = true
	reader.FieldsPerRecord = -1

	records, err := reader.ReadAll()
	if err != nil {
		return nil, fmt.Errorf("解析 CSV 失败: %w", err)
	}

	var header map[string]int
	var out []Host
	for i, rec := range records {
		line := i + 1
		if len(rec) == 0 || (len(rec) == 1 && strings.TrimSpace(rec[0]) == "") {
			continue
		}
		if strings.HasPrefix(strings.TrimSpace(rec[0]), "#") {
			continue
		}
		if header == nil {
			header = make(map[string]int, len(rec))
			for idx, col := range rec {
				key := strings.ToLower(strings.TrimSpace(col))
				if key == "" {
					return nil, fmt.Errorf("CSV 表头第 %d 列为空（第 %d 行）", idx+1, line)
				}
				if IsSensitiveColumn(key) {
					return nil, fmt.Errorf("CSV 不允许包含敏感列：%s（第 %d 行）", key, line)
				}
				if _, exists := header[key]; exists {
					return nil, fmt.Errorf("CSV 存在重复列: %s（第 %d 行）", key, line)
				}
				header[key] = idx
			}
			if _, ok := header["host"]; !ok {
				return nil, fmt.Errorf("CSV 表头缺少 host 列（第 %d 行）", line)
			}
			if _, ok := header["user"]; !ok {
				return nil, fmt.Errorf("CSV 表头缺少 user 列（第 %d 行）", line)
			}
			continue
		}

		get := func(col string) string {
			idx, ok := header[col]
			if !ok || idx >= len(rec) {
				return ""
			}
			return strings.TrimSpace(rec[idx])
		}

		host := Host{
			Group: get("group"),
			Name:  get("name"),
			Target: Target{
				Host: get("host"),
				User: get("user"),
				Port: 22,
			},
		}
		if host.Host == "" || host.User == "" {
			return nil, fmt.Errorf("第 %d 行缺少 host 或 user", line)
		}
		if strings.ContainsAny(host.Host, " \t\r\n") || strings.ContainsAny(host.User, " \t\r\n") {
			return nil, fmt.Errorf("第 %d 行 host 或 user 含空白字符", line)
		}
		if p := get("port"); p != "" {
			port, err := strconv.Atoi(p)
			if err != nil || port < 1 || port > 65535 {
				return nil, fmt.Errorf("第 %d 行端口无效: %q", line, p)
			}
			host.Port = port
		}
		out = append(out, host)
	}
	if header == nil {
		return nil, fmt.Errorf("CSV 为空或缺少表头")
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("CSV 中没有服务器记录")
	}
	return out, nil
}

// LoadFile 从文件读取服务器清单，路径支持 ~/ 前缀。
func LoadFile(path string) ([]Host, error) {
	expanded, err := pathutil.ExpandHome(path)
	if err != nil {
		return nil, err
	}
	f, err := os.Open(expanded)
	if err != nil {
		return nil, fmt.Errorf("打开服务器清单失败: %w", err)
	}
	defer f.Close()
	return Parse(f)
}

func slugForID(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	var b strings.Builder
	lastDash := false
	for _, r := range s {
		ok := r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '.' || r == '_' || r == '-'
		if ok {
			b.WriteRune(r)
			lastDash = false
			continue
		}
		if !lastDash {
			b.WriteByte('-')
			lastDash = true
		}
	}
	out := strings.Trim(b.String(), "-")
	if out == "" {
		out = "host"
	}
	if len(out) > 48 {
		out = out[:48]
	}
	return out
}

// ToServers converts a host inventory into local server assets with stable
// generated IDs. Credentials are intentionally left empty.
func ToServers(list []Host) []model.Server {
	used := map[string]int{}
	out := make([]model.Server, 0, len(list))
	for _, h := range list {
		name := strings.TrimSpace(h.Name)
		if name == "" {
			name = h.Host
		}
		port := h.Port
		if port == 0 {
			port = 22
		}
		base := "csv-" + slugForID(name) + "-" + slugForID(h.Host)
		if port != 22 {
			base += "-" + strconv.Itoa(port)
		}
		used[base]++
		id := base
		if used[base] > 1 {
			id = fmt.Sprintf("%s-%d", base, used[base])
		}
		out = append(out, model.Server{
			ID:       id,
			Name:     name,
			Address:  h.Host,
			Username: h.User,
			Port:     port,
			Group:    h.Group,
			Enabled:  true,
		})
	}
	return out
}
