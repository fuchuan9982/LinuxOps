// Package hosts 解析服务器清单 CSV。
//
// 格式（首行为表头，列顺序可任意，group/name/port 可缺省）：
//
//	group,name,host,port,user
//	Ubuntu生产,web-01,192.0.2.10,22,ubuntu
package hosts

import (
	"encoding/csv"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"

	"github.com/fuchuan9982/LinuxOps/internal/sshx"
)

// Host 是清单中的一台服务器。
type Host struct {
	Group string
	Name  string
	sshx.Target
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
	reader := csv.NewReader(r)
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
				header[strings.ToLower(strings.TrimSpace(col))] = idx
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
			Target: sshx.Target{
				Host: get("host"),
				User: get("user"),
				Port: 22,
			},
		}
		if host.Host == "" || host.User == "" {
			return nil, fmt.Errorf("第 %d 行缺少 host 或 user", line)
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
	expanded, err := sshx.ExpandHome(path)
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
