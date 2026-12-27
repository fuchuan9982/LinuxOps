package storage

import (
	"bytes"
	"encoding/csv"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/fuchuan9982/LinuxOps/internal/hosts"
	"github.com/fuchuan9982/LinuxOps/internal/model"
	"github.com/fuchuan9982/LinuxOps/internal/pathutil"
)

// CSVFormat identifies a supported server inventory CSV layout.
type CSVFormat string

const (
	// FormatAsset is id,name,address,username,port,group,key_path,enabled.
	FormatAsset CSVFormat = "asset"
	// FormatHosts is group,name,host,port,user (the PR #1 inventory format).
	FormatHosts CSVFormat = "hosts"
)

func (f CSVFormat) Label() string {
	switch f {
	case FormatAsset:
		return "LinuxOps 资产 CSV（id,name,address,username...）"
	case FormatHosts:
		return "主机清单 CSV（group,name,host,port,user）"
	default:
		return string(f)
	}
}

// ImportResult is the validated, normalized result of importing either CSV format.
type ImportResult struct {
	Format   CSVFormat
	Servers  []model.Server
	Warnings []string
}

func readCSVFile(path string) ([]byte, error) {
	expanded, err := pathutil.ExpandHome(path)
	if err != nil {
		return nil, err
	}
	b, err := os.ReadFile(expanded)
	if err != nil {
		return nil, err
	}
	return bytes.TrimPrefix(b, []byte{0xEF, 0xBB, 0xBF}), nil
}

func inspectHeader(header []string) (map[string]int, error) {
	idx := map[string]int{}
	for i, h := range header {
		k := strings.ToLower(strings.TrimSpace(h))
		if hosts.IsSensitiveColumn(k) {
			return nil, fmt.Errorf("CSV 不允许包含敏感列：%s", k)
		}
		if k == "" {
			return nil, fmt.Errorf("CSV 表头第 %d 列为空", i+1)
		}
		if _, exists := idx[k]; exists {
			return nil, fmt.Errorf("CSV 存在重复列：%s", k)
		}
		idx[k] = i
	}
	return idx, nil
}

// ImportAutoCSV detects and imports either the LinuxOps asset CSV format or
// the PR #1 host inventory CSV format.
func ImportAutoCSV(path string) (ImportResult, error) {
	data, err := readCSVFile(path)
	if err != nil {
		return ImportResult{}, err
	}
	r := csv.NewReader(bytes.NewReader(data))
	r.TrimLeadingSpace = true
	r.FieldsPerRecord = -1
	header, err := r.Read()
	if err != nil {
		return ImportResult{}, err
	}
	idx, err := inspectHeader(header)
	if err != nil {
		return ImportResult{}, err
	}
	_, hasID := idx["id"]
	_, hasAddress := idx["address"]
	_, hasHost := idx["host"]
	_, hasUser := idx["user"]
	var result ImportResult
	switch {
	case hasID && hasAddress:
		servers, err := parseAssetCSV(data)
		if err != nil {
			return ImportResult{}, err
		}
		result.Format = FormatAsset
		result.Servers = servers
	case hasHost && hasUser:
		list, err := hosts.Parse(bytes.NewReader(data))
		if err != nil {
			return ImportResult{}, err
		}
		result.Format = FormatHosts
		result.Servers = hosts.ToServers(list)
	default:
		return ImportResult{}, fmt.Errorf("无法识别 CSV 格式：资产 CSV 需要 id,name,address,username 列；主机清单 CSV 需要 host,user 列")
	}
	result.Warnings = append(result.Warnings, duplicateAddressWarnings(result.Servers)...)
	return result, nil
}

func duplicateAddressWarnings(servers []model.Server) []string {
	seen := map[string]int{}
	for _, s := range servers {
		key := strings.ToLower(strings.TrimSpace(s.Address)) + ":" + strconv.Itoa(s.Port)
		seen[key]++
	}
	var warnings []string
	for key, count := range seen {
		if count > 1 {
			warnings = append(warnings, fmt.Sprintf("存在重复主机地址 %s（%d 条记录）", key, count))
		}
	}
	return warnings
}

func parseAssetCSV(data []byte) ([]model.Server, error) {
	r := csv.NewReader(bytes.NewReader(data))
	r.TrimLeadingSpace = true
	r.FieldsPerRecord = -1
	header, err := r.Read()
	if err != nil {
		return nil, err
	}
	idx, err := inspectHeader(header)
	if err != nil {
		return nil, err
	}
	for _, k := range []string{"id", "name", "address", "username"} {
		if _, ok := idx[k]; !ok {
			return nil, fmt.Errorf("CSV 缺少必需列 %s", k)
		}
	}
	seen := map[string]bool{}
	var out []model.Server
	line := 1
	for {
		row, e := r.Read()
		if e == io.EOF {
			break
		}
		line++
		if e != nil {
			return nil, fmt.Errorf("第 %d 行：%w", line, e)
		}
		if len(row) == 1 && strings.TrimSpace(row[0]) == "" {
			continue
		}
		if len(row) != len(header) {
			return nil, fmt.Errorf("第 %d 行列数不匹配", line)
		}
		get := func(k string) string {
			i, ok := idx[k]
			if !ok {
				return ""
			}
			return strings.TrimSpace(row[i])
		}
		s := model.Server{ID: get("id"), Name: get("name"), Address: get("address"), Username: get("username"), Group: get("group"), KeyPath: get("key_path"), Port: 22, Enabled: true}
		if s.ID == "" || s.Name == "" || s.Address == "" || s.Username == "" {
			return nil, fmt.Errorf("第 %d 行 ID、名称、地址和用户名不能为空", line)
		}
		if seen[s.ID] {
			return nil, fmt.Errorf("第 %d 行服务器 ID 重复：%s", line, s.ID)
		}
		seen[s.ID] = true
		if v := get("port"); v != "" {
			s.Port, e = strconv.Atoi(v)
			if e != nil || s.Port < 1 || s.Port > 65535 {
				return nil, fmt.Errorf("第 %d 行端口无效", line)
			}
		}
		if v := get("enabled"); v != "" {
			s.Enabled, e = strconv.ParseBool(v)
			if e != nil {
				return nil, fmt.Errorf("第 %d 行 enabled 必须是 true 或 false", line)
			}
		}
		out = append(out, s)
	}
	return out, nil
}

// ImportCSV imports the LinuxOps asset CSV format.
func ImportCSV(path string) ([]model.Server, error) {
	data, err := readCSVFile(path)
	if err != nil {
		return nil, err
	}
	return parseAssetCSV(data)
}

// WriteCSVTemplates writes both supported import templates into dir.
func WriteCSVTemplates(dir string) ([]string, error) {
	if err := os.MkdirAll(dir, 0700); err != nil {
		return nil, err
	}
	assetPath := filepath.Join(dir, "assets-template.csv")
	hostsPath := filepath.Join(dir, "hosts-template.csv")
	if err := os.WriteFile(assetPath, []byte("id,name,address,port,username,group,key_path,enabled\nweb-01,Ubuntu Web 01,192.0.2.10,22,ubuntu,prod,~/.ssh/id_ed25519,true\n"), 0600); err != nil {
		return nil, err
	}
	if err := os.WriteFile(hostsPath, []byte("group,name,host,port,user\nUbuntu生产,web-01,192.0.2.10,22,ubuntu\nRocky测试,db-01,192.0.2.20,22,rocky\n"), 0600); err != nil {
		return nil, err
	}
	return []string{assetPath, hostsPath}, nil
}

func ExportCSV(path string, servers []model.Server) error {
	expanded, err := pathutil.ExpandHome(path)
	if err != nil {
		return err
	}
	f, err := os.OpenFile(expanded, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	defer f.Close()
	if err = f.Chmod(0600); err != nil {
		return err
	}
	w := csv.NewWriter(f)
	if err = w.Write([]string{"id", "name", "address", "port", "username", "group", "key_path", "enabled"}); err != nil {
		return err
	}
	for _, s := range servers {
		if err = w.Write([]string{s.ID, s.Name, s.Address, strconv.Itoa(s.Port), s.Username, s.Group, s.KeyPath, strconv.FormatBool(s.Enabled)}); err != nil {
			return err
		}
	}
	w.Flush()
	return w.Error()
}
