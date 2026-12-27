package storage

import (
	"encoding/csv"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"

	"github.com/fuchuan9982/LinuxOps/internal/model"
)

var forbiddenCSVColumns = map[string]bool{
	"password": true, "login_password": true, "ssh_password": true, "root_password": true,
	"passwd": true, "pwd": true, "pass": true, "secret": true, "secret_key": true,
	"private_key": true, "privatekey": true, "ssh_private_key": true,
	"token": true, "access_token": true, "refresh_token": true,
	"api_key": true, "apikey": true, "authorization": true,
	"credential": true, "credentials": true, "passphrase": true, "key_passphrase": true,
}

func ImportCSV(path string) ([]model.Server, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	r := csv.NewReader(f)
	r.TrimLeadingSpace = true
	r.FieldsPerRecord = -1
	header, err := r.Read()
	if err != nil {
		return nil, err
	}
	idx := map[string]int{}
	for i, h := range header {
		k := strings.ToLower(strings.TrimSpace(h))
		normalized := strings.NewReplacer("-", "_", " ", "_").Replace(k)
		if forbiddenCSVColumns[k] || forbiddenCSVColumns[normalized] {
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

func ExportCSV(path string, servers []model.Server) error {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0600)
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