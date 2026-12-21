package storage

import (
	"encoding/csv"
	"fmt"
	"github.com/fuchuan9982/LinuxOps/internal/model"
	"io"
	"os"
	"strconv"
	"strings"
)

func ImportCSV(path string) ([]model.Server, error) {
	f, e := os.Open(path)
	if e != nil {
		return nil, e
	}
	defer f.Close()
	r := csv.NewReader(f)
	r.TrimLeadingSpace = true
	header, e := r.Read()
	if e != nil {
		return nil, e
	}
	idx := map[string]int{}
	for i, h := range header {
		idx[strings.ToLower(strings.TrimSpace(h))] = i
	}
	for _, k := range []string{"id", "name", "address", "username"} {
		if _, ok := idx[k]; !ok {
			return nil, fmt.Errorf("CSV 缺少必需列 %s", k)
		}
	}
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
		get := func(k string) string {
			i, ok := idx[k]
			if !ok || i >= len(row) {
				return ""
			}
			return strings.TrimSpace(row[i])
		}
		port := 22
		if v := get("port"); v != "" {
			port, e = strconv.Atoi(v)
			if e != nil || port < 1 || port > 65535 {
				return nil, fmt.Errorf("第 %d 行端口无效", line)
			}
		}
		s := model.Server{ID: get("id"), Name: get("name"), Address: get("address"), Username: get("username"), Group: get("group"), KeyPath: get("key_path"), Port: port, Enabled: true}
		if s.ID == "" || s.Address == "" || s.Username == "" {
			return nil, fmt.Errorf("第 %d 行 ID、地址、用户名不能为空", line)
		}
		out = append(out, s)
	}
	return out, nil
}
func ExportCSV(path string, servers []model.Server) error {
	f, e := os.Create(path)
	if e != nil {
		return e
	}
	defer f.Close()
	w := csv.NewWriter(f)
	if e = w.Write([]string{"id", "name", "address", "port", "username", "group", "key_path", "enabled"}); e != nil {
		return e
	}
	for _, s := range servers {
		if e = w.Write([]string{s.ID, s.Name, s.Address, strconv.Itoa(s.Port), s.Username, s.Group, s.KeyPath, strconv.FormatBool(s.Enabled)}); e != nil {
			return e
		}
	}
	w.Flush()
	return w.Error()
}