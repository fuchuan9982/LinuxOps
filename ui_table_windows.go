//go:build windows

package main

import (
	"strconv"

	"github.com/fuchuan9982/LinuxOps/internal/app"
	"github.com/fuchuan9982/LinuxOps/internal/model"
	"github.com/lxn/walk"
	. "github.com/lxn/walk/declarative"
)

// assetTableModel adapts filtered, sortable asset rows to Walk's TableView.
// It also implements walk.ItemChecker so rows can be checked independently of
// the current selection and survive sorting/filtering by server ID.
type assetTableModel struct {
	walk.TableModelBase
	walk.SorterBase
	rows    []app.AssetRow
	checked map[string]bool
}

func newAssetTableModel() *assetTableModel {
	return &assetTableModel{checked: map[string]bool{}}
}

func assetTableColumns() []TableViewColumn {
	dark := walk.RGB(230, 234, 240)
	style := func(s *walk.CellStyle) {
		s.TextColor = dark
		s.BackgroundColor = walk.RGB(34, 39, 48)
	}
	return []TableViewColumn{
		{Name: "name", Title: "名称", Width: 100, StyleCell: style},
		{Name: "id", Title: "ID", Width: 130, StyleCell: style},
		{Name: "address", Title: "地址", Width: 120, StyleCell: style},
		{Name: "port", Title: "端口", Width: 45, StyleCell: style},
		{Name: "username", Title: "用户", Width: 65, StyleCell: style},
		{Name: "group", Title: "分组", Width: 75, StyleCell: style},
		{Name: "enabled", Title: "状态", Width: 52, StyleCell: style},
		{Name: "password", Title: "密码", Width: 52, StyleCell: style},
		{Name: "passphrase", Title: "私钥口令", Width: 76, StyleCell: style},
	}
}

func (m *assetTableModel) RowCount() int { return len(m.rows) }

func (m *assetTableModel) Value(row, col int) interface{} {
	if row < 0 || row >= len(m.rows) {
		return ""
	}
	r := m.rows[row]
	switch col {
	case app.AssetColumnName:
		return r.Server.Name
	case app.AssetColumnID:
		return r.Server.ID
	case app.AssetColumnAddress:
		return r.Server.Address
	case app.AssetColumnPort:
		return strconv.Itoa(r.Server.Port)
	case app.AssetColumnUsername:
		return r.Server.Username
	case app.AssetColumnGroup:
		return r.Server.Group
	case app.AssetColumnEnabled:
		return app.StateLabel(r.Server.Enabled)
	case app.AssetColumnPassword:
		return app.BoolLabel(r.Credentials.PasswordSet)
	case app.AssetColumnPassphrase:
		return app.BoolLabel(r.Credentials.KeyPassphraseSet)
	default:
		return ""
	}
}

func (m *assetTableModel) Checked(index int) bool {
	if index < 0 || index >= len(m.rows) {
		return false
	}
	return m.checked[m.rows[index].Server.ID]
}

func (m *assetTableModel) SetChecked(index int, checked bool) error {
	if index < 0 || index >= len(m.rows) {
		return nil
	}
	id := m.rows[index].Server.ID
	if checked {
		m.checked[id] = true
	} else {
		delete(m.checked, id)
	}
	return nil
}

func (m *assetTableModel) SetRows(rows []app.AssetRow) {
	valid := make(map[string]bool, len(rows))
	for _, r := range rows {
		valid[r.Server.ID] = true
	}
	for id := range m.checked {
		if !valid[id] {
			delete(m.checked, id)
		}
	}
	m.rows = rows
	m.PublishRowsReset()
}

func (m *assetTableModel) Sort(col int, order walk.SortOrder) error {
	app.SortAssetRows(m.rows, col, order == walk.SortDescending)
	err := m.SorterBase.Sort(col, order)
	m.PublishRowsReset()
	return err
}

func (m *assetTableModel) SetAllChecked(checked bool) {
	for _, r := range m.rows {
		if checked {
			m.checked[r.Server.ID] = true
		} else {
			delete(m.checked, r.Server.ID)
		}
	}
	m.PublishRowsReset()
}

func (m *assetTableModel) CheckedIDs() []string {
	ids := make([]string, 0, len(m.checked))
	for _, r := range m.rows {
		if m.checked[r.Server.ID] {
			ids = append(ids, r.Server.ID)
		}
	}
	return ids
}

// rowServer returns the server at a view row for selection-driven editing.
func (m *assetTableModel) rowServer(index int) (model.Server, bool) {
	if index < 0 || index >= len(m.rows) {
		return model.Server{}, false
	}
	return m.rows[index].Server, true
}
