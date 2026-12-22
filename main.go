//go:build windows

package main

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"syscall"
	"time"
	"unsafe"

	"github.com/fuchuan9982/LinuxOps/internal/batch"
	"github.com/fuchuan9982/LinuxOps/internal/inspection"
	"github.com/fuchuan9982/LinuxOps/internal/model"
	"github.com/fuchuan9982/LinuxOps/internal/monitor"
	"github.com/fuchuan9982/LinuxOps/internal/ops"
	"github.com/fuchuan9982/LinuxOps/internal/report"
	"github.com/fuchuan9982/LinuxOps/internal/secure"
	"github.com/fuchuan9982/LinuxOps/internal/sftp"
	"github.com/fuchuan9982/LinuxOps/internal/sshclient"
	"github.com/fuchuan9982/LinuxOps/internal/storage"
	"github.com/lxn/walk"
	. "github.com/lxn/walk/declarative"
	"github.com/lxn/win"
)

func main() {
	cfg, err := os.UserConfigDir()
	if err != nil {
		walk.MsgBox(nil, "LinuxOps", err.Error(), walk.MsgBoxIconError)
		return
	}
	root := filepath.Join(cfg, "LinuxOps")
	if err = os.MkdirAll(root, 0700); err != nil {
		walk.MsgBox(nil, "LinuxOps", err.Error(), walk.MsgBoxIconError)
		return
	}
	store, err := storage.Open(filepath.Join(root, "state.json"))
	if err != nil {
		walk.MsgBox(nil, "LinuxOps", "读取资产数据失败："+err.Error(), walk.MsgBoxIconError)
		return
	}
	vault, err := secure.OpenVault(filepath.Join(root, "credentials.dat"))
	if err != nil {
		walk.MsgBox(nil, "LinuxOps", err.Error(), walk.MsgBoxIconError)
		return
	}

	var mw *walk.MainWindow
	var inventory, taskLog, inspectionOut, monitorOut, transferOut, opsOut *walk.TextEdit
	var inspectID, monitorID, monitorInterval, transferID, localPath, remotePath, opsID, packageName, serviceName *walk.LineEdit
	var name, address, port, username, keyPath, group, secret, command *walk.LineEdit
	var editID, csvPath, batchTargets, assetKeyword, assetGroup *walk.LineEdit
	var status *walk.Label
	var metricTotal, metricEnabled, metricDisabled, metricSecurity *walk.Label
	var latestInspection *model.Inspection
	var monitorCancel context.CancelFunc
	var overviewCancel context.CancelFunc
	var inspectionCancel context.CancelFunc
	var opsBatchCancel context.CancelFunc
	monitorHistory := monitor.NewHistory(60)
	var batchCancel context.CancelFunc
	var shuttingDown atomic.Bool
	syncUI := func(fn func()) {
		if mw == nil || shuttingDown.Load() {
			return
		}
		mw.Synchronize(func() {
			if !shuttingDown.Load() {
				fn()
			}
		})
	}
	refresh := func() {
		if inventory == nil {
			return
		}
		st := store.Snapshot()
		keyword := ""
		groupFilter := ""
		if assetKeyword != nil {
			keyword = strings.ToLower(strings.TrimSpace(assetKeyword.Text()))
		}
		if assetGroup != nil {
			groupFilter = strings.TrimSpace(assetGroup.Text())
		}
		filtered := make([]model.Server, 0, len(st.Servers))
		for _, s := range st.Servers {
			if groupFilter != "" && !strings.EqualFold(strings.TrimSpace(s.Group), groupFilter) {
				continue
			}
			if keyword != "" && !strings.Contains(strings.ToLower(s.ID+" "+s.Name+" "+s.Address+" "+s.Username+" "+s.Group), keyword) {
				continue
			}
			filtered = append(filtered, s)
		}
		var b strings.Builder
		fmt.Fprintf(&b, "显示 %d / %d 台服务器\r\n分组筛选：%s\r\n\r\n", len(filtered), len(st.Servers), groupFilter)
		for i, s := range filtered {
			state := "启用"
			if !s.Enabled {
				state = "停用"
			}
			fmt.Fprintf(&b, "%03d  %-18s  ID:%-24s  %s:%d  用户:%s  分组:%s  %s\r\n", i+1, s.Name, s.ID, s.Address, s.Port, s.Username, s.Group, state)
		}
		inventory.SetText(b.String())
		enabled, disabled := 0, 0
		for _, server := range st.Servers {
			if server.Enabled {
				enabled++
			} else {
				disabled++
			}
		}
		if metricTotal != nil {
			metricTotal.SetText(fmt.Sprintf("%d", len(st.Servers)))
		}
		if metricEnabled != nil {
			metricEnabled.SetText(fmt.Sprintf("%d", enabled))
		}
		if metricDisabled != nil {
			metricDisabled.SetText(fmt.Sprintf("%d", disabled))
		}
		if metricSecurity != nil {
			metricSecurity.SetText("DPAPI / SSH 指纹校验")
		}
		if status != nil {
			status.SetText(fmt.Sprintf("资产 %d 台  |  启用 %d  |  停用 %d  |  配置目录：%s", len(st.Servers), enabled, disabled, root))
		}
	}
	log := func(s string) {
		if taskLog != nil {
			taskLog.AppendText(time.Now().Format("15:04:05") + "  " + s + "\r\n")
		}
	}
	connect := func(id string) (*sshclient.Client, error) {
		id = strings.TrimSpace(id)
		var target *model.Server
		for _, v := range store.Snapshot().Servers {
			if v.ID == id || v.Name == id || v.Address == id {
				x := v
				target = &x
				break
			}
		}
		if target == nil {
			return nil, fmt.Errorf("找不到服务器，请填写资产 ID、名称或 IP")
		}
		if !target.Enabled {
			return nil, fmt.Errorf("该服务器已停用")
		}
		password, credentialErr := vault.Get(target.ID)
		if credentialErr != nil && !os.IsNotExist(credentialErr) {
			return nil, fmt.Errorf("读取本地凭据失败：%w", credentialErr)
		}
		target.Password = password
		return sshclient.Dial(*target, "", 15*time.Second)
	}
	resolveOpsTargets := func(raw string) ([]model.Server, error) {
		all := store.Snapshot().Servers
		servers := make([]model.Server, 0)
		seen := map[string]bool{}
		for _, token := range strings.Split(raw, ",") {
			token = strings.TrimSpace(token)
			if token == "" || seen[token] {
				continue
			}
			seen[token] = true
			found := false
			for _, server := range all {
				if server.ID == token || server.Name == token || server.Address == token {
					if !server.Enabled {
						return nil, fmt.Errorf("服务器已停用：%s", token)
					}
					servers = append(servers, server)
					found = true
					break
				}
			}
			if !found {
				return nil, fmt.Errorf("找不到服务器：%s", token)
			}
		}
		if len(servers) == 0 {
			return nil, fmt.Errorf("请填写至少一个目标服务器")
		}
		return servers, nil
	}
	batchOps := func(rebooting bool) {
		if opsBatchCancel != nil {
			walk.MsgBox(mw, "任务运行中", "当前已有批量运维任务，请先停止。", walk.MsgBoxIconInformation)
			return
		}
		servers, err := resolveOpsTargets(opsID.Text())
		if err != nil {
			walk.MsgBox(mw, "目标检查失败", err.Error(), walk.MsgBoxIconWarning)
			return
		}
		pkg := strings.TrimSpace(packageName.Text())
		if !rebooting && pkg == "" {
			walk.MsgBox(mw, "缺少软件包", "请填写软件包名称。", walk.MsgBoxIconWarning)
			return
		}
		action := "安装软件包 " + pkg
		if rebooting {
			action = "重启服务器"
		}
		if walk.MsgBox(mw, "批量操作确认", fmt.Sprintf("即将对明确指定的 %d 台服务器执行：%s。并发 5。继续？", len(servers), action), walk.MsgBoxOKCancel|walk.MsgBoxIconWarning) != walk.DlgCmdOK {
			return
		}
		if rebooting && walk.MsgBox(mw, "高风险二次确认", fmt.Sprintf("再次确认：立即重启这 %d 台服务器？请确认维护窗口和业务影响。", len(servers)), walk.MsgBoxYesNo|walk.MsgBoxIconWarning) != walk.DlgCmdYes {
			return
		}
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Minute)
		opsBatchCancel = cancel
		opsOut.SetText(fmt.Sprintf("批量任务启动：%d 台，并发 5；操作：%s\r\n", len(servers), action))
		go func() {
			results := ops.RunBatch(ctx, servers, 5, 30*time.Second, func(hostCtx context.Context, server model.Server) (string, error) {
				client, err := connect(server.ID)
				if err != nil {
					return "", err
				}
				defer client.Close()
				if rebooting {
					return "", ops.RebootContext(hostCtx, client, true)
				}
				return ops.InstallContext(hostCtx, client, pkg)
			})
			var b strings.Builder
			success, failed := 0, 0
			for _, result := range results {
				if result.Status == "success" {
					success++
				} else {
					failed++
				}
				fmt.Fprintf(&b, "[%s] %s (%s)\r\n", result.Status, result.Server.Name, result.Server.Address)
				if result.Error != "" {
					fmt.Fprintf(&b, "  错误：%s\r\n", secure.Redact(result.Error))
				}
				if result.Output != "" {
					fmt.Fprintf(&b, "  输出：%s\r\n", secure.Redact(strings.TrimSpace(result.Output)))
				}
			}
			fmt.Fprintf(&b, "\r\n任务结束：成功 %d，失败/取消 %d，总计 %d。", success, failed, len(results))
			syncUI(func() { opsBatchCancel = nil; opsOut.SetText(b.String()) })
		}()
	}
	testConnection := func() {
		id := strings.TrimSpace(editID.Text())
		if id == "" {
			walk.MsgBox(mw, "缺少目标", "请先填写要测试的服务器资产 ID、名称或 IP。", walk.MsgBoxIconWarning)
			return
		}
		go func() {
			ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
			defer cancel()
			c, e := connect(id)
			if e != nil {
				syncUI(func() { walk.MsgBox(mw, "SSH 连接失败", e.Error(), walk.MsgBoxIconError) })
				return
			}
			defer c.Close()
			out, code, e := c.RunContext(ctx, "printf 'LinuxOps SSH test OK\\n'; hostname; uptime")
			syncUI(func() {
				if e != nil {
					walk.MsgBox(mw, "SSH 测试失败", secure.Redact(e.Error()), walk.MsgBoxIconError)
					return
				}
				walk.MsgBox(mw, "SSH 连接成功", fmt.Sprintf("目标：%s\\r\\n退出码：%d\\r\\n\\r\\n%s", id, code, secure.Redact(strings.TrimSpace(out))), walk.MsgBoxIconInformation)
			})
		}()
	}
	inspectBatch := func() {
		if inspectionCancel != nil {
			walk.MsgBox(mw, "任务正在运行", "当前已有批量巡检任务，请先停止。", walk.MsgBoxIconInformation)
			return
		}
		raw := strings.TrimSpace(inspectID.Text())
		if raw == "" {
			walk.MsgBox(mw, "缺少目标", "请填写服务器资产 ID、名称或 IP；多个目标用英文逗号分隔。", walk.MsgBoxIconWarning)
			return
		}
		all := store.Snapshot().Servers
		servers := make([]model.Server, 0)
		seen := map[string]bool{}
		for _, token := range strings.Split(raw, ",") {
			token = strings.TrimSpace(token)
			if token == "" || seen[token] {
				continue
			}
			seen[token] = true
			found := false
			for _, server := range all {
				if server.ID == token || server.Name == token || server.Address == token {
					servers = append(servers, server)
			
[... 23948 bytes omitted ...]
	}
			storedResults := make([]model.TaskResult, len(results))
			copy(storedResults, results)
			for i := range storedResults {
				storedResults[i].Output = secure.Redact(storedResults[i].Output)
				storedResults[i].Error = secure.Redact(storedResults[i].Error)
			}
			taskStatus := "completed"
			if ctx.Err() == context.Canceled {
				taskStatus = "cancelled"
			} else if ctx.Err() == context.DeadlineExceeded {
				taskStatus = "timeout"
			}
			task := model.Task{ID: fmt.Sprintf("task-%d", startedAt.UnixNano()), Name: "批量 SSH", Command: secure.Redact(cmd), Status: taskStatus, Total: len(results), Success: ok, Failed: fail, StartedAt: startedAt, FinishedAt: time.Now(), Results: storedResults}
			store.AddTask(task)
			if e := store.Save(); e != nil {
				syncUI(func() { log("任务结果保存失败：" + e.Error()) })
			}
			syncUI(func() {
				batchCancel = nil
				log(fmt.Sprintf("任务结束：成功 %d，失败/取消 %d，状态 %s", ok, fail, taskStatus))
			})
		}()
	}

	err = (MainWindow{AssignTo: &mw, Title: "LinuxOps｜Linux 服务器运维控制台", MinSize: Size{Width: 700, Height: 500}, Size: Size{Width: 800, Height: 560}, Font: Font{Family: "Segoe UI", PointSize: 10}, Layout: VBox{Margins: Margins{Left: 18, Top: 14, Right: 18, Bottom: 14}, Spacing: 10}, Children: []Widget{
		Label{MinSize: Size{Height: 44}, Alignment: AlignHNearVCenter, Background: SolidColorBrush{Color: walk.RGB(25, 28, 34)}, TextColor: walk.RGB(230, 234, 240), Text: "LINUXOPS   |   Linux 服务器批量运维平台  /  Ubuntu 优先适配", Font: Font{PointSize: 18, Bold: true}},
		Composite{Background: SolidColorBrush{Color: walk.RGB(25, 28, 34)}, Layout: HBox{Spacing: 10}, Children: []Widget{
			Composite{MinSize: Size{Width: 150, Height: 66}, Background: SolidColorBrush{Color: walk.RGB(34, 39, 48)}, Layout: VBox{Margins: Margins{Left: 12, Top: 8, Right: 8, Bottom: 8}, Spacing: 3}, Children: []Widget{Label{Background: SolidColorBrush{Color: walk.RGB(34, 39, 48)}, TextColor: walk.RGB(150, 160, 174), Text: "服务器总数"}, Label{AssignTo: &metricTotal, Background: SolidColorBrush{Color: walk.RGB(34, 39, 48)}, TextColor: walk.RGB(240, 243, 247), Text: "0", Font: Font{PointSize: 18, Bold: true}}}},
			Composite{MinSize: Size{Width: 150, Height: 66}, Background: SolidColorBrush{Color: walk.RGB(34, 39, 48)}, Layout: VBox{Margins: Margins{Left: 12, Top: 8, Right: 8, Bottom: 8}, Spacing: 3}, Children: []Widget{Label{Background: SolidColorBrush{Color: walk.RGB(34, 39, 48)}, TextColor: walk.RGB(150, 160, 174), Text: "已启用"}, Label{AssignTo: &metricEnabled, Background: SolidColorBrush{Color: walk.RGB(34, 39, 48)}, TextColor: walk.RGB(80, 190, 140), Text: "0", Font: Font{PointSize: 18, Bold: true}}}},
			Composite{MinSize: Size{Width: 150, Height: 66}, Background: SolidColorBrush{Color: walk.RGB(34, 39, 48)}, Layout: VBox{Margins: Margins{Left: 12, Top: 8, Right: 8, Bottom: 8}, Spacing: 3}, Children: []Widget{Label{Background: SolidColorBrush{Color: walk.RGB(34, 39, 48)}, TextColor: walk.RGB(150, 160, 174), Text: "已停用"}, Label{AssignTo: &metricDisabled, Background: SolidColorBrush{Color: walk.RGB(34, 39, 48)}, TextColor: walk.RGB(235, 170, 90), Text: "0", Font: Font{PointSize: 18, Bold: true}}}},
			Composite{MinSize: Size{Width: 240, Height: 66}, Background: SolidColorBrush{Color: walk.RGB(34, 39, 48)}, Layout: VBox{Margins: Margins{Left: 12, Top: 8, Right: 8, Bottom: 8}, Spacing: 3}, Children: []Widget{Label{Background: SolidColorBrush{Color: walk.RGB(34, 39, 48)}, TextColor: walk.RGB(150, 160, 174), Text: "安全保护"}, Label{AssignTo: &metricSecurity, Background: SolidColorBrush{Color: walk.RGB(34, 39, 48)}, TextColor: walk.RGB(100, 180, 230), Text: "DPAPI / SSH 指纹校验", Font: Font{PointSize: 10, Bold: true}}}},
		}},
		TabWidget{Background: SolidColorBrush{Color: walk.RGB(25, 28, 34)}, ContentMargins: Margins{Left: 14, Top: 14, Right: 14, Bottom: 14}, Pages: []TabPage{
			{Title: "服务器资产", Background: SolidColorBrush{Color: walk.RGB(25, 28, 34)}, Content: ScrollView{Background: SolidColorBrush{Color: walk.RGB(25, 28, 34)}, Layout: VBox{Spacing: 8}, Children: []Widget{
				Label{Background: SolidColorBrush{Color: walk.RGB(25, 28, 34)}, TextColor: walk.RGB(230, 234, 240), Text: "服务器清单（本地保存；密码使用 Windows DPAPI 加密）", Font: Font{Bold: true}},
				Composite{Background: SolidColorBrush{Color: walk.RGB(25, 28, 34)}, Layout: VBox{Spacing: 4}, Children: []Widget{
					Composite{Background: SolidColorBrush{Color: walk.RGB(25, 28, 34)}, Layout: HBox{Spacing: 8}, Children: []Widget{Label{Background: SolidColorBrush{Color: walk.RGB(25, 28, 34)}, TextColor: walk.RGB(230, 234, 240), Text: "关键词"}, LineEdit{AssignTo: &assetKeyword}}},
					Composite{Background: SolidColorBrush{Color: walk.RGB(25, 28, 34)}, Layout: HBox{Spacing: 8}, Children: []Widget{Label{Background: SolidColorBrush{Color: walk.RGB(25, 28, 34)}, TextColor: walk.RGB(230, 234, 240), Text: "分组（精确匹配）"}, LineEdit{AssignTo: &assetGroup}, PushButton{Text: "筛选", OnClicked: refresh}, PushButton{Text: "清除", OnClicked: func() { assetKeyword.SetText(""); assetGroup.SetText(""); refresh() }}}},
				}},
				TextEdit{AssignTo: &inventory, ReadOnly: true, VScroll: true, Font: Font{Family: "Consolas", PointSize: 9}, MinSize: Size{Height: 140}},
				GroupBox{Title: "添加 / 编辑服务器", Background: SolidColorBrush{Color: walk.RGB(25, 28, 34)}, Layout: Grid{Columns: 2, Spacing: 6}, Children: []Widget{
					Label{Background: SolidColorBrush{Color: walk.RGB(25, 28, 34)}, TextColor: walk.RGB(230, 234, 240), Text: "编辑/删除 ID（留空为新增）"}, LineEdit{AssignTo: &editID}, Label{Background: SolidColorBrush{Color: walk.RGB(25, 28, 34)}, TextColor: walk.RGB(230, 234, 240), Text: "名称"}, LineEdit{AssignTo: &name},
					Label{Background: SolidColorBrush{Color: walk.RGB(25, 28, 34)}, TextColor: walk.RGB(230, 234, 240), Text: "地址/IP"}, LineEdit{AssignTo: &address}, Label{Background: SolidColorBrush{Color: walk.RGB(25, 28, 34)}, TextColor: walk.RGB(230, 234, 240), Text: "SSH 端口"}, LineEdit{AssignTo: &port, Text: "22"},
					Label{Background: SolidColorBrush{Color: walk.RGB(25, 28, 34)}, TextColor: walk.RGB(230, 234, 240), Text: "登录用户"}, LineEdit{AssignTo: &username, Text: "ubuntu"}, Label{Background: SolidColorBrush{Color: walk.RGB(25, 28, 34)}, TextColor: walk.RGB(230, 234, 240), Text: "私钥路径"}, LineEdit{AssignTo: &keyPath},
					Label{Background: SolidColorBrush{Color: walk.RGB(25, 28, 34)}, TextColor: walk.RGB(230, 234, 240), Text: "分组"}, LineEdit{AssignTo: &group}, Label{Background: SolidColorBrush{Color: walk.RGB(25, 28, 34)}, TextColor: walk.RGB(230, 234, 240), Text: "登录密码"}, LineEdit{AssignTo: &secret, PasswordMode: true},
					Label{Background: SolidColorBrush{Color: walk.RGB(25, 28, 34)}, TextColor: walk.RGB(230, 234, 240), Text: "凭据保护"}, Label{Background: SolidColorBrush{Color: walk.RGB(25, 28, 34)}, TextColor: walk.RGB(230, 234, 240), Text: "Windows DPAPI（当前用户）"}, PushButton{Text: "载入此 ID", OnClicked: loadServer}, PushButton{Text: "保存新增/编辑", OnClicked: addServer}, PushButton{Text: "启用/停用", OnClicked: toggleServer}, PushButton{Text: "删除此 ID", OnClicked: deleteServer}, PushButton{Text: "测试 SSH 连接", OnClicked: testConnection},
				}},
				Composite{Background: SolidColorBrush{Color: walk.RGB(25, 28, 34)}, Layout: VBox{Spacing: 4}, Children: []Widget{
					Composite{Background: SolidColorBrush{Color: walk.RGB(25, 28, 34)}, Layout: HBox{Spacing: 8}, Children: []Widget{Label{Background: SolidColorBrush{Color: walk.RGB(25, 28, 34)}, TextColor: walk.RGB(230, 234, 240), Text: "CSV 路径"}, LineEdit{AssignTo: &csvPath}}},
					Composite{Background: SolidColorBrush{Color: walk.RGB(25, 28, 34)}, Layout: HBox{Spacing: 8}, Children: []Widget{PushButton{Text: "导入资产 CSV", OnClicked: importServers}, PushButton{Text: "导出资产 CSV", OnClicked: exportServers}}},
				}},
			}}},
			{Title: "批量 SSH", Background: SolidColorBrush{Color: walk.RGB(25, 28, 34)}, Layout: VBox{Spacing: 8}, Children: []Widget{
				Label{Background: SolidColorBrush{Color: walk.RGB(25, 28, 34)}, TextColor: walk.RGB(230, 234, 240), Text: "必须明确填写服务器资产 ID（多个用英文逗号分隔）；不再默认对全部服务器执行。并发 5 · 单台连接超时 15 秒"},
				Composite{Background: SolidColorBrush{Color: walk.RGB(25, 28, 34)}, Layout: HBox{Spacing: 8}, Children: []Widget{Label{Background: SolidColorBrush{Color: walk.RGB(25, 28, 34)}, TextColor: walk.RGB(230, 234, 240), Text: "目标 ID"}, LineEdit{AssignTo: &batchTargets}, Label{Background: SolidColorBrush{Color: walk.RGB(25, 28, 34)}, TextColor: walk.RGB(230, 234, 240), Text: "命令"}, LineEdit{AssignTo: &command, Text: "hostname && uptime"}, PushButton{Text: "确认并执行", OnClicked: batchRun}, PushButton{Text: "取消当前任务", OnClicked: cancelBatch}, PushButton{Text: "导出任务报告", OnClicked: exportTasks}}},
				Label{Background: SolidColorBrush{Color: walk.RGB(25, 28, 34)}, TextColor: walk.RGB(230, 234, 240), Text: "任务输出 / 逐台结果", Font: Font{Bold: true}}, TextEdit{AssignTo: &taskLog, ReadOnly: true, VScroll: true, HScroll: true, Font: Font{Family: "Consolas", PointSize: 9}},
			}},
			{Title: "巡检报告", Background: SolidColorBrush{Color: walk.RGB(25, 28, 34)}, Layout: VBox{Spacing: 8}, Children: []Widget{
				Label{Background: SolidColorBrush{Color: walk.RGB(25, 28, 34)}, TextColor: walk.RGB(230, 234, 240), Text: "输入服务器资产 ID、名称或 IP；执行只读巡检。"}, Composite{Background: SolidColorBrush{Color: walk.RGB(25, 28, 34)}, Layout: HBox{Spacing: 8}, Children: []Widget{Label{Background: SolidColorBrush{Color: walk.RGB(25, 28, 34)}, TextColor: walk.RGB(230, 234, 240), Text: "目标服务器"}, LineEdit{AssignTo: &inspectID}, PushButton{Text: "开始巡检", OnClicked: inspectOne}, PushButton{Text: "批量巡检", OnClicked: inspectBatch}, PushButton{Text: "停止巡检", OnClicked: func() {
					if inspectionCancel != nil {
						inspectionCancel()
					}
				}}, PushButton{Text: "导出 CSV 报告", OnClicked: exportInspection}, PushButton{Text: "导出 HTML 报告", OnClicked: exportInspectionHTML}}}, TextEdit{AssignTo: &inspectionOut, ReadOnly: true, VScroll: true, HScroll: true, Font: Font{Family: "Consolas", PointSize: 9}},
			}},
			{Title: "实时监控", Background: SolidColorBrush{Color: walk.RGB(25, 28, 34)}, Layout: VBox{Spacing: 8}, Children: []Widget{
				Label{Background: SolidColorBrush{Color: walk.RGB(25, 28, 34)}, TextColor: walk.RGB(230, 234, 240), Text: "支持手动采样和自动轮询；CPU、内存、Swap、磁盘、负载、运行时间及网络累计流量。"}, Composite{Background: SolidColorBrush{Color: walk.RGB(25, 28, 34)}, Layout: HBox{Spacing: 8}, Children: []Widget{Label{Background: SolidColorBrush{Color: walk.RGB(25, 28, 34)}, TextColor: walk.RGB(230, 234, 240), Text: "目标服务器（多个用逗号分隔）"}, LineEdit{AssignTo: &monitorID}, Label{Background: SolidColorBrush{Color: walk.RGB(25, 28, 34)}, TextColor: walk.RGB(230, 234, 240), Text: "间隔秒"}, LineEdit{AssignTo: &monitorInterval, Text: "10"}, PushButton{Text: "单机采样", OnClicked: monitorOne}, PushButton{Text: "批量概览采样", OnClicked: monitorOverview}, PushButton{Text: "停止批量采样", OnClicked: stopOverview}, PushButton{Text: "开始单机自动监控", OnClicked: startMonitor}, PushButton{Text: "停止单机监控", OnClicked: stopMonitor}}}, TextEdit{AssignTo: &monitorOut, ReadOnly: true, VScroll: true, Font: Font{Family: "Consolas", PointSize: 10}},
			}},
			{Title: "文件传输", Background: SolidColorBrush{Color: walk.RGB(25, 28, 34)}, Layout: VBox{Spacing: 8}, Children: []Widget{
				Label{Background: SolidColorBrush{Color: walk.RGB(25, 28, 34)}, TextColor: walk.RGB(230, 234, 240), Text: "SFTP 上传/下载。请填写目标服务器 ID、名称或 IP，以及完整路径。"}, Composite{Background: SolidColorBrush{Color: walk.RGB(25, 28, 34)}, Layout: Grid{Columns: 2, Spacing: 8}, Children: []Widget{Label{Background: SolidColorBrush{Color: walk.RGB(25, 28, 34)}, TextColor: walk.RGB(230, 234, 240), Text: "目标服务器"}, LineEdit{AssignTo: &transferID}, Label{Background: SolidColorBrush{Color: walk.RGB(25, 28, 34)}, TextColor: walk.RGB(230, 234, 240), Text: "本地文件路径"}, LineEdit{AssignTo: &localPath}, Label{Background: SolidColorBrush{Color: walk.RGB(25, 28, 34)}, TextColor: walk.RGB(230, 234, 240), Text: "远程文件路径"}, LineEdit{AssignTo: &remotePath}}}, Composite{Background: SolidColorBrush{Color: walk.RGB(25, 28, 34)}, Layout: HBox{Spacing: 8}, Children: []Widget{PushButton{Text: "上传到服务器", OnClicked: func() { transfer(true) }}, PushButton{Text: "从服务器下载", OnClicked: func() { transfer(false) }}}}, TextEdit{AssignTo: &transferOut, ReadOnly: true, VScroll: true},
			}},
			{Title: "软件与服务", Background: SolidColorBrush{Color: walk.RGB(25, 28, 34)}, Layout: VBox{Spacing: 8}, Children: []Widget{
				Label{Background: SolidColorBrush{Color: walk.RGB(25, 28, 34)}, TextColor: walk.RGB(230, 234, 240), Text: "目标服务器可填写多个 ID/名称/IP（英文逗号分隔）。批量安装默认并发 5；批量重启需双重确认。远端需配置 sudo -n 权限。"}, Composite{Background: SolidColorBrush{Color: walk.RGB(25, 28, 34)}, Layout: Grid{Columns: 2, Spacing: 8}, Children: []Widget{Label{Background: SolidColorBrush{Color: walk.RGB(25, 28, 34)}, TextColor: walk.RGB(230, 234, 240), Text: "目标服务器"}, LineEdit{AssignTo: &opsID}, Label{Background: SolidColorBrush{Color: walk.RGB(25, 28, 34)}, TextColor: walk.RGB(230, 234, 240), Text: "软件包名"}, LineEdit{AssignTo: &packageName}, Label{Background: SolidColorBrush{Color: walk.RGB(25, 28, 34)}, TextColor: walk.RGB(230, 234, 240), Text: "服务名"}, LineEdit{AssignTo: &serviceName}}}, Composite{Background: SolidColorBrush{Color: walk.RGB(25, 28, 34)}, Layout: HBox{Spacing: 6}, Children: []Widget{PushButton{Text: "安装软件包", OnClicked: installPackage}, PushButton{Text: "批量安装", OnClicked: func() { batchOps(false) }}, PushButton{Text: "批量重启服务器…", OnClicked: func() { batchOps(true) }}, PushButton{Text: "停止批量任务", OnClicked: func() {
					if opsBatchCancel != nil {
						opsBatchCancel()
					}
				}}, PushButton{Text: "服务状态", OnClicked: func() { serviceAction("status") }}, PushButton{Text: "启动", OnClicked: func() { serviceAction("start") }}, PushButton{Text: "停止", OnClicked: func() { serviceAction("stop") }}, PushButton{Text: "重启服务", OnClicked: func() { serviceAction("restart") }}, PushButton{Text: "重启服务器…", OnClicked: reboot}}}, TextEdit{AssignTo: &opsOut, ReadOnly: true, VScroll: true},
			}},
			{Title: "功能状态", Background: SolidColorBrush{Color: walk.RGB(25, 28, 34)}, Layout: VBox{Spacing: 10}, Children: []Widget{
				Label{Background: SolidColorBrush{Color: walk.RGB(25, 28, 34)}, TextColor: walk.RGB(230, 234, 240), Text: "已接入：服务器资产本地保存、批量 SSH 执行、DPAPI 凭据加密、严格 known_hosts 主机指纹校验。", Font: Font{Bold: true}},
				Label{Background: SolidColorBrush{Color: walk.RGB(25, 28, 34)}, TextColor: walk.RGB(230, 234, 240), Text: "后端模块已具备：巡检采集、CPU/内存/磁盘/网络指标、SFTP 传输、软件包与 systemd 操作、任务 CSV 导出。"},
				Label{Background: SolidColorBrush{Color: walk.RGB(25, 28, 34)}, TextColor: walk.RGB(230, 234, 240), Text: "已接入界面：单机/批量巡检（并发 5、可取消）、巡检报告、单机/多机监控采样、自动轮询与失败退避、最近采样历史、SFTP 文件传输、软件安装、systemd 服务操作、双重确认重启、任务 CSV 报告导出。多机监控支持最多 500 台目标、并发上限 5、取消任务；历史记录仅保存在当前会话内。"},
				Label{Background: SolidColorBrush{Color: walk.RGB(25, 28, 34)}, TextColor: walk.RGB(230, 234, 240), Text: "安全：未知 SSH 主机指纹不会自动信任；批量命令执行前需确认；不把密码写入资产 JSON。关闭窗口时会请求取消批量 SSH、批量巡检、批量运维、单机监控和多机监控任务。"},
			}},
		}},
		Label{AssignTo: &status, Background: SolidColorBrush{Color: walk.RGB(20, 23, 29)}, TextColor: walk.RGB(150, 160, 174), Text: "正在加载资产...", Font: Font{Family: "Segoe UI", PointSize: 9}},
	}}).Create()
	if err != nil {
		walk.MsgBox(nil, "LinuxOps 启动失败", err.Error(), walk.MsgBoxIconError)
		return
	}
	mw.Closing().Attach(func(canceled *bool, reason walk.CloseReason) {
		if batchCancel != nil {
			batchCancel()
		}
		if monitorCancel != nil {
			monitorCancel()
		}
		if overviewCancel != nil {
			overviewCancel()
		}
		if inspectionCancel != nil {
			inspectionCancel()
		}
		if opsBatchCancel != nil {
			opsBatchCancel()
		}
	})
	screenW := int(win.GetSystemMetrics(win.SM_CXSCREEN))
	screenH := int(win.GetSystemMetrics(win.SM_CYSCREEN))
	// Walk sizes are DPI-scaled while GetSystemMetrics reports the desktop
	// coordinate space. Convert the available physical work area back to the
	// window's logical units before sizing; otherwise 125%/150% displays can
	// push the first-run window beyond the right and bottom edges.
	dpi := int(win.GetDpiForWindow(mw.Handle()))
	if dpi < 96 { dpi = 96 }
	scale := func(v int) int { return v * 96 / dpi }
	width, height := scale(980), scale(700)
	if screenW > 0 && width > scale(screenW-24) { width = scale(screenW-24) }
	if screenH > 0 && height > scale(screenH-64) { height = scale(screenH-64) }
	if width < scale(700) { width = scale(700) }
	if height < scale(500) { height = scale(500) }
	x, y := 8, 8
	_ = mw.SetBoundsPixels(walk.Rectangle{X: x, Y: y, Width: width, Height: height})
	applyDarkTheme(mw, []*walk.LineEdit{inspectID, monitorID, monitorInterval, transferID, localPath, remotePath, opsID, packageName, serviceName, name, address, port, username, keyPath, group, secret, command, editID, csvPath, batchTargets, assetKeyword, assetGroup}, []*walk.TextEdit{inventory, taskLog, inspectionOut, monitorOut, transferOut, opsOut})
	refresh()
	log("LinuxOps 工作台已启动。首次连接前，请先通过可信渠道核验服务器指纹并写入 known_hosts。")
	mw.Run()
}

// applyDarkTheme enables the Windows dark title bar and requests dark common-control
// rendering on supported Windows 10/11 builds. Unsupported controls retain their
// system rendering rather than being forced into unreadable custom colors.
func applyDarkTheme(mw *walk.MainWindow, lineEdits []*walk.LineEdit, textEdits []*walk.TextEdit) {
	if mw == nil {
		return
	}
	background, err := walk.NewSolidColorBrush(walk.RGB(25, 28, 34))
	if err == nil {
		mw.SetBackground(background)
	}
	theme, _ := syscall.UTF16PtrFromString("DarkMode_Explorer")
	if theme != nil {
		_ = win.SetWindowTheme(mw.Handle(), theme, nil)
		callback := syscall.NewCallback(func(hwnd win.HWND, _ uintptr) uintptr {
			_ = win.SetWindowTheme(hwnd, theme, nil)
			return 1
		})
		win.EnumChildWindows(mw.Handle(), callback, 0)
	}
	// Apply edit colors after theme activation; themed EDIT controls can otherwise
	// restore the system white background during initialization.
	controlBackground, controlErr := walk.NewSolidColorBrush(walk.RGB(34, 39, 48))
	if controlErr == nil {
		for _, edit := range lineEdits {
			if edit != nil {
				edit.SetBackground(controlBackground)
				edit.SetTextColor(walk.RGB(235, 238, 242))
			}
		}
		for _, edit := range textEdits {
			if edit != nil {
				edit.SetBackground(controlBackground)
				edit.SetTextColor(walk.RGB(235, 238, 242))
			}
		}
	}
	// DWMWA_USE_IMMERSIVE_DARK_MODE is 20 on current Windows 11 and 19
	// on some Windows 10 builds.
	dwm := syscall.NewLazyDLL("dwmapi.dll")
	proc := dwm.NewProc("DwmSetWindowAttribute")
	if proc.Find() == nil {
		dark := int32(1)
		_, _, _ = proc.Call(uintptr(mw.Handle()), 20, uintptr(unsafe.Pointer(&dark)), uintptr(unsafe.Sizeof(dark)))
		_, _, _ = proc.Call(uintptr(mw.Handle()), 19, uintptr(unsafe.Pointer(&dark)), uintptr(unsafe.Sizeof(dark)))
	}
}
[exit status 0]