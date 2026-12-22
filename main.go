//go:build windows

package main

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/fuchuan9982/LinuxOps/internal/batch"
	"github.com/fuchuan9982/LinuxOps/internal/model"
	"github.com/fuchuan9982/LinuxOps/internal/secure"
	"github.com/fuchuan9982/LinuxOps/internal/storage"
	"github.com/lxn/walk"
	. "github.com/lxn/walk/declarative"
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
	var inventory, taskLog *walk.TextEdit
	var name, address, port, username, keyPath, group, secret, command *walk.LineEdit
	var status *walk.Label
	refresh := func() {
		if inventory == nil {
			return
		}
		st := store.Snapshot()
		var b strings.Builder
		fmt.Fprintf(&b, "共 %d 台服务器\r\n\r\n", len(st.Servers))
		for i, s := range st.Servers {
			state := "启用"
			if !s.Enabled {
				state = "停用"
			}
			fmt.Fprintf(&b, "%03d  %-18s  %s:%d  用户:%s  分组:%s  %s\r\n", i+1, s.Name, s.Address, s.Port, s.Username, s.Group, state)
		}
		inventory.SetText(b.String())
		if status != nil {
			status.SetText(fmt.Sprintf("资产 %d 台  |  配置目录：%s", len(st.Servers), root))
		}
	}
	log := func(s string) {
		if taskLog != nil {
			taskLog.AppendText(time.Now().Format("15:04:05") + "  " + s + "\r\n")
		}
	}
	addServer := func() {
		p := 22
		if strings.TrimSpace(port.Text()) != "" {
			if _, e := fmt.Sscanf(port.Text(), "%d", &p); e != nil || p < 1 || p > 65535 {
				walk.MsgBox(mw, "输入错误", "SSH 端口必须为 1–65535", walk.MsgBoxIconWarning)
				return
			}
		}
		s := model.Server{ID: fmt.Sprintf("srv-%d", time.Now().UnixNano()), Name: strings.TrimSpace(name.Text()), Address: strings.TrimSpace(address.Text()), Username: strings.TrimSpace(username.Text()), Port: p, KeyPath: strings.TrimSpace(keyPath.Text()), Group: strings.TrimSpace(group.Text()), Enabled: true}
		if s.Name == "" || s.Address == "" || s.Username == "" {
			walk.MsgBox(mw, "输入错误", "名称、地址和用户名不能为空", walk.MsgBoxIconWarning)
			return
		}
		store.UpsertServer(s)
		if strings.TrimSpace(secret.Text()) != "" {
			if e := vault.Set(s.ID, secret.Text()); e != nil {
				walk.MsgBox(mw, "凭据保存失败", e.Error(), walk.MsgBoxIconError)
				return
			}
		}
		secret.SetText("")
		name.SetText("")
		address.SetText("")
		keyPath.SetText("")
		if e := store.Save(); e != nil {
			log("保存资产失败：" + e.Error())
		} else {
			log("已添加服务器：" + s.Name)
			refresh()
		}
	}
	batchRun := func() {
		cmd := strings.TrimSpace(command.Text())
		if cmd == "" {
			walk.MsgBox(mw, "提示", "请输入要执行的命令", walk.MsgBoxIconWarning)
			return
		}
		if walk.MsgBox(mw, "确认批量执行", "即将在所有已启用服务器执行：\r\n\r\n"+cmd+"\r\n\r\n请确认命令安全且目标正确。", walk.MsgBoxOKCancel|walk.MsgBoxIconWarning) != walk.DlgCmdOK {
			return
		}
		servers := store.Snapshot().Servers
		log(fmt.Sprintf("开始批量任务，目标 %d 台，并发上限 5", len(servers)))
		go func() {
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
			defer cancel()
			results := batch.Runner{Concurrency: 5, Timeout: 15 * time.Second}.Execute(ctx, servers, cmd, func(s model.Server) string { v, _ := vault.Get(s.ID); return v })
			ok, fail := 0, 0
			for _, r := range results {
				if r.Status == "success" {
					ok++
				} else if r.Status != "" {
					fail++
				}
				line := fmt.Sprintf("%s [%s] %s", r.ServerName, r.Status, r.Error)
				mw.Synchronize(func() {
					log(line)
					if r.Output != "" {
						log(strings.TrimSpace(r.Output))
					}
				})
			}
			mw.Synchronize(func() { log(fmt.Sprintf("任务结束：成功 %d，失败/取消 %d", ok, fail)) })
		}()
	}

	_, err = (MainWindow{AssignTo: &mw, Title: "LinuxOps｜Linux 服务器运维控制台", MinSize: Size{Width: 1000, Height: 680}, Size: Size{Width: 1180, Height: 800}, Layout: VBox{Margins: Margins{Left: 18, Top: 14, Right: 18, Bottom: 14}, Spacing: 10}, Children: []Widget{
		Composite{Layout: HBox{Spacing: 12}, Children: []Widget{Label{Text: "LINUXOPS", Font: Font{PointSize: 22, Bold: true}}, Label{Text: "Linux 服务器批量运维平台  /  Ubuntu 优先适配"}, HSpacer{}, Label{Text: "WINDOWS x64 · GO EDITION"}}},
		TabWidget{Pages: []TabPage{
			{Title: "服务器资产", Layout: VBox{Spacing: 8}, Children: []Widget{
				Label{Text: "服务器清单（本地保存；密码使用 Windows DPAPI 加密）", Font: Font{Bold: true}},
				TextEdit{AssignTo: &inventory, ReadOnly: true, VScroll: true, Font: Font{Family: "Consolas", PointSize: 10}, MinSize: Size{Height: 220}},
				GroupBox{Title: "添加服务器", Layout: Grid{Columns: 4, Spacing: 8}, Children: []Widget{
					Label{Text: "名称"}, LineEdit{AssignTo: &name}, Label{Text: "地址/IP"}, LineEdit{AssignTo: &address},
					Label{Text: "SSH 端口"}, LineEdit{AssignTo: &port, Text: "22"}, Label{Text: "登录用户"}, LineEdit{AssignTo: &username, Text: "ubuntu"},
					Label{Text: "私钥路径"}, LineEdit{AssignTo: &keyPath}, Label{Text: "分组"}, LineEdit{AssignTo: &group},
					Label{Text: "登录密码"}, LineEdit{AssignTo: &secret, PasswordMode: true}, Label{Text: "凭据保护"}, Label{Text: "Windows DPAPI（当前用户）"},
					HSpacer{}, HSpacer{}, PushButton{Text: "添加到资产库", OnClicked: addServer}, PushButton{Text: "刷新列表", OnClicked: refresh},
				}},
			}},
			{Title: "批量 SSH", Layout: VBox{Spacing: 8}, Children: []Widget{
				Label{Text: "对所有已启用服务器执行命令 · 默认并发 5 · 单台连接超时 15 秒"},
				Composite{Layout: HBox{Spacing: 8}, Children: []Widget{Label{Text: "命令", MinSize: Size{Width: 55}}, LineEdit{AssignTo: &command, Text: "hostname && uptime"}, PushButton{Text: "确认并执行", OnClicked: batchRun}}},
				Label{Text: "任务输出 / 逐台结果", Font: Font{Bold: true}}, TextEdit{AssignTo: &taskLog, ReadOnly: true, VScroll: true, HScroll: true, Font: Font{Family: "Consolas", PointSize: 9}},
			}},
			{Title: "功能状态", Layout: VBox{Spacing: 10}, Children: []Widget{
				Label{Text: "已接入：服务器资产本地保存、批量 SSH 执行、DPAPI 凭据加密、严格 known_hosts 主机指纹校验。", Font: Font{Bold: true}},
				Label{Text: "后端模块已具备：巡检采集、CPU/内存/磁盘/网络指标、SFTP 传输、软件包与 systemd 操作、任务 CSV 导出。"},
				Label{Text: "待完成界面接入：巡检报告、实时监控图表、文件传输、软件安装/服务管理、批量重启安全流程。"},
				Label{Text: "安全：未知 SSH 主机指纹不会自动信任；批量命令执行前需确认；不把密码写入资产 JSON。"},
			}},
		}},
		Label{AssignTo: &status, Text: "正在加载资产..."},
	}}).Run()
	if err != nil {
		walk.MsgBox(nil, "LinuxOps 启动失败", err.Error(), walk.MsgBoxIconError)
		return
	}
	refresh()
	log("LinuxOps 工作台已启动。首次连接前，请先通过可信渠道核验服务器指纹并写入 known_hosts。")
	mw.Run()
}
[exit status 0]