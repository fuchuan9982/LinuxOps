//go:build windows

// LinuxOps Go single-executable rebuild.\n// Legacy Java implementation has been removed.

package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/lxn/walk"
	. "github.com/lxn/walk/declarative"
	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"
)

func main() {
	var mw *walk.MainWindow
	var host, port, username, password, command *walk.LineEdit
	var output *walk.TextEdit

	appendLog := func(s string) {
		if output != nil {
			output.AppendText(s + "\r\n")
		}
	}

	err := (MainWindow{
		AssignTo: &mw,
		Title: "LinuxOps - Linux Server Operations",
		MinSize: Size{Width: 980, Height: 680},
		Size: Size{Width: 1120, Height: 760},
		Layout: VBox{Margins: Margins{Left: 16, Top: 16, Right: 16, Bottom: 16}, Spacing: 10},
		Children: []Widget{
			Label{Text: "LINUXOPS  /  SERVER OPERATIONS", Font: Font{PointSize: 16, Bold: true}},
			Label{Text: "批量 SSH · 服务器巡检 · 监控 · 文件传输（逐步开放）"},
			Composite{
				Layout: Grid{Columns: 4, Spacing: 8},
				Children: []Widget{
					Label{Text: "服务器地址"}, LineEdit{AssignTo: &host, Text: "127.0.0.1"},
					Label{Text: "端口"}, LineEdit{AssignTo: &port, Text: "22"},
					Label{Text: "用户名"}, LineEdit{AssignTo: &username, Text: "ubuntu"},
					Label{Text: "密码（可留空）"}, LineEdit{AssignTo: &password, PasswordMode: true},
				},
			},
			Composite{
				Layout: HBox{Spacing: 8},
				Children: []Widget{
					Label{Text: "执行命令", MinSize: Size{Width: 72, Height: 0}},
					LineEdit{AssignTo: &command, Text: "uname -a"},
					PushButton{Text: "连接并执行", OnClicked: func() {
						addr := strings.TrimSpace(host.Text())
						user := strings.TrimSpace(username.Text())
						pass := password.Text()
						cmd := command.Text()
						p := strings.TrimSpace(port.Text())
						if p == "" { p = "22" }
						if addr == "" || user == "" || cmd == "" {
							appendLog("请填写服务器地址、用户名和命令。")
							return
						}
						output.AppendText(fmt.Sprintf("\r\n[%s@%s] 正在连接...\r\n", user, addr))
						go func() {
							home, homeErr := os.UserHomeDir()
							if homeErr != nil { mw.Synchronize(func(){ appendLog("无法定位用户目录: "+homeErr.Error()) }); return }
							knownHosts := filepath.Join(home, ".ssh", "known_hosts")
							hostKeyCallback, keyErr := knownhosts.New(knownHosts)
							if keyErr != nil { mw.Synchronize(func(){ appendLog("无法读取 SSH 主机指纹文件 "+knownHosts+"。请先用系统 SSH 连接该服务器并确认指纹。详情: "+keyErr.Error()) }); return }
							cfg := &ssh.ClientConfig{User:user, Auth:[]ssh.AuthMethod{}, HostKeyCallback:hostKeyCallback, Timeout: 12*time.Second}
							if pass != "" { cfg.Auth = append(cfg.Auth, ssh.Password(pass)) }
							client, err := ssh.Dial("tcp", addr+":"+p, cfg)
							if err != nil { mw.Synchronize(func(){ appendLog("连接失败: "+err.Error()) }); return }
							defer client.Close()
							session, err := client.NewSession()
							if err != nil { mw.Synchronize(func(){ appendLog("创建会话失败: "+err.Error()) }); return }
							defer session.Close()
							b, err := session.CombinedOutput(cmd)
							mw.Synchronize(func(){
								if err != nil { appendLog("命令执行返回错误: "+err.Error()) }
								appendLog(string(b))
								appendLog("---- 执行结束 ----")
							})
						}()
					}},
				},
			},
			Label{Text: "运行日志 / 命令结果"},
			TextEdit{AssignTo: &output, ReadOnly: true, VScroll: true, HScroll: true},
			Composite{
				Layout: HBox{Spacing: 8},
				Children: []Widget{
					PushButton{Text: "清空日志", OnClicked: func(){ output.SetText("") }},
					PushButton{Text: "打开数据目录", OnClicked: func(){
						dir, err := os.UserConfigDir()
						if err != nil { appendLog(err.Error()); return }
						appendLog("配置目录: "+dir+"\\LinuxOps")
					}},
					HSpacer{},
					Label{Text: "Windows 单文件版 · Go"},
				},
			},
		},
	}).Create()
	if err != nil { walk.MsgBox(nil, "LinuxOps 启动失败", err.Error(), walk.MsgBoxIconError); return }
	appendLog("LinuxOps 已启动。当前为第一阶段预览：单机 SSH 命令执行；连接会严格校验系统 known_hosts 主机指纹。")
	mw.Run()
}
