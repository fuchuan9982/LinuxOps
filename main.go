//go:build windows

// LinuxOps Go single-executable rebuild.
// Legacy Java implementation has been removed.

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

	connectAndRun := func() {
		addr := strings.TrimSpace(host.Text())
		user := strings.TrimSpace(username.Text())
		pass := password.Text()
		cmd := strings.TrimSpace(command.Text())
		p := strings.TrimSpace(port.Text())
		if p == "" {
			p = "22"
		}
		if addr == "" || user == "" || cmd == "" {
			appendLog("请填写服务器地址、用户名和要执行的命令。")
			return
		}

		appendLog(fmt.Sprintf("[%s] 正在连接 %s:%s ...", time.Now().Format("15:04:05"), addr, p))
		go func() {
			home, homeErr := os.UserHomeDir()
			if homeErr != nil {
				mw.Synchronize(func() { appendLog("无法定位用户目录: " + homeErr.Error()) })
				return
			}
			knownHosts := filepath.Join(home, ".ssh", "known_hosts")
			hostKeyCallback, keyErr := knownhosts.New(knownHosts)
			if keyErr != nil {
				mw.Synchronize(func() {
					appendLog("无法读取 SSH 主机指纹文件 " + knownHosts + "。请先用系统 SSH 连接并核验服务器指纹。详情: " + keyErr.Error())
				})
				return
			}

			cfg := &ssh.ClientConfig{
				User:            user,
				Auth:            []ssh.AuthMethod{},
				HostKeyCallback: hostKeyCallback,
				Timeout:         12 * time.Second,
			}
			if pass != "" {
				cfg.Auth = append(cfg.Auth, ssh.Password(pass))
			}
			client, dialErr := ssh.Dial("tcp", addr+":"+p, cfg)
			if dialErr != nil {
				mw.Synchronize(func() { appendLog("连接失败: " + dialErr.Error()) })
				return
			}
			defer client.Close()

			session, sessionErr := client.NewSession()
			if sessionErr != nil {
				mw.Synchronize(func() { appendLog("创建 SSH 会话失败: " + sessionErr.Error()) })
				return
			}
			defer session.Close()

			result, runErr := session.CombinedOutput(cmd)
			mw.Synchronize(func() {
				if runErr != nil {
					appendLog("命令执行返回错误: " + runErr.Error())
				}
				if len(result) == 0 {
					appendLog("(命令没有返回输出)")
				} else {
					appendLog(strings.TrimRight(string(result), "\r\n"))
				}
				appendLog("本次任务结束")
			})
		}()
	}

	err := (MainWindow{
		AssignTo: &mw,
		Title:    "LinuxOps｜Linux 服务器运维控制台",
		MinSize:  Size{Width: 1040, Height: 720},
		Size:     Size{Width: 1200, Height: 820},
		Layout:   VBox{Margins: Margins{Left: 22, Top: 18, Right: 22, Bottom: 16}, Spacing: 12},
		Children: []Widget{
			Composite{
				Layout: HBox{Spacing: 12, Alignment: AlignVCenter},
				Children: []Widget{
					Composite{
						Layout: VBox{Spacing: 3},
						Children: []Widget{
							Label{Text: "LINUXOPS", Font: Font{PointSize: 22, Bold: true}},
							Label{Text: "LINUX SERVER OPERATIONS  /  Linux 服务器运维控制台"},
						},
					},
					HSpacer{},
					Label{Text: "●  本地运行 · Windows x64"},
				},
			},
			Composite{
				Layout: HBox{Spacing: 8},
				Children: []Widget{
					Label{Text: "工作台", Font: Font{PointSize: 13, Bold: true}},
					Label{Text: "  单机 SSH 预览版"},
					HSpacer{},
					Label{Text: "Ubuntu 优先适配"},
				},
			},
			GroupBox{
				Title:  "  服务器连接  ",
				Layout: Grid{Columns: 4, Spacing: 10},
				Children: []Widget{
					Label{Text: "服务器地址"},
					LineEdit{AssignTo: &host, Text: "127.0.0.1"},
					Label{Text: "SSH 端口"},
					LineEdit{AssignTo: &port, Text: "22"},
					Label{Text: "登录用户"},
					LineEdit{AssignTo: &username, Text: "ubuntu"},
					Label{Text: "登录密码"},
					LineEdit{AssignTo: &password, PasswordMode: true},
				},
			},
			GroupBox{
				Title:  "  命令执行  ",
				Layout: HBox{Spacing: 10, Margins: Margins{Left: 10, Top: 8, Right: 10, Bottom: 8}},
				Children: []Widget{
					Label{Text: "远程命令", MinSize: Size{Width: 72, Height: 0}},
					LineEdit{AssignTo: &command, Text: "uname -a"},
					PushButton{Text: "连接并执行", OnClicked: connectAndRun},
					PushButton{Text: "清空输出", OnClicked: func() { output.SetText("") }},
				},
			},
			Composite{
				Layout: HBox{Spacing: 8},
				Children: []Widget{
					Label{Text: "执行输出", Font: Font{PointSize: 13, Bold: true}},
					HSpacer{},
					Label{Text: "SSH 主机指纹严格校验"},
				},
			},
			TextEdit{
				AssignTo: &output,
				ReadOnly: true,
				VScroll:  true,
				HScroll:  true,
				Font:     Font{Family: "Consolas", PointSize: 10},
			},
			Composite{
				Layout: HBox{Spacing: 8, Alignment: AlignVCenter},
				Children: []Widget{
					Label{Text: "安全提示：未知主机指纹不会自动放行；请先通过可信渠道核验并写入 known_hosts。"},
					HSpacer{},
					PushButton{Text: "打开配置目录", OnClicked: func() {
						dir, err := os.UserConfigDir()
						if err != nil {
							appendLog("无法获取配置目录: " + err.Error())
							return
						}
						path := filepath.Join(dir, "LinuxOps")
						if err := os.MkdirAll(path, 0700); err != nil {
							appendLog("创建配置目录失败: " + err.Error())
							return
						}
						appendLog("配置目录: " + path)
					}},
				},
			},
			Composite{
				Layout: HBox{Spacing: 8},
				Children: []Widget{
					Label{Text: "LinuxOps Go Edition"},
					HSpacer{},
					Label{Text: "当前版本：基础 SSH 预览 · 功能持续开发"},
				},
			},
		},
	}).Create()
	if err != nil {
		walk.MsgBox(nil, "LinuxOps 启动失败", err.Error(), walk.MsgBoxIconError)
		return
	}

	appendLog("LinuxOps 已启动。当前版本支持单台服务器密码认证和命令执行。")
	appendLog("安全机制：使用当前 Windows 用户 .ssh/known_hosts 校验服务器主机指纹。")
	mw.Run()
}
