//go:build windows

// LinuxOps Go single-executable rebuild.
// Legacy Java implementation has been removed.

package main

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/fuchuan9982/LinuxOps/internal/batch"
	"github.com/fuchuan9982/LinuxOps/internal/hosts"
	"github.com/fuchuan9982/LinuxOps/internal/sshx"
	"github.com/lxn/walk"
	. "github.com/lxn/walk/declarative"
)

func main() {
	var mw *walk.MainWindow
	var host, port, username, password *walk.LineEdit
	var keyPath, keyPassphrase *walk.LineEdit
	var csvPath, concurrency, command *walk.LineEdit
	var output *walk.TextEdit

	appendLog := func(s string) {
		if output != nil {
			output.AppendText(s + "\r\n")
		}
	}
	logAsync := func(s string) {
		mw.Synchronize(func() { appendLog(s) })
	}
	currentAuth := func() sshx.Auth {
		return sshx.Auth{
			Password:      password.Text(),
			KeyPath:       strings.TrimSpace(keyPath.Text()),
			KeyPassphrase: keyPassphrase.Text(),
		}
	}

	err := (MainWindow{
		AssignTo: &mw,
		Title:    "LinuxOps - Linux Server Operations",
		MinSize:  Size{Width: 980, Height: 720},
		Size:     Size{Width: 1120, Height: 800},
		Layout:   VBox{Margins: Margins{Left: 16, Top: 16, Right: 16, Bottom: 16}, Spacing: 10},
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
					Label{Text: "私钥文件（可留空）"}, LineEdit{AssignTo: &keyPath, CueBanner: `如 C:\Users\you\.ssh\id_ed25519`},
					Label{Text: "私钥口令（可留空）"}, LineEdit{AssignTo: &keyPassphrase, PasswordMode: true},
				},
			},
			Composite{
				Layout: Grid{Columns: 4, Spacing: 8},
				Children: []Widget{
					Label{Text: "服务器清单 CSV"}, LineEdit{AssignTo: &csvPath, CueBanner: "hosts.csv（group,name,host,port,user）"},
					Label{Text: "批量并发数"}, LineEdit{AssignTo: &concurrency, Text: "10"},
				},
			},
			Composite{
				Layout: HBox{Spacing: 8},
				Children: []Widget{
					Label{Text: "执行命令", MinSize: Size{Width: 72, Height: 0}},
					LineEdit{AssignTo: &command, Text: "uname -a"},
					PushButton{Text: "单机执行", OnClicked: func() {
						addr := strings.TrimSpace(host.Text())
						user := strings.TrimSpace(username.Text())
						cmd := command.Text()
						p, _ := strconv.Atoi(strings.TrimSpace(port.Text()))
						auth := currentAuth()
						appendLog(fmt.Sprintf("\r\n[%s@%s] 正在连接...", user, addr))
						go func() {
							out, err := sshx.Run(context.Background(),
								sshx.Target{Host: addr, Port: p, User: user},
								auth, cmd, 60*time.Second)
							if out != "" {
								logAsync(strings.TrimRight(out, "\r\n"))
							}
							if err != nil {
								logAsync("失败: " + err.Error())
							}
							logAsync("---- 执行结束 ----")
						}()
					}},
					PushButton{Text: "批量执行 CSV", OnClicked: func() {
						cmd := command.Text()
						auth := currentAuth()
						conc, _ := strconv.Atoi(strings.TrimSpace(concurrency.Text()))
						list, err := hosts.LoadFile(strings.TrimSpace(csvPath.Text()))
						if err != nil {
							appendLog("读取服务器清单失败: " + err.Error())
							return
						}
						appendLog(fmt.Sprintf("\r\n批量执行：共 %d 台，并发 %d，命令: %s", len(list), conc, cmd))
						go func() {
							results := batch.Run(context.Background(), list, conc,
								func(ctx context.Context, h hosts.Host) (string, error) {
									return sshx.Run(ctx, h.Target, auth, cmd, 60*time.Second)
								},
								func(r batch.Result) {
									if r.Err != nil {
										logAsync(fmt.Sprintf("[%s] 失败（%s）: %s", r.Host.Label(), r.Duration.Round(time.Millisecond), r.Err))
										if strings.TrimSpace(r.Output) != "" {
											logAsync(strings.TrimRight(r.Output, "\r\n"))
										}
									} else {
										logAsync(fmt.Sprintf("[%s] 成功（%s）", r.Host.Label(), r.Duration.Round(time.Millisecond)))
										if strings.TrimSpace(r.Output) != "" {
											logAsync(strings.TrimRight(r.Output, "\r\n"))
										}
									}
								})
							ok, failed := batch.Summary(results)
							logAsync(fmt.Sprintf("---- 批量结束：成功 %d，失败 %d ----", ok, failed))
						}()
					}},
				},
			},
			Label{Text: "运行日志 / 命令结果"},
			TextEdit{AssignTo: &output, ReadOnly: true, VScroll: true, HScroll: true},
			Composite{
				Layout: HBox{Spacing: 8},
				Children: []Widget{
					PushButton{Text: "清空日志", OnClicked: func() { output.SetText("") }},
					PushButton{Text: "打开数据目录", OnClicked: func() {
						dir, err := os.UserConfigDir()
						if err != nil {
							appendLog(err.Error())
							return
						}
						appendLog("配置目录: " + filepath.Join(dir, "LinuxOps"))
					}},
					HSpacer{},
					Label{Text: "Windows 单文件版 · Go"},
				},
			},
		},
	}).Create()
	if err != nil {
		walk.MsgBox(nil, "LinuxOps 启动失败", err.Error(), walk.MsgBoxIconError)
		return
	}
	appendLog("LinuxOps 已启动。支持密码与私钥登录、CSV 清单批量执行（有并发上限）；连接严格校验 ~/.ssh/known_hosts 主机指纹。")
	mw.Run()
}
