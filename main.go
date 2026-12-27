//go:build windows

package main

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/fuchuan9982/LinuxOps/internal/app"
	"github.com/fuchuan9982/LinuxOps/internal/batch"
	"github.com/fuchuan9982/LinuxOps/internal/hosts"
	"github.com/fuchuan9982/LinuxOps/internal/inspection"
	"github.com/fuchuan9982/LinuxOps/internal/model"
	"github.com/fuchuan9982/LinuxOps/internal/monitor"
	"github.com/fuchuan9982/LinuxOps/internal/ops"
	"github.com/fuchuan9982/LinuxOps/internal/report"
	"github.com/fuchuan9982/LinuxOps/internal/secure"
	sftptransfer "github.com/fuchuan9982/LinuxOps/internal/sftp"
	"github.com/fuchuan9982/LinuxOps/internal/sshclient"
	"github.com/fuchuan9982/LinuxOps/internal/storage"
	"github.com/fuchuan9982/LinuxOps/internal/version"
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
	var pageViews [7]*walk.Composite
	showPage := func(index int) {
		for i, page := range pageViews {
			if page != nil {
				page.SetVisible(i == index)
			}
		}
	}
	var assetTable *walk.TableView
	var taskLog, inspectionOut, monitorOut, transferOut, opsOut *walk.TextEdit
	var inspectID, monitorID, monitorInterval, transferID, localPath, remotePath, opsID, packageName, serviceName *walk.LineEdit
	var name, address, port, username, keyPath, keyPassphrase, group, secret, command *walk.LineEdit
	var editID, csvPath, batchTargets, assetKeyword, assetGroup *walk.LineEdit
	var batchCSVPath, batchPassword, batchKeyPath, batchPassphrase, batchConcurrency *walk.LineEdit
	var clearPassword, clearPassphrase *walk.CheckBox
	var credentialStatus *walk.Label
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
	assetModel := newAssetTableModel()
	updateCredentialStatus := func() {
		if credentialStatus == nil {
			return
		}
		id := ""
		if editID != nil {
			id = strings.TrimSpace(editID.Text())
		}
		if id == "" {
			credentialStatus.SetText("凭据状态：未选择资产")
			return
		}
		state, err := app.CredentialStatus(vault, id)
		if err != nil {
			credentialStatus.SetText("凭据状态：读取失败")
			return
		}
		credentialStatus.SetText("凭据状态：" + state.Summary())
	}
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
		if assetTable == nil || assetModel == nil {
			return
		}
		st := store.Snapshot()
		keyword := ""
		groupFilter := ""
		if assetKeyword != nil {
			keyword = strings.TrimSpace(assetKeyword.Text())
		}
		if assetGroup != nil {
			groupFilter = strings.TrimSpace(assetGroup.Text())
		}
		filtered := app.FilterServers(st.Servers, keyword, groupFilter)
		rows := make([]app.AssetRow, 0, len(filtered))
		for _, s := range filtered {
			state, err := app.CredentialStatus(vault, s.ID)
			if err != nil {
				state = app.CredentialState{}
			}
			rows = append(rows, app.AssetRow{Server: s, Credentials: state})
		}
		assetModel.SetRows(rows)
		enabled, disabled := 0, 0
		for _, server := range st.Servers {
			if server.Enabled {
				enabled++
			} else {
				disabled++
			}
		}
		if metricTotal != nil {
			metricTotal.SetText(fmt.Sprintf("%d  ·  %d  ·  %d", len(st.Servers), enabled, disabled))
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
			status.SetText(fmt.Sprintf("资产 %d 台（当前显示 %d）  |  启用 %d  |  停用 %d  |  %s", len(st.Servers), len(filtered), enabled, disabled, version.String()))
		}
		updateCredentialStatus()
	}
	log := func(s string) {
		if taskLog != nil {
			taskLog.AppendText(time.Now().Format("15:04:05") + "  " + s + "\r\n")
		}
	}
	loadSecrets := func(target *model.Server) error {
		return app.LoadSecrets(vault, target)
	}
	connect := func(id string) (*sshclient.Client, error) {
		id = strings.TrimSpace(id)
		target, ok := app.FindServer(store.Snapshot().Servers, id)
		if !ok {
			return nil, fmt.Errorf("找不到服务器，请填写资产 ID、名称或 IP")
		}
		if !target.Enabled {
			return nil, fmt.Errorf("该服务器已停用")
		}
		if err := loadSecrets(&target); err != nil {
			return nil, err
		}
		return sshclient.Dial(target, target.KeyPassphrase, 15*time.Second)
	}
	resolveOpsTargets := func(raw string) ([]model.Server, error) {
		return app.ResolveTargets(raw, store.Snapshot().Servers, app.TargetOptions{MatchName: true, MatchAddress: true})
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
				walk.MsgBox(mw, "SSH 连接成功", fmt.Sprintf("目标：%s\r\n退出码：%d\r\n\r\n%s", id, code, secure.Redact(strings.TrimSpace(out))), walk.MsgBoxIconInformation)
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
		servers, err := app.ResolveTargets(raw, store.Snapshot().Servers, app.TargetOptions{MatchName: true, MatchAddress: true})
		if err != nil {
			walk.MsgBox(mw, "目标检查失败", err.Error(), walk.MsgBoxIconWarning)
			return
		}
		if walk.MsgBox(mw, "确认批量巡检", fmt.Sprintf("将对明确指定的 %d 台服务器执行只读巡检，并发 5。", len(servers)), walk.MsgBoxOKCancel|walk.MsgBoxIconInformation) != walk.DlgCmdOK {
			return
		}
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
		inspectionCancel = cancel
		inspectionOut.SetText(fmt.Sprintf("批量巡检启动：%d 台目标，并发 5\r\n", len(servers)))
		go func() {
			results := inspection.Collect(ctx, servers, 5, func(parent context.Context, server model.Server) (model.Inspection, error) {
				hostCtx, hostCancel := context.WithTimeout(parent, 30*time.Second)
				defer hostCancel()
				client, err := connect(server.ID)
				if err != nil {
					return model.Inspection{}, err
				}
				defer client.Close()
				return inspection.RunContext(hostCtx, client, server)
			})
			var b strings.Builder
			success, failed := 0, 0
			for _, result := range results {
				if result.Err != nil {
					failed++
					fmt.Fprintf(&b, "\r\n[失败] %s (%s)：%s\r\n", result.Server.Name, result.Server.Address, secure.Redact(result.Err.Error()))
					continue
				}
				success++
				r := result.Report
				fmt.Fprintf(&b, "\r\n[完成] %s (%s)\r\n主机名：%s | 系统：%s | 内核：%s | CPU：%s\r\n内存：\r\n%s磁盘：\r\n%sInode：\r\n%s负载：%s | 待更新：%s\r\n失败服务：\r\n%s告警：%v\r\n", r.ServerName, r.Address, r.Hostname, r.OS, r.Kernel, r.CPU, r.Memory, r.Disk, r.Inodes, r.Load, r.Updates, r.FailedUnits, r.Warnings)
			}
			fmt.Fprintf(&b, "\r\n批量巡检结束：成功 %d，失败/取消 %d，总计 %d。", success, failed, len(results))
			syncUI(func() {
				inspectionCancel = nil
				inspectionOut.SetText(b.String())
			})
		}()
	}
	inspectOne := func() {
		id := inspectID.Text()
		go func() {
			c, e := connect(id)
			if e != nil {
				syncUI(func() { inspectionOut.SetText("连接失败：" + e.Error()) })
				return
			}
			defer c.Close()
			target, _ := app.FindServer(store.Snapshot().Servers, id)
			result, e := inspection.Run(c, target)
			syncUI(func() {
				if e != nil {
					inspectionOut.SetText("巡检失败：" + e.Error())
					return
				}
				inspectionOut.SetText(fmt.Sprintf("服务器：%s  (%s)\r\n主机名：%s\r\n系统：%s\r\n内核：%s\r\nCPU 核数：%s\r\n内存：\r\n%s\r\n磁盘：\r\n%s\r\nInode：\r\n%s\r\n负载：%s\r\n待更新：%s\r\n失败服务：\r\n%s\r\n告警：%v", result.ServerName, result.Address, result.Hostname, result.OS, result.Kernel, result.CPU, result.Memory, result.Disk, result.Inodes, result.Load, result.Updates, result.FailedUnits, result.Warnings))
			})
		}()
	}
	formatMonitorHistory := func() string {
		items := monitorHistory.Recent(10)
		if len(items) == 0 {
			return ""
		}
		var b strings.Builder
		b.WriteString("\r\n\r\n最近采样记录（最多 10 条，当前会话内保存）\r\n")
		b.WriteString("时间                 CPU     内存    磁盘    Load\r\n")
		for _, item := range items {
			fmt.Fprintf(&b, "%s  %5.1f%%  %5.1f%%  %5.1f%%  %.2f\r\n", item.At.Format("15:04:05"), item.CPUPercent, item.MemoryPercent, item.DiskPercent, item.Load1)
		}
		return b.String()
	}
	monitorOne := func() {
		id := monitorID.Text()
		go func() {
			c, e := connect(id)
			if e != nil {
				syncUI(func() { monitorOut.SetText("连接失败：" + e.Error()) })
				return
			}
			defer c.Close()
			ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
			m, e := monitor.SampleContext(ctx, c)
			cancel()
			if e == nil {
				monitorHistory.Add(m)
			}
			syncUI(func() {
				if e != nil {
					monitorOut.SetText("采样失败：" + e.Error())
					return
				}
				monitorOut.SetText(fmt.Sprintf("采样时间：%s\r\nCPU：%.1f%%\r\n内存：%.1f%%\r\nSwap：%.1f%%\r\n根分区：%.1f%%\r\nLoad 1m：%.2f\r\n运行时间：%s 秒\r\n网络累计接收：%d bytes\r\n网络累计发送：%d bytes", m.At.Format("2006-01-02 15:04:05"), m.CPUPercent, m.MemoryPercent, m.SwapPercent, m.DiskPercent, m.Load1, m.Uptime, m.RXBytes, m.TXBytes) + formatMonitorHistory())
			})
		}()
	}
	monitorOverview := func() {
		if overviewCancel != nil {
			walk.MsgBox(mw, "任务正在运行", "当前已有批量监控采样，请先停止。", walk.MsgBoxIconInformation)
			return
		}
		raw := strings.TrimSpace(monitorID.Text())
		if raw == "" {
			walk.MsgBox(mw, "缺少目标", "请填写服务器 ID、名称或 IP；多个目标用英文逗号分隔。", walk.MsgBoxIconWarning)
			return
		}
		servers, err := app.ResolveTargets(raw, store.Snapshot().Servers, app.TargetOptions{MatchName: true, MatchAddress: true, Max: 500})
		if err != nil {
			walk.MsgBox(mw, "目标检查失败", err.Error(), walk.MsgBoxIconWarning)
			return
		}
		if len(servers) > 500 {
			walk.MsgBox(mw, "目标数量超限", "单次监控最多选择 500 台服务器。", walk.MsgBoxIconWarning)
			return
		}
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
		overviewCancel = cancel
		monitorOut.SetText(fmt.Sprintf("批量监控采样中：%d 台目标，并发上限 5；单台超时 12 秒。\r\n", len(servers)))
		go func() {
			results := monitor.Collect(ctx, servers, 5, func(parent context.Context, server model.Server) (model.Metric, error) {
				c, err := connect(server.ID)
				if err != nil {
					return model.Metric{}, err
				}
				defer c.Close()
				sampleCtx, sampleCancel := context.WithTimeout(parent, 12*time.Second)
				defer sampleCancel()
				return monitor.SampleContext(sampleCtx, c)
			})
			var out strings.Builder
			ok, failed := 0, 0
			fmt.Fprintf(&out, "批量监控采样完成：目标 %d 台\r\n", len(results))
			fmt.Fprintf(&out, "%-20s %-22s %-9s %-8s %-8s %-8s %-8s %s\r\n", "服务器", "地址", "状态", "CPU", "内存", "Swap", "磁盘", "Load")
			for _, result := range results {
				if result.Err != nil {
					failed++
					fmt.Fprintf(&out, "%-20s %-22s %-9s %s\r\n", result.Server.Name, result.Server.Address, "离线/失败", secure.Redact(result.Err.Error()))
					continue
				}
				ok++
				m := result.Metric
				fmt.Fprintf(&out, "%-20s %-22s %-9s %-7.1f%% %-7.1f%% %-7.1f%% %-7.1f%% %.2f\r\n", result.Server.Name, result.Server.Address, "在线", m.CPUPercent, m.MemoryPercent, m.SwapPercent, m.DiskPercent, m.Load1)
			}
			fmt.Fprintf(&out, "\r\n汇总：在线 %d 台，失败/停用 %d 台；采样时间：%s", ok, failed, time.Now().Format("2006-01-02 15:04:05"))
			cancel()
			syncUI(func() {
				overviewCancel = nil
				monitorOut.SetText(out.String())
			})
		}()
	}
	stopOverview := func() {
		if overviewCancel != nil {
			overviewCancel()
			monitorOut.AppendText("\r\n已请求停止批量监控采样。")
		}
	}
	startMonitor := func() {
		if monitorCancel != nil {
			walk.MsgBox(mw, "监控已运行", "当前已有自动监控任务，请先停止再重新启动。", walk.MsgBoxIconInformation)
			return
		}
		id := strings.TrimSpace(monitorID.Text())
		if id == "" {
			walk.MsgBox(mw, "缺少目标", "请填写服务器资产 ID、名称或 IP。", walk.MsgBoxIconWarning)
			return
		}
		seconds, e := app.ParseMonitorInterval(monitorInterval.Text())
		if e != nil {
			walk.MsgBox(mw, "采样间隔无效", e.Error(), walk.MsgBoxIconWarning)
			return
		}
		ctx, cancel := context.WithCancel(context.Background())
		monitorCancel = cancel
		monitorOut.SetText(fmt.Sprintf("自动监控已启动：每 %d 秒采样一次。", seconds))
		go func() {
			timer := time.NewTimer(0)
			defer timer.Stop()
			failures := 0
			for {
				select {
				case <-ctx.Done():
					syncUI(func() { monitorCancel = nil; monitorOut.AppendText("\r\n自动监控已停止。") })
					return
				case <-timer.C:
				}
				c, e := connect(id)
				if e == nil {
					var m model.Metric
					sampleCtx, sampleCancel := context.WithTimeout(ctx, 12*time.Second)
					m, e = monitor.SampleContext(sampleCtx, c)
					sampleCancel()
					_ = c.Close()
					if e == nil {
						failures = 0
						monitorHistory.Add(m)
						msg := fmt.Sprintf("采样时间：%s\r\nCPU：%.1f%%\r\n内存：%.1f%%\r\nSwap：%.1f%%\r\n根分区：%.1f%%\r\nLoad 1m：%.2f\r\n运行时间：%s 秒\r\n网络累计接收：%d bytes\r\n网络累计发送：%d bytes\r\n\r\n正常轮询间隔：%d 秒", m.At.Format("2006-01-02 15:04:05"), m.CPUPercent, m.MemoryPercent, m.SwapPercent, m.DiskPercent, m.Load1, m.Uptime, m.RXBytes, m.TXBytes, seconds) + formatMonitorHistory()
						if ctx.Err() == nil {
							syncUI(func() {
								if ctx.Err() == nil {
									monitorOut.SetText(msg)
								}
							})
						}
					} else if ctx.Err() == nil {
						failures++
						failCount := failures
						errText := e.Error()
						delay := monitor.RetryDelay(time.Duration(seconds)*time.Second, failCount)
						syncUI(func() {
							if ctx.Err() == nil {
								monitorOut.SetText(fmt.Sprintf("采样失败：%s\r\n连续失败：%d 次\r\n下次重试：%s", errText, failCount, delay))
							}
						})
					}
				} else if ctx.Err() == nil {
					failures++
					failCount := failures
					errText := e.Error()
					delay := monitor.RetryDelay(time.Duration(seconds)*time.Second, failCount)
					syncUI(func() {
						if ctx.Err() == nil {
							monitorOut.SetText(fmt.Sprintf("连接失败：%s\r\n连续失败：%d 次\r\n下次重试：%s", errText, failCount, delay))
						}
					})
				}
				if ctx.Err() != nil {
					continue
				}
				delay := time.Duration(seconds) * time.Second
				if failures > 0 {
					delay = monitor.RetryDelay(delay, failures)
				}
				timer.Reset(delay)
			}
		}()
	}
	stopMonitor := func() {
		if monitorCancel == nil {
			return
		}
		monitorCancel()
		monitorOut.AppendText("\r\n正在停止自动监控…")
	}
	transfer := func(upload bool) {
		id, local, remote := transferID.Text(), localPath.Text(), remotePath.Text()
		if strings.TrimSpace(local) == "" || strings.TrimSpace(remote) == "" {
			walk.MsgBox(mw, "参数错误", "本地路径和远程路径不能为空", walk.MsgBoxIconWarning)
			return
		}
		go func() {
			c, e := connect(id)
			if e != nil {
				syncUI(func() { transferOut.SetText("连接失败：" + e.Error()) })
				return
			}
			defer c.Close()
			action := "下载"
			if upload {
				action = "上传"
			}
			var lastUpdate int64
			progress := func(done, total int64) {
				if done-lastUpdate < 1<<20 && done < total {
					return
				}
				lastUpdate = done
				percent := 0.0
				if total > 0 {
					percent = float64(done) / float64(total) * 100
				}
				syncUI(func() {
					transferOut.SetText(fmt.Sprintf("%s中：%d / %d bytes（%.1f%%）", action, done, total, percent))
				})
			}
			if upload {
				e = sftptransfer.Upload(c.Client, local, remote, progress)
			} else {
				e = sftptransfer.Download(c.Client, remote, local, progress)
			}
			syncUI(func() {
				if e != nil {
					transferOut.SetText(action + "失败：" + e.Error())
				} else {
					transferOut.SetText(action + "完成：\r\n本地：" + local + "\r\n远程：" + remote)
				}
			})
		}()
	}
	installPackage := func() {
		id, pkg := opsID.Text(), packageName.Text()
		if walk.MsgBox(mw, "确认安装", "将在目标服务器安装软件包："+pkg+"\r\n需要 sudo -n 权限，是否继续？", walk.MsgBoxOKCancel|walk.MsgBoxIconWarning) != walk.DlgCmdOK {
			return
		}
		go func() {
			c, e := connect(id)
			if e != nil {
				syncUI(func() { opsOut.SetText(e.Error()) })
				return
			}
			defer c.Close()
			o, e := ops.Install(c, pkg)
			syncUI(func() {
				if e != nil {
					opsOut.SetText("安装失败：" + e.Error() + "\r\n" + o)
				} else {
					opsOut.SetText("安装完成：\r\n" + o)
				}
			})
		}()
	}
	serviceAction := func(action string) {
		id, name := opsID.Text(), serviceName.Text()
		if action != "status" && walk.MsgBox(mw, "确认服务操作", "确定执行 systemctl "+action+" "+name+"？", walk.MsgBoxOKCancel|walk.MsgBoxIconWarning) != walk.DlgCmdOK {
			return
		}
		go func() {
			c, e := connect(id)
			if e != nil {
				syncUI(func() { opsOut.SetText(e.Error()) })
				return
			}
			defer c.Close()
			o, e := ops.Service(c, name, action)
			syncUI(func() {
				if e != nil {
					opsOut.SetText("操作失败：" + e.Error() + "\r\n" + o)
				} else {
					opsOut.SetText(o)
				}
			})
		}()
	}
	reboot := func() {
		if walk.MsgBox(mw, "高风险操作：批量重启", "此操作会立即重启目标服务器。请确认已填写正确的服务器 ID/名称/IP。继续？", walk.MsgBoxOKCancel|walk.MsgBoxIconWarning) != walk.DlgCmdOK {
			return
		}
		if walk.MsgBox(mw, "二次确认", "再次确认：现在重启该服务器？", walk.MsgBoxYesNo|walk.MsgBoxIconWarning) != walk.DlgCmdYes {
			return
		}
		id := opsID.Text()
		go func() {
			c, e := connect(id)
			if e != nil {
				syncUI(func() { opsOut.SetText(e.Error()) })
				return
			}
			defer c.Close()
			e = ops.Reboot(c, true)
			syncUI(func() {
				if e != nil {
					opsOut.SetText("重启命令返回：" + e.Error())
				} else {
					opsOut.SetText("已发送重启命令")
				}
			})
		}()
	}
	exportTasks := func() {
		path := filepath.Join(root, "task-report.csv")
		if e := report.ExportTasks(path, store.Snapshot().Tasks); e != nil {
			walk.MsgBox(mw, "导出失败", e.Error(), walk.MsgBoxIconError)
		} else {
			walk.MsgBox(mw, "导出完成", "任务报告已保存："+path, walk.MsgBoxIconInformation)
		}
	}
	exportInspection := func() {
		if latestInspection == nil {
			walk.MsgBox(mw, "暂无巡检数据", "请先成功执行一次巡检，再导出报告。", walk.MsgBoxIconInformation)
			return
		}
		path := filepath.Join(root, "inspection-report.csv")
		if e := report.ExportInspections(path, []model.Inspection{*latestInspection}); e != nil {
			walk.MsgBox(mw, "导出失败", e.Error(), walk.MsgBoxIconError)
		} else {
			walk.MsgBox(mw, "导出完成", "巡检报告已保存："+path, walk.MsgBoxIconInformation)
		}
	}
	exportInspectionHTML := func() {
		if latestInspection == nil {
			walk.MsgBox(mw, "暂无巡检数据", "请先成功执行一次巡检，再导出报告。", walk.MsgBoxIconInformation)
			return
		}
		path := filepath.Join(root, "inspection-report.html")
		if e := report.ExportInspectionHTML(path, []model.Inspection{*latestInspection}); e != nil {
			walk.MsgBox(mw, "导出失败", e.Error(), walk.MsgBoxIconError)
		} else {
			walk.MsgBox(mw, "导出完成", "HTML 巡检报告已保存："+path, walk.MsgBoxIconInformation)
		}
	}
	loadServerByID := func(id string) bool {
		id = strings.TrimSpace(id)
		for _, v := range store.Snapshot().Servers {
			if v.ID == id {
				editID.SetText(v.ID)
				name.SetText(v.Name)
				address.SetText(v.Address)
				port.SetText(fmt.Sprint(v.Port))
				username.SetText(v.Username)
				keyPath.SetText(v.KeyPath)
				group.SetText(v.Group)
				secret.SetText("")
				keyPassphrase.SetText("")
				clearPassword.SetChecked(false)
				clearPassphrase.SetChecked(false)
				updateCredentialStatus()
				log("已载入资产编辑表单：" + id + "（密码与私钥口令不会回显）")
				return true
			}
		}
		return false
	}
	loadSelectedServer := func() {
		if assetTable == nil || assetModel == nil {
			return
		}
		idx := assetTable.CurrentIndex()
		// Programmatic row resets (filter/sort/refresh) temporarily clear the
		// current index; only load when a real row is selected.
		if idx < 0 || idx >= len(assetModel.rows) {
			return
		}
		loadServerByID(assetModel.rows[idx].Server.ID)
	}
	addServer := func() {
		id := strings.TrimSpace(editID.Text())
		if id == "" {
			id = fmt.Sprintf("srv-%d", time.Now().UnixNano())
		}
		var existing *model.Server
		for _, v := range store.Snapshot().Servers {
			if v.ID == id {
				x := v
				existing = &x
				break
			}
		}
		s, e := app.BuildServer(app.ServerInput{ID: id, Name: name.Text(), Address: address.Text(), Username: username.Text(), PortText: port.Text(), KeyPath: keyPath.Text(), Group: group.Text()}, existing)
		if e != nil {
			walk.MsgBox(mw, "输入错误", e.Error(), walk.MsgBoxIconWarning)
			return
		}
		changes := app.CredentialChanges{
			Password:           secret.Text(),
			KeyPassphrase:      keyPassphrase.Text(),
			ClearPassword:      clearPassword.Checked(),
			ClearKeyPassphrase: clearPassphrase.Checked(),
		}
		if e = app.ApplyCredentials(vault, s.ID, changes); e != nil {
			walk.MsgBox(mw, "凭据保存失败", e.Error(), walk.MsgBoxIconError)
			return
		}
		store.UpsertServer(s)
		secret.SetText("")
		keyPassphrase.SetText("")
		clearPassword.SetChecked(false)
		clearPassphrase.SetChecked(false)
		editID.SetText("")
		name.SetText("")
		address.SetText("")
		keyPath.SetText("")
		if e = store.Save(); e != nil {
			log("保存资产失败：" + e.Error())
		} else {
			log("已保存服务器：" + s.Name + "（ID: " + s.ID + "）")
			refresh()
		}
	}
	loadServer := func() {
		id := strings.TrimSpace(editID.Text())
		if id == "" {
			walk.MsgBox(mw, "提示", "请先填写或从表格选择服务器资产 ID", walk.MsgBoxIconWarning)
			return
		}
		if !loadServerByID(id) {
			walk.MsgBox(mw, "未找到", "没有这个资产 ID", walk.MsgBoxIconWarning)
		}
	}
	deleteServer := func() {
		id := strings.TrimSpace(editID.Text())
		if id == "" {
			walk.MsgBox(mw, "提示", "请先填写或选择要删除的服务器资产 ID", walk.MsgBoxIconWarning)
			return
		}
		if walk.MsgBox(mw, "确认删除", "删除资产记录及对应的本地加密凭据："+id+"？此操作不可撤销。", walk.MsgBoxOKCancel|walk.MsgBoxIconWarning) != walk.DlgCmdOK {
			return
		}
		found := false
		for _, v := range store.Snapshot().Servers {
			if v.ID == id {
				found = true
				break
			}
		}
		if !found {
			walk.MsgBox(mw, "未找到", "没有这个资产 ID", walk.MsgBoxIconWarning)
			return
		}
		store.DeleteServer(id)
		if e := store.Save(); e != nil {
			walk.MsgBox(mw, "删除失败", e.Error(), walk.MsgBoxIconError)
			return
		}
		if e := app.DeleteCredentials(vault, id); e != nil {
			log("资产已删除，但清理凭据失败：" + e.Error())
		}
		editID.SetText("")
		secret.SetText("")
		keyPassphrase.SetText("")
		clearPassword.SetChecked(false)
		clearPassphrase.SetChecked(false)
		refresh()
		log("已删除资产及其本地凭据：" + id)
	}
	toggleServer := func() {
		id := strings.TrimSpace(editID.Text())
		if id == "" {
			walk.MsgBox(mw, "提示", "请先填写或选择服务器资产 ID", walk.MsgBoxIconWarning)
			return
		}
		for _, v := range store.Snapshot().Servers {
			if v.ID == id {
				v.Enabled = !v.Enabled
				store.UpsertServer(v)
				if e := store.Save(); e != nil {
					walk.MsgBox(mw, "保存失败", e.Error(), walk.MsgBoxIconError)
					return
				}
				refresh()
				log("服务器 " + id + " " + app.StateLabel(v.Enabled))
				return
			}
		}
		walk.MsgBox(mw, "未找到", "没有这个资产 ID", walk.MsgBoxIconWarning)
	}
	importServers := func() {
		path := strings.TrimSpace(csvPath.Text())
		if path == "" {
			walk.MsgBox(mw, "提示", "请填写 CSV 文件完整路径", walk.MsgBoxIconWarning)
			return
		}
		result, e := storage.ImportAutoCSV(path)
		if e != nil {
			walk.MsgBox(mw, "导入失败", e.Error(), walk.MsgBoxIconError)
			return
		}
		servers := result.Servers
		existingIDs := map[string]bool{}
		for _, v := range store.Snapshot().Servers {
			existingIDs[v.ID] = true
		}
		var conflicts []string
		for _, v := range servers {
			if existingIDs[v.ID] {
				conflicts = append(conflicts, v.ID)
			}
		}
		var preview strings.Builder
		fmt.Fprintf(&preview, "识别格式：%s\r\n记录数：%d\r\n\r\n示例：\r\n", result.Format.Label(), len(servers))
		limit := len(servers)
		if limit > 5 {
			limit = 5
		}
		for i, v := range servers[:limit] {
			fmt.Fprintf(&preview, "  %d. %s  %s@%s:%d  [%s]  %s\r\n", i+1, v.ID, v.Username, v.Address, v.Port, v.Group, v.Name)
		}
		if len(result.Warnings) > 0 {
			preview.WriteString("\r\n提示：\r\n")
			for _, w := range result.Warnings {
				preview.WriteString("  - " + w + "\r\n")
			}
		}
		if len(conflicts) > 0 {
			list := strings.Join(conflicts, ", ")
			if len(conflicts) > 10 {
				list = strings.Join(conflicts[:10], ", ") + fmt.Sprintf(" 等，共 %d 个", len(conflicts))
			}
			fmt.Fprintf(&preview, "\r\n以下已有资产 ID 将被覆盖连接信息：\r\n%s\r\n", list)
		}
		preview.WriteString("\r\n导入不会读取或修改密码/私钥凭据。确认导入？")
		if walk.MsgBox(mw, "CSV 导入预览", preview.String(), walk.MsgBoxOKCancel|walk.MsgBoxIconInformation) != walk.DlgCmdOK {
			return
		}
		for _, v := range servers {
			store.UpsertServer(v)
		}
		if e = store.Save(); e != nil {
			walk.MsgBox(mw, "保存失败", e.Error(), walk.MsgBoxIconError)
			return
		}
		refresh()
		log(fmt.Sprintf("CSV 导入完成：格式 %s，共 %d 台；不会导入密码/私钥内容", result.Format.Label(), len(servers)))
	}
	exportServers := func() {
		path := strings.TrimSpace(csvPath.Text())
		if path == "" {
			walk.MsgBox(mw, "提示", "请填写 CSV 导出完整路径", walk.MsgBoxIconWarning)
			return
		}
		if e := storage.ExportCSV(path, store.Snapshot().Servers); e != nil {
			walk.MsgBox(mw, "导出失败", e.Error(), walk.MsgBoxIconError)
			return
		}
		walk.MsgBox(mw, "导出完成", "资产 CSV 已导出（不含密码和私钥内容）：\r\n"+path, walk.MsgBoxIconInformation)
	}
	exportTemplates := func() {
		dir := filepath.Join(root, "templates")
		files, e := storage.WriteCSVTemplates(dir)
		if e != nil {
			walk.MsgBox(mw, "生成失败", e.Error(), walk.MsgBoxIconError)
			return
		}
		walk.MsgBox(mw, "CSV 模板已生成", "已生成两种格式模板：\r\n"+strings.Join(files, "\r\n"), walk.MsgBoxIconInformation)
	}
	cancelBatch := func() {
		if batchCancel == nil {
			return
		}
		batchCancel()
		log("已请求取消当前批量任务；正在等待各 SSH 会话关闭。")
	}
	runBatch := func(servers []model.Server, cmd, taskName string) {
		startedAt := time.Now()
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
		batchCancel = cancel
		log(fmt.Sprintf("开始%s，目标 %d 台，并发上限 5", taskName, len(servers)))
		go func() {
			defer cancel()
			results := batch.Runner{Concurrency: 5, Timeout: 15 * time.Second}.Execute(ctx, servers, cmd, nil)
			ok, fail := 0, 0
			for _, r := range results {
				if r.Status == "success" {
					ok++
				} else if r.Status != "" {
					fail++
				}
				line := secure.Redact(fmt.Sprintf("%s [%s] %s", r.ServerName, r.Status, r.Error))
				syncUI(func() {
					log(line)
					if r.Output != "" {
						log(strings.TrimSpace(secure.Redact(r.Output)))
					}
				})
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
			task := model.Task{ID: fmt.Sprintf("task-%d", startedAt.UnixNano()), Name: taskName, Command: secure.Redact(cmd), Status: taskStatus, Total: len(results), Success: ok, Failed: fail, StartedAt: startedAt, FinishedAt: time.Now(), Results: storedResults}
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
	batchRun := func() {
		if batchCancel != nil {
			walk.MsgBox(mw, "任务正在运行", "当前已有批量任务，请等待完成或先点击取消。", walk.MsgBoxIconInformation)
			return
		}
		cmd := strings.TrimSpace(command.Text())
		if cmd == "" {
			walk.MsgBox(mw, "提示", "请输入要执行的命令", walk.MsgBoxIconWarning)
			return
		}
		rawTargets := strings.TrimSpace(batchTargets.Text())
		if rawTargets == "" {
			walk.MsgBox(mw, "必须选择目标", "请填写要执行的服务器资产 ID，多个 ID 用英文逗号分隔。不会默认选择全部服务器。", walk.MsgBoxIconWarning)
			return
		}
		servers, err := app.ResolveTargets(rawTargets, store.Snapshot().Servers, app.TargetOptions{})
		if err != nil {
			walk.MsgBox(mw, "目标检查失败", err.Error(), walk.MsgBoxIconWarning)
			return
		}
		for i := range servers {
			if err := loadSecrets(&servers[i]); err != nil {
				walk.MsgBox(mw, "读取凭据失败", servers[i].ID+"："+err.Error(), walk.MsgBoxIconError)
				return
			}
		}
		if walk.MsgBox(mw, "确认批量执行", fmt.Sprintf("目标 %d 台（仅限明确填写的资产 ID）\r\n\r\n命令：\r\n%s\r\n\r\n请确认命令安全且目标正确。", len(servers), cmd), walk.MsgBoxOKCancel|walk.MsgBoxIconWarning) != walk.DlgCmdOK {
			return
		}
		runBatch(servers, cmd, "批量 SSH")
	}
	batchRunCSV := func() {
		if batchCancel != nil {
			walk.MsgBox(mw, "任务正在运行", "当前已有批量任务，请等待完成或先点击取消。", walk.MsgBoxIconInformation)
			return
		}
		cmd := strings.TrimSpace(command.Text())
		if cmd == "" {
			walk.MsgBox(mw, "提示", "请输入要执行的命令", walk.MsgBoxIconWarning)
			return
		}
		path := strings.TrimSpace(batchCSVPath.Text())
		if path == "" {
			walk.MsgBox(mw, "提示", "请填写主机清单 CSV 路径（group,name,host,port,user）。", walk.MsgBoxIconWarning)
			return
		}
		password := batchPassword.Text()
		keyPath := strings.TrimSpace(batchKeyPath.Text())
		passphrase := batchPassphrase.Text()
		if password == "" && keyPath == "" {
			walk.MsgBox(mw, "缺少临时凭据", "CSV 清单执行需要填写本次使用的临时密码或私钥路径；凭据不会保存。", walk.MsgBoxIconWarning)
			return
		}
		list, err := hosts.LoadFile(path)
		if err != nil {
			walk.MsgBox(mw, "读取清单失败", err.Error(), walk.MsgBoxIconError)
			return
		}
		concurrency := 10
		if strings.TrimSpace(batchConcurrency.Text()) != "" {
			concurrency, err = strconv.Atoi(strings.TrimSpace(batchConcurrency.Text()))
			if err != nil || concurrency < 1 || concurrency > 100 {
				walk.MsgBox(mw, "并发数无效", "批量并发数必须为 1–100 的整数。", walk.MsgBoxIconWarning)
				return
			}
		}
		servers := hosts.ToServers(list)
		for i := range servers {
			servers[i].Password = password
			servers[i].KeyPath = keyPath
			servers[i].KeyPassphrase = passphrase
		}
		if walk.MsgBox(mw, "确认 CSV 清单批量执行", fmt.Sprintf("清单：%s\r\n目标 %d 台，并发 %d（临时凭据仅本次使用，不保存）\r\n\r\n命令：\r\n%s", path, len(servers), concurrency, cmd), walk.MsgBoxOKCancel|walk.MsgBoxIconWarning) != walk.DlgCmdOK {
			return
		}
		// Clear temporary secret text fields immediately; the in-memory server
		// copies above are the only remaining use for this task.
		batchPassword.SetText("")
		batchPassphrase.SetText("")
		startedAt := time.Now()
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
		batchCancel = cancel
		log(fmt.Sprintf("开始 CSV 清单批量 SSH，目标 %d 台，并发 %d", len(servers), concurrency))
		go func() {
			defer cancel()
			results := batch.Runner{Concurrency: concurrency, Timeout: 15 * time.Second}.Execute(ctx, servers, cmd, nil)
			ok, fail := 0, 0
			for _, r := range results {
				if r.Status == "success" {
					ok++
				} else if r.Status != "" {
					fail++
				}
				line := secure.Redact(fmt.Sprintf("%s [%s] %s", r.ServerName, r.Status, r.Error))
				syncUI(func() {
					log(line)
					if r.Output != "" {
						log(strings.TrimSpace(secure.Redact(r.Output)))
					}
				})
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
			task := model.Task{ID: fmt.Sprintf("task-%d", startedAt.UnixNano()), Name: "CSV 批量 SSH", Command: secure.Redact(cmd), Status: taskStatus, Total: len(results), Success: ok, Failed: fail, StartedAt: startedAt, FinishedAt: time.Now(), Results: storedResults}
			store.AddTask(task)
			if e := store.Save(); e != nil {
				syncUI(func() { log("任务结果保存失败：" + e.Error()) })
			}
			syncUI(func() {
				batchCancel = nil
				log(fmt.Sprintf("CSV 批量任务结束：成功 %d，失败/取消 %d，状态 %s", ok, fail, taskStatus))
			})
		}()
	}
	fillBatchFromChecked := func() {
		if assetModel == nil {
			return
		}
		ids := assetModel.CheckedIDs()
		if len(ids) == 0 {
			walk.MsgBox(mw, "未勾选资产", "请先在资产表格左侧勾选要批量执行的服务器。", walk.MsgBoxIconWarning)
			return
		}
		batchTargets.SetText(strings.Join(ids, ","))
		showPage(1)
		log(fmt.Sprintf("已将勾选的 %d 台资产填入批量 SSH 目标。", len(ids)))
	}

	err = (MainWindow{AssignTo: &mw, Title: "LinuxOps｜Linux 服务器运维控制台 · " + version.Version, MinSize: Size{Width: 760, Height: 600}, Size: Size{Width: 1100, Height: 760}, Font: Font{Family: "Segoe UI", PointSize: 10}, Layout: VBox{Margins: Margins{Left: 18, Top: 14, Right: 18, Bottom: 14}, Spacing: 10}, Children: []Widget{
		Label{MinSize: Size{Height: 44}, Alignment: AlignHNearVCenter, Background: SolidColorBrush{Color: walk.RGB(25, 28, 34)}, TextColor: walk.RGB(230, 234, 240), Text: fmt.Sprintf("LinuxOps  %s  |  Linux 服务器批量运维平台", version.Version), Font: Font{PointSize: 16, Bold: true}},
		Composite{Background: SolidColorBrush{Color: walk.RGB(25, 28, 34)}, Layout: HBox{Spacing: 10}, Children: []Widget{
			Composite{MinSize: Size{Width: 132}, MaxSize: Size{Width: 132}, Background: SolidColorBrush{Color: walk.RGB(29, 34, 42)}, Layout: VBox{Margins: Margins{Left: 8, Top: 10, Right: 8, Bottom: 10}, Spacing: 8}, Children: []Widget{
				Label{Text: "工作区导航", Background: SolidColorBrush{Color: walk.RGB(29, 34, 42)}, TextColor: walk.RGB(145, 160, 180), Font: Font{PointSize: 9, Bold: true}},
				PushButton{Text: "服务器资产", OnClicked: func() {
					if pageViews[0] != nil {
						showPage(0)
					}
				}},
				PushButton{Text: "批量 SSH", OnClicked: func() {
					if pageViews[1] != nil {
						showPage(1)
					}
				}},
				PushButton{Text: "巡检报告", OnClicked: func() {
					if pageViews[2] != nil {
						showPage(2)
					}
				}},
				PushButton{Text: "实时监控", OnClicked: func() {
					if pageViews[3] != nil {
						showPage(3)
					}
				}},
				PushButton{Text: "文件传输", OnClicked: func() {
					if pageViews[4] != nil {
						showPage(4)
					}
				}},
				PushButton{Text: "软件与服务", OnClicked: func() {
					if pageViews[5] != nil {
						showPage(5)
					}
				}},
				PushButton{Text: "功能状态", OnClicked: func() {
					if pageViews[6] != nil {
						showPage(6)
					}
				}},
			}},
			Composite{Layout: VBox{Spacing: 0}, Children: []Widget{
				Composite{AssignTo: &pageViews[0], Visible: true, Background: SolidColorBrush{Color: walk.RGB(25, 28, 34)}, Layout: VBox{Spacing: 8}, Children: []Widget{
					ScrollView{Background: SolidColorBrush{Color: walk.RGB(25, 28, 34)}, Layout: VBox{Spacing: 8}, Children: []Widget{
						Label{Background: SolidColorBrush{Color: walk.RGB(25, 28, 34)}, TextColor: walk.RGB(230, 234, 240), Text: "服务器资产表（点击行载入；复选框批量选择；凭据用 DPAPI 加密）", Font: Font{Bold: true}},
						Composite{Background: SolidColorBrush{Color: walk.RGB(25, 28, 34)}, Layout: HBox{Spacing: 6}, Children: []Widget{
							Label{Background: SolidColorBrush{Color: walk.RGB(25, 28, 34)}, TextColor: walk.RGB(230, 234, 240), Text: "关键词"}, LineEdit{AssignTo: &assetKeyword, MinSize: Size{Width: 120}}, Label{Background: SolidColorBrush{Color: walk.RGB(25, 28, 34)}, TextColor: walk.RGB(230, 234, 240), Text: "分组"}, LineEdit{AssignTo: &assetGroup, MinSize: Size{Width: 120}},
							PushButton{Text: "筛选", OnClicked: refresh}, PushButton{Text: "清除", OnClicked: func() { assetKeyword.SetText(""); assetGroup.SetText(""); refresh() }},
						}},
						Composite{Background: SolidColorBrush{Color: walk.RGB(25, 28, 34)}, Layout: HBox{Spacing: 6}, Children: []Widget{
							PushButton{Text: "全选", OnClicked: func() { assetModel.SetAllChecked(true) }}, PushButton{Text: "清除勾选", OnClicked: func() { assetModel.SetAllChecked(false) }},
							PushButton{Text: "勾选填入批量 SSH", OnClicked: fillBatchFromChecked},
						}},
						TableView{AssignTo: &assetTable, Model: assetModel, CheckBoxes: true, MultiSelection: true, AlternatingRowBG: true, LastColumnStretched: true, ColumnsSizable: true, ColumnsOrderable: true, MinSize: Size{Height: 210}, Background: SolidColorBrush{Color: walk.RGB(34, 39, 48)}, Columns: assetTableColumns(), OnCurrentIndexChanged: loadSelectedServer},
						Label{Background: SolidColorBrush{Color: walk.RGB(25, 28, 34)}, TextColor: walk.RGB(230, 234, 240), Text: "添加 / 编辑服务器（点击行载入；凭据留空保持，勾选清除）", Font: Font{Bold: true}},
						Composite{Background: SolidColorBrush{Color: walk.RGB(25, 28, 34)}, Layout: Grid{Columns: 4, Spacing: 6}, Children: []Widget{
							Label{Background: SolidColorBrush{Color: walk.RGB(25, 28, 34)}, TextColor: walk.RGB(230, 234, 240), Text: "资产 ID（留空新增）"}, LineEdit{AssignTo: &editID, MinSize: Size{Width: 70}}, Label{Background: SolidColorBrush{Color: walk.RGB(25, 28, 34)}, TextColor: walk.RGB(230, 234, 240), Text: "名称"}, LineEdit{AssignTo: &name, MinSize: Size{Width: 70}},
							Label{Background: SolidColorBrush{Color: walk.RGB(25, 28, 34)}, TextColor: walk.RGB(230, 234, 240), Text: "地址/IP"}, LineEdit{AssignTo: &address, MinSize: Size{Width: 70}}, Label{Background: SolidColorBrush{Color: walk.RGB(25, 28, 34)}, TextColor: walk.RGB(230, 234, 240), Text: "SSH 端口"}, LineEdit{AssignTo: &port, Text: "22", MinSize: Size{Width: 70}},
							Label{Background: SolidColorBrush{Color: walk.RGB(25, 28, 34)}, TextColor: walk.RGB(230, 234, 240), Text: "登录用户"}, LineEdit{AssignTo: &username, Text: "ubuntu", MinSize: Size{Width: 70}}, Label{Background: SolidColorBrush{Color: walk.RGB(25, 28, 34)}, TextColor: walk.RGB(230, 234, 240), Text: "私钥路径"}, LineEdit{AssignTo: &keyPath, MinSize: Size{Width: 70}},
							Label{Background: SolidColorBrush{Color: walk.RGB(25, 28, 34)}, TextColor: walk.RGB(230, 234, 240), Text: "分组"}, LineEdit{AssignTo: &group, MinSize: Size{Width: 70}}, Label{Background: SolidColorBrush{Color: walk.RGB(25, 28, 34)}, TextColor: walk.RGB(230, 234, 240), Text: "凭据状态"}, Label{AssignTo: &credentialStatus, Background: SolidColorBrush{Color: walk.RGB(25, 28, 34)}, TextColor: walk.RGB(230, 234, 240), Text: "未选择资产"},
							Label{Background: SolidColorBrush{Color: walk.RGB(25, 28, 34)}, TextColor: walk.RGB(230, 234, 240), Text: "登录密码"}, LineEdit{AssignTo: &secret, PasswordMode: true, MinSize: Size{Width: 70}}, Label{Background: SolidColorBrush{Color: walk.RGB(25, 28, 34)}, TextColor: walk.RGB(230, 234, 240), Text: "私钥口令"}, LineEdit{AssignTo: &keyPassphrase, PasswordMode: true, MinSize: Size{Width: 70}},
							CheckBox{AssignTo: &clearPassword, Text: "保存时清除密码"}, CheckBox{AssignTo: &clearPassphrase, Text: "保存时清除私钥口令"},
						}},
						Composite{Background: SolidColorBrush{Color: walk.RGB(25, 28, 34)}, Layout: VBox{Spacing: 4}, Children: []Widget{
							Composite{Background: SolidColorBrush{Color: walk.RGB(25, 28, 34)}, Layout: HBox{Spacing: 8}, Children: []Widget{Label{Background: SolidColorBrush{Color: walk.RGB(25, 28, 34)}, TextColor: walk.RGB(230, 234, 240), Text: "CSV 路径"}, LineEdit{AssignTo: &csvPath, MinSize: Size{Width: 100}}}},
							Composite{Background: SolidColorBrush{Color: walk.RGB(25, 28, 34)}, Layout: HBox{Spacing: 8}, Children: []Widget{PushButton{Text: "导入 CSV（自动识别格式并预览）", OnClicked: importServers}, PushButton{Text: "导出资产 CSV", OnClicked: exportServers}, PushButton{Text: "生成 CSV 模板", OnClicked: exportTemplates}}},
							Label{Background: SolidColorBrush{Color: walk.RGB(25, 28, 34)}, TextColor: walk.RGB(230, 234, 240), Text: "自动识别资产 CSV 与主机清单 CSV；不读取或导出凭据。"},
						}},
					}},
					Composite{Background: SolidColorBrush{Color: walk.RGB(29, 34, 42)}, Layout: VBox{Margins: Margins{Left: 8, Top: 7, Right: 8, Bottom: 7}, Spacing: 6}, Children: []Widget{
						Composite{Background: SolidColorBrush{Color: walk.RGB(29, 34, 42)}, Layout: HBox{Spacing: 6}, Children: []Widget{PushButton{Text: "载入选中 / ID", OnClicked: loadServer}, PushButton{Text: "保存新增 / 编辑", OnClicked: addServer}, PushButton{Text: "启用 / 停用", OnClicked: toggleServer}}},
						Composite{Background: SolidColorBrush{Color: walk.RGB(29, 34, 42)}, Layout: HBox{Spacing: 6}, Children: []Widget{PushButton{Text: "删除此 ID", OnClicked: deleteServer}, PushButton{Text: "测试 SSH 连接", OnClicked: testConnection}}},
					}},
				}},
				Composite{AssignTo: &pageViews[1], Visible: false, Background: SolidColorBrush{Color: walk.RGB(25, 28, 34)}, Layout: VBox{Spacing: 8}, Children: []Widget{
					ScrollView{Background: SolidColorBrush{Color: walk.RGB(25, 28, 34)}, Layout: VBox{Spacing: 8}, Children: []Widget{
						Label{Background: SolidColorBrush{Color: walk.RGB(25, 28, 34)}, TextColor: walk.RGB(230, 234, 240), Text: "按本地资产 ID 批量执行（必须指定目标；并发 5，单台超时 15 秒）", Font: Font{Bold: true}},
						Composite{Background: SolidColorBrush{Color: walk.RGB(25, 28, 34)}, Layout: HBox{Spacing: 8}, Children: []Widget{Label{Background: SolidColorBrush{Color: walk.RGB(25, 28, 34)}, TextColor: walk.RGB(230, 234, 240), Text: "资产 ID"}, LineEdit{AssignTo: &batchTargets, MinSize: Size{Width: 150}}, Label{Background: SolidColorBrush{Color: walk.RGB(25, 28, 34)}, TextColor: walk.RGB(230, 234, 240), Text: "命令"}, LineEdit{AssignTo: &command, Text: "hostname && uptime", MinSize: Size{Width: 220}}}},
						Composite{Background: SolidColorBrush{Color: walk.RGB(25, 28, 34)}, Layout: HBox{Spacing: 8}, Children: []Widget{PushButton{Text: "确认并执行", OnClicked: batchRun}, PushButton{Text: "取消当前任务", OnClicked: cancelBatch}, PushButton{Text: "导出任务报告", OnClicked: exportTasks}}},
						Label{Background: SolidColorBrush{Color: walk.RGB(25, 28, 34)}, TextColor: walk.RGB(230, 234, 240), Text: "CSV 清单批量（group,name,host,port,user；临时凭据仅本次使用，不保存）", Font: Font{Bold: true}},
						Composite{Background: SolidColorBrush{Color: walk.RGB(25, 28, 34)}, Layout: Grid{Columns: 2, Spacing: 6}, Children: []Widget{
							Label{Background: SolidColorBrush{Color: walk.RGB(25, 28, 34)}, TextColor: walk.RGB(230, 234, 240), Text: "主机清单 CSV 路径"}, LineEdit{AssignTo: &batchCSVPath},
							Label{Background: SolidColorBrush{Color: walk.RGB(25, 28, 34)}, TextColor: walk.RGB(230, 234, 240), Text: "临时登录密码（可留空）"}, LineEdit{AssignTo: &batchPassword, PasswordMode: true},
							Label{Background: SolidColorBrush{Color: walk.RGB(25, 28, 34)}, TextColor: walk.RGB(230, 234, 240), Text: "临时私钥路径（可留空）"}, LineEdit{AssignTo: &batchKeyPath},
							Label{Background: SolidColorBrush{Color: walk.RGB(25, 28, 34)}, TextColor: walk.RGB(230, 234, 240), Text: "私钥口令（可留空）"}, LineEdit{AssignTo: &batchPassphrase, PasswordMode: true},
							Label{Background: SolidColorBrush{Color: walk.RGB(25, 28, 34)}, TextColor: walk.RGB(230, 234, 240), Text: "CSV 批量并发数（1–100）"}, LineEdit{AssignTo: &batchConcurrency, Text: "10"},
						}},
						Composite{Background: SolidColorBrush{Color: walk.RGB(25, 28, 34)}, Layout: HBox{Spacing: 8}, Children: []Widget{PushButton{Text: "CSV 清单执行", OnClicked: batchRunCSV}, PushButton{Text: "取消当前任务", OnClicked: cancelBatch}, PushButton{Text: "导出任务报告", OnClicked: exportTasks}}},
						Label{Background: SolidColorBrush{Color: walk.RGB(25, 28, 34)}, TextColor: walk.RGB(230, 234, 240), Text: "任务输出 / 逐台结果", Font: Font{Bold: true}}, TextEdit{AssignTo: &taskLog, ReadOnly: true, VScroll: true, HScroll: true, MinSize: Size{Height: 240}, Font: Font{Family: "Consolas", PointSize: 9}},
					}},
				}},
				Composite{AssignTo: &pageViews[2], Visible: false, Background: SolidColorBrush{Color: walk.RGB(25, 28, 34)}, Layout: VBox{Spacing: 8}, Children: []Widget{ScrollView{Layout: VBox{Spacing: 8}, Children: []Widget{
					Label{Background: SolidColorBrush{Color: walk.RGB(25, 28, 34)}, TextColor: walk.RGB(230, 234, 240), Text: "输入资产 ID、名称或 IP；执行只读巡检。"}, Composite{Background: SolidColorBrush{Color: walk.RGB(25, 28, 34)}, Layout: HBox{Spacing: 8}, Children: []Widget{Label{Background: SolidColorBrush{Color: walk.RGB(25, 28, 34)}, TextColor: walk.RGB(230, 234, 240), Text: "目标服务器"}, LineEdit{AssignTo: &inspectID, MinSize: Size{Width: 150}}, PushButton{Text: "开始巡检", OnClicked: inspectOne}, PushButton{Text: "批量巡检", OnClicked: inspectBatch}, PushButton{Text: "停止巡检", OnClicked: func() {
						if inspectionCancel != nil {
							inspectionCancel()
						}
					}}}}, Composite{Background: SolidColorBrush{Color: walk.RGB(25, 28, 34)}, Layout: HBox{Spacing: 8}, Children: []Widget{PushButton{Text: "导出 CSV 报告", OnClicked: exportInspection}, PushButton{Text: "导出 HTML 报告", OnClicked: exportInspectionHTML}}}, TextEdit{AssignTo: &inspectionOut, ReadOnly: true, VScroll: true, HScroll: true, Font: Font{Family: "Consolas", PointSize: 9}},
				}}}},
				Composite{AssignTo: &pageViews[3], Visible: false, Background: SolidColorBrush{Color: walk.RGB(25, 28, 34)}, Layout: VBox{Spacing: 8}, Children: []Widget{ScrollView{Layout: VBox{Spacing: 8}, Children: []Widget{
					Label{Background: SolidColorBrush{Color: walk.RGB(25, 28, 34)}, TextColor: walk.RGB(230, 234, 240), Text: "手动/自动轮询：CPU、内存、Swap、磁盘、负载、运行时间与网络流量。"}, Composite{Background: SolidColorBrush{Color: walk.RGB(25, 28, 34)}, Layout: HBox{Spacing: 8}, Children: []Widget{Label{Background: SolidColorBrush{Color: walk.RGB(25, 28, 34)}, TextColor: walk.RGB(230, 234, 240), Text: "目标（逗号分隔）"}, LineEdit{AssignTo: &monitorID, MinSize: Size{Width: 150}}, Label{Background: SolidColorBrush{Color: walk.RGB(25, 28, 34)}, TextColor: walk.RGB(230, 234, 240), Text: "间隔秒"}, LineEdit{AssignTo: &monitorInterval, Text: "10", MinSize: Size{Width: 56}}, PushButton{Text: "单机采样", OnClicked: monitorOne}, PushButton{Text: "批量概览采样", OnClicked: monitorOverview}}}, Composite{Background: SolidColorBrush{Color: walk.RGB(25, 28, 34)}, Layout: HBox{Spacing: 8}, Children: []Widget{PushButton{Text: "停止批量采样", OnClicked: stopOverview}, PushButton{Text: "开始单机自动监控", OnClicked: startMonitor}, PushButton{Text: "停止单机监控", OnClicked: stopMonitor}}}, TextEdit{AssignTo: &monitorOut, ReadOnly: true, VScroll: true, Font: Font{Family: "Consolas", PointSize: 10}},
				}}}},
				Composite{AssignTo: &pageViews[4], Visible: false, Background: SolidColorBrush{Color: walk.RGB(25, 28, 34)}, Layout: VBox{Spacing: 8}, Children: []Widget{ScrollView{Layout: VBox{Spacing: 8}, Children: []Widget{
					Label{Background: SolidColorBrush{Color: walk.RGB(25, 28, 34)}, TextColor: walk.RGB(230, 234, 240), Text: "SFTP 上传/下载：填写目标服务器 ID/名称/IP 及完整路径。"}, Composite{Background: SolidColorBrush{Color: walk.RGB(25, 28, 34)}, Layout: Grid{Columns: 2, Spacing: 8}, Children: []Widget{Label{Background: SolidColorBrush{Color: walk.RGB(25, 28, 34)}, TextColor: walk.RGB(230, 234, 240), Text: "目标服务器"}, LineEdit{AssignTo: &transferID}, Label{Background: SolidColorBrush{Color: walk.RGB(25, 28, 34)}, TextColor: walk.RGB(230, 234, 240), Text: "本地文件路径"}, LineEdit{AssignTo: &localPath}, Label{Background: SolidColorBrush{Color: walk.RGB(25, 28, 34)}, TextColor: walk.RGB(230, 234, 240), Text: "远程文件路径"}, LineEdit{AssignTo: &remotePath}}}, Composite{Background: SolidColorBrush{Color: walk.RGB(25, 28, 34)}, Layout: HBox{Spacing: 8}, Children: []Widget{PushButton{Text: "上传到服务器", OnClicked: func() { transfer(true) }}, PushButton{Text: "从服务器下载", OnClicked: func() { transfer(false) }}}}, TextEdit{AssignTo: &transferOut, ReadOnly: true, VScroll: true},
				}}}},
				Composite{AssignTo: &pageViews[5], Visible: false, Background: SolidColorBrush{Color: walk.RGB(25, 28, 34)}, Layout: VBox{Spacing: 8}, Children: []Widget{ScrollView{Layout: VBox{Spacing: 8}, Children: []Widget{
					Label{Background: SolidColorBrush{Color: walk.RGB(25, 28, 34)}, TextColor: walk.RGB(230, 234, 240), Text: "目标可填多个 ID/名称/IP（逗号分隔）；批量并发 5；重启需双重确认；远端需 sudo -n。"}, Composite{Background: SolidColorBrush{Color: walk.RGB(25, 28, 34)}, Layout: Grid{Columns: 2, Spacing: 8}, Children: []Widget{Label{Background: SolidColorBrush{Color: walk.RGB(25, 28, 34)}, TextColor: walk.RGB(230, 234, 240), Text: "目标服务器"}, LineEdit{AssignTo: &opsID}, Label{Background: SolidColorBrush{Color: walk.RGB(25, 28, 34)}, TextColor: walk.RGB(230, 234, 240), Text: "软件包名"}, LineEdit{AssignTo: &packageName}, Label{Background: SolidColorBrush{Color: walk.RGB(25, 28, 34)}, TextColor: walk.RGB(230, 234, 240), Text: "服务名"}, LineEdit{AssignTo: &serviceName}}}, Composite{Background: SolidColorBrush{Color: walk.RGB(25, 28, 34)}, Layout: HBox{Spacing: 6}, Children: []Widget{PushButton{Text: "安装软件包", OnClicked: installPackage}, PushButton{Text: "批量安装", OnClicked: func() { batchOps(false) }}, PushButton{Text: "批量重启服务器…", OnClicked: func() { batchOps(true) }}, PushButton{Text: "停止批量任务", OnClicked: func() {
						if opsBatchCancel != nil {
							opsBatchCancel()
						}
					}}}}, Composite{Background: SolidColorBrush{Color: walk.RGB(25, 28, 34)}, Layout: HBox{Spacing: 6}, Children: []Widget{PushButton{Text: "服务状态", OnClicked: func() { serviceAction("status") }}, PushButton{Text: "启动", OnClicked: func() { serviceAction("start") }}, PushButton{Text: "停止", OnClicked: func() { serviceAction("stop") }}, PushButton{Text: "重启服务", OnClicked: func() { serviceAction("restart") }}, PushButton{Text: "重启服务器…", OnClicked: reboot}}}, TextEdit{AssignTo: &opsOut, ReadOnly: true, VScroll: true},
				}}}},
				Composite{AssignTo: &pageViews[6], Visible: false, Background: SolidColorBrush{Color: walk.RGB(25, 28, 34)}, Layout: VBox{Spacing: 8}, Children: []Widget{ScrollView{Background: SolidColorBrush{Color: walk.RGB(25, 28, 34)}, Layout: VBox{Spacing: 10}, Children: []Widget{
					Label{Background: SolidColorBrush{Color: walk.RGB(25, 28, 34)}, TextColor: walk.RGB(230, 234, 240), Text: version.String(), Font: Font{Bold: true}},
					Label{Background: SolidColorBrush{Color: walk.RGB(25, 28, 34)}, TextColor: walk.RGB(230, 234, 240), Text: version.Detail()},
					Label{Background: SolidColorBrush{Color: walk.RGB(25, 28, 34)}, TextColor: walk.RGB(230, 234, 240), Text: "资产：表格排序/筛选/勾选、凭据状态与清除、DPAPI 加密、known_hosts 严格校验。", Font: Font{Bold: true}},
					Label{Background: SolidColorBrush{Color: walk.RGB(25, 28, 34)}, TextColor: walk.RGB(230, 234, 240), Text: "批量：资产 ID 与 CSV 清单批量 SSH，并发限制、单台超时、取消与逐台结果。"},
					Label{Background: SolidColorBrush{Color: walk.RGB(25, 28, 34)}, TextColor: walk.RGB(230, 234, 240), Text: "巡检与监控：单机/批量巡检与报告、单机/多机监控、自动轮询与失败退避。"},
					Label{Background: SolidColorBrush{Color: walk.RGB(25, 28, 34)}, TextColor: walk.RGB(230, 234, 240), Text: "多机监控最多 500 台、并发 5、可取消；采样历史仅保存在当前会话。"},
					Label{Background: SolidColorBrush{Color: walk.RGB(25, 28, 34)}, TextColor: walk.RGB(230, 234, 240), Text: "运维：SFTP 原子传输、APT/DNF 安装、systemd 服务操作、重启双重确认。"},
					Label{Background: SolidColorBrush{Color: walk.RGB(25, 28, 34)}, TextColor: walk.RGB(230, 234, 240), Text: "安全：未知 SSH 指纹不自动信任；批量执行前需确认；关闭窗口会请求取消任务。"},
				}}}},
			}}}},
		Label{AssignTo: &status, Background: SolidColorBrush{Color: walk.RGB(20, 23, 29)}, TextColor: walk.RGB(150, 160, 174), Text: "正在加载资产...", Font: Font{Family: "Segoe UI", PointSize: 9}},
	}}).Create()
	if err != nil {
		walk.MsgBox(nil, "LinuxOps 启动失败", err.Error(), walk.MsgBoxIconError)
		return
	}
	// Explicitly enable the native resize frame and maximize/minimize buttons.
	// 1100x760 remains only the preferred initial size; users can freely resize the window.
	setResizableWindow(mw.Handle())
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
	// Keep the first-run window inside conservative desktop bounds. Some CI/Wine
	// environments report a virtual screen larger than the visible desktop.
	width, height := 1100, 760
	if screenW > 0 && width > screenW-24 {
		width = screenW - 24
	}
	if screenH > 0 && height > screenH-64 {
		height = screenH - 64
	}
	if width < 580 {
		width = 580
	}
	if height < 480 {
		height = 480
	}
	x, y := 12, 12
	_ = mw.SetBoundsPixels(walk.Rectangle{X: x, Y: y, Width: width, Height: height})
	applyDarkTheme(mw,
		[]*walk.LineEdit{inspectID, monitorID, monitorInterval, transferID, localPath, remotePath, opsID, packageName, serviceName, name, address, port, username, keyPath, keyPassphrase, group, secret, command, editID, csvPath, batchTargets, assetKeyword, assetGroup, batchCSVPath, batchPassword, batchKeyPath, batchPassphrase, batchConcurrency},
		[]*walk.TextEdit{taskLog, inspectionOut, monitorOut, transferOut, opsOut},
		[]*walk.TableView{assetTable},
		[]*walk.CheckBox{clearPassword, clearPassphrase})
	refresh()
	log("LinuxOps 工作台已启动：" + version.String() + "。首次连接前，请先通过可信渠道核验服务器指纹并写入 known_hosts。")
	mw.Run()
}
