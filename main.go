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
	var pages *walk.TabWidget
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
					found = true
					break
				}
			}
			if !found {
				walk.MsgBox(mw, "目标不存在", "找不到服务器资产："+token, walk.MsgBoxIconWarning)
				return
			}
		}
		if len(servers) == 0 {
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
			var target model.Server
			for _, v := range store.Snapshot().Servers {
				if v.ID == strings.TrimSpace(id) || v.Name == strings.TrimSpace(id) || v.Address == strings.TrimSpace(id) {
					target = v
					break
				}
			}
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
		b.WriteString("\\r\\n\\r\\n最近采样记录（最多 10 条，当前会话内保存）\\r\\n")
		b.WriteString("时间                 CPU     内存    磁盘    Load\\r\\n")
		for _, item := range items {
			fmt.Fprintf(&b, "%s  %5.1f%%  %5.1f%%  %5.1f%%  %.2f\\r\\n", item.At.Format("15:04:05"), item.CPUPercent, item.MemoryPercent, item.DiskPercent, item.Load1)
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
					found = true
					break
				}
			}
			if !found {
				walk.MsgBox(mw, "目标不存在", "找不到服务器资产："+token, walk.MsgBoxIconWarning)
				return
			}
		}
		if len(servers) == 0 {
			return
		}
		if len(servers) > 500 {
			walk.MsgBox(mw, "目标数量超限", "单次监控最多选择 500 台服务器。", walk.MsgBoxIconWarning)
			return
		}
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
		overviewCancel = cancel
		monitorOut.SetText(fmt.Sprintf("批量监控采样中：%d 台目标，并发上限 5；单台超时 12 秒。\\r\\n", len(servers)))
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
			fmt.Fprintf(&out, "批量监控采样完成：目标 %d 台\\r\\n", len(results))
			fmt.Fprintf(&out, "%-20s %-22s %-9s %-8s %-8s %-8s %-8s %s\\r\\n", "服务器", "地址", "状态", "CPU", "内存", "Swap", "磁盘", "Load")
			for _, result := range results {
				if result.Err != nil {
					failed++
					fmt.Fprintf(&out, "%-20s %-22s %-9s %s\\r\\n", result.Server.Name, result.Server.Address, "离线/失败", secure.Redact(result.Err.Error()))
					continue
				}
				ok++
				m := result.Metric
				fmt.Fprintf(&out, "%-20s %-22s %-9s %-7.1f%% %-7.1f%% %-7.1f%% %-7.1f%% %.2f\\r\\n", result.Server.Name, result.Server.Address, "在线", m.CPUPercent, m.MemoryPercent, m.SwapPercent, m.DiskPercent, m.Load1)
			}
			fmt.Fprintf(&out, "\\r\\n汇总：在线 %d 台，失败/停用 %d 台；采样时间：%s", ok, failed, time.Now().Format("2006-01-02 15:04:05"))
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
			monitorOut.AppendText("\\r\\n已请求停止批量监控采样。")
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
		seconds := 10
		if strings.TrimSpace(monitorInterval.Text()) != "" {
			if _, e := fmt.Sscanf(monitorInterval.Text(), "%d", &seconds); e != nil || seconds < 5 || seconds > 300 {
				walk.MsgBox(mw, "采样间隔无效", "自动采样间隔必须为 5–300 秒。", walk.MsgBoxIconWarning)
				return
			}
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
					syncUI(func() { monitorCancel = nil; monitorOut.AppendText("\\r\\n自动监控已停止。") })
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
						msg := fmt.Sprintf("采样时间：%s\\r\\nCPU：%.1f%%\\r\\n内存：%.1f%%\\r\\nSwap：%.1f%%\\r\\n根分区：%.1f%%\\r\\nLoad 1m：%.2f\\r\\n运行时间：%s 秒\\r\\n网络累计接收：%d bytes\\r\\n网络累计发送：%d bytes\\r\\n\\r\\n正常轮询间隔：%d 秒", m.At.Format("2006-01-02 15:04:05"), m.CPUPercent, m.MemoryPercent, m.SwapPercent, m.DiskPercent, m.Load1, m.Uptime, m.RXBytes, m.TXBytes, seconds) + formatMonitorHistory()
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
								monitorOut.SetText(fmt.Sprintf("采样失败：%s\\r\\n连续失败：%d 次\\r\\n下次重试：%s", errText, failCount, delay))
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
							monitorOut.SetText(fmt.Sprintf("连接失败：%s\\r\\n连续失败：%d 次\\r\\n下次重试：%s", errText, failCount, delay))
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
	addServer := func() {
		p := 22
		if strings.TrimSpace(port.Text()) != "" {
			if _, e := fmt.Sscanf(port.Text(), "%d", &p); e != nil || p < 1 || p > 65535 {
				walk.MsgBox(mw, "输入错误", "SSH 端口必须为 1–65535", walk.MsgBoxIconWarning)
				return
			}
		}
		id := strings.TrimSpace(editID.Text())
		if id == "" {
			id = fmt.Sprintf("srv-%d", time.Now().UnixNano())
		}
		enabled := true
		for _, existing := range store.Snapshot().Servers {
			if existing.ID == id {
				enabled = existing.Enabled
				break
			}
		}
		s := model.Server{ID: id, Name: strings.TrimSpace(name.Text()), Address: strings.TrimSpace(address.Text()), Username: strings.TrimSpace(username.Text()), Port: p, KeyPath: strings.TrimSpace(keyPath.Text()), Group: strings.TrimSpace(group.Text()), Enabled: enabled}
		if s.Name == "" || s.Address == "" || s.Username == "" {
			walk.MsgBox(mw, "输入错误", "名称、地址和用户名不能为空", walk.MsgBoxIconWarning)
			return
		}
		if strings.TrimSpace(secret.Text()) != "" {
			if e := vault.Set(s.ID, secret.Text()); e != nil {
				walk.MsgBox(mw, "凭据保存失败", e.Error(), walk.MsgBoxIconError)
				return
			}
		}
		store.UpsertServer(s)
		secret.SetText("")
		editID.SetText("")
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
	loadServer := func() {
		id := strings.TrimSpace(editID.Text())
		if id == "" {
			walk.MsgBox(mw, "提示", "请先填写服务器资产 ID", walk.MsgBoxIconWarning)
			return
		}
		for _, v := range store.Snapshot().Servers {
			if v.ID == id {
				name.SetText(v.Name)
				address.SetText(v.Address)
				port.SetText(fmt.Sprint(v.Port))
				username.SetText(v.Username)
				keyPath.SetText(v.KeyPath)
				group.SetText(v.Group)
				secret.SetText("")
				log("已载入资产编辑表单：" + id + "（密码不会回显）")
				return
			}
		}
		walk.MsgBox(mw, "未找到", "没有这个资产 ID", walk.MsgBoxIconWarning)
	}
	deleteServer := func() {
		id := strings.TrimSpace(editID.Text())
		if id == "" {
			walk.MsgBox(mw, "提示", "请在编辑/删除 ID 中填写服务器资产 ID", walk.MsgBoxIconWarning)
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
		if e := vault.Delete(id); e != nil && !os.IsNotExist(e) {
			log("资产已删除，但清理凭据失败：" + e.Error())
		}
		editID.SetText("")
		refresh()
		log("已删除资产及其本地凭据：" + id)
	}
	toggleServer := func() {
		id := strings.TrimSpace(editID.Text())
		if id == "" {
			walk.MsgBox(mw, "提示", "请先填写服务器资产 ID", walk.MsgBoxIconWarning)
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
				state := "已停用"
				if v.Enabled {
					state = "已启用"
				}
				log("服务器 " + id + " " + state)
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
		servers, e := storage.ImportCSV(path)
		if e != nil {
			walk.MsgBox(mw, "导入失败", e.Error(), walk.MsgBoxIconError)
			return
		}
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
		if len(conflicts) > 0 {
			preview := strings.Join(conflicts, ", ")
			if len(conflicts) > 10 {
				preview = strings.Join(conflicts[:10], ", ") + fmt.Sprintf(" 等，共 %d 个", len(conflicts))
			}
			if walk.MsgBox(mw, "确认覆盖已有资产", "CSV 中存在已登记的资产 ID：\r\n"+preview+"\r\n\r\n继续将覆盖这些资产的连接信息，是否继续？", walk.MsgBoxOKCancel|walk.MsgBoxIconWarning) != walk.DlgCmdOK {
				return
			}
		}
		for _, v := range servers {
			store.UpsertServer(v)
		}
		if e = store.Save(); e != nil {
			walk.MsgBox(mw, "保存失败", e.Error(), walk.MsgBoxIconError)
			return
		}
		refresh()
		log(fmt.Sprintf("CSV 导入完成：%d 台；不会导入密码/私钥内容", len(servers)))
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
	cancelBatch := func() {
		if batchCancel == nil {
			return
		}
		batchCancel()
		log("已请求取消当前批量任务；正在等待各 SSH 会话关闭。")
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
		requested := make([]string, 0)
		seenTargets := map[string]bool{}
		for _, id := range strings.Split(rawTargets, ",") {
			id = strings.TrimSpace(id)
			if id != "" && !seenTargets[id] {
				requested = append(requested, id)
				seenTargets[id] = true
			}
		}
		all := store.Snapshot().Servers
		servers := make([]model.Server, 0, len(requested))
		for _, id := range requested {
			found := false
			for _, v := range all {
				if v.ID == id {
					found = true
					if !v.Enabled {
						walk.MsgBox(mw, "目标已停用", "服务器 "+id+" 已停用，不能执行。", walk.MsgBoxIconWarning)
						return
					}
					servers = append(servers, v)
					break
				}
			}
			if !found {
				walk.MsgBox(mw, "目标不存在", "找不到服务器资产 ID："+id, walk.MsgBoxIconWarning)
				return
			}
		}
		if len(servers) == 0 {
			walk.MsgBox(mw, "提示", "没有有效目标", walk.MsgBoxIconWarning)
			return
		}
		if walk.MsgBox(mw, "确认批量执行", fmt.Sprintf("目标 %d 台（仅限明确填写的资产 ID）\r\n\r\n命令：\r\n%s\r\n\r\n请确认命令安全且目标正确。", len(servers), cmd), walk.MsgBoxOKCancel|walk.MsgBoxIconWarning) != walk.DlgCmdOK {
			return
		}
		startedAt := time.Now()
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
		batchCancel = cancel
		log(fmt.Sprintf("开始批量任务，目标 %d 台，并发上限 5", len(servers)))
		go func() {
			defer cancel()
			results := batch.Runner{Concurrency: 5, Timeout: 15 * time.Second}.Execute(ctx, servers, cmd, func(s model.Server) string { v, _ := vault.Get(s.ID); return v })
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

	err = (MainWindow{AssignTo: &mw, Title: "LinuxOps｜Linux 服务器运维控制台", MinSize: Size{Width: 680, Height: 500}, Size: Size{Width: 760, Height: 600}, Font: Font{Family: "Segoe UI", PointSize: 10}, Layout: VBox{Margins: Margins{Left: 18, Top: 14, Right: 18, Bottom: 14}, Spacing: 10}, Children: []Widget{
		Label{MinSize: Size{Height: 44}, Alignment: AlignHNearVCenter, Background: SolidColorBrush{Color: walk.RGB(25, 28, 34)}, TextColor: walk.RGB(230, 234, 240), Text: "LINUXOPS   |   Linux 服务器批量运维平台  /  Ubuntu 优先适配", Font: Font{PointSize: 18, Bold: true}},
		Composite{Background: SolidColorBrush{Color: walk.RGB(25, 28, 34)}, Layout: HBox{Spacing: 10}, Children: []Widget{
			Composite{MinSize: Size{Width: 78, Height: 54}, Background: SolidColorBrush{Color: walk.RGB(34, 39, 48)}, Layout: VBox{Margins: Margins{Left: 12, Top: 8, Right: 8, Bottom: 8}, Spacing: 3}, Children: []Widget{Label{Background: SolidColorBrush{Color: walk.RGB(34, 39, 48)}, TextColor: walk.RGB(150, 160, 174), Text: "服务器总数"}, Label{AssignTo: &metricTotal, Background: SolidColorBrush{Color: walk.RGB(34, 39, 48)}, TextColor: walk.RGB(240, 243, 247), Text: "0", Font: Font{PointSize: 18, Bold: true}}}},
			Composite{MinSize: Size{Width: 132, Height: 62}, Background: SolidColorBrush{Color: walk.RGB(34, 39, 48)}, Layout: VBox{Margins: Margins{Left: 12, Top: 8, Right: 8, Bottom: 8}, Spacing: 3}, Children: []Widget{Label{Background: SolidColorBrush{Color: walk.RGB(34, 39, 48)}, TextColor: walk.RGB(150, 160, 174), Text: "已启用"}, Label{AssignTo: &metricEnabled, Background: SolidColorBrush{Color: walk.RGB(34, 39, 48)}, TextColor: walk.RGB(80, 190, 140), Text: "0", Font: Font{PointSize: 18, Bold: true}}}},
			Composite{MinSize: Size{Width: 132, Height: 62}, Background: SolidColorBrush{Color: walk.RGB(34, 39, 48)}, Layout: VBox{Margins: Margins{Left: 12, Top: 8, Right: 8, Bottom: 8}, Spacing: 3}, Children: []Widget{Label{Background: SolidColorBrush{Color: walk.RGB(34, 39, 48)}, TextColor: walk.RGB(150, 160, 174), Text: "已停用"}, Label{AssignTo: &metricDisabled, Background: SolidColorBrush{Color: walk.RGB(34, 39, 48)}, TextColor: walk.RGB(235, 170, 90), Text: "0", Font: Font{PointSize: 18, Bold: true}}}},
			Composite{MinSize: Size{Width: 112, Height: 54}, Background: SolidColorBrush{Color: walk.RGB(34, 39, 48)}, Layout: VBox{Margins: Margins{Left: 12, Top: 8, Right: 8, Bottom: 8}, Spacing: 3}, Children: []Widget{Label{Background: SolidColorBrush{Color: walk.RGB(34, 39, 48)}, TextColor: walk.RGB(150, 160, 174), Text: "安全保护"}, Label{AssignTo: &metricSecurity, Background: SolidColorBrush{Color: walk.RGB(34, 39, 48)}, TextColor: walk.RGB(100, 180, 230), Text: "DPAPI / SSH 指纹校验", Font: Font{PointSize: 10, Bold: true}}}},
		}},
		Composite{Background: SolidColorBrush{Color: walk.RGB(25, 28, 34)}, Layout: HBox{Spacing: 10}, Children: []Widget{
			Composite{MinSize: Size{Width: 132}, MaxSize: Size{Width: 132}, Background: SolidColorBrush{Color: walk.RGB(29, 34, 42)}, Layout: VBox{Margins: Margins{Left: 8, Top: 10, Right: 8, Bottom: 10}, Spacing: 8}, Children: []Widget{
				Label{Text: "工作区导航", Background: SolidColorBrush{Color: walk.RGB(29, 34, 42)}, TextColor: walk.RGB(145, 160, 180), Font: Font{PointSize: 9, Bold: true}},
				PushButton{Text: "▣  服务器资产", OnClicked: func() { if pages != nil { _ = pages.SetCurrentIndex(0) } }},
				PushButton{Text: "⌘  批量 SSH", OnClicked: func() { if pages != nil { _ = pages.SetCurrentIndex(1) } }},
				PushButton{Text: "▤  巡检报告", OnClicked: func() { if pages != nil { _ = pages.SetCurrentIndex(2) } }},
				PushButton{Text: "◉  实时监控", OnClicked: func() { if pages != nil { _ = pages.SetCurrentIndex(3) } }},
				PushButton{Text: "⇅  文件传输", OnClicked: func() { if pages != nil { _ = pages.SetCurrentIndex(4) } }},
				PushButton{Text: "⚙  软件与服务", OnClicked: func() { if pages != nil { _ = pages.SetCurrentIndex(5) } }},
				PushButton{Text: "☷  功能状态", OnClicked: func() { if pages != nil { _ = pages.SetCurrentIndex(6) } }},
			}},
			TabWidget{AssignTo: &pages, Background: SolidColorBrush{Color: walk.RGB(25, 28, 34)}, ContentMargins: Margins{Left: 12, Top: 12, Right: 12, Bottom: 12}, Pages: []TabPage{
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
		}}}},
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
	// Keep the first-run window inside conservative desktop bounds. Some CI/Wine
	// environments report a virtual screen larger than the visible desktop.
	width, height := 760, 600
	if screenW > 0 && width > screenW-24 { width = screenW-24 }
	if screenH > 0 && height > screenH-64 { height = screenH-64 }
	if width < 640 { width = 640 }
	if height < 480 { height = 480 }
	x, y := 12, 12
	_ = mw.SetBoundsPixels(walk.Rectangle{X: x, Y: y, Width: width, Height: height})
	hideTabHeaders(pages)
	applyDarkTheme(mw, []*walk.LineEdit{inspectID, monitorID, monitorInterval, transferID, localPath, remotePath, opsID, packageName, serviceName, name, address, port, username, keyPath, group, secret, command, editID, csvPath, batchTargets, assetKeyword, assetGroup}, []*walk.TextEdit{inventory, taskLog, inspectionOut, monitorOut, transferOut, opsOut})
	refresh()
	log("LinuxOps 工作台已启动。首次连接前，请先通过可信渠道核验服务器指纹并写入 known_hosts。")
	mw.Run()
}

// hideTabHeaders keeps TabWidget's page management while letting the custom
// workspace sidebar be the only visible navigation. The native tab buttons are
// reduced to a one-pixel strip; page switching still uses SetCurrentIndex.
func hideTabHeaders(pages *walk.TabWidget) {
	if pages == nil || pages.Handle() == 0 {
		return
	}
	user32 := syscall.NewLazyDLL("user32.dll")
	getStyle := user32.NewProc("GetWindowLongPtrW")
	setStyle := user32.NewProc("SetWindowLongPtrW")
	sendMessage := user32.NewProc("SendMessageW")
	setWindowPos := user32.NewProc("SetWindowPos")
	hwnd := uintptr(pages.Handle())
	gwlStyle := ^uintptr(15) // GWL_STYLE (-16)
	style, _, _ := getStyle.Call(hwnd, gwlStyle)
	if style == 0 {
		return
	}
	// TCS_BUTTONS | TCS_FIXEDWIDTH, then shrink each tab item to 1x1.
	style |= 0x0100 | 0x0400
	setStyle.Call(hwnd, gwlStyle, style)
	// TCM_SETITEMSIZE = WM_USER + 41; MAKELONG(1, 1).
	sendMessage.Call(hwnd, 0x1329, 0, 0x00010001)
	// SWP_NOSIZE | SWP_NOMOVE | SWP_NOZORDER | SWP_FRAMECHANGED.
	setWindowPos.Call(hwnd, 0, 0, 0, 0, 0, 0x0027)
}

// applyDarkTheme enables the Windows dark title bar and requests dark common-control
// rendering on supported Windows 10/11 builds. Unsupported controls retain their
// system rendering rather than being forced into unreadable custom colors.
func applyDarkTheme(mw *walk.MainWindow, lineEdits []*walk.LineEdit, textEdits []*walk.TextEdit) {
	if mw == nil {
		return
	}
	background, err := walk.NewSolidColorBrush(walk.RGB(25, 28, 34))
	if err == nil { mw.SetBackground(background) }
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
			if edit != nil { edit.SetBackground(controlBackground); edit.SetTextColor(walk.RGB(235, 238, 242)) }
		}
		for _, edit := range textEdits {
			if edit != nil { edit.SetBackground(controlBackground); edit.SetTextColor(walk.RGB(235, 238, 242)) }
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
