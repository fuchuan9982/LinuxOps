# LinuxOps Go 版架构与重构说明

## 目标

将 LinuxOps 统一为 Go 实现的 Windows 原生桌面程序，交付单个 `LinuxOps.exe`；重点支持 Ubuntu，同时兼容 Debian/Rocky 等主流 Linux。设计目标为管理约 100–500 台服务器，所有批量任务必须限并发、有超时、可取消并保存逐台结果。

## 当前架构

- `main.go`（Windows 构建标签）：应用入口、状态装配、页面布局与事件绑定，已接入 `internal/app` 的纯逻辑函数。
- `ui_table_windows.go`：资产 `TableView` 模型（`TableModel`/`ItemChecker`/`Sorter`），按资产 ID 保持跨筛选/排序的勾选状态。
- `ui_theme_windows.go`：Windows 深色标题栏/控件主题、滚动条主题、窗口缩放边框设置。
- `internal/app`（不依赖 Walk，可跨平台测试）：端口/采样间隔校验、资产构建、筛选排序、目标解析、凭据状态/保存/清除生命周期。
- `internal/sshclient`：唯一 SSH 连接和命令实现，支持密码/加密私钥、严格 `known_hosts`、连接握手和命令上下文取消。
- `internal/batch`：批量 SSH 执行器，限并发、按服务器尝试超时、上下文取消、保持输入顺序与逐台结果。
- `internal/hosts`：主机清单 CSV 解析、敏感列检查、稳定的 `ToServers` 转换。
- `internal/storage`：资产/任务 JSON 状态与统一 CSV 自动识别、模板、导入/导出。
- `internal/secure`：Windows DPAPI 凭据库、凭据存在性检查与日志脱敏。
- `internal/sftp`：SFTP 上传/下载的临时文件、原子替换、失败清理和上下文取消。
- `internal/inspection`、`internal/monitor`、`internal/ops`、`internal/report`：巡检、监控采样、软件/systemd 运维和报告。
- `internal/pathutil`：跨平台 `~` 路径展开。
- `internal/version`：通过 ldflags 注入的版本/提交/构建时间，在界面和 Release 构建中使用。
- `internal/integration`（`integration` 构建标签）：本地真实 `sshd` 的端到端 SSH/SFTP 测试。

旧的重复 SSH 适配层 `internal/sshx` 已删除；批量执行统一使用 `internal/sshclient` 与 `internal/batch.Runner`。

## 构建与发布

- 日常检查：`.github/workflows/go-windows.yml`，在 `push`/`pull_request` 到 `main` 时执行 quality、真实 SSH/SFTP integration 和 Windows build/smoke 三个任务。
- 发行流程：推送 `v*` 标签触发 `.github/workflows/release.yml`，验证后构建带版本信息的 `dist/LinuxOps.exe`，生成 `dist/SHA256SUMS.txt` 并调用 `gh release create/upload` 发布。
- 版本注入示例：

```bash
go build -trimpath -ldflags "-s -w -H windowsgui \
  -X github.com/fuchuan9982/LinuxOps/internal/version.Version=0.2.0 \
  -X github.com/fuchuan9982/LinuxOps/internal/version.Commit=<short-sha> \
  -X github.com/fuchuan9982/LinuxOps/internal/version.BuildDate=<UTC>" \
  -o LinuxOps.exe .
```

- 本地可执行 `go test ./...`、`go test -race ./...`、`go vet ./...` 和 `GOOS=windows GOARCH=amd64 go build ...` 做交叉检查。

## 安全要求

- 严格校验 SSH 主机密钥，未知或不匹配指纹默认拒绝。
- 不把密码、私钥口令或令牌写入资产 JSON、CSV、日志或 Git；凭据只存 Windows DPAPI 凭据库。
- 批量命令、软件安装、服务变更、重启等操作必须明确目标并确认；重启需二次确认。
- 批量操作必须有并发上限、单台超时、总时限、取消和逐台结果记录。

## 验收边界

GitHub Actions 的交叉编译、启动冒烟、窗口尺寸检查、截图、DPAPI 单测和本机真实 OpenSSH 集成测试都是自动化验证，**不等于**真实 Windows 10/11 物理机人工交互验收、4 小时长稳测试或 100–500 台真实主机压测已通过。这些项目需要在目标环境单独执行并记录结果。
