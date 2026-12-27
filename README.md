# LinuxOps｜Linux 服务器批量运维工具

LinuxOps 是一个 **Windows x64 原生桌面程序**，最终交付为单个可双击运行的 `LinuxOps.exe`。程序使用 Go 和 Walk 原生控件编译，不要求用户电脑预装 Python、Java 或浏览器运行环境。

## 当前开发状态

当前为 **v0.2.0 预览发行版 / 持续验收阶段**，不是已完成全部生产验收的发行版。代码、自动化测试和 GitHub Release 流程已接入；真实物理 Windows 机交互、4 小时长稳和 100–500 台真实主机压测仍明确列为未验收项（见下文）。

### 已接入的功能

- **Windows 原生 GUI**：七个工作区页面（服务器资产、批量 SSH、巡检报告、实时监控、文件传输、软件与服务、功能状态）；左侧纯文字导航；主窗口默认 1100×760，最小 760×600，支持边框拖动缩放、最大化和页面滚动。
- **服务器资产表格**：`TableView` 表格展示名称、ID、地址、端口、用户、分组、启用状态、密码/私钥口令凭据状态；支持列排序、关键词/分组筛选、点击行载入编辑、左侧复选框多选，以及将勾选资产填入批量 SSH。
- **凭据管理**：登录密码和私钥口令通过 Windows DPAPI（当前用户）保存在本地凭据库，不写入普通资产 JSON；界面只显示“已设置/未设置”，不回显明文；保存时输入新值更新、留空保持不变、勾选“保存时清除”可显式删除。删除资产会清理对应凭据。
- **统一 CSV**：自动识别两种格式并预览后确认导入，支持 BOM、重复地址提示、自动生成唯一资产 ID、重复表头检查、敏感列拒绝和两种模板生成。导出资产 CSV 永远不包含密码或私钥口令。
- **SSH**：密码、未加密私钥、带口令加密私钥认证；唯一 SSH 实现为 `internal/sshclient`；`known_hosts` 主机指纹严格校验，未知或不匹配指纹拒绝连接，不自动信任；连接握手和远端命令均支持上下文取消。
- **批量 SSH**：支持按本地资产 ID（必须明确指定目标，不默认全选）和按主机清单 CSV 批量执行。资产批量默认并发 5；CSV 清单批量并发可配置为 1–100；每台尝试受 15 秒超时约束，任务总时限 10 分钟，可取消，保存逐台结果和任务历史。CSV 清单的临时密码/私钥路径/私钥口令只用于本次进程内任务，不写入磁盘。
- **巡检与监控**：单机/批量只读巡检、CSV/HTML 巡检报告；CPU、内存、Swap、磁盘、负载、网络累计流量采样；单机自动轮询间隔 5–300 秒，失败指数退避；多机概览最多 500 台、并发 5、可取消；当前会话保留最近采样历史。
- **SFTP 与软件/服务**：SFTP 单文件上传/下载（远端/本地临时文件 + 完成后原子替换，失败清理，模块级上下文取消）；APT/DNF 软件安装；systemd 状态/启停/重启；服务器重启双重确认。
- **版本与发布**：版本号、提交和构建时间通过 `-ldflags` 注入并在界面标题和“功能状态”页展示；推送 `v*` 标签触发 `.github/workflows/release.yml`，运行测试后发布 `LinuxOps.exe` 和 `SHA256SUMS.txt` 到 GitHub Release。

### CSV 格式

导入时自动识别：

1. **LinuxOps 资产 CSV**：`id,name,address,username` 必需，可选 `port,group,key_path,enabled`。
2. **主机清单 CSV**（兼容 PR #1）：`group,name,host,port,user`；`host,user` 必需，其余可选；批量 SSH 页的“CSV 清单执行”使用此格式。

两种格式都拒绝包含 `password`、`private_key`、`token`、`api_key`、`passphrase` 等敏感列。CSV 不读取、不导入、不导出任何凭据。界面“生成 CSV 模板”会在当前用户配置目录的 `LinuxOps/templates` 下生成 `assets-template.csv` 和 `hosts-template.csv`。

## 下载与构建

- GitHub Releases：<https://github.com/fuchuan9982/LinuxOps/releases>
- Release 产物：`LinuxOps.exe`、`SHA256SUMS.txt`
- Actions 构建产物：`LinuxOps-Go-Windows-x64`（EXE + 普通/小窗口/最大化截图）
- 工作流：`.github/workflows/go-windows.yml`（`push`/`pull_request` 到 `main`）与 `.github/workflows/release.yml`（`v*` 标签）

本地检查命令：

```bash
go test ./...
go test -race ./...
go vet ./...
GOOS=windows GOARCH=amd64 go build -trimpath -ldflags "-s -w -H windowsgui" -o LinuxOps.exe .
```

真实 SSH/SFTP 集成测试需要 Linux、`openssh-server` 和免密 `sudo`（测试会临时创建专用测试账号并在结束后删除）：

```bash
go test -race -tags=integration ./internal/integration -v -count=1
```

## 自动化质量检查

- **quality（Ubuntu）**：`gofmt` 检查、`go test -race ./...`、500 台监控/巡检模拟压力用例重复 10 次、`go vet ./...`。
- **integration（Ubuntu）**：启动本机真实 OpenSSH `sshd`，验证密码与加密私钥登录、错误凭据拒绝、`known_hosts` 缺失/不匹配拒绝、批量成功/单台超时/取消，以及 SFTP 上传、下载、覆盖、失败清理。
- **build（Windows）**：Windows 原生 `go test ./...`（含真实 DPAPI 加解密测试）、manifest 嵌入、版本信息注入的 EXE 编译、8 秒启动冒烟、窗口样式检查、760×600 小窗口缩放与边界检查、最大化截图和 artifact 上传。
- **release（标签 `v*`）**：重新执行 race 检查、vet 和真实 SSH/SFTP 集成测试，再构建带版本信息的 EXE、启动冒烟、生成 SHA-256 并发布 GitHub Release。

以上均为自动化验证；它们不替代真实 Windows 10/11 物理机人工交互验收、长时间稳定性测试或真实 100–500 台服务器压测。

## 当前未完成验收项

- Windows 10/11 物理机人工鼠标拖动缩放、不同 DPI 和多分辨率逐页交互验收（CI 仅自动调整窗口尺寸并截图，截图仍需人工审阅）。
- 连续 4 小时稳定性测试（内存、线程、句柄、界面响应）。
- 100–500 台真实服务器网络压测；现有 500 台测试为模拟采样并发验证，集成测试为本机单实例 `sshd`。
- 真实 Ubuntu 22.04/24.04、Debian、Rocky Linux 多发行版实机兼容性验收（本轮集成测试运行在 Debian 13 OpenSSH 10.0 本机环境；CI 运行于 Ubuntu runner）。
- 未知主机指纹的图形化核验/写入流程：当前首次连接前仍需用户通过可信渠道核验指纹并配置到 `~/.ssh/known_hosts`。
- 监控历史图表、阈值告警中心、巡检多次历史汇总、SFTP 目录浏览/多文件队列/UI 取消按钮/断点续传、批量失败重试。
- 更完整的系统加固检查、软件包查询/升级、服务批量操作报告。
- 代码签名暂未实施；下载安全提示排查仍待完成。

## 安全说明

- 不要将服务器密码、私钥、口令或 Token 提交到 Git 仓库。
- CSV 不应用来传递密码、私钥内容或其他秘密；凭据只在本机资产页面配置并存入 Windows DPAPI 凭据库。
- 首次连接前，通过可信渠道核验 SSH 主机指纹，将正确记录写入当前用户的 `~/.ssh/known_hosts`；不要绕过主机密钥校验。
- 批量命令或批量运维操作前会显示目标并请求确认；请确认目标和命令安全。
- 软件安装、服务变更和重启会影响远端系统；未经明确授权，不要对真实服务器执行变更操作。

## 开发跟踪

详细状态、剩余工作和验收标准见 [ROADMAP.md](ROADMAP.md)。架构说明见 [GO-REBUILD.md](GO-REBUILD.md)。
