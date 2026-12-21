# LinuxOps｜Linux 服务器批量运维工具

LinuxOps 正在重构为 **Windows 原生桌面程序**，目标交付为一个可双击运行的独立文件：`LinuxOps.exe`。

## 项目方向

- 使用 Go 开发，不要求用户电脑安装 Python、Java 或额外运行环境。
- 使用 Windows 原生桌面界面，不依赖浏览器运行。
- 优先适配 Ubuntu，同时规划支持 Rocky Linux、Debian。
- 面向约 100–500 台服务器，采用分批、有上限的并发执行。
- SSH 严格校验主机密钥；不自动信任未知主机。

## 当前版本状态

**当前仍是早期预览版，不是完整生产版本。**

目前具备单台服务器连接参数输入、SSH 密码认证、单条命令执行和输出显示。控制台布局已进行第一轮整理，等待 Windows CI 和窗口截图验收。

SSH 私钥登录、服务器清单与分组、批量执行、巡检报告、实时监控、SFTP、安全检查、软件安装和批量重启仍未完成。详细状态、优先级和验收标准统一记录在 [ROADMAP.md](ROADMAP.md)。

## Windows 版本构建

- GitHub Actions 工作流：`.github/workflows/go-windows.yml`
- 工作流名称：**Go Windows EXE**
- 构建产物名称：`LinuxOps-Go-Windows-x64`
- 目标平台：Windows x64

构建成功后，可在对应 GitHub Actions 运行记录的 Artifacts 区域下载压缩包。解压后运行其中的 `LinuxOps.exe`。

## 安全说明

- 首次连接服务器前，应通过可信渠道核验 SSH 主机指纹，并配置到当前 Windows 用户的 `~/.ssh/known_hosts`。
- 不得将密码、私钥或其他凭据提交到 Git 仓库。
- 不得把密码或私钥写入普通运行日志。
- 批量重启、服务变更等有影响的操作必须提供明确确认。
- 不要为了绕过连接问题而关闭 SSH 主机密钥校验。

## 开发记录

所有后续功能按 [ROADMAP.md](ROADMAP.md) 的 P0–P3 顺序推进。只有完成实现、自动化测试和对应验收后，才能将功能状态更新为已完成。

重构技术说明见 [GO-REBUILD.md](GO-REBUILD.md)。
