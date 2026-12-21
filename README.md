# LinuxOps｜Linux 服务器批量运维工具

LinuxOps 正在重构为 **Windows 原生桌面程序**，目标交付为一个可双击运行的独立文件：`LinuxOps.exe`。

## 项目方向

- 使用 Go 开发，不要求用户电脑安装 Python、Java 或额外运行环境。
- 使用 Windows 原生桌面界面，不依赖浏览器运行。
- 优先适配 Ubuntu，同时规划支持 Rocky Linux、Debian。
- 面向约 100–500 台服务器，采用分批、有上限的并发执行，避免一次性压垮本机或远端服务器。
- SSH 严格校验主机密钥；不自动信任未知主机。

## 当前版本状态

**当前为早期预览版，不是完整的生产版本。**

目前界面已提供单台服务器连接信息输入、SSH 密码登录、执行命令和显示输出的基础功能。SSH 私钥登录、服务器清单与分组、批量执行、巡检报告、实时监控、SFTP 文件传输、安全检查、软件安装和批量重启等功能仍需继续开发和测试。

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

## 后续开发计划

1. SSH 私钥认证与密钥选择。
2. 服务器清单管理、CSV 导入和服务器分组。
3. 有并发上限、可查看进度和结果的批量 SSH。
4. Ubuntu 优先的系统巡检与 HTML/CSV 巡检报告。
5. 实时监控与异常提示。
6. SFTP 上传、下载。
7. 安全加固检查、软件安装、systemd 服务管理。
8. 带二次确认的批量重启。

更多重构说明见 [GO-REBUILD.md](GO-REBUILD.md)。
