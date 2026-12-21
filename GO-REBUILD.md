# LinuxOps Go 版重构说明

## 重构目标

将 LinuxOps 统一为 Go 实现的 Windows 原生桌面程序，最终交付独立的 `LinuxOps.exe`。用户电脑无需安装 Python、Java 或其他运行环境，也不通过浏览器运行。

目标系统以 Ubuntu 为重点，同时规划支持 Rocky Linux 和 Debian。设计目标为管理约 100–500 台服务器，批量任务必须采用有上限的并发和分批调度。

## 当前预览版已实现

- Windows 原生桌面窗口（Walk GUI）。
- 单台服务器连接参数输入：主机、端口、用户名。
- SSH 密码认证。
- 执行单条 SSH 命令并显示输出。
- 连接超时控制。
- 使用 OpenSSH `known_hosts` 严格校验主机密钥；未知主机不会被自动信任。
- GitHub Actions 在 Windows runner 上构建 Windows x64 EXE。

## 当前构建方式

- 工作流文件：`.github/workflows/go-windows.yml`
- 工作流名称：**Go Windows EXE**
- 构建产物：`LinuxOps-Go-Windows-x64`
- 构建命令由工作流执行，生成 `dist/LinuxOps.exe`，并上传为 Actions artifact。

## 尚未完成的功能

以下项目仍在开发计划中，不能视为当前版本已经具备：

- SSH 私钥认证和密钥选择。
- 服务器清单保存、CSV 导入、编辑和分组。
- 面向多台服务器的批量 SSH、并发限制、进度和任务结果管理。
- Ubuntu 系统巡检、异常分级和巡检报告。
- 实时监控。
- SFTP 文件上传和下载。
- 安全加固检查。
- APT/DNF/YUM 软件安装入口。
- systemd 服务管理。
- 带二次确认的批量重启。
- 100–500 台服务器的压力测试和长时间稳定性测试。

## 安全要求

- 严格校验 SSH 主机密钥，不允许默认跳过校验。
- 不把密码、私钥或令牌提交到仓库。
- 不在普通日志中记录凭据。
- 破坏性或有业务影响的操作必须二次确认。
- 批量操作必须有并发上限、超时和失败结果记录。

## 验收标准

GitHub Actions 构建成功只代表编译和工作流中的文件检查通过，**不等于已经证明 EXE 能在真实 Windows 桌面正常启动**。发布前还需要实际启动窗口、验证基本操作、检查崩溃情况，并完成目标 Linux 系统连接测试。长时间稳定性测试应在启动验收通过后进行。
