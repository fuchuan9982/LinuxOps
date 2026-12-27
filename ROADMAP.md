## 500 台任务并发约束验证加强（2026-12-23）

- 将 500 台监控与巡检模拟测试的并发参数从 100 调整为产品默认的 5，并将峰值断言收紧为不得超过 5。
- 最新 Run 51108871845：质量门禁与 Windows 构建均成功，包括 race detector、两类 500 台测试重复 10 次、go vet、Windows GUI 编译和启动冒烟。
- 最新 EXE SHA256：`ac50f340d4cd84c3e95e29f6f4ec061c6f8235e8273a7f0f75674a112ca24910`。
- 这是本地模拟采样器的并发控制验证；不是 500 台真实 SSH 连接压测。

## 自动化质量门禁扩展（2026-12-23）

- 新增 Ubuntu 独立质量任务：`go test -race ./...`、500 台监控/巡检压力测试重复运行 10 次、`go vet ./...`。
- GitHub Actions Run 51107195225：质量任务与 Windows EXE 构建任务均成功；Windows 启动冒烟、窗口缩放/最大化样式检查和 artifact 上传通过。
- 最新 EXE SHA256：`0c1ccaadec1ba55d24de80ecd7afaa3a7633d01e457ceeadd5ff0ba0f6251684`。
- 这些是自动化模拟与静态检查，不代表对真实 500 台服务器的网络压力测试，也不代表 4 小时连续运行验收。

## 资产页操作区改进（2026-12-23）

- 资产列表与表单继续保留在可滚动内容区；“载入此 ID / 保存新增编辑 / 启用停用 / 删除 / 测试 SSH”五项主操作移至固定底部工具栏，滚动表单时仍可直接操作。
- GitHub Actions Run 51106270116：Go tests、Windows GUI 编译、启动冒烟、窗口样式检查及 EXE artifact 上传全部成功。
- CI 截图已采集普通窗口与最大化窗口；两种尺寸下底部资产操作栏均可见。资产表单其余字段仍需在内容区滚动查看。
- 当前 EXE SHA256：`1e7580fc4e9f91412b0d80fd142be03af46ab16a7506267b717181483217311c`。
- 尚未完成：真实用户 Windows 设备的鼠标拖动/DPI验收、其它页面逐页交互验收、100–500 台压力测试及 4 小时长稳测试。CI 启动冒烟不等同于完整实机验收。

# LinuxOps 后续开发路线图

本文档记录实现状态和剩余验收工作。**界面有入口不代表功能已经通过生产验收。**

## 产品目标

- Windows x64 原生桌面应用，最终交付单个可双击运行的 EXE。
- 用户电脑无需安装 Python、Java 或浏览器运行环境。
- Ubuntu 22.04/24.04 优先适配，同时覆盖 Debian、Rocky Linux。
- 目标管理规模：100–500 台 Linux 服务器。
- 批量任务采用限流、超时、逐台结果；后续补齐取消、重试和分批策略。
- 安全优先：严格校验 SSH 主机密钥、本地保护凭据、危险操作二次确认。

## 当前状态

- [x] Go 单文件 Windows x64 构建链路。
- [x] Windows Common Controls manifest 嵌入。
- [x] SSH 密码/私钥认证，支持带口令私钥（口令由 DPAPI 保护）。
- [x] OpenSSH known_hosts 严格校验，未知指纹不自动接受。
- [x] Windows DPAPI 凭据保护。
- [x] 本地资产新增、编辑、删除、启用/停用。
- [x] CSV 资产导入/导出及敏感字段、重复 ID、必填项、端口校验。
- [x] 批量 SSH 明确指定资产 ID，禁止默认全量执行。
- [x] 批量任务并发上限、连接超时、任务总时限、逐台结果和历史保存。
- [ ] Windows 10/11 实机 GUI 验收、4 小时稳定性测试和 100–500 台压力测试。
- [ ] 专业深色主题与整体交互体验验收（白色原生 Tab 栏已移除，左侧自定义页面导航已接入；窗口支持缩放/最大化，仍有原生按钮、分组框等视觉不统一问题，尚未达到最终 UI 验收）。

## P0：连接基础与资产管理

- [x] SSH 密码认证和私钥认证。
- [x] 主机指纹严格校验。
- [x] 服务器资产新增、编辑、删除、启用/停用。
- [x] CSV 导入/导出基础能力与字段校验。
- [x] 本地 JSON 资产保存；Windows 密码凭据 DPAPI 保护。
- [x] 关键词搜索、分组精确筛选。
- [x] SSH 连接测试按钮；标签筛选待开发。
- [ ] CSV 导入预览、重复主机地址提示、模板下载。
- [ ] 首次未知主机指纹图形化核验流程。
- [ ] 密钥别名显示和实际使用密钥的审计记录。

## P1：批量 SSH 与任务中心

- [x] 明确填写服务器资产 ID，多目标逗号分隔。
- [x] 默认并发 5、上限保护；单台连接超时 15 秒、任务总时限 10 分钟。
- [x] 单台失败不阻断其他目标，保存逐台结果和任务历史。
- [x] 任务结果 CSV 导出。
- [ ] 可配置并发数、分批执行和进度条。
- [x] 运行中取消；SSH 会话随任务上下文取消。批量取消句柄在启动 goroutine 前初始化，避免快速点击时漏取消。
- [ ] 失败重试和断线恢复策略。
- [ ] 结果筛选、复制、标准错误输出分栏和命令模板。
- [ ] 100 台以上模拟目标压力测试。

## P1：巡检报告

- [x] 已接入主机名、系统、内核、CPU、内存、磁盘、inode、负载、失败服务、更新状态采集。
- [x] 最近一次成功巡检结果 CSV 导出；Unix 文件权限限制为当前用户，Windows 使用当前用户配置目录 ACL。
- [ ] 网络、时间同步、关键端口、进程和 SSH 安全配置检查。
- [ ] 异常分级和可配置阈值。
- [x] 单次巡检 HTML 报告导出（模板自动转义，Unix 文件权限 0600）。
- [ ] 多次巡检历史报告、批量巡检 HTML 汇总和异常分级。
- [x] 单机/多目标批量巡检，默认并发 5、每台 30 秒超时、任务 10 分钟总时限、可取消；500 台模拟压力测试。
- [ ] Ubuntu 22.04/24.04、Debian、Rocky Linux 真实系统兼容性验收。

## P1：实时监控

- [x] 单次采集 CPU、内存、Swap、磁盘、Load、运行时间和网络累计流量。
- [x] 单机自动刷新，轮询间隔可配置为 5–300 秒，可停止；停止时可取消正在执行的远端采样命令，单次采样命令超时 12 秒。
- [x] 监控连接/采样连续失败时采用指数退避，重试间隔从配置值逐步增加，最长 5 分钟；成功后恢复正常轮询频率。
- [x] 单机监控最近 10 条采样历史（当前会话内存保存，最多保留 60 条）。
- [x] 失败退避。
- [x] 多主机概览采样（最多 500 台，默认并发 5，可取消）。
- [x] CPU、内存、Swap、磁盘阈值告警逻辑与单元测试（默认阈值：85% / 90% / 50% / 85%；当前为告警计算模块，尚未形成历史图表与完整告警中心）。
- [ ] 暂停/恢复、离线状态和数据过期提示。

## P2：文件传输与软件/服务管理

- [x] SFTP 单文件上传/下载基础能力。
- [x] APT/DNF 软件安装入口。
- [x] systemd 服务状态、启动、停止、重启入口。
- [ ] 目录浏览、多文件队列、进度、取消、重试和覆盖确认。
- [ ] 软件包查询/升级、按系统类型兼容性测试。
- [ ] 服务操作记录和逐台批量结果。

## P2：安全加固与批量重启

- [x] 服务器重启前双重确认。
- [ ] SSH 安全基线、普通用户/sudo、防火墙、自动安全更新、时间同步检查。
- [ ] 安全建议分级；默认只检查，不自动修改。
- [ ] 批量重启分批执行、停止后续批次和重启后恢复验证。

## P3：稳定性、发布与质量

- [x] GitHub Windows runner 启动冒烟测试（Run 125：进程持续运行 8 秒并成功截图；仅自动化冒烟，不等于人工交互验收）。
- [ ] Windows 10/11 实机人工启动和交互测试。
- [ ] Ubuntu 22.04/24.04、Debian、Rocky Linux 兼容测试。
- [ ] 100–500 台规模分档压力测试。
- [ ] 至少 4 小时持续运行，检查内存、线程、句柄和界面响应。
- [ ] 崩溃诊断包和版本信息（不含凭据）。
- [ ] 正式发布包 SHA-256、版本号和更新日志。
- [x] 预览构建 Run 125（commit `846333b`）：Go 测试、Windows x64 编译、8 秒启动冒烟、EXE artifact 上传均通过；artifact SHA-256 `91997b514419b0425b8810d3b6e800d392aedb546eefac987e9d1b7c2a67af14`（ZIP）。
- [x] 当前阶段按用户决定暂不做代码签名。
- [ ] 下载安全提示排查；不要求用户关闭浏览器安全保护。

## 界面设计原则

- 深色专业运维控制台方向，清晰导航、状态区和内容工作区。
- 资产表格支持搜索、分组、排序和批量选择。
- 状态明确显示在线、离线、执行中、成功、失败和数据过期。
- 危险操作展示目标与影响并要求二次确认。
- 适配 1366×768 及更高分辨率，窗口可缩放，避免控件挤压。

## 开发约束

1. 每个功能必须有实现、自动化测试和验收记录。
2. 每次代码改动必须通过 Windows CI 编译；关键界面改动增加截图检查。
3. CI 编译成功不等于真实 Windows 电脑验收。
4. 不提交服务器密码、私钥、API Token、邮箱密码或其他秘密。
5. 未经用户明确授权，不连接真实服务器执行变更。


## 2026-12-22 UI rebuild batch (Run126–Run134)

- Added a vertical left workspace navigation for the seven existing pages; navigation buttons call the existing TabWidget page switcher.
- Reduced the startup window target to 640x580 and removed the clipped top metric-card row; asset totals remain in the status bar.
- Windows CI Run133 and Run134 passed Go tests, Windows x64 build, 8-second startup smoke test, and artifact upload.
- Run134 artifact: `LinuxOps-Go-Windows-x64`; EXE SHA256: `b447d0e74b072798866cc770b54e84b206a490e4bb07a5ab1da2a48ce4d79b86`.
- Screenshot acceptance is still **not passed**: native TabWidget header remains light, the right side of the window/content is still clipped on the 1024x768 CI desktop, and lower asset editor fields are not fully visible. Do not mark the UI complete.
- Remaining UI work: replace TabWidget with a real page stack/custom content host (not just a second navigation layer), constrain/scroll wide form rows, then capture and review screenshots at 1024x768 and 1366x768.
- Not yet completed: manual interaction testing on a user's Windows PC, 500-target stress test, 4-hour stability test, and production release acceptance.


## 2026-12-23 UI sizing and CI acceptance batch

- Commit `b3560a28`: explicitly enabled the Win32 thick resize frame, maximize and minimize buttons; default window size is 820×650 at that point.
- Commit `252d3b47`: raised the default window target to 1100×760 (automatically constrained by the available desktop), retaining a 760×600 minimum.
- Commit `ceea761a`: reduced the asset inventory text area minimum height from 140 to 90 pixels so more of the server editor is visible on a 1024×768 desktop.
- Commit `fc84dfc3` and `e0b79920`: CI now asserts `WS_THICKFRAME` and `WS_MAXIMIZEBOX`, and uploads both normal and maximized desktop screenshots.
- Latest CI Run `51104265438` passed Go tests, Windows x64 compilation, 8-second startup smoke, native window-style assertions, EXE verification and artifact upload.
- Latest EXE SHA-256: `71dbd7906434d160367a2ce2e507d9c262f104dd4c7199917971f0359f122cfe`.
- Screenshot review: the normal 1024×768 startup view exposes more asset fields; the maximized view exposes the complete credential row. The asset editor's action buttons and CSV area remain below the fold in the normal view and require scrolling.
- Still not tested: manual mouse dragging of window borders/corners, DPI changes, 1366×768 layout, 4-hour stability, and real 100–500-host load.
