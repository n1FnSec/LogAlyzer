# LogAlyzer — 本地桌面日志分析工具

一个**零第三方依赖**的 Python 桌面日志分析工具：自动识别常见日志格式、解析归一化，
并在 GUI 里展示错误率、状态码分布、Top IP、延迟分位、时间趋势，还能直接读取本机
Windows 事件日志、调用 AI 助手解读、通过 MCP 把分析结果暴露给外部 AI。

> 所有分析都在**本机完成**，日志不上传任何服务器（AI 助手功能除外，需你自填 API）。

---

## 特性

- **零强制第三方依赖**：仅用 Python 标准库 + 内置 `tkinter`；饼图抗锯齿可选 `Pillow`，
  未安装时自动回退纯 Tk 绘制。开箱即跑，不需要 `pip install` 任何东西。
- **格式自动识别**（同一文件可混排）：
  - Web 访问日志：Nginx / Apache 的 CLF、Combined，以及含 `request_time` 的自定义格式
  - Syslog：RFC 3164（传统）、RFC 5424
  - Windows 事件日志：直接读本机（wevtutil 优先，PowerShell 回退）
- **可视化面板**：
  - 概览：总记录数、解析率、错误率、延迟分位（p50/p95/p99）
  - 状态码分布：甜甜圈饼图，按 2xx/3xx/4xx/5xx 着色，悬停放大高亮
  - IP 分布：Top IP + 「全部显示」+ 状态码筛选 + 记录行可选中 + 右键追踪流
  - 时间线：总请求 vs 错误数趋势，自适应桶大小（分钟 / 15 分钟 / 小时）
- **追踪流（Follow Stream）**：Wireshark 式地把同一 host / 路径 / 进程的相关请求串成时间线。
- **蓝队快捷**（Windows 事件日志页）：常见安全事件 ID 一键筛选（登录成功/失败、特权提升等）。
- **AI 助手**：GUI 内填 `base_url` / `api_key` / `model`，流式调用 OpenAI / Anthropic 兼容接口解读日志。
- **MCP 服务端**：以 `stdio` 或 `streamable-HTTP` 把各板块分析能力暴露给外部 AI 工具。
- **一键打包**：用 PyInstaller 打成单文件 `LogAlyzer.exe`，Win10/11 无需 Python 环境即可运行。

---

## 安装与运行

需要**带 tkinter 的 Python**（官方安装包默认包含；开发环境用系统 Python 3.11.9，
managed Python 3.13 不含 tkinter，不能跑 GUI）。

**方式一（推荐，双击运行）**

    run.bat

**方式二（命令行）**

    py -3 app.py
    # 或
    python app.py

打开后点「导入日志文件」，选择 `.log` / `.txt` 即可。也可直接把日志文件拖入窗口。

> 解析引擎（`analyzer.py` / `parsers.py`）是纯标准库，无 tkinter 依赖，
> 可在无头环境（服务器、CI、MCP server）直接复用。

---

## 打包为 exe（可分发给无 Python 环境的人）

用系统 Python 3.11.9（含 tkinter 8.6 + Pillow）执行：

    py -3 -m PyInstaller --onefile --windowed --icon LogAlyzer.ico --name LogAlyzer app.py

产物在 `dist/LogAlyzer.exe`（约 20MB，自带 tcl/tk 与运行库，Win10/11 双击即用）。
构建细节见 `LogAlyzer.spec`。

### 消除「不安全」警告（代码签名）

双击未签名的 exe 时，Windows SmartScreen 会提示「Windows 已保护你的电脑」。
这是未知发布者的正常现象，**不代表程序有毒**。要像正规软件一样消除警告，需给 exe 做
Authenticode 代码签名（和微信、Chrome 安装包同理）。本项目已备好脚本：

    # 用 PFX 证书文件签名（SHA256 + 时间戳）
    python sign_exe.py --pfx mycert.pfx --password "你的密码"

    # 或证书已导入本机，按发布者名称选择
    python sign_exe.py --subject "你的公司/名字"

购买一张 **EV 代码签名证书**（DigiCert / Sectigo / GlobalSign 等，按 2023 新规发在硬件
token 上），插上 token 跑上述命令即可。自签名证书无效（系统不信任 CA）。

---

## 项目结构

    logalyzer/
    ├── app.py            # Tkinter GUI 主程序（界面 + 交互 + 图表绘制）
    ├── analyzer.py       # 纯标准库分析引擎（统计 / 维度 / 时间序列）
    ├── parsers.py        # 格式自动识别 + 归一化为统一记录结构
    ├── winlog.py         # Windows 事件日志读取（纯标准库，无 tkinter 依赖）
    ├── ai_assistant.py   # AI 助手（OpenAI / Anthropic 兼容，流式）
    ├── mcp_server.py     # MCP 服务端（stdio / HTTP，纯标准库）
    ├── sign_exe.py       # 代码签名脚本（signtool / osslsigncode）
    ├── run.bat           # Windows 一键启动
    ├── diag.bat          # 诊断启动（打印版本/路径信息）
    ├── LogAlyzer.ico     # 程序图标
    ├── LogAlyzer.spec    # PyInstaller 构建规格
    ├── samples/          # 样例日志（可直接打开体验）
    │   ├── sample_access.log
    │   └── sample_syslog.log
    ├── test_*.py         # 回归测试（见下方「测试」）
    └── README.md

> 运行态 / 本地配置文件（**已 gitignore，不会进仓库**）：`ai_config.json`（含 AI key）、
> `.mcp_last_log`、`.mcp.json`、`build/`、`dist/`、`__pycache__/`、`LogAlyzer.exe`。

---

## MCP 用法

把分析能力暴露给支持 MCP 的 AI 客户端：

- **stdio 模式**：直接让客户端启动 `LogAlyzer.exe --stdio`（或 `python mcp_server.py --stdio`）。
- **HTTP 模式**：在 GUI 的「MCP」标签页点「启动服务」，客户端连接 `http://127.0.0.1:12307/mcp`。

暴露的工具包括：`load_log` / `get_overview` / `get_status_codes` / `get_top_ips` /
`get_raw_log` / `get_system_log` 等。可用 `LOGANALYZER_FILE` 环境变量预加载日志。

---

## 架构要点

- **解析归一化**：`parsers.py` 自动识别格式，把每条日志归一成统一 schema（时间、级别、
  方法、路径、状态码、IP、延迟等），时间统一转 UTC 感知 datetime。
- **分析引擎**：`analyzer.py` 是纯标准库，不依赖任何 GUI；`ingest(path)` 读文件并解析，
  返回 `(records, meta)`。无头场景（MCP server、CLI）直接复用。
- **GUI 与异步**：`app.py` 用 tkinter。`Tk` 非线程安全——任何耗时外部调用（如 wevtutil）
  都放后台线程，结果经 `queue.Queue` 回传，主线程用 `root.after` 轮询刷新，绝不在后台
  线程直接操作 UI。
- **零子进程黑框**：所有 `subprocess` 调用（wevtutil / powershell）均带
  `CREATE_NO_WINDOW`，`--windowed` 打包后不会闪黑色控制台窗口。
- **冻结安全**：打包后通过 `sys.executable` 目录解析配置路径，MCP 子进程改用
  `LogAlyzer.exe --stdio` 自身，避免临时解压目录导致配置丢失。

---

## 安全须知（重要）

- **AI key 以明文存储**：`ai_config.json` 以明文保存你填写的 API key，位于程序同目录，
  仅本机可读。该文件**已加入 `.gitignore`，切勿提交到任何公开仓库**。
- ⚠️ **如果你曾把含真实 key 的版本推送过 GitHub**，请立即去对应服务商后台
  **轮换 / 吊销** 该 key（仓库历史里删掉也不够，key 可能已被爬取）。
- 本工具不做任何网络上报；只有你主动使用「AI 助手」功能时，才会把你选中的日志片段
  发往你配置的 `base_url`。

---

## 测试

    # 解析 + 分析引擎（不需要 GUI，可在无头环境跑）
    py -3 test_engine.py

    # 图表绘制逻辑（用假 Canvas 验证，不需显示器）
    py -3 test_gui.py

    # 其余回归套件（IP 分布 / 饼图悬停 / 时间线 / 追踪流 / 更新UI / 系统日志 / AI 助手 / MCP）
    py -3 test_ip_distribution.py
    py -3 test_pie_hover.py
    py -3 test_timeline_canvas.py
    py -3 test_trace_stream.py
    py -3 test_update_ui.py
    py -3 test_winlog_eid.py
    py -3 test_ai_assistant.py
    py -3 test_multi_log.py

---

## 已知限制 / 路线图

- 暂未支持：JSON Lines / Log4j 多行堆栈、云 & 容器日志（Docker / K8s / ELB）。
- 可扩展方向：实时 tail + 阈值告警、CSV/JSON 导出、正则自定义格式、全文搜索、
  MCP 增加 resources 与 SSE 传输。

---

## 开源协议

[MIT](./LICENSE) — 自由使用、修改、分发。
