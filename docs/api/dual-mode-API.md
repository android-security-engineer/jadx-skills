# 双模式 API 说明

这个仓库给 AI / 集成端暴露**两类** JADX 能力 API。两者命名、能力、运行前提不同，先分清再调用。

| 能力 | GUI 模式(需启动 JADX GUI) | 无头模式(纯服务，无需 GUI) |
|---|---|---|
| 是否启动 GUI | 是(靠插件) | 否 |
| 加载输入 | 依赖当前 GUI 工程 | 自己 `session-open` |
| 多会话 | 一个 GUI 一个工程 | 支持多 APK 会话 |
| 界面自动化 | 语义动作 | 不适用 |
| 大规模扫描 | 一般 | 首选 |
| 部署 | 需图形环境 | 适合后台/服务器 |

MCP 桥接 `jadx-mcp-server` 是 **GUI 模式的适配器**：MCP Client → HTTP → 正在运行的 JADX GUI 插件。若 JADX GUI 未运行，它的多数工具不可用；不要把它当成无头服务。无头模式自带 Java 端 stdio MCP（`jadx-ai mcp <apk>`，129 个工具），两者不是同一个东西。

两种模式都实现了统一「能力发现」：客户端先拉能力清单，不要硬编码工具列表。

> **实测口径（2026-12-13）**：GUI 模式 **70 条能力项**（每条带 `path` 与 `method`）、**30 个语义动作**，
> MCP 桥 **84 个工具**（含 36 个 `gui_*` 自动化工具）；无头模式 9 个 system 命令 + 129 个分析命令，
> Java MCP 129 个工具与命令一一对应。**GUI 现在也能跑这 129 条命令**（`GET /commands` + `POST /execute`，
> 直接作用于 GUI 的活动 decompiler），并可用 `GET /widgets` + `POST /widget/action` 按路径操作任意窗口/控件。
> 模态文件选择器也能被接管（`POST /dialog/action {"action":"select_file",...}`），项目树的右键菜单可用
> `widget/action context_menu` 打开、按 `menu:N` 路径点击；资源可显式打开（`/open-resource`），整包可导出
> （`/export-package`），编辑器视口可移动（`/editor/action scroll_to`）。GUI 自动化冒烟脚本
> `jadx-ai-gui/scripts/gui-automation-smoke.py` 实测 **56/56 通过**（已接入 `api-consistency-check.py`，
> GUI 可达时自动执行）。

---

## 一、GUI 模式（`jadx-ai-gui` 插件，Javalin :8650）

HTTP 端点（`http://127.0.0.1:8650`）：

- `GET /capabilities` —— 能力清单（mode=gui、70 条能力项，每项含 `path`+`method`、GUI 语义动作）
- `GET /health`
- `GET /gui/state` —— 语义状态（选中节点、打开的 Tab、编辑器模式、光标/选区；`?include_code=true` 在
  `current_panel.editor.text` 返回当前代码，过长时置 `text_truncated:true`）
- `POST /gui/action` —— 语义界面动作
- `GET /commands` / `POST /execute` —— **在 GUI 进程内跑全部 129 条分析命令**（作用于活动 decompiler）
- `GET /windows` / `GET /widgets` / `POST /widget/action` —— 枚举并操作任意窗口/Swing 控件
- `GET /window-screenshot` —— 任意窗口的 PNG（含未显示/模态对话框）
- `POST /open-resource` —— 在标签页中显示一个资源文件（等价于在项目树里点击它）
- `POST /export-package` —— 把一个包（含子包，递归）导出到目录
- `POST /editor/action` 新增 `viewport` / `scroll_to`（按行或偏移移动视口，可同时移动光标）

读取侧还有 30 余条 GET 端点（`/all-classes`、`/class-source`、`/smali-of-class`、`/methods-of-class`、
`/xrefs-to-*`、`/manifest`、`/strings`、`/rename-*`、`/debug/*` 等）。**以 `/capabilities` 返回的
`path` 为准**——少数端点路径与能力名不同源（`manifest` 在 `/manifest`、`debug_stack_frames` 在
`/debug/stack-frames`），按名字猜路径会 404。

### 语义 GUI 动作（`POST /gui/action`）

| action | 说明 |
|---|---|
| `open_class` / `select_tab` / `close_tab` | 类 Tab |
| `show_java` / `show_smali` | 切换编辑器模式 |
| `set_editor_mode` | `mode`=java/smali，`side`=left/right/main |
| `toggle_split_view` | `enabled`=true/false |
| `select_tree_node` / `expand_tree` / `collapse_tree` | 类树 |
| `select_method` / `select_field` | 选方法/字段并跳转 |
| `goto_location` | `line`/`column` 或 `offset` |
| `set_selection` | `start`/`end` |
| `search` | `query` 当前编辑器内搜索 |
| `hide_tab` / `preview_tab` / `open_in_background` | Tab 隐藏、预览式打开、后台打开 |
| `scroll_to_offset` | 按字符偏移滚动并移动光标 |
| `select_method_under_caret` | 跳转到光标所处的方法/字段 |
| `reset_layout` | 恢复默认停靠布局 |

状态快照还返回分屏信息：`split_view`、`left_mode`、`right_mode`。

### 完整 GUI 自动化（把「人能做的一切」都暴露给 AI）

除语义动作外，插件还暴露了菜单栏 / 停靠面板 / 编辑器 / 对话框层面的操作端点（实测逐项通过）：

| 端点 | 作用 |
|---|---|
| `GET /project` | 工程名、输入文件、是否保存、live-reload、类数量 |
| `POST /project/action` | `open`/`add`/`new`/`reload`/`save`/`save_as`/`export`/`close`/`decompile_all`/`set_live_reload` |
| `GET /status` | 是否加载完成、窗口标题、调试器状态、各面板可见性 |
| `GET /screenshot` | 主窗口 PNG 截图（`image/png` 字节） |
| `GET /logs?count=&level=` | 最近 GUI 日志（可按级别过滤） |
| `GET /settings` / `POST /settings/action` | 读/改 UI 设置：LaF 主题、编辑器主题、缩放、字号、换行、行号、预览 Tab、扁平包 |
| `POST /panel/action` | 显示/隐藏/切换停靠面板（tree/editors/quick_tabs/log/debugger）、重置布局 |
| `POST /search/dialog` | 打开真正的搜索对话框（text/class/comment/package/in_active_tab） |
| `POST /search/run` | **无对话框**全局搜索（class/method/field/code/comment），直接返回 JSON 结果 |
| `POST /comment/action` | 列出/新增/删除/清空 类、方法、字段、指令级注释 |
| `POST /graph` | 打开调用图 / 控制流图 / 继承图 / 类方法图窗口 |
| `POST /usage-dialog` | 打开 Find Usage / Usage Plus |
| `POST /goto-declaration` | 跳转到声明（等价 Ctrl+点击） |
| `POST /code/action` | 复制引用 / smali 引用 / Frida / Xposed 片段，或无对话框重命名 |
| `POST /tab/action` | 固定/书签/置顶/关闭全部 Tab，列出 Tab |
| `POST /editor/action` | 搜索栏、在光标处加注释、光标下单词、当前位置 |
| `POST /debugger/action` | 驱动调试器：run/step_over/step_into/step_out/pause/stop/exit |
| `POST /hex/action` | 十六进制视图：搜索栏、检查器、跳转偏移、信息 |
| `POST /export-class` | 把单个类导出为 java/smali/simple/fallback |
| `POST /dialog/action` | 打开设置窗口 / ADB / Quark / 关于 |
| `POST /mappings/action` | 导入/导出/关闭 ProGuard 等重命名映射 |
| `POST /navigation/action` | 前进/后退、设置类树过滤、同步树到编辑器 |
| `POST /breakpoint/action` | 在类某行设置/移除/列出断点 |
| `POST /menu/action` | 菜单动作：跳主 Activity/Application/Manifest、全量反编译、重置缓存、反混淆开关、取消后台任务 |
| `GET /actions` / `POST /action/run` | 列出全部 55 个菜单动作（ActionModel + 当前快捷键），按 id 触发任意菜单项 |

所有写操作体均为 JSON `{"action": "...", ...}`；参数错误返回 400（不会误判成功）。

### MCP 桥接

`jadx-mcp-server` 额外工具：`get_capabilities`、`get_gui_state`、`open_class_in_gui`、`select_gui_tab`、`set_gui_code_mode(mode, class_name, side)`、`perform_gui_action`，以及 10 个便捷 wrapper（均已对真机 GUI 逐项验证）：`close_gui_tab`、`select_tree_node_in_gui`、`select_method_in_gui(method_name, class_name, method_signature)`、`select_field_in_gui`、`goto_location_in_gui(line/offset/column)`、`set_selection_in_gui`、`search_in_gui_editor`、`toggle_split_view_in_gui`、`expand_tree_in_gui`、`collapse_tree_in_gui`。

新增的完整自动化工具（继续扩展）：`gui_project_info`、`gui_status`、`gui_recent_logs`、`gui_settings`、
`gui_screenshot_base64`、`gui_project_action`、`gui_change_setting`、`gui_panel_action`、
`gui_open_search_dialog`、`gui_code_comment`、`gui_open_graph`、`gui_open_usage_dialog`、
`gui_goto_declaration`、`gui_code_action`、`gui_tab_action`、`gui_editor_action`、
`gui_debugger_control`、`gui_hex_action`、`gui_export_class`、`gui_open_dialog`、
`gui_mappings_action`、`gui_navigation_action`、`gui_breakpoint_action`、`gui_menu_action`、`gui_list_actions`、`gui_run_action`、`gui_search`，
以及本轮新增的 7 个（直接在 GUI 内跑命令层与控件级操作）：

| 工具 | 作用 |
|---|---|
| `gui_list_analysis_commands` | 列出 GUI 可对活动 decompiler 执行的 129 条命令 |
| `gui_execute_command(command, args)` | 在 GUI 进程内执行任意分析命令（结构化结果） |
| `gui_windows` | 枚举全部窗口（主窗口、对话框、图窗口）及其稳定地址 |
| `gui_widgets(window, query, names_only)` | 枚举某个窗口的 Swing 控件树（`content`/`menubar`/`popup` 子树路径） |
| `gui_widget_action(action, path, ...)` | 按路径点击/输入/按键/聚焦/选 Tab/选行/关闭/显示窗口；`context_menu` 打开右键菜单 |
| `gui_window_screenshot(window, max_width, grayscale)` | 任意窗口 PNG（含未显示/模态对话框），base64 |
| `gui_background_job` | 加载/导出/全量反编译是否在跑、进度百分比 |
| `gui_open_resource(name)` | 在标签页中显示一个资源文件 |
| `gui_export_package(package, path, format)` | 把整个包（递归）导出到目录 |

桥接共 84 个工具。依赖 `fastmcp>=3.0.2`（`pip install` 或 `uv sync`）；离线环境可临时用
`PYTHONPATH` shim 把 `mcp.server.fastmcp` 暴露成 `fastmcp` 包名，属权宜之计，不要写进交付物。

---

## 二、无头模式（`jadx-ai-cli` 服务，TCP + HTTP）

核心：`ServerCore.executeCommand(command, args)`。所有传输(TCP/MCP/HTTP)都汇到这里。多 APK 会话、只读命令缓存、会话隔离。

新增 **HTTP/JSON 传输**（`jadx-ai-cli`，JDK 内置 HttpServer）：

```bash
# 启动：给 JadxServer 传两个系统属性(HTTP 端口、TCP 端口)
java -cp 'lib/*' \
  -Djadx.server.http=8666 \
  -Djadx.server.port=8665 \
  jadx.ai.cli.server.JadxServer
```

> 注意：`jadx-ai server start <apk> --background` 只起 TCP 传输。要同时开 HTTP API，加 `--http <端口>`，
> 例 `jadx-ai server start app.apk --background --http 8666`；或者按上面这行直接启动 `JadxServer`。

端点：

- `GET /health`
- `GET /capabilities` —— 能力清单（mode=headless、system_commands、~125 条 commands 及 requires_session/read_only）
- `GET /commands`
- `POST /execute` —— 执行命令，body `{"command":"...","args":{}}`
- `GET /openapi.json` —— OpenAPI 3.0 描述

### 响应格式（**两边不同**，不要套用同一个信封）

无头 HTTP 端点统一包一层信封：

```json
{
  "ok": true,
  "command": "list",
  "request_id": "…",
  "data": { … },
  "cached": false,
  "duration_ms": 12
}
```

出错时 `"ok": false` + `"error": {"code","message"}`。两个容易踩的点：内层 `data` 仍可能是命令自己的
`{"success":false,"errorType":…}`（例如类名写错），所以判断成功要同时看 `ok` 和 `data.success`；
`cached: true` 表示结果来自缓存而非本次现算，判断新鲜度时要用它。

GUI 模式的端点（`/capabilities`、`/gui/state`、`/all-classes`、`/class-source` 等）返回**裸 JSON，
没有 `ok` 信封**：`/capabilities` 直接是能力文档，`/class-source` 直接是源码字符串，
`/gui/action` 是 `{"ok":true,"action":"…","state":{…}}`。通用客户端必须按端点分别解析。


### 常用命令示例

```bash
# 打开一个分析会话(先关掉已开的同名会话规格可带 sessionId 区分)
curl -X POST http://127.0.0.1:8666/execute -H 'Content-Type: application/json' \
  -d '{"command":"session-open","args":{"inputPath":"/path/app.apk"}}'

# 类源码
curl -X POST http://127.0.0.1:8666/execute -H 'Content-Type: application/json' \
  -d '{"command":"decompile","args":{"class":"com.example.A"}}'

# Smali
curl -X POST http://127.0.0.1:8666/execute -H 'Content-Type: application/json' \
  -d '{"command":"smali","args":{"class":"com.example.A"}}'

# 例：任何 125 条命令均可经 /execute 调用
```

---

## 三、跨模式一致性校验

`jadx-ai-cli/scripts/api-consistency-check.py` 对同一输入，分别经 GUI 与无头两种模式取 `类清单 / 类源码 / Smali` 并对比。GUI 不可达时自动跳过对应检查：

```bash
python3 jadx-ai-cli/scripts/api-consistency-check.py \
  --gui-url http://127.0.0.1:8650 \
  --headless-url http://127.0.0.1:8666
```