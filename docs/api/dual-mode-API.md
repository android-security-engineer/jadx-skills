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

> **实测口径（2026-11-27）**：GUI 模式 35 条能力项（每条带 `path` 与 `method`）、15 个语义动作；
> 无头模式 9 个 system 命令 + 129 个分析命令，Java MCP 129 个工具与命令一一对应。

---

## 一、GUI 模式（`jadx-ai-gui` 插件，Javalin :8650）

HTTP 端点（`http://127.0.0.1:8650`）：

- `GET /capabilities` —— 能力清单（mode=gui、35 条能力项，每项含 `path`+`method`、GUI 语义动作）
- `GET /health`
- `GET /gui/state` —— 语义状态（选中节点、打开的 Tab、编辑器模式、光标/选区；`?include_code=true` 在
  `current_panel.editor.text` 返回当前代码，过长时置 `text_truncated:true`）
- `POST /gui/action` —— 语义界面动作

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

状态快照还返回分屏信息：`split_view`、`left_mode`、`right_mode`。

### MCP 桥接

`jadx-mcp-server` 额外工具：`get_capabilities`、`get_gui_state`、`open_class_in_gui`、`select_gui_tab`、`set_gui_code_mode(mode, class_name, side)`、`perform_gui_action`，以及 10 个便捷 wrapper（均已对真机 GUI 逐项验证）：`close_gui_tab`、`select_tree_node_in_gui`、`select_method_in_gui(method_name, class_name, method_signature)`、`select_field_in_gui`、`goto_location_in_gui(line/offset/column)`、`set_selection_in_gui`、`search_in_gui_editor`、`toggle_split_view_in_gui`、`expand_tree_in_gui`、`collapse_tree_in_gui`。

桥接共 48 个工具。依赖 `fastmcp>=3.0.2`（`pip install` 或 `uv sync`）；离线环境可临时用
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