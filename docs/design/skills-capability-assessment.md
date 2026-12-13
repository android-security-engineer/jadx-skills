# SKILLS 体系能力评估：GUI 模式与无头模式

**评估日期** 2026-11-29 ｜ **分支** `feat/native-capability-absorption` ｜ **方式** 实机验证（非只读代码）

---

## 一、结论先说

**两条路径都已落地并且能跑，分工清晰；但「SKILLS 层面」此前基本没有告诉 AI 这件事。**

| 问 | 答 |
|---|---|
| GUI 模式（AI 控制界面）实现了吗？ | **是**。真 JADX GUI + Javalin 插件，35 个 HTTP 端点、15 个可 AI 驱动的语义界面动作 |
| 无头模式（AI 直接调用能力）实现了吗？ | **是**。130 个 CLI 子命令、126 个并行 MCP 工具、HTTP `:8666`、TCP `:17530` |
| 两者区分清楚了吗？ | 代码层清楚（`/capabilities` 分别返回 `mode: gui` / `mode: headless`）；**技能层此前完全缺失** |
| SKILLS 迭代到能用了？ | 当时 23 个技能几乎全是无头 CLI 用法；GUI 模式**一个教学技能都没有**，双模式文档也无人引用 |

一句话：**能力齐了，导航烂了**。AI 拿不到「该走哪条路」的判断依据，也读不到 GUI 模式的存在。

---

## 二、两条路径的实测证据

| 验证项 | 结果 |
|---|---|
| 无头 CLI：`jadx-ai info small.apk` | ✅ 2 classes / 2 methods |
| 无头 server + HTTP：`server start --http 8670` → `/health` `/capabilities` `/execute` | ✅ `mode=headless`、126 commands、`manifest-audit` 返回 1 个导出组件 |
| 无头 MCP（stdio）：`jadx-ai mcp app.apk` | ✅ **126 个工具**，`jadx_decompile` 实调返回源码 |
| GUI 模式：Xvfb 下真跑 JADX GUI + 插件 → `:8650` | ✅ `mode=gui`、35 capabilities、15 gui_actions |
| GUI 语义动作：`open_class` / `show_smali` / `search` / `toggle_split_view` | ✅ 4 项全部真实改变了界面状态（编辑器 mode、选区、分屏 left/right） |
| GUI 侧 MCP 桥（Python，48 工具，指向 :8650） | ✅ 能拉能力、能调 `open_class_in_gui` |
| 跨模式一致性脚本（同一 APK 两模式对比） | ✅ 共有 2 类，**0 differ** |
| 单元测试 + 覆盖率闸门 | ✅ jadx-core **1068**、jadx-ai-cli **1683**、jadx-ai-gui **34**，共 2785 项全绿（含覆盖率闸门） |

---

## 三、发现并已修复的缺陷

这轮不只是「看」，查到的问题都当场修掉并复测了。

### 1. GUI 能力清单里 6 个条目指向不存在的路径（误导 AI 调用）
`/capabilities` 声明了 `get_manifest`、`debug_stack_frames` 等名字，但真实路由是 `/manifest`、
`/debug/stack-frames`。客户端按能力名拼路径 → **一律 404**。
→ 给每个能力项补上 `path` + `method` 字段；新增 `everyCapabilityPathIsARegisteredRoute` 测试把
清单与路由表绑死。复测：**35 项声明路径 404 数为 0**。

### 2. 显式 `sessionId` 不存在时静默回落到默认会话（AI 会拿到错 APK 的结果）
多 APK 场景下传错 `sessionId`，服务器不报错，直接用第一个会话回答——看起来完全正常。
→ 改为明确报错 `Unknown sessionId: 'x'. Call session-list…`，path/default 回落行为不变。
复测：`sessionId=bogus` → `ok=false`；真实 id 与不传 id 均正常。

### 3. 文档声称「GUI 与无头响应信封一致」——事实不同
`dual-mode.md` 原文说两边都是 `{ok, data, …}` 信封。实测 GUI 端点返回**裸 JSON**
（`/class-source` 直接是源码字符串）。→ 文档改为分端点说明，并点出「内层 `data` 还可能是
命令自己的 `success:false`」这个双重判错陷阱。

### 4. `server start --background` 不开 HTTP，导致文档写的 HTTP 入口实际不可用
`--background` fork 的子进程不传 `-Djadx.server.http`，`/execute` 根本起不来。
→ 新增 `--http <port>` 选项（默认关闭，保持既有部署行为），文档三处同步更正。复测通过。

### 5. `continuous-analysis` 技能通篇调用不存在的 `jadx-ai project` 命令
19 处 `project summary/bookmark-add/note-add` 全是设计稿里的命令，CLI 中**没有**。
AI 照做必然报错。→ 整篇重写为实测可用的流程，并把「哪些状态真的会丢」写成表格（重命名/注释
只活在进程内存里，进程停即失）。附带修 `comment` 的真实语法（是 `-t add` 不是子命令 `add`）。

### 6. 服务关闭时序竞争（测试偶发失败）
`stop()` 先关 socket，accept 线程退出让 `join` 返回，但 `core.stop()` 还没跑。
→ 调整为先停 core 再关 socket；专项测试连跑 5 次全绿。

### 7. 构建破损与语义错误（在途改动）
`RenameCommand` 有编译错误（`RenameResult` 缺字段）；且补的 `oldFullName` 在重命名**之后**取值，
记录的是新名字。→ 补齐字段并改为重命名前捕获。实测 `oldFullName=...onCreate`（正确保留旧签名）。

### 8. `line-map --annotations` 必失败（core 层 bug）
`JadxDecompiler.getJavaNodeByCodeAnnotation` 对 `AnnType.END`（类/方法体结束标记）走了
`default` 分支抛 `Unknown annotation type: END`，导致任何含该标注的类做标注遍历都整体失败。
→ core 增加 `case END: return null`；两处调用方本来就会判空，无副作用。补核心单测
`testEndAnnotationResolvesToNullInsteadOfThrowing`。实测 `--annotations` 从报错变为返回 11 条标注。

### 9. `jadx-daemon` 技能关于多 daemon 的说法不成立
原文称「多个 daemon 可在不同端口并行、各自被自动检测」。实测 `DaemonClient.detectPort()` 只读
`/tmp/jadx-ai-daemon-17530.pid`：在 17590 起 daemon 后，普通命令仍本地加载（`info` 耗时 1.16s），
裸 `daemon status` 报「未运行」。→ 技能补充该限制，并把多 APK 场景导向 `server`。


---

## 四、补齐的导航层

| 新增 | 作用 |
|---|---|
| `.claude/skills/jadx-modes/SKILL.md` | **双模式总纲**：选哪条路、各自前提、踩坑清单（含「GUI 按钮明明有但 AI 无法加载 APK」这类关键差异） |
| `docs/api/README.md` | AI 接入入口页：两条路径对照表 + 最小可用流程 |
| `.claude/skills/continuous-analysis/SKILL.md`（重写） | 跨调用保持上下文，诚实区分「进程内有效」与「跨重启持久」 |
| `apk-security-audit` 前置条件 | 改为 server/daemon 二选一，并指向 `jadx-modes` |
| `docs/GOALS.md` / 设计文档 | 给未实现部分加「实现状态」标注，避免 AI 把设计稿当现有能力 |

---

## 五、第二轮：模式隔离 + 新能力（2026-11-29 续）

### A. 两种模式在实现层彻底分开

此前 daemon 与 server **共用同一端口 17530、同一套协议**，实测后果：先起 daemon 再起 server，
`server start` 直接成功（实际是 daemon 在应答），`server status` 报 "running" 但报的是 daemon 的
状态，`server session-list` 则抛 "Unknown command: session-list"——两个模式在客户端看来是**同一个东西**。

修复：

| 项 | 改动 |
|---|---|
| 端口 | server 默认改到 **17540**（`DaemonProtocol.SERVER_PORT`），daemon 保持 17530 |
| 身份 | `status` 返回中新增 `service: "daemon" \| "server"` 与 `mode: "headless"` |
| 防护 | `server start/status` 若发现目标端口被 daemon 占用 → `PortInUseByOtherService` / `WrongServiceOnPort` |
| 客户端 | 命令自动检测只在对方确为 daemon 时才转发（避免转发到 server 的某个会话） |

实测：daemon(17530) 与 server(17540) 可同时运行且互不干扰；把 server 指向 17530 会被明确拒绝。

### B. 两项新能力（传统 jadx 没有的）

**1. `apk-diff` —— 语义化版本对比**

传统 jadx 只能反编译单个输入、打印源码；两个版本靠人工 diff 导出源码，混淆一改名就全盘失真。
实现：同一进程加载两个 APK 并比较反编译模型——类增删、成员增删、方法体变更、**字符串/数字常量变更**
（后者通常是看 diff 的真正原因）。纯改名不触发方法体变更。

过程中修掉两个真实缺陷：
- 用 `MethodNode.getInstructions()` 做方法体指纹 → 该数组在反编译完成前为空/被 `BlockSplitter` 卸载，
  所有方法都报“未变更”。改为基于反编译源码的归一化哈希。
- 归一化把**数字字面量也当标识符折叠**，`return 10;` 与 `return 30;` 哈希相同 → 常量变更不可见。
  改为只折叠标识符，保留数字与关键字。

**2. `taint-trace` —— 跨方法源→汇聚点追踪**

引擎里早有 `DataflowEngine.sourceToSink`，但**从未有命令暴露它**。做成命令后发现它实际不可用：

- 只认 `passed-to` 步骤，而真实汇聚点（`SQLiteDatabase.rawQuery`）在 jadx 里是**未解析调用**，
  走的是 `unresolved-call` 分支 → 任何真机上都不会命中。改为两条分支都参与 sink 匹配。
- 嵌套调用 `sink(db, pass(input))` 未被展开：值交给内层被调方后就结束，永远到不了外层 sink。
  改为继续把内层返回值交给外层调用。
- 顺带修正 `getInstructions()` 的使用（改用 `InstrAccess`，从 basic blocks 读取）。

实测三类样本：直连 sink ✅、跨三层链（entry→pass→sink→rawQuery）✅、常量路径不误报 ✅。
`complete:false` 时命令明确输出「inconclusive，空结果不等于安全」。

两项能力均已：`jadx-ai` CLI 命令、`CommandDispatch` 注册、MCP 工具（`jadx_taint_trace` / `jadx_apk_diff`，
工具总数 126 → **128**），并有单元测试固定上述缺陷（`ApkDiffTest` 9 项、`TaintTraceTest` 6 项）。

### C. 发现并修复的转发缺陷（新命令接入 daemon 时暴露）

`taint-trace` 在**没有 daemon 时正常，一旦 daemon 在默认端口运行就报 “MissingParams”**——看起来像
命令坏了，实际是命令被转发给 daemon，而 `buildDaemonArgs()` 默认返回空 map，所有参数（含 `--class`）
在 transit 中丢失。这解释了为何新命令必须同时实现 `buildDaemonArgs()`。
复测：daemon 运行下 `taint-trace` 正确返回 `sinks: ["sql"]`。
（已核对其余命令：134 个命令类中 126 个已重写 `buildDaemonArgs`，缺口仅在新命令与无参扫描命令。）

### D. 仍可继续开发的方向（按价值排序，尚未实现）

| 方向 | 为什么有价值 | 依赖 |
|---|---|---|
| **`.jadx` 项目持久化** | 跨会话累积分析（缺口见下），是目前最大的能力空洞 | `ProjectManager` + 序列化 |
| **GUI 插件复用 `ServerCommandDispatcher`** | 128 条命令一次性在界面可用，消除两套 handler | 让 `jadx-ai-gui` 依赖 `jadx-ai-cli` 的命令层（需先抽出不依赖 CLI 包的 dispatch 接口） |
| **tamper/hook 自动生成与验证闭环** | 已有 `hook` 生成模板，但未闭环到“生成→校验签名→导出脚本” | 复用 `HookCommand` + `apk-signature` |
| **资源级 diff**（`res/` 与 manifest 差异） | `apk-diff` 目前只比代码；权限/组件变更往往更致命 | 扩展 `ApkDiff` 到 `ResourceFile` |
| **多 APK 批量扫描 + 结果聚合** | server 已支持多会话，但没有“对所有会话跑同一扫描并聚合”的命令 | `ServerCore` 循环 + 新命令 |


---

## 六、仍然遗留的（未做，明确记录）

1. **`.jadx` 项目持久化未实现**：`ProjectManager` / `jadx-ai project` 子命令 / 自动保存 全都没有。
   重命名和注释在进程结束后消失——这是当前「连续分析」最大的能力缺口，技能里已改为靠外部
   notes 文件 + `export` 兜底。
2. **GUI 侧调不通无头命令**：GUI 插件走的是自己重新实现的 35 个 handler，**没有复用**
   `ServerCore` / `ServerCommandDispatcher`。因此 128 条命令在 GUI 模式的 HTTP 上不可见，
   AI 若只想在界面上点，仍需转无头做扫描。设计文档里「两个前门共用一套命令层」的目标尚未兑现。
3. **`jadx-mcp-server` 依赖 `fastmcp>=3.0.2`**，本机离线装不上，验证时用了 `PYTHONPATH` shim。
   交付环境需 `uv sync` 或联网安装。
4. **GUI 默认枚举含内部类、无头默认不含**（`R.*` 六项 GUI-only）。一致性脚本已能报出，
   但两侧默认口径未统一。
5. 单向文档债务：`Resource-API` / `Metadata-API` / `Plugin-API` / `Maven-Coordinates` 仍未写。

---


---

## 七、链路能力专项评估（2026-11-29，第三轮）

**结论：jadx 本身几乎没有“链路梳理”能力，我们的引擎此前也只完成了半张图。**

### 实测暴露的三个真实缺陷

| # | 缺陷 | 后果 | 根因 |
|---|---|---|---|
| 1 | **多态边全部丢失** | 所有回调/接口/监听器调用只指向接口声明，看不到实现 | `findOverrides` 用别名（`x.App.Callback`）查实现索引，索引的 key 是原始名（`x.App$Callback`）→ 恒返回空 |
| 2 | **匿名类无法按名字查询** | 逆向工程师读完反编译结果后无法查询该回调 | `resolveClass` 只认原始名；`getClasses()` 过滤掉匿名类 |
| 3 | **污点追踪穿不过回调边界** | 回调参数 → 危险 API 的链路追不到 | 同上，入口解析不认匿名类 |

修复 1 后：`cb.onDone()` 从“只有接口声明”变为同时给出 `POLYMORPHIC → x.App.1.onDone`。
修复 2 后：`x.App$1` 与 `x.App.1` 两种写法均可解析。
实测 3 后：`onDone` 的参数可追到 `Log.d`。

### 新增能力：`reach-from`（反向可达性）

逆向工程师的实际工作顺序是**先找到可疑方法，再问“什么触发它”**，而传统 jadx 与我们的
`call-graph` 都只能回答正向问题（“这个方法调用了什么”）。`usage --depth` 又只沿直接调用者爬，
遇到回调就断。

`reach-from` 做三件现有工具做不到的事：
1. **反向爬多态边**——从实现回到接口方法，再回到接线点（`cb` 的构造处）。
2. **给每条路径标注终止原因**：`framework-lifecycle-or-callback` / `static-initializer` /
   `framework` / `root-or-dynamic-entry`。最后一种正是要转动态分析的信号（死代码、反射、JNI）。
3. **匿名类双写法**（`x.App$1` / `x.App.1`）。

实测：`reach-from -c 'x.App.1' -m onDone` → `useCallback → Api.fetch → onDone`，2 个入口点。

### 仍缺的链路能力（按逆向工程价值排序，未实现）

| 缺口 | 为什么痛 | 建议 |
|---|---|---|
| **框架边界反向识别** | `onCreate`/`onReceive`/`onClick` 这些由系统调用的入口，静态图里没有“调用者”，被归为 root | 维护一份 Android 组件/回调签名表，与 Manifest 解析结合，把 match 的结果标为 framework entry |
| **反射/JNI 入口** | `Class.forName(...).getMethod("x").invoke()` 产生的调用静态不可见 | 已有 `analyze --op reflection`，但未把“反射目标 → 反向链”接起来 |
| **跨 APK 边界** | 多 module / 动态加载（DexClassLoader）的链路被截断 | 多会话同时加载后做跨会话边 |
| **链路可视化** | 逆向工程师要贴图给同事看 | 输出 Graphviz/Mermaid，GUI 侧可直接渲染 |
| **线程/Handler 跳转** | `handler.post(r)`、`runOnUiThread` 会断开调用链 | 识别 Runnable 绑定并补一条静态边 |

## 八、给下一次迭代的建议顺序

1. **先做 `.jadx` 持久化**（缺口 1）——它决定 AI 能不能跨会话累积分析，价值最高。
2. 再让 GUI 插件复用 `ServerCommandDispatcher`（缺口 2）——消除两套 handler 的重复实现，
   顺带让 126 条命令在界面上可用。
3. 统一两模式的类枚举口径（缺口 4），把一致性脚本接进 CI。

---

## 九、第四轮：双模式与 GUI 自动化可行性复核（2026-12-04）

**方式**：实机运行，不是读代码。无头侧用 `:8666` 起 server、`jadx-ai mcp` 走 stdio；GUI 侧在
`Xvfb :99`（`-extension GLX`，否则本机 NVIDIA 下 Xvfb 直接 abort）里跑 `jadx-gui` + dropins 插件，
用 `xwd` 截图逐项比对界面。

### A. 结论

| 问 | 答 | 证据 |
|---|---|---|
| 无头模式 API 够用吗 | **够**。三传输全通，命令面完整 | 129 命令 + 9 system；MCP stdio **129** 工具；`/execute` 实调成功 |
| GUI 模式 API 够用吗 | **够**（读取+导航+编辑器语义），但到不了"完整的界面自动化" | 35 能力项 + 15 动作逐项实调；截图确认树选中、Tab、选中文本 |
| GUI 能自动化控制界面吗 | **能，但有边界**：只能控制编辑器/类树/Tab/分屏；不能加载 APK、不能开面板、不能截图 | 见下表 C 的"不可自动化"清单 |

### B. 实机验证通过的项

- 35 个能力项声明的 `path` 全部是已注册路由（`/capabilities` 与 `PluginServer` 注册表脚本比对，0 失配）。
- 15 个 GUI 动作逐项返回 `ok:true` 且状态真实改变：
  `open_class`/`select_tab`/`close_tab`/`select_tree_node`/`select_method`/`select_field`/
  `show_java`/`show_smali`/`set_editor_mode`/`toggle_split_view`/`goto_location`/`set_selection`/`search`/
  `expand_tree`/`collapse_tree`。
- `set_editor_mode` 的 `side=left|right` 真的分别驱动分屏两侧（`left=smali/right=java` 与反向都可）。
- `goto_location`（1 基行号）与 `search` 把光标/选区落到正确偏移（`onCreate` 选中 266→274）。
- 重命名（`/rename-class`）在进程内真实改了 GUI Tab 与树节点名，`/gui/state` 立即反映。
- Python MCP 桥 **48 工具**（`fastmcp` 4.2.6，清华镜像装入 venv），`open_class_in_gui`/`set_gui_code_mode`/
  `get_gui_state` 对真 GUI 生效。
- 跨模式一致性脚本：共有类 **0 differ**。
- 两模式端点互斥：GUI 无 `/execute`、无 `/commands`；无头无 `/gui/state`、无 `/gui/action`。
- 错误路径干净：未知类 400、缺参 400、未知动作 400（带支持清单）、越界行号 400。
- 并发 30 次 `open_class` 全 200，无异常。

### C. 复核中发现的新缺陷（本轮报告，未修复）

| # | 缺陷 | 后果 | 根因 |
|---|---|---|---|
| 1 | **只读 `/debug/*` 打开界面** | 调 `GET /debug/threads` 即使返回 `{"error":"Debugger not attached"}`，也会弹出 Debugger 面板并把编辑器挤掉（截图为证） | `mainWindow.getDebuggerPanel()` → `initDebuggerPanel()` → `docking.show(Panel.DEBUGGER)`，读操作有 UI 副作用 |
| 2 | **GUI 无法加载输入** | 自动化必须由人先手动开 APK；`/gui/action` 无 `open_project`、能力表无 `open/load/new` 项 | 未接入 `MainWindow.open(Path)`；插件只在已有工程时提供服务 |
| 3 | **GUI 无法控制面板/分屏以外布局** | Debugger、Log、Hex、QuickTabs 只能被副作用打开，无法关闭或显式切换 | 无 `panel/dock` 语义动作 |
| 4 | **无截图能力** | agent 无法"看"界面，只能靠 `/gui/state` 的文本状态 | 无 `screenshot` 端点 |
| 5 | **GUI 无头命令不可见** | 129 条分析命令在 GUI HTTP 上不存在，扫描仍须转无头 | GUI 未复用 `ServerCommandDispatcher`（§六缺口 2 依旧） |
| 6 | **`rename-variable` 参数名不透明** | `class_name/method_name/new_name` 报 `Missing required parameters`；能力表也不列参数 | 该端点未在 `CapabilityRegistry` 声明参数 |
| 7 | **4 个端点返回裸 `text/plain`** | `methods-of-class`/`fields-of-class`/`smali-of-class`/`search-method` 不是 JSON；MCP 桥用 `{"response":...}` 兜底 | 上游 jadx-ai-mcp 遗留设计，与"GUI 端点返回裸 JSON"的文档口径不一致 |
| 8 | **重命名只活在进程内存** | 重启 GUI 后 `MainActivity` 仍是原名（`PatchedActivity` 消失） | 无 `.jadx` 持久化（§六缺口 1），本轮再次确认 |

### D. 文档过期（本轮核实）

- `jadx-modes` SKILL 与 `dual-mode-API.md` 仍写「无头 server TCP 默认 17530」。当前分支是
  **server 17540 / daemon 17530**（`DaemonProtocol.SERVER_PORT`，`server --port` 默认 17540）；
  实测 `server start` 起在 17540。
- 同文仍写「显式 `sessionId` 不存在时静默回落到默认会话」。实测已改成明确报错
  `Unknown sessionId: 'bogus'`（§三.2 修复项）。

### E. 若要"真·GUI 自动化"，按投入排序的下一步

1. **给 `MainWindow.open(Path)` 加语义动作**（`open_input`/`add_input`）——解除"必须先手动开 APK"。
2. **拆 `getDebuggerPanel()` 的副作用**：读路径改用 `debuggerPanel` 字段判空，不调用 `initDebuggerPanel()`。
3. **补 `panel` 语义动作**（`show_panel`/`hide_panel`/`reset_layout`）与 `screenshot` 端点（`Robot`/`BufferedImage`）。
4. **让 GUI 插件吃 `ServerCommandDispatcher`**（§六缺口 2），一次补齐 129 条命令。
5. 修正 §D 的两处文档，并把本轮截图 + 脚本纳入 `api-consistency-check.py` 的回归集。

---

## 十、第五轮：完整 GUI 自动化落地（2026-12-05）

**目标**：把界面上**所有**人能做、AI 做不到的操作补齐，让 AI 完全像人一样操作 JADX。

### A. 结论

| 问 | 上一轮（§九） | 本轮（2026-12-05） |
|---|---|---|
| GUI 能力项 | 35 | **62** |
| 语义动作 | 15 | **21** |
| MCP 桥工具 | 48 | **75**（含 27 个 `gui_*` 完整自动化工具） |
| 能否加载 APK | 否 | **能**（`/project/action open`） |
| 能否开/关面板 | 否 | **能**（`/panel/action`） |
| 能否截图 | 否 | **能**（`/screenshot` → PNG） |
| 能否改设置/主题/字号 | 否 | **能**（`/settings/action`） |
| 能否加注释/开图/查用法/跳声明 | 部分 | **能**（`/comment/action`、`/graph`、`/usage-dialog`、`/goto-declaration`） |
| 能否导入/导出映射、设断点、驱动调试器 | 否 | **能**（`/mappings/action`、`/breakpoint/action`、`/debugger/action`） |
| 冒烟回归 | 手工逐项 | **脚本 `gui-automation-smoke.py` 26/26** |

### B. 本轮修复的 §九 缺陷

| # | 缺陷 | 状态 |
|---|---|---|
| 1 | 只读 `/debug/*` 打开 Debugger 面板 | **已修**：`getDebuggerPanel()` 改为纯读取字段，显示另走 `showDebuggerPanel()` |
| 2 | GUI 无法加载输入 | **已修**：`POST /project/action` 支持 open/add/new/reload/save/save_as/export/close |
| 3 | 无法控制面板/布局 | **已修**：`POST /panel/action`（show/hide/toggle/reset_layout），日志面板改为 EDT 内同步显隐 |
| 4 | 无截图 | **已修**：`GET /screenshot`（`RootPane.paint` 渲染 PNG，无需屏幕捕获权限） |
| 5 | GUI 无头命令不可见 | **仍遗留**（见 §十一）：129 条分析命令仍未复用 `ServerCommandDispatcher` |
| 7 | 4 个端点返回裸 `text/plain` | **仍遗留**（兼容性考虑，未改） |
| 8 | 重命名只活在内存 + 陈旧磁盘缓存 | **部分**：已确认旧代码缓存会在重启后回放旧名；清理 `~/.cache/jadx/projects/<proj>-<hash>/` 可解，`.jadx` 持久化仍未做 |

### C. 本轮新增端点（均已实机验证）

`/project`、`/project/action`、`/status`、`/screenshot`、`/logs`、`/settings`、`/settings/action`、
`/panel/action`、`/search/dialog`、`/search/run`、`/comment/action`、`/graph`、`/usage-dialog`、`/goto-declaration`、
`/code/action`、`/tab/action`、`/editor/action`、`/debugger/action`、`/hex/action`、`/export-class`、
`/dialog/action`、`/mappings/action`、`/navigation/action`、`/breakpoint/action`、`/menu/action`、`/actions`、`/action/run`，
以及 `/gui/action` 新增 6 个动作（`hide_tab`/`preview_tab`/`open_in_background`/`scroll_to_offset`/
`select_method_under_caret`/`reset_layout`）。

配套改动：
- `jadx-gui` 新增公开入口：`openSettingsWindow`、`setTreeFilter`、`syncEditorWithTree`、
  `saveProjectAsToPath`、`saveProjectAction`、`closeWindowAction`、`exportProjectTo`、`startRename`、
  `setQuickTabsVisible`、`hideLogViewerSync`/`showLogViewerSync`、`toggleFlattenPackageAction`、
  `toggleDeobfuscationAction` 等，以及 `DockingManager.controllablePanels()`。
- Frida/Xposed 片段生成抽到 `jadx.gui.utils.CodeSnippetGenerator`，弹窗动作与 HTTP 自动化共用同一份逻辑，
  不会分叉。
- 修复 `word_under_caret` 在非单词处 `Map.of(null)` 触发的 NPE。

### D. 仍未闭环（诚实记录）

1. **`.jadx` 项目持久化未做**：重命名/注释进程内有效，重启丢失（保存工程后可持久）。
2. **4 个端点仍返回纯文本**：`methods-of-class`/`fields-of-class`/`smali-of-class`/`search-method`
   （为兼容老客户端保留；结构化数据改走 `/execute`）。
3. **文件选择类对话框**仍需人点；自动化端点要求显式路径（`/widget/action` 能操作 picker 控件，
   但文件列表不是稳定路径树）。

---

## 十一、第六轮：GUI 内复用命令层 + 控件级全 UI 控制（2026-12-12）

**目标**：让 AI 不只是"用语义动作导航"，而是能像人一样**看到并操作任意窗口/控件**，且无需为扫描另起无头进程。

### A. 结论

| 问 | 第五轮（2026-12-05） | 本轮（2026-12-12） |
|---|---|---|
| GUI 能力项 | 62 | **68** |
| 语义动作 | 21 | **30** |
| MCP 桥工具 | 75 | **82**（含 34 个 `gui_*`） |
| GUI 能否跑 129 条分析命令 | 否（须转无头） | **能**：`GET /commands` + `POST /execute`（作用于活动 decompiler） |
| 能否枚举所有窗口/控件 | 否 | **能**：`GET /windows`、`GET /widgets`（`content`/`menubar`/`popup` 命名子树） |
| 能否点击/输入/按键任意控件 | 否 | **能**：`POST /widget/action`（click/type/key/focus/select_tab/select_row/dismiss/show_window） |
| 能否截图未显示/模态对话框 | 否 | **能**：`GET /window-screenshot?window=dialog:Title`（先按首选尺寸布局再绘制） |
| 能否看到后台任务进度 | 否 | **能**：`/status.background_job`（busy/label/percent/cancelable） |
| 能否折叠/展开代码、撤销重做 | 否 | **能**：`fold_at_caret`/`fold_all`/`unfold_all`/`undo`/`redo` |
| 冒烟回归 | 26/26 手工 | **`gui-automation-smoke.py` 40/40**（第七轮扩到 48/48） |

### B. 本轮修复的缺陷

| # | 缺陷 | 原因 | 修复 |
|---|---|---|---|
| 1 | `/execute` 对所有 CLI 命令返回 "No serializer found" | 命令结果是 CLI 的 POJO（只有字段、无 getter），Jackson 拒绝序列化 | 用 Gson 序列化再转 Jackson 对象树（与无头传输同一序列化器） |
| 2 | GUI 分发包不含 `jadx-ai-cli`，`/execute` 必 `NoClassDefFoundError` | `jadx-ai-gui` 用 `compileOnly` 依赖命令层，运行时要由 GUI 携带 | `jadx-gui` 增加 `runtimeOnly(project(":jadx-ai-cli"))` |
| 3 | `/widget/action` 路径 `content.0…` 解析失败 | `findByPath` 把 `content` 段仅认作 Window 的子节点 | 已在该子树内时 `content` 视为 no-op |
| 4 | `type` 拒绝空 `text`，无法清空输入框 | 用了 `requiredText` | 改 `optionalText`：`text:"" + clear:true` 清空 |
| 5 | 未显示窗口截图只有 1×1 | rootPane 从未 validate | `ensureWindowLayout()` 按首选尺寸布局后再 paint |
| 6 | 未显示窗口不在 `/windows` 列表中 | `windows()` 过滤了 `!isDisplayable()` | 保留所有已构造窗口 |
| 7 | 按标签搜不到 "Smali"/"代码" 等 | `displayName` 忽略 JTabbedPane 的 tab 标题 | tab 标题、accessible name 参与命名 |
| 8 | 代码编辑器的右键菜单（Frida/Xposed/重命名/图）不可达 | 文本组件是叶子，未走 popup 子树 | 叶子也收集 `popup` 子树（空菜单跳过） |
| 9 | 点击 JMenu 抛 NPE | 未显示的 JMenu 无菜单选择路径，`doClick` 抛 NPE | 走 `setSelected(true)+popup.setVisible(true)`，即"打开子菜单" |
| 10 | 重命名经 `/execute` 不同步 GUI | 直接改 decompiler，Tab/树仍是旧名 | `/execute` 捕获 `rename` 走 `MainWindow.startRename`（GUI 事件管线），实测 Tab 立即变 |

### C. 实测证据（Xvfb + 完整 JDK 21 + 真 JADX GUI）

- 68 能力项声明路径与已注册路由一一对应（`everyCapabilityPathIsARegisteredRoute` 测试）。
- `/execute` 实测：`decompile` 返回源码、`info` 返回统计、`manifest-audit` 返回导出组件、未知命令显式 `ok:false`。
- `/execute` rename 实测：`MainActivity → PatchedActivity`，随后 `/gui/state.selected_tab_node` 立即变成
  `...PatchedActivity`，再改回也同步。
- `/widget/action type` 实测：把 "zzz" 写进项目树过滤框，读回字段文本确为 "zzz"（真写，不是假成功）。
- `/window-screenshot` 实测：主窗口 800×562 PNG；未显示的 `Utils Frame` 对话框 600×395 PNG。
- 控件树实测：245→299 个组件，含菜单（文件/视图/导航/工具）、Tab（代码/Smali/字节码/Simple/Fallback）、
  编辑器右键菜单（复制/全选/折叠/自动换行/查找用例/跳转/注释/重命名/Frida/Xposed/… 全部有路径）。
- MCP 桥实测：82 工具，`gui_execute_command`/`gui_list_analysis_commands`/`gui_windows`/`gui_widgets`/
  `gui_widget_action`/`gui_window_screenshot`/`gui_background_job` 逐个 `list_tools` 可见并真实调用成功。
- 单元测试：`jadx-ai-gui` 40 项全绿（含新增 `GuiWidgetRoutesContractTest` 6 项）。

### D. 说明与遗留

- 控件路径是**运行期快照**：组件集合会随 Tab 打开/面板切换变化，调用方应以同一次 `/widgets` 返回的路径为准。
- `/execute` 的 rename 走 GUI 事件；其余 mutation（comment/reload）执行后刷新树与注释。若项目未保存，
  改名仍只活在进程内（`.jadx` 持久化仍是独立缺口）。
- 本机 JDK 21 原为 headless 包（无 `libawt_xawt.so`），验证时改用完整 Temurin 21；生产环境需带 headful 的 JDK。

---

## 十二、第七轮：把「最后必须人点」的环节也纳入 API（2026-12-13）

**目标**：第六轮之后，AI 已能枚举/点击/输入任意控件，但**模态文件选择器**与**失败弹框**仍必须人来处理；
本轮把这两类阻塞点也做成 API 可控，并实测复现的缺陷当场修复。

### A. 本轮修复的真实缺陷

| # | 缺陷（实机复现） | 后果 | 修复 |
|---|---|---|---|
| 1 | `expand_all_tree` 用 `JTree.expandRow(0)`，只展开根 | 实测展开节点数 3→3，"全部展开"是假动作 | 改为按行广度优先、对 `JLoadableNode` 先 `fireTreeWillExpand` 触发懒加载，`max_nodes` 限幅；实测 0→14 |
| 2 | 窗口地址内嵌标题，JADX 异步改标题后失效 | `/windows` 读到 `dialog:查找`，下一调用变 `查找: MainActivity` → `Unknown window target` | 地址首次枚举即固定（`WeakHashMap`），并兼容标题前缀；实测截图/交互不再 404 |
| 3 | 同标题的两个对话框地址相同，只有一个可用 | 两个 `dialog:查找: MainActivity`，第二个不可达 | 追加 `#2`/`#3` 后缀；实测两个都各自可截图、可关闭 |
| 4 | JFileChooser 的"文件名"输入框不是 `JTextComponent` | `widget/action type` 写入无效，读回仍为空 | `typeInto` 找到其包裹的 `JTextField` 后键盘派发；实测写回 104 字符 |
| 5 | 菜单动作弹出的模态选择器只能人点 | 无法通过 API 完成 File→Open / Save As / Export | 新增 `POST /dialog/action {"action":"select_file","window":...,"path":...}`，并 `approveSelection`；实测真走 `action/run OPEN` 后选择器被接管、请求正常返回、项目切换 |
| 6 | 未保存工程策略为 ASK 时，Open/New 弹 YES/NO/CANCEL | 请求挂起且无人可点 | `POST /dialog/action {"action":"save_option","value":"NEVER"}` 前置设置（等同弹窗里的"记住"） |
| 7 | 导航失败（如样本无 Application）弹模态错误框 | `menu/action application` 的 HTTP 请求永久挂起（EDT 靠嵌套事件循环存活） | 主窗口新增 `automationMode`：失败改为抛 `IllegalArgumentException` → 端点返回 400。实测 `application` 由挂起变为 `400 Application not found` |
| 8 | 已完成的选择器残留，阻塞下一次 Open | 多次选择器测试后出现 `打开文件#2/#3` | `POST /dialog/action {"action":"close_all_file_choosers"}`，并在 EDT 之外 dispose（避免原生销毁卡 EDT） |

### B. 实测覆盖（Xvfb + 真 GUI，2026-12-13）

- 冒烟脚本扩到 **48/48**：新增 `dialog.save_option`、`dialog.file_chooser opens`、`dialog.select_file`、
  `dialog.file_chooser closed`，以及 `expand_all_tree recurses`、对话框枚举/截图/关闭。
- 额外逐项实调通过：主题（FlatDarcula/FlatLight）、编辑器主题、字号、行号、预览 Tab、包名扁平化、
  Tab pin/unpin、搜索栏、光标下单词、Frida/Xposed 片段、调用图/控制流图/继承图（均枚举、截图、关闭）、
  跳主 Activity/Manifest、`Application` 缺失时 400、面板显隐与重置、历史前进/后退、断点增删查、
  跳声明、用例弹窗、编辑器右键菜单（含点击"重命名"）。
- `api-consistency-check.py`（Python 3.13）：两模式共有类 0 differ，GUI 冒烟 48/48。

### C. 说明

- 选择器/错误框一类的模态窗口仍会**阻塞触发它的那一个 HTTP 请求**（Swing 模态会开嵌套事件循环；
  服务器在嵌套循环里继续响应其它请求）。客户端应始终给这类调用设超时，或直接用 `select_file` /
  `save_option` 预先安排。
- `automation_mode` 在 `GET /status` 可见；仅改"失败时抛异常"，正常路径仍弹窗（供人使用）。

---

## 十三、第八轮：树右键菜单、资源展示、整包导出、视口移动（2026-12-13 续）

**目标**：第七轮解决了模态阻塞；本轮补齐「人能在界面上做、API 仍做不到」的剩余几项，并实测复现的缺陷。

### A. 本轮修复/新增

| # | 问题（实机复现） | 原因 | 处理 |
|---|---|---|---|
| 1 | **项目树右键菜单不可达**：右键点击后 `/widgets` 看不到任何菜单项 | 树菜单由 `MouseListener` 用 `getJNodeUnderMouse(e)` 取节点并临时 `JPopupMenu.show`，合成事件没有光标位置；且菜单挂在 `Popup$HeavyWeightWindow`，不是 `JWindow` | 主窗口新增 `showTreePopupMenu(node,…)` / `showTreePopupMenuForRow(row)`；widget 层新增 `context_menu` 动作（可选 `row`）。枚举侧递归查找任意显示窗口里的 `JPopupMenu`，以 `menu:N` 挂在窗口路径下；`findByPath` 特判该前缀。实测第 3 行（包）5 项、第 4 行（类）2 项（重命名/导出），可枚举可点击 |
| 2 | **资源只能读、不能展示** | 没有打开资源标签页的入口 | `POST /open-resource {"name":…}`；`resources.arsc` 内的子文件（树里叫 `values/strings.xml`、API 列表里叫 `res/values/strings.xml`）两种写法都接受，未展开时按需解码 arsc。实测 strings/manifest/colors 均可打开，未知名 400 |
| 3 | **整包导出缺失**（只有单类导出） | 树菜单的包导出未暴露 | `POST /export-package {"package","path","format"}`，递归导出子包；实测写出一组 `.java` |
| 4 | **视口无法移动** | 只有 caret 相关动作 | `POST /editor/action` 新增 `scroll_to`（`line`/`offset`，`caret` 可选）与 `viewport`（读当前视口） |

### B. 实测覆盖

- 冒烟脚本扩到 **56/56**：新增 open-resource（strings/manifest/拒绝未知）、export-package、editor viewport/scroll_to、树 `context_menu` 可达性。
- GUI 单测 40/40；`/capabilities` 70 条能力项、30 个语义动作；MCP 桥 84 个工具（含 36 个 `gui_*`）。

### C. 仍属限制

- 树菜单仍是**运行期快照**：菜单关闭后 `menu:N` 立即消失，调用方须先枚举同一瞬间的路径再点击。
- `/export-package` 与树菜单走同一 `saveJPackage`，目录不存在时由 JADX 的文件写入逻辑报错，调用方应给出已存在的目录。
