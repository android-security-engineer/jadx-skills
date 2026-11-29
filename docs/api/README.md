# AI 接入入口（GUI 模式 / 无头模式）

给任何要驱动本仓库 JADX 能力的 AI 代理或集成端的入口页。先读这一页，再决定走哪条路径。

## 一句话结论

两条路径都在，互为补充、**不是**同一个东西：

| | GUI 模式 | 无头模式 |
|---|---|---|
| 入口 | `jadx-ai-gui` 插件，HTTP `127.0.0.1:8650` | `jadx-ai` CLI / stdio MCP / HTTP `:8666` / TCP `:17530` |
| 是否需要图形环境 | **是**（真 JADX GUI 在跑） | 否 |
| 能否加载 APK | 否（只能读 GUI 已打开的那个工程） | 是（`session-open` / CLI 输入 / `-Djadx.server.input`） |
| 能否改界面 | 是（15 个语义动作：开 Tab、切 Java/Smali、跳转、选区、搜索） | 无界面可改 |
| 适合 | 有人在看、需要编辑器状态作输入 | 批量扫描、无人值守 |
| 能力发现 | `GET /capabilities` → 35 项，每项带 `path`+`method` | `GET /capabilities` → 9 个 system 命令 + 129 个分析命令 |
| MCP | `jadx-mcp-server`（Python，48 工具，依赖 GUI 在线） | `jadx-ai mcp <apk>`（Java，129 工具，独立进程） |

技能入口：`.claude/skills/jadx-modes/`（怎么选、怎么驱动，含实测过的坑）。

## 最小可用流程

无头模式（最常用）：

```bash
./gradlew :jadx-ai-cli:installDist
jadx-ai-cli/build/install/jadx-ai/bin/jadx-ai info app.apk
jadx-ai-cli/build/install/jadx-ai/bin/jadx-ai server start app.apk --background --http 8666
curl -s -X POST http://127.0.0.1:8666/execute -H 'Content-Type: application/json' \
  -d '{"command":"list","args":{"type":"classes"}}'
```

GUI 模式（需要在界面上看）：

```bash
./gradlew :jadx-gui:installDist :jadx-ai-gui:shadowJar
cp jadx-ai-gui/build/libs/jadx-ai-gui-dev-all.jar ~/.config/jadx/plugins/dropins/
jadx-gui build/install/jadx-gui/bin/jadx-gui app.apk
curl -s 'http://127.0.0.1:8650/gui/state?include_code=true'
```

## 详细文档

- `docs/api/dual-mode-API.md` —— 两端点全集、响应格式差异（**两边信封不同**）、语义动作表
- `.claude/skills/jadx-modes/SKILL.md` —— 选哪条路、各自踩坑清单
- `.claude/skills/continuous-analysis/SKILL.md` —— 跨调用保持分析上下文（含哪些状态真的会丢）
- `.claude/skills/static-analysis-engine/SKILL.md` —— `jadx-ai analyze` 的证据口径
- `jadx-ai-cli/scripts/api-consistency-check.py` —— 同一 APK 两模式交叉校验
