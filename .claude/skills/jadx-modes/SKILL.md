---
name: jadx-modes
description: Decide and drive the two JADX AI operating modes — GUI mode (drives a running JADX GUI over HTTP on 8650, for showing/navigating in a live UI) and headless mode (CLI, MCP, or HTTP on 8666 with no GUI, for bulk scanning). Use when choosing how to reach JADX, or when GUI and headless results disagree.
---

# Choosing a JADX mode

The repo exposes the same analysis engine through two front doors. Pick one before calling
anything; the two answer different questions and have different prerequisites.

| | GUI mode | Headless mode |
|---|---|---|
| Needs a display | **Yes** — a running JADX GUI with the `jadx-ai-gui` plugin | **No** |
| Transport | HTTP/Javalin on `127.0.0.1:8650`, or MCP via `jadx-mcp-server` | CLI `jadx-ai`, MCP over stdio (`jadx-ai mcp`), HTTP on `8666`, TCP on `17540` |
| Input | Open/add a project or APK through `POST /project/action` (or whatever the GUI already has open) | `session-open` / CLI input file / `-Djadx.server.input` |
| Sessions | One project per GUI process | Many APKs, isolated by `sessionId` |
| Can it change the UI? | **Yes, fully** — semantic actions plus project/settings/panels/dialogs/menus/graphs/comments/mappings/debugger | No UI exists |
| Scale | Fine for reading, poor for sweeping an app | Built for it: 129 commands, ~100 of them scanners |
| Capability discovery | `GET /capabilities` → `mode: "gui"`, 62 entries each with `path`+`method`, plus 21 `gui_actions` | `GET /capabilities` → `mode: "headless"`, 9 `system_commands` + 129 `commands` |

**The rule:** use headless for anything you would loop over or run unattended; use GUI mode when
the result has to be *seen* — a person is watching, or you need the editor state (current caret,
selection, split view) as input to a later step.

## Always start by asking what you are connected to

```bash
curl -s http://127.0.0.1:8650/capabilities | head -c 200    # gui?
curl -s http://127.0.0.1:8666/capabilities | head -c 200    # headless?
```

Both answer `mode`. Never hard-code a tool list: the capability document is the contract, and
entries carry their own `path` and `method`.

## GUI mode

Prerequisites: JADX GUI running (a display is required) with the plugin jar dropped into
`~/.config/jadx/plugins/dropins/` (build it with `./gradlew :jadx-ai-gui:shadowJar` — the
`-dev-all.jar` is the shaded one).

Read state, then act on it sematically:

```bash
# Full UI state; ?include_code=true also returns the current editor text
curl -s 'http://127.0.0.1:8650/gui/state?include_code=true'

# Read-only navigation
curl -s 'http://127.0.0.1:8650/all-classes?offset=0&limit=50'
curl -s 'http://127.0.0.1:8650/class-source?class_name=com.example.MainActivity'

# Drive the UI: open a class, switch to smali, jump, select, search
curl -s -X POST http://127.0.0.1:8650/gui/action -H 'Content-Type: application/json' \
  -d '{"action":"open_class","class_name":"com.example.MainActivity"}'
curl -s -X POST http://127.0.0.1:8650/gui/action -H 'Content-Type: application/json' \
  -d '{"action":"set_editor_mode","mode":"smali","class_name":"com.example.MainActivity"}'
```

The 21 accepted actions are `open_class`, `select_tab`, `close_tab`, `select_tree_node`,
`select_method`, `select_field`, `show_java`, `show_smali`, `set_editor_mode`,
`toggle_split_view`, `goto_location`, `set_selection`, `search`, `expand_tree`, `collapse_tree`,
`hide_tab`, `preview_tab`, `open_in_background`, `scroll_to_offset`, `select_method_under_caret`,
`reset_layout`.
Each action's answer carries the fresh state, so you never need a second round-trip to confirm.

### Full GUI automation (everything a person can do)

Beyond `/gui/action`, the plugin exposes the whole menu/dock/editor/dialog surface. All are
verified end-to-end (`jadx-ai-gui/scripts/gui-automation-smoke.py`, 23/23):

```bash
B=http://127.0.0.1:8650
# Load an APK (no manual clicking needed)
curl -s -X POST $B/project/action -H 'Content-Type: application/json' -d '{"action":"open","path":"/abs/app.apk"}'
# Poll until loaded (large APKs take minutes)
curl -s $B/project | python3 -c 'import json,sys;print(json.load(sys.stdin)["loaded"])'
# See the window
curl -s $B/screenshot -o /tmp/jadx.png
# Change theme / zoom / font / line wrap
curl -s -X POST $B/settings/action -H 'Content-Type: application/json' -d '{"action":"set_ui_zoom","value":1.25}'
# Show/hide dock panels and reset layout
curl -s -X POST $B/panel/action -H 'Content-Type: application/json' -d '{"action":"toggle_panel","panel":"log"}'
# Comments, graphs, usage, goto-declaration, frida/xposed snippets
curl -s -X POST $B/comment/action -H 'Content-Type: application/json' -d '{"action":"add","class_name":"C","method_name":"onCreate","comment":"note"}'
curl -s -X POST $B/graph -H 'Content-Type: application/json' -d '{"type":"control_flow","class_name":"C","method_name":"onCreate"}'
curl -s -X POST $B/code/action -H 'Content-Type: application/json' -d '{"action":"copy_frida","class_name":"C","method_name":"onCreate"}'
# Import ProGuard mappings, set breakpoints, drive the debugger
curl -s -X POST $B/mappings/action -H 'Content-Type: application/json' -d '{"action":"import","path":"/abs/mapping.txt","format":"PROGUARD_FILE"}'
curl -s -X POST $B/menu/action -H 'Content-Type: application/json' -d '{"action":"decompile_all"}'
# Global search without opening the dialog
curl -s -X POST $B/search/run -H 'Content-Type: application/json' -d '{"query":"setContentView","code":true}'
```

Endpoint families: `/project`, `/project/action`, `/status`, `/screenshot`, `/logs`, `/settings`,
`/settings/action`, `/panel/action`, `/search/dialog`, `/search/run`, `/comment/action`, `/graph`,
`/usage-dialog`, `/goto-declaration`, `/code/action`, `/tab/action`, `/editor/action`,
`/debugger/action`, `/hex/action`, `/export-class`, `/dialog/action`, `/mappings/action`,
`/navigation/action`, `/breakpoint/action`, `/menu/action`, `/actions` + `/action/run`.
Full table in `docs/api/dual-mode-API.md`.

`GET /actions` lists all 55 menu actions (ActionModel id, name, shortcut); `POST /action/run
{"id":"SYNC"}` fires one exactly like clicking its menu entry — the escape hatch for any menu
item without a dedicated endpoint.

Notes that cost time to rediscover:

- `open_class` on an already-open tab does not move the caret. Call `show_java`/`show_smali`
  afterwards, or `select_method`, which is what actually positions the editor.
- `goto_location` takes either `offset`, or `line`+`column` with **1-based lines**.
- Cell-level fields are inside `current_panel.editor` (caret, selection, `text`,
  `text_truncated`) — not on the panel object.
- `all-classes` includes inner classes (`R.color`, `R.layout`, …); the headless default
  `list -t classes` does not. Use `withInners: true` headlessly for parity.

The MCP adapter for this mode is the Python bridge in `jadx-mcp-server/` (75 tools, port 8650) —
including 27 `gui_*` tools (`gui_project_action`, `gui_screenshot_base64`, `gui_panel_action`,
`gui_code_comment`, `gui_open_graph`, `gui_code_action`, `gui_breakpoint_action`, `gui_menu_action`, …)
that wrap the full automation surface above. It **requires a running GUI**; with none it fails at
health check.

**Limits of GUI automation** (re-verified 2026-12-05; the earlier gaps are now closed):

- ~~Cannot load an APK~~ → `POST /project/action {"action":"open","path":...}` works.
- ~~Panels cannot be opened/closed~~ → `POST /panel/action` drives tree/editors/quick_tabs/log/debugger.
- ~~No screenshot~~ → `GET /screenshot` returns a PNG of the main window.
- ~~Reading `/debug/*` pops the Debugger panel~~ → fixed: the read path no longer initializes the panel.
- `methods-of-class`, `fields-of-class`, `smali-of-class`, `search-method` still return **plain text**,
  not JSON.
- File-picker dialogs (Open/Save/Export *as UI*) remain human-only; the automation endpoints take an
  explicit path instead.
- Renames apply to the live GUI in-process but are **lost on restart** (no `.jadx` persistence), and
  a stale disk code cache can echo an old name back — clear `~/.cache/jadx/projects/<proj>-<hash>/`
  when a name looks wrong after restart.

## Headless mode

Three transports, one dispatcher (`ServerCore.executeCommand`):

```bash
# CLI — one process per command (5–15 s load each), or against a running server (fast)
jadx-ai info app.apk
jadx-ai decompile -c com.example.MainActivity app.apk

# MCP over stdio — 129 tools, names are jadx_<command with dashes→underscores>
jadx-ai mcp app.apk

# Long-lived server — TCP 17540 by default; --http adds the HTTP/JSON API in the same process
jadx-ai server start app.apk --background --http 8666
# (equivalently: java -cp 'jadx-ai-cli/build/install/jadx-ai/lib/*' \
#   -Djadx.server.port=17540 -Djadx.server.http=8666 \
#   -Djadx.server.input=/abs/path/app.apk jadx.ai.cli.server.JadxServer)

curl -s -X POST http://127.0.0.1:8666/execute -H 'Content-Type: application/json' \
  -d '{"command":"list","args":{"type":"classes"}}'
```

`POST /execute` returns one envelope: `{ok, command, request_id, data, cached, duration_ms}`.
Note the inner `data` is the command's own `{success, data|error}` object — check both `ok` and
`data.success`, and check `cached` before treating a result as fresh.

Server-specific behaviour worth knowing:

- An explicit `sessionId` that does not exist **is rejected** with
  `Unknown sessionId: '…'. Call session-list to see open sessions.` (verified 2026-12-04).
  Do not assume a silent fallback to the default session.
- `server start <apk> --background` starts the **TCP** transport only. Add `--http 8666` to serve
  the HTTP/JSON API in the same process (`--http` is ignored without `--background`, which does
  not fork at all).
- `server list`-style calls are `session-open` / `session-list` / `session-close`, and the CLI
  spelling is `jadx-ai server session-open <apk>`.
- Read-only commands are cached per session; mutations (`rename`, `reload`, `export`, `script`,
  `comment`, `apktool`, `adb`, `frida`) invalidate the cache.

## When the two disagree

`jadx-ai-cli/scripts/api-consistency-check.py` compares the modes on the same input:

```bash
python3 jadx-ai-cli/scripts/api-consistency-check.py \
  --gui-url http://127.0.0.1:8650 --headless-url http://127.0.0.1:8666
```

On the sample APK it compares the 2 classes both modes share (`MainActivity`, `R`) and reports
`0 differ`; the 6 `R.*` inner classes appear GUI-only because GUI enumerates inners by default.
A real source/smali difference between the two modes is a bug in one of them, not a tolerance.
