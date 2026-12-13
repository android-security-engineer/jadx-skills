"""
JADX MCP Server - GUI Automation Tools

Bridges the extended live-GUI automation API (project lifecycle, search dialogs,
comments, graphs, dock panels, settings, screenshot, mappings, breakpoints, ...).

These wrap the HTTP endpoints that a person reaches through JADX's menus, docks,
code editor and dialogs, so an MCP client can drive the GUI exactly like a human.

Author: Jafar Pathan (zinja-coder@github)
License: See LICENSE file
"""

import base64

from src.server.config import get_bytes_from_jadx, get_from_jadx, post_json_to_jadx


# --------------------------------------------------------------------------- read

async def project_info() -> dict:
    """Project name, input files, saved state, live-reload flag and class count."""
    return await get_from_jadx("project", {})


async def gui_status() -> dict:
    """Loaded flag, window title, debugger state and dock-panel visibility."""
    return await get_from_jadx("status", {})


async def recent_logs(count: int = 200, level: str = "") -> dict:
    """Recent GUI log lines, optionally filtered to one level (INFO/WARN/ERROR/DEBUG)."""
    params = {"count": count}
    if level:
        params["level"] = level
    return await get_from_jadx("logs", params)


async def ui_settings() -> dict:
    """Current UI settings: LaF theme, editor theme, zoom, fonts, line wrap, line numbers."""
    return await get_from_jadx("settings", {})


async def screenshot_base64() -> dict:
    """Capture the main window as a PNG and return it base64-encoded for inline viewing."""
    raw = await get_bytes_from_jadx("screenshot", {})
    if isinstance(raw, (bytes, bytearray)):
        return {"format": "png", "data_base64": base64.b64encode(raw).decode("ascii")}
    return raw


# --------------------------------------------------------------- project lifecycle

async def project_action(action: str, path: str = "", gradle: bool = False) -> dict:
    """Open/add/new/reload/save/save_as/export/close the project.

    ``action``: one of open, add, new, reload, save, save_as, export, close,
    decompile_all, set_live_reload. ``path`` is required for open/add/save_as/export.
    """
    payload = {"action": action}
    if path:
        payload["path"] = path
    if gradle:
        payload["gradle"] = True
    return await post_json_to_jadx("project/action", payload)


# ------------------------------------------------------------------------- settings

async def change_ui_setting(action: str, value=None, enabled: bool = True) -> dict:
    """Change a UI setting.

    ``action``: set_laf_theme, set_editor_theme, set_ui_zoom, set_code_font_size,
    set_smali_font_size, set_line_wrap, set_line_numbers, set_preview_tab,
    set_heap_usage_bar, set_flatten_packages, sync_settings.
    """
    payload = {"action": action}
    if value is not None:
        payload["value"] = value
    if action in {"set_line_wrap", "set_preview_tab", "set_heap_usage_bar", "set_flatten_packages"}:
        payload["enabled"] = enabled
    return await post_json_to_jadx("settings/action", payload)


# --------------------------------------------------------------------------- panels

async def panel_action(action: str, panel: str = "") -> dict:
    """Show/hide/toggle a dock panel, or reset the layout.

    ``action``: show_panel, hide_panel, toggle_panel, reset_layout.
    ``panel``: tree, editors, quick_tabs, log, debugger (unused for reset_layout).
    """
    payload = {"action": action}
    if panel:
        payload["panel"] = panel
    return await post_json_to_jadx("panel/action", payload)


# -------------------------------------------------------------------------- dialogs

async def open_search_dialog(action: str, text: str = "", package: str = "", kind: str = "") -> dict:
    """Open the real Search dialog.

    ``action``: text, class, comment, package, in_active_tab.
    """
    payload = {"action": action}
    if text:
        payload["text"] = text
    if package:
        payload["package"] = package
    if kind:
        payload["kind"] = kind
    return await post_json_to_jadx("search/dialog", payload)


async def code_comment_action(action: str, class_name: str, comment: str = "",
                              method_name: str = "", method_signature: str = "",
                              field_name: str = "", offset: int = -1,
                              style: str = "") -> dict:
    """List/add/remove/clear code comments on a class, method, field or instruction."""
    payload = {"action": action, "class_name": class_name}
    if comment:
        payload["comment"] = comment
    if method_name:
        payload["method_name"] = method_name
    if method_signature:
        payload["method_signature"] = method_signature
    if field_name:
        payload["field_name"] = field_name
    if offset >= 0:
        payload["offset"] = offset
    if style:
        payload["style"] = style
    return await post_json_to_jadx("comment/action", payload)


async def open_graph(graph_type: str, class_name: str, method_name: str = "",
                     method_signature: str = "") -> dict:
    """Open a graph window: call, control_flow, inheritance, or class_method."""
    payload = {"type": graph_type, "class_name": class_name}
    if method_name:
        payload["method_name"] = method_name
    if method_signature:
        payload["method_signature"] = method_signature
    return await post_json_to_jadx("graph", payload)


async def open_usage_dialog(class_name: str, method_name: str = "", field_name: str = "",
                            variant: str = "") -> dict:
    """Open the Find Usage (or Usage Plus) dialog for a class/method/field node."""
    payload = {"class_name": class_name}
    if method_name:
        payload["method_name"] = method_name
    if field_name:
        payload["field_name"] = field_name
    if variant:
        payload["variant"] = variant
    return await post_json_to_jadx("usage-dialog", payload)


async def goto_declaration(class_name: str, method_name: str = "", field_name: str = "") -> dict:
    """Jump to the declaration of a class/method/field, like Ctrl+click."""
    payload = {"class_name": class_name}
    if method_name:
        payload["method_name"] = method_name
    if field_name:
        payload["field_name"] = field_name
    return await post_json_to_jadx("goto-declaration", payload)


async def code_action(action: str, class_name: str, method_name: str = "",
                      field_name: str = "", new_name: str = "") -> dict:
    """Copy a reference/smali-reference/frida/xposed snippet for a node, or rename it.

    ``action``: copy_reference, copy_smali_reference, copy_frida, copy_xposed, rename.
    """
    payload = {"action": action, "class_name": class_name}
    if method_name:
        payload["method_name"] = method_name
    if field_name:
        payload["field_name"] = field_name
    if new_name:
        payload["new_name"] = new_name
    return await post_json_to_jadx("code/action", payload)


async def tab_action(action: str, class_name: str = "", consider_pins: bool = True) -> dict:
    """pin/unpin/bookmark/unbookmark/move_first/close_all/unpin_all/unbookmark_all/list tabs."""
    payload = {"action": action}
    if class_name:
        payload["class_name"] = class_name
    if action == "close_all":
        payload["consider_pins"] = consider_pins
    return await post_json_to_jadx("tab/action", payload)


async def editor_action(action: str, comment: str = "", offset: int = -1, line: int = -1,
                        caret: bool = False) -> dict:
    """Editor context: toggle_search_bar, show_search_bar, comment_at_caret,
    word_under_caret, get_current_position, viewport, scroll_to (``offset``/``line``, ``caret``)."""
    payload = {"action": action}
    if comment:
        payload["comment"] = comment
    if offset >= 0:
        payload["offset"] = offset
    if line > 0:
        payload["line"] = line
    if caret:
        payload["caret"] = True
    return await post_json_to_jadx("editor/action", payload)


async def open_resource(name: str) -> dict:
    """Show a resource file in a tab, like clicking it in the project tree."""
    return await post_json_to_jadx("open-resource", {"name": name})


async def export_package(package: str, path: str, format: str = "java") -> dict:
    """Write a whole package (recursively) to a directory as java/smali/simple/fallback."""
    return await post_json_to_jadx(
        "export-package", {"package": package, "path": path, "format": format}
    )


async def debugger_control(action: str) -> dict:
    """Drive an attached debugger: run, step_over, step_into, step_out, pause, stop, exit."""
    return await post_json_to_jadx("debugger/action", {"action": action})


async def hex_action(action: str, offset: int = -1) -> dict:
    """Hex viewer: show_search, toggle_inspector, goto_offset, get_info."""
    payload = {"action": action}
    if offset >= 0:
        payload["offset"] = offset
    return await post_json_to_jadx("hex/action", payload)


async def export_class(class_name: str, path: str, format: str = "java") -> dict:
    """Write one class to a file as java/smali/simple/fallback."""
    return await post_json_to_jadx(
        "export-class", {"class_name": class_name, "path": path, "format": format}
    )


async def dialog_action(action: str, path: str = "", window: str = "", value: str = "",
                        approve: bool = True) -> dict:
    """Open a built-in dialog, or drive a modal one.

    ``action``: open_settings, adb, quark, about, save_option (``value``: ASK|NEVER|ALWAYS),
    select_file (``window`` + ``path``: take over a JFileChooser and approve it),
    close_all_file_choosers.
    """
    payload = {"action": action}
    if path:
        payload["path"] = path
    if window:
        payload["window"] = window
    if value:
        payload["value"] = value
    if not approve:
        payload["approve"] = False
    return await post_json_to_jadx("dialog/action", payload)


async def mappings_action(action: str, path: str = "", format: str = "") -> dict:
    """Import/export/close rename mappings from an explicit path."""
    payload = {"action": action}
    if path:
        payload["path"] = path
    if format:
        payload["format"] = format
    return await post_json_to_jadx("mappings/action", payload)


async def navigation_action(action: str, text: str = "") -> dict:
    """back, forward, set_tree_filter (with ``text``), sync."""
    payload = {"action": action}
    if text:
        payload["text"] = text
    return await post_json_to_jadx("navigation/action", payload)


async def breakpoint_action(action: str, class_name: str, line: int = -1) -> dict:
    """set/remove/list breakpoints on a class line."""
    payload = {"action": action, "class_name": class_name}
    if line >= 0:
        payload["line"] = line
    return await post_json_to_jadx("breakpoint/action", payload)


async def menu_action(action: str, enabled: bool = True) -> dict:
    """Menu/toolbar actions: main_activity, application, manifest, decompile_all,
    reset_cache, toggle_deobfuscation, set_deobfuscation, cancel_jobs."""
    payload = {"action": action}
    if action == "set_deobfuscation":
        payload["enabled"] = enabled
    return await post_json_to_jadx("menu/action", payload)


# --------------------------------------------------- generic menu actions (ActionModel)

async def list_actions() -> dict:
    """List every menu action (ActionModel) with display name, category and current shortcut."""
    return await get_from_jadx("actions", {})


async def run_action(action_id: str) -> dict:
    """Fire a menu action by ActionModel id, exactly like clicking its menu entry."""
    return await post_json_to_jadx("action/run", {"id": action_id})


# --------------------------------------------------------------- headless global search

async def search_run(query: str, classes: bool = False, methods: bool = False, fields: bool = False,
                     code: bool = True, comments: bool = False, ignore_case: bool = False,
                     regex: bool = False, package: str = "", limit: int = 500) -> dict:
    """Run the Search dialog's engine headlessly and return JSON results."""
    payload = {
        "query": query,
        "class": classes,
        "method": methods,
        "field": fields,
        "code": code,
        "comment": comments,
        "ignore_case": ignore_case,
        "regex": regex,
        "limit": limit,
    }
    if package:
        payload["package"] = package
    return await post_json_to_jadx("search/run", payload, timeout=300.0)


# --------------------------------------------------- headless analysis commands in-GUI

async def list_analysis_commands() -> dict:
    """Every analysis command this GUI can run against its live decompiler (the headless set)."""
    return await get_from_jadx("commands", {})


async def execute_analysis_command(command: str, args: dict = None) -> dict:
    """Run an analysis command (from list_analysis_commands) against the loaded project.

    ``args`` uses the same keys as the headless ``/execute`` API, e.g.
    {"class": "com.example.A"} for ``decompile``, {"query": "...", "type": "class"} for ``search``.
    """
    payload = {"command": command}
    if args:
        payload["args"] = args
    # Scanners over large APKs routinely take minutes; do not time out at the default 30 s.
    return await post_json_to_jadx("execute", payload, timeout=600.0)


# ------------------------------------------------------------------ window/widget control

async def gui_windows() -> dict:
    """Every live window (main frame, dialogs, graphs) with a stable address and title."""
    return await get_from_jadx("windows", {})


async def gui_widgets(window: str = "main", query: str = "", names_only: bool = False) -> dict:
    """List a window's Swing components with paths (content/menubar/popup subtrees).

    ``window`` is an address from :func:`gui_windows` (``main``, ``dialog:Title``).
    ``query`` filters by label; ``names_only`` returns only path + name (smaller output).
    """
    params = {"window": window, "names_only": names_only}
    if query:
        params["query"] = query
    return await get_from_jadx("widgets", params)


async def gui_widget_action(action: str, path: str = "", window: str = "main",
                            text: str = "", key: str = "", ctrl: bool = False,
                            shift: bool = False, alt: bool = False, index: int = -1,
                            title: str = "", clear: bool = False, submit: bool = False) -> dict:
    """Act on a component by path.

    ``action``: click, type, key, focus, select_tab, select_row, dismiss, show_window,
    context_menu (``row`` selects the tree row whose popup to open).
    ``path`` comes from gui_widgets. ``click`` accepts button/click_count via extra keys.
    """
    payload = {"action": action, "window": window}
    if path:
        payload["path"] = path
    if index >= 0:
        payload["row"] = index
    if text:
        payload["text"] = text
    if key:
        payload["key"] = key
        payload["ctrl"] = ctrl
        payload["shift"] = shift
        payload["alt"] = alt
    if index >= 0:
        payload["index"] = index
    if title:
        payload["title"] = title
    if clear:
        payload["clear"] = True
    if submit:
        payload["submit"] = True
    return await post_json_to_jadx("widget/action", payload)


async def gui_window_screenshot_base64(window: str = "main", max_width: int = 0,
                                       grayscale: bool = False) -> dict:
    """PNG of any window (including unshown/modal dialogs), base64-encoded for inline viewing."""
    import base64
    params = {"window": window}
    if max_width > 0:
        params["max_width"] = max_width
    if grayscale:
        params["grayscale"] = True
    raw = await get_bytes_from_jadx("window-screenshot", params)
    if isinstance(raw, (bytes, bytearray)):
        return {"format": "png", "data_base64": base64.b64encode(raw).decode("ascii")}
    return raw


async def gui_background_job() -> dict:
    """Whether a load/export/decompile is running and how far along it is (from /status)."""
    status = await get_from_jadx("status", {})
    if isinstance(status, dict):
        return status.get("background_job", {"available": False})
    return status
