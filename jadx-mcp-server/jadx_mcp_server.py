#!/usr/bin/env python3
# /// script
# requires-python = ">=3.10"
# dependencies = [ "fastmcp>=3.0.2", "httpx" ]
# ///

"""
Copyright (c) 2025 jadx mcp server developer(s) (https://github.com/zinja-coder/jadx-ai-mcp)
See the file 'LICENSE' for copying permission
"""

import argparse
import logging
import os
import sys

# ---------------------------------------------------------------------------
# Sanitise proxy-related environment variables BEFORE any library reads them.
#
# Problem (GitHub issue #99): if no_proxy (or any *_PROXY var) contains
# non-printable characters such as trailing newlines — common when set via
# .env files or proxy managers — httpx raises InvalidURL on the first request.
# Our own httpx calls use trust_env=False, but third-party code (e.g.
# fastmcp's version check) may not, so we clean the environment globally.
# ---------------------------------------------------------------------------
_PROXY_VARS = (
    "HTTP_PROXY", "http_proxy",
    "HTTPS_PROXY", "https_proxy",
    "ALL_PROXY", "all_proxy",
    "NO_PROXY", "no_proxy",
)
for _var in _PROXY_VARS:
    _val = os.environ.get(_var)
    if _val is not None:
        _clean = _val.strip()
        if _clean != _val:
            os.environ[_var] = _clean
        if not _clean:
            del os.environ[_var]
from fastmcp import FastMCP, Context
from src.banner import jadx_mcp_server_banner
from src.server import config, tools

# Initialize MCP Server
mcp = FastMCP("JADX-AI-MCP Plugin Reverse Engineering Server")

# Bootstrap logger — always writes to stderr to keep stdout clean for stdio transport
logger = logging.getLogger("jadx-mcp-server.bootstrap")
if not logger.handlers:
    handler = logging.StreamHandler(sys.stderr)
    handler.setFormatter(logging.Formatter("%(asctime)s - %(levelname)s - %(message)s"))
    logger.addHandler(handler)
logger.setLevel(logging.INFO)
logger.propagate = False

# Import and register ALL tools using correct FastMCP pattern
from src.server.tools.class_tools import (
    fetch_current_class, get_selected_text, get_class_source,
    get_all_classes, get_methods_of_class, get_fields_of_class, get_smali_of_class,
    get_main_application_classes_names, get_main_application_classes_code, get_main_activity_class,
    get_package_tree, get_cache_stats, clear_cache,
    get_gui_state, get_capabilities, open_class_in_gui, select_gui_tab, set_gui_code_mode, perform_gui_action,
    close_gui_tab, select_tree_node_in_gui, select_method_in_gui, select_field_in_gui,
    goto_location_in_gui, set_selection_in_gui, search_in_gui_editor,
    toggle_split_view_in_gui, expand_tree_in_gui, collapse_tree_in_gui,
)
from src.server.tools.search_tools import (
    get_method_by_name, search_method_by_name, search_classes_by_keyword
)
from src.server.tools.resource_tools import (
    get_manifest_component, get_android_manifest, get_strings, get_all_resource_file_names,
    get_resource_file
)
from src.server.tools.refactor_tools import (
    rename_class, rename_method, rename_field, rename_package, rename_variable
)
from src.server.tools.debug_tools import (
    debug_get_stack_frames, debug_get_threads, debug_get_variables
)
from src.server.tools.xrefs_tools import (
    get_xrefs_to_class, get_xrefs_to_method, get_xrefs_to_field
)
from src.server.tools import automation_tools


# CORRECT REGISTRATION PATTERN for FastMCP
@mcp.tool()
async def fetch_current_class() -> dict:
    """Fetch the currently selected class and its code from the JADX-GUI plugin."""
    return await tools.class_tools.fetch_current_class()


@mcp.tool()
async def get_selected_text() -> dict:
    """Returns the currently selected text in the decompiled code view."""
    return await tools.class_tools.get_selected_text()


@mcp.tool()
async def get_method_by_name(class_name: str, method_name: str, method_signature: str = None) -> dict:
    """Fetch the source code of a method from a specific class."""
    return await tools.search_tools.get_method_by_name(class_name, method_name, method_signature)


@mcp.tool()
async def get_all_classes(offset: int = 0, count: int = 0) -> dict:
    """Returns a list of all classes in the project with pagination support."""
    return await tools.class_tools.get_all_classes(offset, count)


@mcp.tool()
async def get_class_source(class_name: str) -> dict:
    """Fetch the Java source of a specific class."""
    return await tools.class_tools.get_class_source(class_name)


@mcp.tool()
async def search_method_by_name(method_name: str, ctx: Context = None) -> dict:
    """Search for a method name across all classes."""
    report_progress = ctx.report_progress if ctx else None
    return await tools.search_tools.search_method_by_name(method_name, report_progress=report_progress)


@mcp.tool()
async def get_methods_of_class(class_name: str) -> dict:
    """List all method names in a class."""
    return await tools.class_tools.get_methods_of_class(class_name)


@mcp.tool()
async def search_classes_by_keyword(
    search_term: str,
    package: str = "",
    search_in: str = "code",
    offset: int = 0,
    count: int = 20,
    ctx: Context = None,
) -> dict:
    """Search for classes containing a specific keyword with flexible filtering options.

    This tool performs a comprehensive search across decompiled Android code, allowing you to:
    1. Search within specific packages by providing a package name
    2. Target specific search scopes (class names, method names, fields, code content, comments)
    3. Combine multiple search scopes for precise results

    Args:
        search_term: The keyword or string to search for. This is the main search query.

        package (optional): Package name to limit the search scope.
            - If empty string (default), searches across all packages in the APK
            - If provided, only searches within classes belonging to the specified package
            - Example: "com.example.app" to search only in that package

        search_in (optional): Comma-separated list of search scopes to target.
            Valid values:
            - "class": Search in class names only
            - "method": Search in method names only
            - "field": Search in field names only
            - "code": Search in code content (method bodies, statements, etc.)
            - "comment": Search in comments

            You can specify one or multiple scopes:
            - Single scope: "class" (only class names)
            - Multiple scopes: "class,method" (class names OR method names)
            - Combined: "class,method,code" (searches in all three scopes)

            Default: "code" (searches in code content)

        offset (optional): Starting index for pagination. Default: 0
        count (optional): Maximum number of results to return. Default: 20

    Returns:
        dict: Paginated list of classes containing the search term, with metadata about matches

    MCP Tool: search_classes_by_keyword
    Description: Advanced search tool that finds classes matching a keyword with package filtering
                 and scope targeting capabilities. Use this when you need to find specific code
                 patterns, class names, method names, or other identifiers across the decompiled APK."""
    report_progress = ctx.report_progress if ctx else None
    return await tools.search_tools.search_classes_by_keyword(
        search_term, package, search_in, offset, count, report_progress=report_progress
    )


@mcp.tool()
async def get_fields_of_class(class_name: str) -> dict:
    """List all field names in a class."""
    return await tools.class_tools.get_fields_of_class(class_name)


@mcp.tool()
async def get_smali_of_class(class_name: str) -> dict:
    """Fetch the smali representation of a class."""
    return await tools.class_tools.get_smali_of_class(class_name)


@mcp.tool()
async def get_manifest_component(component_type: str, only_exported: bool = False) -> dict:
    """Retrieve specified component data from AndroidManifest.xml, support filter exported components.
    Support standard Android components: activity, provider, service, receiver."""
    return await tools.resource_tools.get_manifest_component(component_type, only_exported)


@mcp.tool()
async def get_android_manifest() -> dict:
    """Retrieve and return the AndroidManifest.xml content."""
    return await tools.resource_tools.get_android_manifest()


@mcp.tool()
async def get_strings(offset: int = 0, count: int = 0) -> dict:
    """Retrieve contents of strings.xml files."""
    return await tools.resource_tools.get_strings(offset, count)


@mcp.tool()
async def get_all_resource_file_names(offset: int = 0, count: int = 0) -> dict:
    """Retrieve all resource files names."""
    return await tools.resource_tools.get_all_resource_file_names(offset, count)


@mcp.tool()
async def get_resource_file(resource_name: str) -> dict:
    """Retrieve resource file content."""
    return await tools.resource_tools.get_resource_file(resource_name)


@mcp.tool()
async def get_main_application_classes_names() -> dict:
    """Fetch main application classes' names from Manifest package."""
    return await tools.class_tools.get_main_application_classes_names()


@mcp.tool()
async def get_main_application_classes_code(offset: int = 0, count: int = 0) -> dict:
    """Fetch main application classes' code with pagination."""
    return await tools.class_tools.get_main_application_classes_code(offset, count)


@mcp.tool()
async def get_main_activity_class() -> dict:
    """Fetch the main activity class from AndroidManifest.xml."""
    return await tools.class_tools.get_main_activity_class()


@mcp.tool()
async def get_package_tree() -> dict:
    """Get all packages in the APK sorted by class count. Shows total_classes, total_packages, and per-package name, class_count, is_likely_library. Use this first to understand the APK structure before searching."""
    return await tools.class_tools.get_package_tree()


@mcp.tool()
async def get_cache_stats() -> dict:
    """Get decompilation cache statistics: hits, misses, hit_rate, cached_classes, compressed_mb, compression_ratio."""
    return await tools.class_tools.get_cache_stats()


@mcp.tool()
async def clear_cache() -> dict:
    """Clear the decompilation source cache and reset counters. Use when switching APKs or to free memory."""
    return await tools.class_tools.clear_cache()


@mcp.tool()
async def get_gui_state(include_code: bool = False, max_text_chars: int = 100000) -> dict:
    """Read semantic JADX GUI state: selected tab, open tabs, editor mode, and selection."""
    return await tools.class_tools.get_gui_state(include_code, max_text_chars)


@mcp.tool()
async def get_capabilities() -> dict:
    """Discover this instance's API capabilities (mode, endpoints, GUI actions)."""
    return await tools.class_tools.get_capabilities()


@mcp.tool()
async def open_class_in_gui(class_name: str) -> dict:
    """Open and select a fully qualified class in the JADX GUI."""
    return await tools.class_tools.open_class_in_gui(class_name)


@mcp.tool()
async def select_gui_tab(class_name: str) -> dict:
    """Select a class tab in the JADX GUI."""
    return await tools.class_tools.select_gui_tab(class_name)


@mcp.tool()
async def set_gui_code_mode(mode: str, class_name: str = "", side: str = "") -> dict:
    """Show the selected class editor in Java or Smali mode. In split view, `side` (left/right) selects which pane."""
    return await tools.class_tools.set_gui_code_mode(mode, class_name, side)


@mcp.tool()
async def perform_gui_action(
    action: str,
    class_name: str = "",
    parameters: dict = None,
) -> dict:
    """Perform a semantic GUI action in JADX with action-specific parameters."""
    return await tools.class_tools.perform_gui_action(action, class_name, parameters)


@mcp.tool()
async def close_gui_tab(class_name: str) -> dict:
    """Close a class tab in the JADX GUI."""
    return await tools.class_tools.close_gui_tab(class_name)


@mcp.tool()
async def select_tree_node_in_gui(class_name: str) -> dict:
    """Highlight a class in the JADX project tree without switching tabs."""
    return await tools.class_tools.select_tree_node_in_gui(class_name)


@mcp.tool()
async def select_method_in_gui(
    method_name: str,
    class_name: str = "",
    method_signature: str = "",
) -> dict:
    """Select a method in the JADX GUI: opens its tab, highlights the tree node, jumps the caret."""
    return await tools.class_tools.select_method_in_gui(method_name, class_name, method_signature)


@mcp.tool()
async def select_field_in_gui(field_name: str, class_name: str = "") -> dict:
    """Select a field in the JADX GUI: opens its tab, highlights the tree node, jumps the caret."""
    return await tools.class_tools.select_field_in_gui(field_name, class_name)


@mcp.tool()
async def goto_location_in_gui(
    line: int = 0,
    offset: int = -1,
    column: int = 0,
    class_name: str = "",
) -> dict:
    """Move the editor caret to a line/column (1-based line) or absolute character offset."""
    return await tools.class_tools.goto_location_in_gui(line, offset, column, class_name)


@mcp.tool()
async def set_selection_in_gui(start: int, end: int, class_name: str = "") -> dict:
    """Select the [start, end) character range in the class editor."""
    return await tools.class_tools.set_selection_in_gui(start, end, class_name)


@mcp.tool()
async def search_in_gui_editor(query: str, class_name: str = "", case_sensitive: bool = False) -> dict:
    """Find text in the current class editor (wraps around) and select the match."""
    return await tools.class_tools.search_in_gui_editor(query, class_name, case_sensitive)


@mcp.tool()
async def toggle_split_view_in_gui(class_name: str = "", enabled: bool = None) -> dict:
    """Toggle (or explicitly set) the split Java/Smali editor view."""
    return await tools.class_tools.toggle_split_view_in_gui(class_name, enabled)


@mcp.tool()
async def expand_tree_in_gui(class_name: str = "", method_name: str = "", field_name: str = "") -> dict:
    """Expand the project-tree node for a class, method, or field."""
    return await tools.class_tools.expand_tree_in_gui(class_name, method_name, field_name)


@mcp.tool()
async def collapse_tree_in_gui(class_name: str = "", method_name: str = "", field_name: str = "") -> dict:
    """Collapse the project-tree node for a class, method, or field."""
    return await tools.class_tools.collapse_tree_in_gui(class_name, method_name, field_name)


@mcp.tool()
async def rename_class(class_name: str, new_name: str) -> dict:
    """Renames a specific class."""
    return await tools.refactor_tools.rename_class(class_name, new_name)


@mcp.tool()
async def rename_method(method_name: str, new_name: str, method_signature: str = None) -> dict:
    """Renames a specific method."""
    return await tools.refactor_tools.rename_method(method_name, new_name, method_signature)


@mcp.tool()
async def rename_field(class_name: str, field_name: str, new_name: str) -> dict:
    """Renames a specific field."""
    return await tools.refactor_tools.rename_field(class_name, field_name, new_name)


@mcp.tool()
async def rename_package(old_package_name: str, new_package_name: str) -> dict:
    """Renames a package and all its classes."""
    return await tools.refactor_tools.rename_package(old_package_name, new_package_name)


@mcp.tool()
async def rename_variable(class_name: str, method_name: str, variable_name: str, new_name: str, reg: str = None, ssa: str = None) -> dict:
    """Renames a specific variable in a method."""
    return await tools.refactor_tools.rename_variable(class_name, method_name, variable_name, new_name, reg, ssa)


@mcp.tool()
async def debug_get_stack_frames() -> dict:
    """Get current stack frames (call stack)."""
    return await tools.debug_tools.debug_get_stack_frames()


@mcp.tool()
async def debug_get_threads() -> dict:
    """Get all threads in the debugged process."""
    return await tools.debug_tools.debug_get_threads()


@mcp.tool()
async def debug_get_variables() -> dict:
    """Get current variables when process is suspended."""
    return await tools.debug_tools.debug_get_variables()


@mcp.tool()
async def get_xrefs_to_class(class_name: str, offset: int = 0, count: int = 20) -> dict:
    """Find all references to a class."""
    return await tools.xrefs_tools.get_xrefs_to_class(class_name, offset, count)


@mcp.tool()
async def get_xrefs_to_method(
    class_name: str, method_name: str, offset: int = 0, count: int = 20
) -> dict:
    """Find all references to a method."""
    return await tools.xrefs_tools.get_xrefs_to_method(
        class_name, method_name, offset, count
    )


@mcp.tool()
async def get_xrefs_to_field(
    class_name: str, field_name: str, offset: int = 0, count: int = 20
) -> dict:
    """Find all references to a field."""
    return await tools.xrefs_tools.get_xrefs_to_field(
        class_name, field_name, offset, count
    )


# ---------------------------------------------------------------------------
# Full GUI automation: every menu / dock / editor / dialog action, so an MCP
# client can drive JADX exactly like a person.
# ---------------------------------------------------------------------------

@mcp.tool()
async def gui_project_info() -> dict:
    """Project name, input files, saved state, live-reload flag and class count."""
    return await automation_tools.project_info()


@mcp.tool()
async def gui_status() -> dict:
    """Loaded flag, window title, debugger state and dock-panel visibility."""
    return await automation_tools.gui_status()


@mcp.tool()
async def gui_recent_logs(count: int = 200, level: str = "") -> dict:
    """Recent GUI log lines, optionally filtered by level (INFO/WARN/ERROR/DEBUG)."""
    return await automation_tools.recent_logs(count, level)


@mcp.tool()
async def gui_settings() -> dict:
    """Current UI settings: LaF/editor theme, zoom, fonts, line wrap, line numbers."""
    return await automation_tools.ui_settings()


@mcp.tool()
async def gui_screenshot_base64() -> dict:
    """Capture the main window as a base64 PNG."""
    return await automation_tools.screenshot_base64()


@mcp.tool()
async def gui_project_action(action: str, path: str = "", gradle: bool = False) -> dict:
    """Open/add/new/reload/save/save_as/export/close the project, or decompile_all."""
    return await automation_tools.project_action(action, path, gradle)


@mcp.tool()
async def gui_change_setting(action: str, value=None, enabled: bool = True) -> dict:
    """Change a UI setting (theme, zoom, font size, line wrap, preview tab, flatten packages)."""
    return await automation_tools.change_ui_setting(action, value, enabled)


@mcp.tool()
async def gui_panel_action(action: str, panel: str = "") -> dict:
    """Show/hide/toggle dock panels (tree/editors/quick_tabs/log/debugger) or reset layout."""
    return await automation_tools.panel_action(action, panel)


@mcp.tool()
async def gui_open_search_dialog(action: str, text: str = "", package: str = "", kind: str = "") -> dict:
    """Open the real Search dialog: text, class, comment, package, in_active_tab."""
    return await automation_tools.open_search_dialog(action, text, package, kind)


@mcp.tool()
async def gui_code_comment(
    action: str, class_name: str, comment: str = "", method_name: str = "",
    method_signature: str = "", field_name: str = "", offset: int = -1, style: str = "",
) -> dict:
    """List/add/remove/clear code comments on a class, method, field or instruction."""
    return await automation_tools.code_comment_action(
        action, class_name, comment, method_name, method_signature, field_name, offset, style
    )


@mcp.tool()
async def gui_open_graph(
    graph_type: str, class_name: str, method_name: str = "", method_signature: str = "",
) -> dict:
    """Open a graph window: call, control_flow, inheritance, or class_method."""
    return await automation_tools.open_graph(graph_type, class_name, method_name, method_signature)


@mcp.tool()
async def gui_open_usage_dialog(
    class_name: str, method_name: str = "", field_name: str = "", variant: str = "",
) -> dict:
    """Open the Find Usage (or Usage Plus) dialog for a class/method/field node."""
    return await automation_tools.open_usage_dialog(class_name, method_name, field_name, variant)


@mcp.tool()
async def gui_goto_declaration(class_name: str, method_name: str = "", field_name: str = "") -> dict:
    """Jump to the declaration of a class/method/field, like Ctrl+click."""
    return await automation_tools.goto_declaration(class_name, method_name, field_name)


@mcp.tool()
async def gui_code_action(
    action: str, class_name: str, method_name: str = "", field_name: str = "", new_name: str = "",
) -> dict:
    """Copy reference/smali/frida/xposed snippet for a node, or rename it."""
    return await automation_tools.code_action(action, class_name, method_name, field_name, new_name)


@mcp.tool()
async def gui_tab_action(action: str, class_name: str = "", consider_pins: bool = True) -> dict:
    """pin/unpin/bookmark/unbookmark/move_first/close_all/unpin_all/unbookmark_all/list tabs."""
    return await automation_tools.tab_action(action, class_name, consider_pins)


@mcp.tool()
async def gui_editor_action(action: str, comment: str = "", offset: int = -1, line: int = -1,
                            caret: bool = False) -> dict:
    """Editor context: toggle_search_bar, show_search_bar, comment_at_caret, word_under_caret,
    get_current_position, viewport, scroll_to (offset/line; caret=True moves the caret too)."""
    return await automation_tools.editor_action(action, comment, offset, line, caret)


@mcp.tool()
async def gui_open_resource(name: str) -> dict:
    """Show a resource file in a tab, like clicking it in the project tree.

    ``name`` is the deobf resource name ("res/values/strings.xml", "AndroidManifest.xml") or a
    resources.arsc subfile ("values/strings.xml").
    """
    return await automation_tools.open_resource(name)


@mcp.tool()
async def gui_export_package(package: str, path: str, format: str = "java") -> dict:
    """Write a whole package (all classes, recursively) to a directory."""
    return await automation_tools.export_package(package, path, format)


@mcp.tool()
async def gui_debugger_control(action: str) -> dict:
    """Drive an attached debugger: run, step_over, step_into, step_out, pause, stop, exit."""
    return await automation_tools.debugger_control(action)


@mcp.tool()
async def gui_hex_action(action: str, offset: int = -1) -> dict:
    """Hex viewer: show_search, toggle_inspector, goto_offset, get_info."""
    return await automation_tools.hex_action(action, offset)


@mcp.tool()
async def gui_export_class(class_name: str, path: str, format: str = "java") -> dict:
    """Write one class to a file as java/smali/simple/fallback."""
    return await automation_tools.export_class(class_name, path, format)


@mcp.tool()
async def gui_open_dialog(action: str, path: str = "", window: str = "", value: str = "") -> dict:
    """Open a built-in dialog (open_settings/adb/quark/about), or drive a modal one.

    ``save_option`` with value ASK|NEVER|ALWAYS sets the unsaved-project policy (avoids the
    blocking prompt before Open/New). ``select_file`` with ``window`` (a /windows dialog path)
    and ``path`` takes over a JFileChooser and approves it. ``close_all_file_choosers`` clears
    leftover choosers.
    """
    return await automation_tools.dialog_action(action, path, window, value)


@mcp.tool()
async def gui_mappings_action(action: str, path: str = "", format: str = "") -> dict:
    """Import/export/close rename mappings from an explicit path."""
    return await automation_tools.mappings_action(action, path, format)


@mcp.tool()
async def gui_navigation_action(action: str, text: str = "") -> dict:
    """back, forward, set_tree_filter, sync."""
    return await automation_tools.navigation_action(action, text)


@mcp.tool()
async def gui_breakpoint_action(action: str, class_name: str, line: int = -1) -> dict:
    """set/remove/list breakpoints on a class line."""
    return await automation_tools.breakpoint_action(action, class_name, line)


@mcp.tool()
async def gui_menu_action(action: str, enabled: bool = True) -> dict:
    """Menu actions: main_activity, application, manifest, decompile_all, reset_cache,
    toggle_deobfuscation, set_deobfuscation, cancel_jobs."""
    return await automation_tools.menu_action(action, enabled)


@mcp.tool()
async def gui_list_actions() -> dict:
    """List every menu action (ActionModel id, name, category, current shortcut)."""
    return await automation_tools.list_actions()


@mcp.tool()
async def gui_run_action(action_id: str) -> dict:
    """Fire a menu action by id (from gui_list_actions), exactly like clicking its menu entry."""
    return await automation_tools.run_action(action_id)


@mcp.tool()
async def gui_search(
    query: str, classes: bool = False, methods: bool = False, fields: bool = False,
    code: bool = True, comments: bool = False, ignore_case: bool = False,
    regex: bool = False, package: str = "", limit: int = 500,
) -> dict:
    """Run a global search headlessly (class/method/field/code/comment) and return JSON results."""
    return await automation_tools.search_run(
        query, classes, methods, fields, code, comments, ignore_case, regex, package, limit
    )


# ---------------------------------------------------------------------------
# Whole-UI control: headless commands in-GUI, and widget-level window control.
# ---------------------------------------------------------------------------

@mcp.tool()
async def gui_list_analysis_commands() -> dict:
    """Every analysis command this GUI can run against its live decompiler (the headless set)."""
    return await automation_tools.list_analysis_commands()


@mcp.tool()
async def gui_execute_command(command: str, args: dict = None) -> dict:
    """Run an analysis command (from gui_list_analysis_commands) against the loaded project.

    ``args`` uses the headless /execute keys, e.g. {"class": "com.example.A"} for
    ``decompile``, or {"query": "ssl", "type": "string"} for ``search``.
    """
    return await automation_tools.execute_analysis_command(command, args)


@mcp.tool()
async def gui_windows() -> dict:
    """Every live window (main frame, dialogs, graphs) with a stable address and title."""
    return await automation_tools.gui_windows()


@mcp.tool()
async def gui_widgets(window: str = "main", query: str = "", names_only: bool = False) -> dict:
    """List a window's Swing components with paths; use the path with gui_widget_action."""
    return await automation_tools.gui_widgets(window, query, names_only)


@mcp.tool()
async def gui_widget_action(
    action: str, path: str = "", window: str = "main", text: str = "", key: str = "",
    ctrl: bool = False, shift: bool = False, alt: bool = False, index: int = -1,
    title: str = "", clear: bool = False, submit: bool = False,
) -> dict:
    """Act on a component by path from gui_widgets.

    ``action``: click, type, key, focus, select_tab, select_row, dismiss, show_window,
    context_menu (``index`` selects the tree row whose popup to open).
    """
    return await automation_tools.gui_widget_action(
        action, path, window, text, key, ctrl, shift, alt, index, title, clear, submit
    )


@mcp.tool()
async def gui_window_screenshot(window: str = "main", max_width: int = 0,
                                grayscale: bool = False) -> dict:
    """PNG of any window (including unshown/modal dialogs), base64-encoded for inline viewing."""
    return await automation_tools.gui_window_screenshot_base64(window, max_width, grayscale)


@mcp.tool()
async def gui_background_job() -> dict:
    """Whether a load/export/decompile is running and how far along it is."""
    return await automation_tools.gui_background_job()


def main():
    parser = argparse.ArgumentParser("MCP Server for Jadx")
    parser.add_argument(
        "--http",
        help="Serve MCP Server over HTTP stream.",
        action="store_true",
        default=False,
    )
    parser.add_argument(
        "--host",
        help="Host address to bind for --http (default: 127.0.0.1, use 0.0.0.0 for remote access). "
             "WARNING: non-localhost binds expose the server over plain HTTP with no authentication.",
        default="127.0.0.1",
        type=str
    )
    parser.add_argument(
        "--port", help="Port for --http (default:8651)", default=8651, type=int
    )
    parser.add_argument(
        "--jadx-port",
        help="JADX AI MCP Plugin port (default:8650)",
        default=8650,
        type=int,
    )
    parser.add_argument(
        "--jadx-host",
        help="JADX AI MCP Plugin host (default:127.0.0.1). "
             "Security: non-localhost may expose plugin to network; use trusted network/firewall.",
        default="127.0.0.1",
        type=str,
    )
    args = parser.parse_args()

    # Configure
    config.set_jadx_host(args.jadx_host)
    config.set_jadx_port(args.jadx_port)

    # Security warning for non-localhost bind address
    if args.host not in ("127.0.0.1", "localhost", "::1"):
        logger.warning(
            "\n⚠️  SECURITY WARNING: Binding to non-localhost address '%s'.\n"
            "   The MCP server uses plain HTTP with NO authentication.\n"
            "   Anyone on the network can connect and use all MCP tools.\n"
            "   Only use this on trusted networks or behind a firewall.",
            args.host
        )

    # Banner & Health Check — always logs to stderr to keep stdout clean for stdio transport
    try:
        logger.info(jadx_mcp_server_banner())
    except Exception:
        logger.info(
            "[JADX AI MCP Server] v3.3.5 | MCP Port: %s | JADX Host: %s | JADX Port: %s",
            args.port,
            args.jadx_host,
            args.jadx_port,
        )

    logger.info("Testing JADX AI MCP Plugin connectivity...")
    result = config.health_ping()
    logger.info("Health check result: %s", result)

    # Run Server
    if args.http:
        mcp.run(transport="streamable-http", host=args.host, port=args.port)
    else:
        # StdIO transport must keep stdout reserved for MCP frames.
        mcp.run()


if __name__ == "__main__":
    main()
