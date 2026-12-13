package jadx.ai.gui.server;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Static description of everything the live-GUI API can do.  A client asks
 * {@code GET /capabilities} (or the equivalent MCP tool) to learn — without
 * hard-coding a tool list — that this instance is in {@code gui} mode, which
 * endpoints exist, and which semantic actions the GUI bridge accepts.
 *
 * <p>The registered entries deliberately mirror the routes wired in
 * {@link PluginServer#registerRoutes()} and the actions in
 * {@code jadx.ai.gui.server.routes.GuiRoutes}, so the registry stays the
 * single source of truth for "what can I call here".
 */
public final class CapabilityRegistry {

	private CapabilityRegistry() {
	}

	private static final int SCHEMA_VERSION = 1;

	/** @return the whole capability document for the live-GUI API. */
	public static Map<String, Object> capabilitiesDocument() {
		Map<String, Object> doc = new LinkedHashMap<>();
		doc.put("mode", "gui");
		doc.put("schema_version", SCHEMA_VERSION);
		doc.put("api_version", "1.0");
		doc.put("requires_gui", true);
		doc.put("summary",
				"Live JADX GUI automation + navigation over HTTP. Read the current project, "
						+ "navigate classes/methods/fields, and drive the editor semantically.");
		doc.put("capabilities", buildCapabilities());
		doc.put("gui_actions", buildGuiActions());
		return doc;
	}

	/**
	 * Every HTTP endpoint a client may call, as {@code name → path}. The name is stable for
	 * clients that switch on it; the path is what to request. Both are needed because a few
	 * endpoints do not derive their path from the capability name (e.g. {@code get_manifest}
	 * is served at {@code /manifest}), and a client that guesses from the name gets a 404.
	 */
	private static List<Map<String, Object>> buildCapabilities() {
		List<Map<String, Object>> caps = new ArrayList<>();

		add(caps, "gui_state", "/gui/state", "gui_action",
				"Read selected tab, open tabs, editor mode, caret and selection.");
		add(caps, "gui_action", "/gui/action", "gui_action",
				"Perform a semantic GUI action (see gui_actions): open/select/close classes, jump, search, expand the tree.");
		add(caps, "health", "/health", "system", "Health check for the plugin HTTP server.");

		// --- Whole-UI control: every window, every component, the headless command layer ---
		add(caps, "commands", "/commands", "system",
				"Every analysis command the GUI can execute against its live decompiler (the headless command set).");
		add(caps, "execute", "/execute", "system",
				"Run any analysis command from /commands against the loaded project, in the GUI process.");
		add(caps, "windows", "/windows", "system",
				"Every live window (main frame, dialogs, graph windows) with a stable address and title.");
		add(caps, "widgets", "/widgets", "system",
				"Enumerate a window's Swing component tree with stable paths (content/menubar/popup subtrees).");
		add(caps, "widget_action", "/widget/action", "system",
				"Act on a component by path: click, type, key, focus, select_tab, select_row, dismiss, show_window.");
		add(caps, "window_screenshot", "/window-screenshot", "system",
				"PNG of any window, including unshown/modal dialogs (?window=dialog:Title&max_width=...&grayscale=true).");

		add(caps, "current_class", "/current-class", "navigation",
				"Fully-qualified name of the currently selected class.");
		add(caps, "all_classes", "/all-classes", "navigation", "List every class in the loaded project.");
		add(caps, "class_source", "/class-source", "navigation", "Full source of a given class.");
		add(caps, "smali_of_class", "/smali-of-class", "navigation", "Smali of a given class.");
		add(caps, "methods_of_class", "/methods-of-class", "navigation", "List methods of a class.");
		add(caps, "fields_of_class", "/fields-of-class", "navigation", "List fields of a class.");
		add(caps, "selected_text", "/selected-text", "navigation", "Currently selected text in the editor.");
		add(caps, "main_application_classes_names", "/main-application-classes-names", "navigation",
				"Main application class names from the manifest.");
		add(caps, "main_application_classes_code", "/main-application-classes-code", "navigation",
				"Main application class code from the manifest.");
		add(caps, "main_activity", "/main-activity", "navigation", "Main activity from the manifest.");
		add(caps, "search_classes_by_keyword", "/search-classes-by-keyword", "search",
				"Search class source for a keyword (paginated).");
		add(caps, "search_progress", "/search-progress", "search", "Progress of a running keyword search.");
		add(caps, "search_method", "/search-method", "search", "Search for a method across classes.");
		add(caps, "method_by_name", "/method-by-name", "navigation", "Fetch a method and its source by name.");
		add(caps, "package_tree", "/package-tree", "navigation", "Package/class tree of the project.");

		add(caps, "xrefs_to_class", "/xrefs-to-class", "analysis", "References to a class (paginated).");
		add(caps, "xrefs_to_method", "/xrefs-to-method", "analysis",
				"References to a method, incl. overrides (paginated).");
		add(caps, "xrefs_to_field", "/xrefs-to-field", "analysis", "References to a field (paginated).");

		add(caps, "manifest", "/manifest", "resource", "AndroidManifest.xml content.");
		add(caps, "strings", "/strings", "resource", "strings.xml content.");
		add(caps, "list_all_resource_files_names", "/list-all-resource-files-names", "resource",
				"Names of every resource file.");
		add(caps, "get_resource_file", "/get-resource-file", "resource", "Content of one resource file.");

		add(caps, "rename_class", "/rename-class", "refactor", "Rename a class.");
		add(caps, "rename_method", "/rename-method", "refactor", "Rename a method.");
		add(caps, "rename_field", "/rename-field", "refactor", "Rename a field.");
		add(caps, "rename_package", "/rename-package", "refactor", "Rename a package.");
		add(caps, "rename_variable", "/rename-variable", "refactor", "Rename a variable inside a method.");

		add(caps, "debug_stack_frames", "/debug/stack-frames", "debug",
				"Current stack frames from the JADX debugger.");
		add(caps, "debug_variables", "/debug/variables", "debug", "Current debugger variables.");
		add(caps, "debug_threads", "/debug/threads", "debug", "Current debugger threads.");

		add(caps, "cache_stats", "/cache-stats", "system", "Source-cache statistics.");
		add(caps, "cache_clear", "/cache-clear", "system", "Reset the source cache.");

		// --- Full GUI automation (everything the menus/docks/editor/dialogs can do) ---
		add(caps, "project_info", "/project", "project",
				"Project name, input files, saved state, live-reload flag and class count.");
		add(caps, "project_action", "/project/action", "project",
				"Open/add/new/reload/save/save_as/export/close the project, export all classes, toggle live reload.");
		add(caps, "status", "/status", "system",
				"Loaded flag, window title, debugger attached/suspended, panel visibility.");
		add(caps, "screenshot", "/screenshot", "system", "PNG screenshot of the main window (returned as bytes).");
		add(caps, "logs", "/logs", "system", "Recent GUI log lines (count, optional level filter).");
		add(caps, "settings", "/settings", "settings",
				"Current UI settings: LaF theme, editor theme, zoom, fonts, line wrap, line numbers, etc.");
		add(caps, "settings_action", "/settings/action", "settings",
				"Change UI settings (theme, zoom, font size, line wrap, preview tab, flatten packages).");
		add(caps, "panel_action", "/panel/action", "layout",
				"Show/hide/toggle dock panels (tree, editors, quick_tabs, log, debugger), reset layout.");
		add(caps, "search_dialog", "/search/dialog", "search",
				"Open the real Search dialog (text/class/comment/package/in-active-tab).");
		add(caps, "search_run", "/search/run", "search",
				"Run a global search headlessly (class/method/field/code/comment) and return JSON results.");
		add(caps, "comment_action", "/comment/action", "refactor",
				"List/add/remove/clear code comments on a class, method, field or instruction.");
		add(caps, "graph_action", "/graph", "analysis",
				"Open call graph, control-flow graph, inheritance graph or class-methods graph windows.");
		add(caps, "usage_dialog", "/usage-dialog", "analysis",
				"Open the Find Usage (or Usage Plus) dialog for a class/method/field node.");
		add(caps, "goto_declaration", "/goto-declaration", "navigation",
				"Jump to the declaration of a class/method/field, like Ctrl+click.");
		add(caps, "code_action", "/code/action", "editor",
				"Copy reference/smali-reference/frida/xposed snippet for a node, or rename it.");
		add(caps, "tab_action", "/tab/action", "layout",
				"Pin/bookmark/move-first/close-all tabs, list open tabs.");
		add(caps, "editor_action", "/editor/action", "editor",
				"Editor context: search bar, comment at caret, word under caret, current position.");
		add(caps, "debugger_action", "/debugger/action", "debug",
				"Drive an attached debugger: run/step-over/step-into/step-out/pause/stop/exit.");
		add(caps, "hex_action", "/hex/action", "editor",
				"Hex viewer: search bar, inspector toggle, go-to-offset, info.");
		add(caps, "export_class", "/export-class", "refactor",
				"Write one class to a file as java/smali/simple/fallback.");
		add(caps, "export_package", "/export-package", "refactor",
				"Write a whole package (all its classes, recursively) to a directory.");
		add(caps, "open_resource", "/open-resource", "resource",
				"Show a resource file in a tab, exactly like clicking it in the project tree.");
		add(caps, "dialog_action", "/dialog/action", "system",
				"Open built-in dialogs (settings/ADB/Quark/About); take over a modal JFileChooser "
						+ "(select_file) or clear leftovers (close_all_file_choosers); set the unsaved-project "
						+ "policy (save_option) so Open/New do not block on a prompt.");
		add(caps, "mappings_action", "/mappings/action", "refactor",
				"Import/export/close ProGuard and other rename mappings from an explicit path.");
		add(caps, "navigation_action", "/navigation/action", "navigation",
				"Jump back/forward in history, set the tree filter, sync tree to editor.");
		add(caps, "breakpoint_action", "/breakpoint/action", "debug",
				"Set/remove/list breakpoints on a class line (like clicking the gutter).");
		add(caps, "menu_action", "/menu/action", "navigation",
				"Menu/toolbar actions: go to main activity/application/manifest, decompile all, reset cache, "
						+ "toggle deobfuscation, cancel background jobs.");
		add(caps, "actions", "/actions", "system",
				"List every menu action (ActionModel) with its display name and current shortcut.");
		add(caps, "action_run", "/action/run", "system",
				"Fire a menu action by ActionModel id, exactly like clicking its menu entry.");

		return caps;
	}

	/** Every action name accepted by {@code POST /gui/action}, with its parameters. */
	private static List<Map<String, Object>> buildGuiActions() {
		List<Map<String, Object>> actions = new ArrayList<>();
		action(actions, "open_class", "Open and select a class tab; highlights the tree node.",
				List.of("class_name*"));
		action(actions, "select_tab", "Select an already open class tab.",
				List.of("class_name*"));
		action(actions, "close_tab", "Close a class tab.",
				List.of("class_name*"));
		action(actions, "select_tree_node", "Highlight a class in the project tree without switching tabs.",
				List.of("class_name*"));
		action(actions, "select_method", "Select a method: opens its tab, highlights the tree node, jumps the caret.",
				List.of("method_name*", "class_name", "method_signature"));
		action(actions, "select_field", "Select a field: opens its tab, highlights the tree node, jumps the caret.",
				List.of("field_name*", "class_name"));
		action(actions, "show_smali", "Switch the editor to Smali mode.",
				List.of("class_name", "side"));
		action(actions, "show_java", "Switch the editor to Java mode.",
				List.of("class_name", "side"));
		action(actions, "set_editor_mode", "Switch the editor mode explicitly.",
				List.of("mode*", "class_name", "side"));
		action(actions, "toggle_split_view", "Toggle (or explicitly set) the split Java/Smali view.",
				List.of("enabled", "class_name"));
		action(actions, "goto_location", "Move the caret: offset mode, or line/column mode (1-based line).",
				List.of("offset | line* + column", "class_name"));
		action(actions, "set_selection", "Select the [start, end) character range in the editor.",
				List.of("start*", "end*", "class_name"));
		action(actions, "search", "Find text in the editor (wraps around) and select the match.",
				List.of("query*", "case_sensitive", "class_name"));
		action(actions, "expand_tree", "Expand the project-tree node for a class, method, or field.",
				List.of("class_name", "method_name", "field_name"));
		action(actions, "collapse_tree", "Collapse the project-tree node for a class, method, or field.",
				List.of("class_name", "method_name", "field_name"));
		action(actions, "hide_tab", "Hide (or show) an open class tab without closing it.",
				List.of("class_name*", "hidden"));
		action(actions, "preview_tab", "Open a class in the single reusable preview tab.",
				List.of("class_name*"));
		action(actions, "open_in_background", "Open a class tab without selecting it.",
				List.of("class_name*"));
		action(actions, "scroll_to_offset", "Move the caret to a character offset and scroll it into view.",
				List.of("offset*", "class_name"));
		action(actions, "select_method_under_caret", "Jump to the enclosing method/field node under the caret.",
				List.of());
		action(actions, "reset_layout", "Restore the default dock layout.", List.of());
		action(actions, "expand_all_tree", "Expand every node in the project tree.", List.of());
		action(actions, "collapse_all_tree", "Collapse every node in the project tree.", List.of());
		action(actions, "select_tree_row", "Select a row index in the visible project tree.",
				List.of("row*"));
		action(actions, "locate_class_in_tree", "Select and scroll to a class's tree node without opening it.",
				List.of("class_name*"));
		action(actions, "fold_at_caret", "Toggle code folding for the region at the caret.", List.of());
		action(actions, "fold_all", "Collapse every top-level foldable region in the current editor.", List.of());
		action(actions, "unfold_all", "Expand every foldable region in the current editor.", List.of());
		action(actions, "undo", "Undo the last editor edit (editable tabs only).", List.of());
		action(actions, "redo", "Redo the last undone editor edit (editable tabs only).", List.of());
		return actions;
	}

	private static void action(List<Map<String, Object>> actions, String name, String description,
			List<String> parameters) {
		Map<String, Object> entry = new LinkedHashMap<>();
		entry.put("name", name);
		entry.put("description", description);
		entry.put("parameters", parameters);
		actions.add(entry);
	}

	private static void add(List<Map<String, Object>> caps, String name, String path, String kind,
			String description) {
		Map<String, Object> entry = new LinkedHashMap<>();
		entry.put("name", name);
		entry.put("path", path);
		entry.put("method", isPostPath(path) ? "POST" : "GET");
		entry.put("kind", kind);
		entry.put("requires_gui", true);
		entry.put("requires_session", false); // GUI instance owns a single loaded project
		entry.put("description", description);
		caps.add(entry);
	}

	private static boolean isPostPath(String path) {
		// Every write endpoint is a POST; "/cache-clear" predates the convention.
		if (path.equals("/gui/action") || path.equals("/cache-clear")) {
			return true;
		}
		for (String postPath : POST_PATHS) {
			if (postPath.equals(path)) {
				return true;
			}
		}
		return false;
	}

	private static final java.util.Set<String> POST_PATHS = java.util.Set.of(
			"/project/action", "/settings/action", "/panel/action", "/search/dialog", "/search/run",
			"/comment/action", "/graph", "/usage-dialog", "/goto-declaration", "/code/action",
			"/tab/action", "/editor/action", "/debugger/action", "/hex/action", "/export-class",
			"/export-package", "/open-resource",
			"/dialog/action", "/mappings/action", "/navigation/action", "/breakpoint/action",
			"/menu/action", "/action/run", "/execute", "/widget/action", "/cache-clear");
}