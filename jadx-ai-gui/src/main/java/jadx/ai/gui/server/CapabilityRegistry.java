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
		return "/gui/action".equals(path) || "/cache-clear".equals(path);
	}
}