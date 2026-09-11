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
		return doc;
	}

	private static List<Map<String, Object>> buildCapabilities() {
		List<Map<String, Object>> caps = new ArrayList<>();

		add(caps, "gui_state", "gui_action", "Read selected tab, open tabs, editor mode, caret and selection.");
		add(caps, "gui_action", "gui_action",
				"Perform a semantic GUI action (see gui_actions): open/select/close classes, jump, search, expand the tree.");
		add(caps, "health", "system", "Health check for the plugin HTTP server.");

		add(caps, "current_class", "navigation", "Fully-qualified name of the currently selected class.");
		add(caps, "all_classes", "navigation", "List every class in the loaded project.");
		add(caps, "class_source", "navigation", "Full source of a given class.");
		add(caps, "smali_of_class", "navigation", "Smali of a given class.");
		add(caps, "methods_of_class", "navigation", "List methods of a class.");
		add(caps, "fields_of_class", "navigation", "List fields of a class.");
		add(caps, "selected_text", "navigation", "Currently selected text in the editor.");
		add(caps, "main_application_classes_name", "navigation", "Main application class names from the manifest.");
		add(caps, "main_application_classes_code", "navigation", "Main application class code from the manifest.");
		add(caps, "main_activity", "navigation", "Main activity from the manifest.");
		add(caps, "search_classes_by_keyword", "search", "Search class source for a keyword (paginated).");
		add(caps, "search_method", "search", "Search for a method across classes.");
		add(caps, "method_by_name", "navigation", "Fetch a method and its source by name.");
		add(caps, "package_tree", "navigation", "Package/class tree of the project.");

		add(caps, "xrefs_to_class", "analysis", "References to a class (paginated).");
		add(caps, "xrefs_to_method", "analysis", "References to a method, incl. overrides (paginated).");
		add(caps, "xrefs_to_field", "analysis", "References to a field (paginated).");

		add(caps, "get_manifest", "resource", "AndroidManifest.xml content.");
		add(caps, "get_strings", "resource", "strings.xml content.");
		add(caps, "list_all_resource_files_names", "resource", "Names of every resource file.");
		add(caps, "get_resource_file", "resource", "Content of one resource file.");

		add(caps, "rename_class", "refactor", "Rename a class.");
		add(caps, "rename_method", "refactor", "Rename a method.");
		add(caps, "rename_field", "refactor", "Rename a field.");
		add(caps, "rename_package", "refactor", "Rename a package.");
		add(caps, "rename_variable", "refactor", "Rename a variable inside a method.");

		add(caps, "debug_stack_frames", "debug", "Current stack frames from the JADX debugger.");
		add(caps, "debug_variables", "debug", "Current debugger variables.");
		add(caps, "debug_threads", "debug", "Current debugger threads.");

		add(caps, "cache_stats", "system", "Source-cache statistics.");
		add(caps, "cache_clear", "system", "Reset the source cache.");

		return caps;
	}

	private static void add(List<Map<String, Object>> caps, String name, String kind, String description) {
		Map<String, Object> entry = new LinkedHashMap<>();
		entry.put("name", name);
		entry.put("kind", kind);
		entry.put("requires_gui", true);
		entry.put("requires_session", false); // GUI instance owns a single loaded project
		entry.put("description", description);
		caps.add(entry);
	}
}