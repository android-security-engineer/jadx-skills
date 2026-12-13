package jadx.ai.gui.server;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

import org.junit.jupiter.api.Test;

class CapabilityRegistryTest {

	@Test
	void documentDescribesGuiContract() {
		Map<String, Object> document = CapabilityRegistry.capabilitiesDocument();

		assertEquals("gui", document.get("mode"));
		assertEquals(1, document.get("schema_version"));
		assertEquals("1.0", document.get("api_version"));
		assertEquals(true, document.get("requires_gui"));
		assertNotNull(document.get("summary"));

		@SuppressWarnings("unchecked")
		List<Map<String, Object>> capabilities = (List<Map<String, Object>>) document.get("capabilities");
		assertFalse(capabilities.isEmpty());
		assertCapabilityEntriesAreValid(capabilities);
	}

	@Test
	void guiActionsEnumerateEverySupportedAction() {
		Map<String, Object> document = CapabilityRegistry.capabilitiesDocument();

		@SuppressWarnings("unchecked")
		List<Map<String, Object>> actions = (List<Map<String, Object>>) document.get("gui_actions");
		assertNotNull(actions);
		Set<String> names = new HashSet<>();
		for (Map<String, Object> action : actions) {
			assertNotNull(action.get("name"));
			assertNotNull(action.get("description"));
			assertNotNull(action.get("parameters"));
			names.add((String) action.get("name"));
		}
		assertEquals(actions.size(), names.size());
		assertTrue(names.containsAll(Set.of(
				"open_class", "select_tab", "close_tab", "select_tree_node",
				"select_method", "select_field", "show_smali", "show_java",
				"set_editor_mode", "toggle_split_view", "goto_location",
				"set_selection", "search", "expand_tree", "collapse_tree",
				"hide_tab", "preview_tab", "open_in_background", "scroll_to_offset",
				"select_method_under_caret", "reset_layout",
				"expand_all_tree", "collapse_all_tree", "select_tree_row", "locate_class_in_tree",
				"fold_at_caret", "fold_all", "unfold_all", "undo", "redo")));
	}

	@Test
	void capabilityNamesAndKindsCoverCoreApi() {
		Map<String, Object> document = CapabilityRegistry.capabilitiesDocument();
		@SuppressWarnings("unchecked")
		List<Map<String, Object>> capabilities = (List<Map<String, Object>>) document.get("capabilities");
		Set<String> names = new HashSet<>();
		for (Map<String, Object> capability : capabilities) {
			names.add((String) capability.get("name"));
		}
		assertEquals(capabilities.size(), names.size());
		assertTrue(names.containsAll(Set.of(
				"gui_state", "gui_action", "health", "current_class", "class_source",
				"smali_of_class", "methods_of_class", "fields_of_class", "search_classes_by_keyword", "xrefs_to_class",
				"manifest", "strings", "rename_class", "debug_threads", "cache_stats",
				"project_info", "project_action", "status", "screenshot", "logs", "settings", "settings_action",
				"panel_action", "search_dialog", "search_run", "comment_action", "graph_action", "usage_dialog", "code_action",
				"goto_declaration", "tab_action", "editor_action", "debugger_action", "hex_action", "export_class",
				"dialog_action", "mappings_action", "navigation_action", "breakpoint_action", "menu_action", "actions", "action_run")));
	}

	/**
	 * A capability whose {@code path} is not a route the plugin actually registers sends the
	 * client to a 404. This is how {@code get_manifest}/{@code debug_stack_frames} shipped
	 * broken: the name was advertised, the path was elsewhere ({@code /manifest},
	 * {@code /debug/stack-frames}), and nothing checked the two against each other.
	 */
	@Test
	void everyCapabilityPathIsARegisteredRoute() {
		Map<String, Object> document = CapabilityRegistry.capabilitiesDocument();
		@SuppressWarnings("unchecked")
		List<Map<String, Object>> capabilities = (List<Map<String, Object>>) document.get("capabilities");
		for (Map<String, Object> capability : capabilities) {
			String path = (String) capability.get("path");
			assertNotNull(path, "capability " + capability.get("name") + " has no path");
			assertTrue(GUI_ROUTES.contains(path.replaceFirst("^/", "")),
					"capability " + capability.get("name") + " points at unregistered route " + path);
		}
	}

	/** Routes wired in {@code PluginServer.registerRoutes()}; keep in sync with that method. */
	private static final Set<String> GUI_ROUTES = Set.of(
			"health", "capabilities", "gui/state", "gui/action",
			"commands", "execute", "windows", "widgets", "widget/action", "window-screenshot",
			"project", "project/action", "status", "screenshot", "logs", "settings", "settings/action",
			"panel/action", "search/dialog", "search/run", "comment/action", "graph", "usage-dialog", "goto-declaration",
			"code/action",
			"tab/action", "editor/action", "debugger/action", "hex/action", "export-class",
			"export-package", "open-resource",
			"dialog/action", "mappings/action", "navigation/action", "breakpoint/action", "menu/action", "actions", "action/run",
			"current-class", "all-classes", "selected-text", "class-source", "smali-of-class",
			"methods-of-class", "fields-of-class", "main-application-classes-code",
			"main-application-classes-names", "main-activity", "search-classes-by-keyword",
			"search-progress", "package-tree", "cache-stats", "cache-clear",
			"method-by-name", "search-method",
			"xrefs-to-class", "xrefs-to-method", "xrefs-to-field",
			"manifest", "strings", "list-all-resource-files-names", "get-resource-file",
			"rename-class", "rename-method", "rename-field", "rename-package", "rename-variable",
			"debug/stack-frames", "debug/variables", "debug/threads");

	private static void assertCapabilityEntriesAreValid(List<Map<String, Object>> capabilities) {
		for (Map<String, Object> capability : capabilities) {
			assertNotNull(capability.get("name"));
			assertNotNull(capability.get("path"));
			assertNotNull(capability.get("method"));
			assertNotNull(capability.get("kind"));
			assertEquals(true, capability.get("requires_gui"));
			assertEquals(false, capability.get("requires_session"));
			assertNotNull(capability.get("description"));
		}
	}
}
