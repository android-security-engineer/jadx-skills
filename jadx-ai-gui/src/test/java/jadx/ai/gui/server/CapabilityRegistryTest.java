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
				"set_selection", "search", "expand_tree", "collapse_tree")));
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
				"get_manifest", "rename_class", "debug_threads", "cache_stats")));
	}

	private static void assertCapabilityEntriesAreValid(List<Map<String, Object>> capabilities) {
		for (Map<String, Object> capability : capabilities) {
			assertNotNull(capability.get("name"));
			assertNotNull(capability.get("kind"));
			assertEquals(true, capability.get("requires_gui"));
			assertEquals(false, capability.get("requires_session"));
			assertNotNull(capability.get("description"));
		}
	}
}
