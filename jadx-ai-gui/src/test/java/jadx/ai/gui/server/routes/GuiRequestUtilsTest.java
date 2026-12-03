package jadx.ai.gui.server.routes;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.lang.reflect.Proxy;
import java.util.HashMap;
import java.util.Map;

import org.junit.jupiter.api.Test;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;

import io.javalin.http.Context;

class GuiRequestUtilsTest {
	private static final ObjectMapper MAPPER = new ObjectMapper();

	@Test
	void readRequestRejectsBlankBody() {
		assertThrows(IllegalArgumentException.class,
				() -> GuiRequestUtils.readRequest(context(null), MAPPER));
	}

	@Test
	void readRequestRejectsBlankStringBody() {
		assertThrows(IllegalArgumentException.class,
				() -> GuiRequestUtils.readRequest(context("   "), MAPPER));
	}

	@Test
	void readRequestRejectsMalformedJson() {
		assertThrows(IllegalArgumentException.class,
				() -> GuiRequestUtils.readRequest(context("{not json"), MAPPER));
	}

	@Test
	void readRequestRejectsNonObjectJson() {
		assertThrows(IllegalArgumentException.class,
				() -> GuiRequestUtils.readRequest(context("[1,2]"), MAPPER));
	}

	@Test
	void readRequestAcceptsObject() throws Exception {
		JsonNode node = GuiRequestUtils.readRequest(context("{\"action\":\"search\"}"), MAPPER);
		assertEquals("search", node.get("action").asText());
	}

	@Test
	void requiredTextRejectsMissing() {
		JsonNode node = MAPPER.createObjectNode();
		assertThrows(IllegalArgumentException.class, () -> GuiRequestUtils.requiredText(node, "action"));
	}

	@Test
	void requiredTextRejectsBlank() {
		JsonNode node = MAPPER.createObjectNode().put("action", "  ");
		assertThrows(IllegalArgumentException.class, () -> GuiRequestUtils.requiredText(node, "action"));
	}

	@Test
	void requiredTextAcceptsValue() {
		JsonNode node = MAPPER.createObjectNode().put("action", "open_class");
		assertEquals("open_class", GuiRequestUtils.requiredText(node, "action"));
	}

	@Test
	void optionalTextHandlesMissingNullAndValue() {
		JsonNode node = MAPPER.createObjectNode().putNull("class_name");
		assertNull(GuiRequestUtils.optionalText(node, "other"));
		assertNull(GuiRequestUtils.optionalText(node, "class_name"));
		((com.fasterxml.jackson.databind.node.ObjectNode) node).put("class_name", "com.A");
		assertEquals("com.A", GuiRequestUtils.optionalText(node, "class_name"));
	}

	@Test
	void requiredIntRejectsMissingAndNonIntegral() {
		JsonNode missing = MAPPER.createObjectNode();
		assertThrows(IllegalArgumentException.class, () -> GuiRequestUtils.requiredInt(missing, "line"));
		JsonNode floatVal = MAPPER.createObjectNode().put("line", 1.5);
		assertThrows(IllegalArgumentException.class, () -> GuiRequestUtils.requiredInt(floatVal, "line"));
	}

	@Test
	void requiredIntAcceptsValue() {
		JsonNode node = MAPPER.createObjectNode().put("line", 42);
		assertEquals(42, GuiRequestUtils.requiredInt(node, "line"));
	}

	@Test
	void optionalIntReturnsDefaultWhenAbsent() {
		assertEquals(7, GuiRequestUtils.optionalInt(MAPPER.createObjectNode(), "column", 7));
	}

	@Test
	void optionalBooleanHandlesAllBranches() {
		JsonNode empty = MAPPER.createObjectNode();
		assertTrue(GuiRequestUtils.optionalBoolean(empty, "x", true));
		JsonNode nullVal = MAPPER.createObjectNode().putNull("x");
		assertTrue(GuiRequestUtils.optionalBoolean(nullVal, "x", true));
		JsonNode nonBool = MAPPER.createObjectNode().put("x", "yes");
		assertThrows(IllegalArgumentException.class, () -> GuiRequestUtils.optionalBoolean(nonBool, "x", false));
		JsonNode bool = MAPPER.createObjectNode().put("x", true);
		assertEquals(true, GuiRequestUtils.optionalBoolean(bool, "x", false));
	}

	@Test
	void booleanQueryHandlesAllBranches() {
		assertTrue(GuiRequestUtils.booleanQuery(context(null), "include_code", true));
		assertTrue(GuiRequestUtils.booleanQuery(contextQuery(Map.of("include_code", "TRUE")), "include_code", false));
		assertFalse(GuiRequestUtils.booleanQuery(contextQuery(Map.of("include_code", "false")), "include_code", true));
		assertThrows(IllegalArgumentException.class,
				() -> GuiRequestUtils.booleanQuery(contextQuery(Map.of("include_code", "maybe")), "include_code", false));
	}

	@Test
	void intQueryHandlesAllBranches() {
		assertEquals(5, GuiRequestUtils.intQuery(context(null), "n", 5, 0, 100));
		assertEquals(42, GuiRequestUtils.intQuery(contextQuery(Map.of("n", "42")), "n", 5, 0, 100));
		assertThrows(IllegalArgumentException.class,
				() -> GuiRequestUtils.intQuery(contextQuery(Map.of("n", "200")), "n", 5, 0, 100));
		assertThrows(IllegalArgumentException.class,
				() -> GuiRequestUtils.intQuery(contextQuery(Map.of("n", "abc")), "n", 5, 0, 100));
	}

	@Test
	void findTextCaseSensitiveAndCaseInsensitive() {
		assertEquals(2, GuiRequestUtils.findText("aaAbc", "Abc", 0, true));
		assertEquals(2, GuiRequestUtils.findText("aaAbc", "abc", 0, false));
		assertEquals(-1, GuiRequestUtils.findText("aaAbc", "xyz", 0, false));
		assertEquals(4, GuiRequestUtils.findText("Hello", "o", 3, false));
	}

	@Test
	void rootMessageWalksToDeepestCauseAndFallsBackToClass() {
		Throwable deep = new IllegalStateException("deep cause");
		Throwable wrapped = new RuntimeException("shallow", deep);
		assertEquals("deep cause", GuiRequestUtils.rootMessage(wrapped));

		Throwable noMessage = new IllegalArgumentException((String) null);
		Throwable outer = new RuntimeException(noMessage);
		assertEquals("IllegalArgumentException", GuiRequestUtils.rootMessage(outer));
	}

	private static Context context(String body) {
		return contextQuery(body, null);
	}

	private static Context contextQuery(Map<String, String> params) {
		return contextQuery(null, params);
	}

	private static Context contextQuery(String body, Map<String, String> params) {
		Map<String, String> finalParams = params == null ? new HashMap<>() : params;
		return (Context) Proxy.newProxyInstance(Context.class.getClassLoader(),
				new Class<?>[] { Context.class }, (proxy, method, args) -> {
					switch (method.getName()) {
						case "body":
							return body;
						case "queryParam":
							return finalParams.get(args[0]);
						case "toString":
							return "FakeContext";
						default:
							return null;
					}
				});
	}
}
