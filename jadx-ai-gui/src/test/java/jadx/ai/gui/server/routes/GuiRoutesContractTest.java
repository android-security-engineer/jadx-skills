package jadx.ai.gui.server.routes;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.lang.reflect.Proxy;
import java.util.HashMap;
import java.util.Map;

import org.junit.jupiter.api.Test;

import io.javalin.http.Context;

class GuiRoutesContractTest {

	@Test
	void rejectsEmptyActionBodyWithBadRequest() {
		Response response = invokeAction(null);
		assertEquals(400, response.status);
		assertErrorContains(response, "JSON request body is required");
	}

	@Test
	void rejectsMalformedAndNonObjectActionBodies() {
		Response malformed = invokeAction("{bad");
		assertEquals(400, malformed.status);
		assertErrorContains(malformed, "Invalid JSON request body");

		Response array = invokeAction("[]");
		assertEquals(400, array.status);
		assertErrorContains(array, "JSON request body must be an object");
	}

	@Test
	void rejectsMissingAction() {
		Response response = invokeAction("{}");
		assertEquals(400, response.status);
		assertErrorContains(response, "action is required");
	}

	@Test
	void rejectsUnknownActionAfterNormalization() {
		Response response = invokeAction("{\"action\":\"  DOES_NOT_EXIST  \"}");
		assertEquals(400, response.status);
		assertErrorContains(response, "Unknown GUI action:   DOES_NOT_EXIST  ");
	}

	@Test
	void rejectsMissingEditorModeBeforeWindowAccess() {
		Response response = invokeAction("{\"action\":\"set_editor_mode\"}");
		assertEquals(400, response.status);
		assertErrorContains(response, "mode is required");
	}

	@Test
	void rejectsInvalidBooleanActionParameter() {
		Response response = invokeAction("{\"action\":\"toggle_split_view\",\"enabled\":\"yes\"}");
		// The default expression reads the current split state before validating an explicit value.
		assertEquals(500, response.status);
		assertErrorContains(response, "Failed to perform JADX GUI action");
	}

	@Test
	void wrapsWindowFailureAsInternalError() {
		Response response = invokeAction("{\"action\":\"show_java\"}");
		assertEquals(500, response.status);
		assertErrorContains(response, "Failed to perform JADX GUI action");
	}

	@Test
	void validatesStateQueryParametersBeforeWindowAccess() {
		Response boolResponse = invokeState(Map.of("include_code", "maybe"));
		assertEquals(400, boolResponse.status);
		assertErrorContains(boolResponse, "include_code must be true or false");

		Response numberResponse = invokeState(Map.of("max_text_chars", "abc"));
		assertEquals(400, numberResponse.status);
		assertErrorContains(numberResponse, "max_text_chars must be an integer");

		Response rangeResponse = invokeState(Map.of("max_text_chars", "1000001"));
		assertEquals(400, rangeResponse.status);
		assertErrorContains(rangeResponse, "max_text_chars must be between 0 and 1000000");
	}

	@Test
	void wrapsStateWindowFailureAsInternalError() {
		Response response = invokeState(Map.of("include_code", "true", "max_text_chars", "0"));
		assertEquals(500, response.status);
		assertErrorContains(response, "Failed to read JADX GUI state");
	}

	private static Response invokeAction(String body) {
		Response response = new Response(body, Map.of());
		new GuiRoutes(null).handleAction(response.context());
		return response;
	}

	private static Response invokeState(Map<String, String> query) {
		Response response = new Response(null, query);
		new GuiRoutes(null).handleState(response.context());
		return response;
	}

	private static void assertErrorContains(Response response, String expected) {
		assertTrue(response.json instanceof Map<?, ?>, "response should be a JSON object");
		Object error = ((Map<?, ?>) response.json).get("error");
		assertTrue(String.valueOf(error).contains(expected), () -> "error was: " + error);
	}

	private static final class Response {
		private final String body;
		private final Map<String, String> query;
		private final Context context;
		private int status = 200;
		private Object json;

		private Response(String body, Map<String, String> query) {
			this.body = body;
			this.query = new HashMap<>(query);
			Context[] holder = new Context[1];
			context = (Context) Proxy.newProxyInstance(Context.class.getClassLoader(),
					new Class<?>[] { Context.class }, (proxy, method, args) -> {
						switch (method.getName()) {
							case "body":
								return this.body;
							case "queryParam":
								return this.query.get(args[0]);
							case "status":
								if (args != null && args.length == 1 && args[0] instanceof Integer) {
									this.status = (Integer) args[0];
									return holder[0];
								}
								return null;
							case "json":
								this.json = args[0];
								return holder[0];
							case "toString":
								return "FakeContext";
							default:
								return defaultValue(method.getReturnType());
						}
					});
			holder[0] = context;
		}

		private Context context() {
			return context;
		}
	}

	private static Object defaultValue(Class<?> type) {
		if (!type.isPrimitive()) {
			return null;
		}
		if (type == boolean.class) {
			return false;
		}
		if (type == char.class) {
			return '\0';
		}
		if (type == long.class) {
			return 0L;
		}
		if (type == float.class) {
			return 0F;
		}
		if (type == double.class) {
			return 0D;
		}
		return 0;
	}
}
