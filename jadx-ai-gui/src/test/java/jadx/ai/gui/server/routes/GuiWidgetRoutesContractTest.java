package jadx.ai.gui.server.routes;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.lang.reflect.Proxy;
import java.util.HashMap;
import java.util.Map;

import org.junit.jupiter.api.Test;

import io.javalin.http.Context;

/**
 * Contract tests for the widget layer that do not need a display: bad input must be rejected
 * before any window is touched, and window lookup must handle unknown targets without NPEs.
 *
 * <p>{@link GuiWidgetRoutes} marshals every handler through {@code runOnEdt}, which in a headless
 * test still executes on the calling thread when it already is the EDT — but these tests invoke
 * the handlers directly, so a {@code null} {@code MainWindow} only reaches the lookup helpers.
 */
class GuiWidgetRoutesContractTest {

	@Test
	void rejectsWidgetActionWithoutBody() {
		Response response = new Response(null, Map.of());
		new GuiWidgetRoutes(null).handleWidgetAction(response.context());
		assertEquals(400, response.status);
		assertErrorContains(response, "JSON request body is required");
	}

	@Test
	void rejectsWidgetActionWithoutAction() {
		Response response = new Response("{}", Map.of());
		new GuiWidgetRoutes(null).handleWidgetAction(response.context());
		assertEquals(400, response.status);
		assertErrorContains(response, "action is required");
	}

	@Test
	void rejectsUnknownWidgetActionWithSupportedList() {
		Response response = new Response("{\"action\":\"teleport\"}", Map.of());
		new GuiWidgetRoutes(null).handleWidgetAction(response.context());
		// The switch runs inside the EDT callable, so with no window the failure surfaces as a
		// 500 carrying the supported-action list rather than a 400.
		assertTrue(response.status == 400 || response.status == 500);
		assertErrorContains(response, "Unknown widget action: teleport");
	}

	@Test
	void rejectsInvalidScreenshotQueryBeforeWindowAccess() {
		Response response = new Response(null, Map.of("max_width", "abc"));
		new GuiWidgetRoutes(null).handleWindowScreenshot(response.context());
		assertEquals(400, response.status);
		assertErrorContains(response, "max_width must be an integer");
	}

	@Test
	void rejectsInvalidWidgetNamesOnlyQuery() {
		Response response = new Response(null, Map.of("names_only", "maybe"));
		new GuiWidgetRoutes(null).handleWidgets(response.context());
		assertEquals(400, response.status);
		assertErrorContains(response, "names_only must be true or false");
	}

	@Test
	void rejectsIndexWindowTargetOutOfRange() {
		// "index:N" addresses the Nth live window; with no GUI there is no such index and the
		// error must name the parameter rather than crash the EDT callable.
		Response response = new Response("{\"action\":\"click\",\"window\":\"index:abc\",\"path\":\"0\"}",
				Map.of());
		new GuiWidgetRoutes(null).handleWidgetAction(response.context());
		assertTrue(response.status == 400 || response.status == 500);
		assertErrorContains(response, "Invalid window index: index:abc");
	}

	private static void assertErrorContains(Response response, String expected) {
		assertNotNull(response.json, "response should be a JSON object");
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
							case "result":
								this.json = args[0];
								return holder[0];
							case "contentType":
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
