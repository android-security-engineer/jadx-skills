package jadx.ai.gui.server.routes;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertSame;

import java.lang.reflect.Proxy;
import java.util.Map;

import org.junit.jupiter.api.Test;

import io.javalin.http.Context;
import jadx.ai.gui.server.HealthServer;

class GeneralRoutesTest {

	@Test
	void reportsRunningServer() {
		FakeContext context = new FakeContext();
		HealthServer server = new FakeServer(true, 8650);

		new GeneralRoutes(null, server).handleHealth(context.proxy());

		assertEquals(Map.of("status", "Running", "url", "http://127.0.0.1:8650/"), context.json);
		assertSame(context.proxy(), context.jsonContext);
	}

	@Test
	void reportsStoppedServerWithoutUrl() {
		FakeContext context = new FakeContext();
		HealthServer server = new FakeServer(false, 8650);

		new GeneralRoutes(null, server).handleHealth(context.proxy());

		assertEquals(Map.of("status", "Stopped", "url", "N/A"), context.json);
	}

	@Test
	void reportsInternalErrorWhenHealthProbeFails() {
		FakeContext context = new FakeContext();
		HealthServer server = new HealthServer() {
			@Override
			public boolean isRunning() {
				throw new IllegalStateException("probe failed");
			}

			@Override
			public int getPort() {
				return 8650;
			}
		};

		new GeneralRoutes(null, server).handleHealth(context.proxy());

		assertEquals(500, context.status);
		assertEquals(Map.of("error", "Internal Error while trying to handle health ping request: probe failed"),
				context.json);
	}

	@Test
	void publicConstructorDelegatesToHealthServerContract() {
		// The production constructor accepts a real PluginServer; a fresh (not started)
		// instance reports Stopped so we exercise the delegation without a GUI window.
		jadx.ai.gui.server.PluginServer pluginServer = new jadx.ai.gui.server.PluginServer(null, 9001);
		FakeContext context = new FakeContext();

		new GeneralRoutes(null, 9001, pluginServer).handleHealth(context.proxy());

		assertEquals(Map.of("status", "Stopped", "url", "N/A"), context.json);
	}

	private static final class FakeServer implements HealthServer {
		private final boolean running;
		private final int port;

		private FakeServer(boolean running, int port) {
			this.running = running;
			this.port = port;
		}

		@Override
		public boolean isRunning() {
			return running;
		}

		@Override
		public int getPort() {
			return port;
		}
	}

	private static final class FakeContext {
		private final Context proxy;
		private FakeContext() {
			Context[] holder = new Context[1];
			proxy = (Context) Proxy.newProxyInstance(
					Context.class.getClassLoader(), new Class<?>[] { Context.class }, (object, method, args) -> {
						if ("status".equals(method.getName()) && args != null && args.length == 1
								&& args[0] instanceof Integer) {
							status = (Integer) args[0];
							return holder[0];
						}
						if ("json".equals(method.getName())) {
							json = args[0];
							jsonContext = holder[0];
							return holder[0];
						}
						if ("toString".equals(method.getName())) {
							return "FakeContext";
						}
						return defaultValue(method.getReturnType());
					});
			holder[0] = proxy;
		}
		private Object json;
		private Context jsonContext;
		private Integer status;

		private Context proxy() {
			return proxy;
		}

		private static Object defaultValue(Class<?> type) {
			if (!type.isPrimitive()) {
				return null;
			}
			if (type == boolean.class) {
				return false;
			}
			if (type == int.class || type == short.class || type == byte.class) {
				return 0;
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
			if (type == char.class) {
				return '\0';
			}
			return null;
		}
	}
}
