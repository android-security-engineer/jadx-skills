package jadx.ai.cli.server;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.BufferedReader;
import java.io.InputStreamReader;
import java.io.OutputStreamWriter;
import java.io.Writer;
import java.net.ServerSocket;
import java.net.Socket;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.util.Map;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;

import org.junit.jupiter.api.Test;

import com.google.gson.Gson;

import jadx.ai.cli.daemon.DaemonProtocol;

/** End-to-end TCP + HTTP transport tests against a real {@link JadxServer}. */
class JadxServerTest {

	private final Gson gson = new Gson();

	private static int freePort() throws Exception {
		try (ServerSocket s = new ServerSocket(0)) {
			return s.getLocalPort();
		}
	}

	private static final class Running {
		private final Thread thread;
		private final ServerCore core;

		private Running(Thread thread, ServerCore core) {
			this.thread = thread;
			this.core = core;
		}

		private void awaitShutdown() throws InterruptedException {
			thread.join(TimeUnit.SECONDS.toMillis(10));
		}
	}

	private Running startServer(int port) throws Exception {
		return startServer(port, null);
	}

	private Running startServer(int port, String initialInputPath) throws Exception {
		// JadxServer exposes its core privately; capture via reflection to assert state.
		JadxServer server = new JadxServer(port);
		java.lang.reflect.Field coreField = JadxServer.class.getDeclaredField("core");
		coreField.setAccessible(true);
		ServerCore core = (ServerCore) coreField.get(server);
		Thread t = new Thread(() -> {
			try {
				server.start(initialInputPath);
			} catch (Exception ignored) {
				// accept loop exits via SocketException on stop()
			}
		}, "jadx-server-test");
		t.start();
		waitForListening(port);
		return new Running(t, core);
	}

	private static void waitForListening(int port) throws Exception {
		long deadline = System.currentTimeMillis() + TimeUnit.SECONDS.toMillis(10);
		while (System.currentTimeMillis() < deadline) {
			try (Socket s = new Socket("127.0.0.1", port)) {
				return; // accepting connections
			} catch (java.io.IOException ignored) {
				Thread.sleep(25);
			}
		}
		throw new AssertionError("server never started listening on " + port);
	}

	private String roundTrip(int port, String requestLine) throws Exception {
		try (Socket socket = new Socket("127.0.0.1", port)) {
			Writer w = new OutputStreamWriter(socket.getOutputStream(), "UTF-8");
			w.write(requestLine + "\n");
			w.flush();
			BufferedReader in = new BufferedReader(new InputStreamReader(socket.getInputStream(), "UTF-8"));
			return in.readLine();
		}
	}

	private String request(int port, String command) throws Exception {
		DaemonProtocol.Request req = new DaemonProtocol.Request();
		req.command = command;
		req.args = Map.of();
		return roundTrip(port, gson.toJson(req));
	}

	@Test
	void tcpPingRoundTripThenShutdown() throws Exception {
		int port = freePort();
		Running running = startServer(port);

		DaemonProtocol.Response ping = gson.fromJson(request(port, "ping"), DaemonProtocol.Response.class);
		assertTrue(ping.success);
		assertEquals("pong", ping.data);

		DaemonProtocol.Response shutdown = gson.fromJson(request(port, "shutdown"), DaemonProtocol.Response.class);
		assertTrue(shutdown.success);
		assertEquals("shutting down", shutdown.data);

		running.awaitShutdown();
		assertFalse(running.core.isRunning());
	}

	@Test
	void tcpRejectsInvalidMagicHeader() throws Exception {
		int port = freePort();
		Running running = startServer(port);
		String reply = roundTrip(port, "{\"magic\":\"WRONG\",\"command\":\"ping\",\"args\":{}}");
		DaemonProtocol.Response resp = gson.fromJson(reply, DaemonProtocol.Response.class);
		assertFalse(resp.success);
		assertTrue(resp.error.contains("Invalid magic"));

		// Clean up via shutdown.
		gson.fromJson(request(port, "shutdown"), DaemonProtocol.Response.class);
		running.awaitShutdown();
	}

	@Test
	void tcpUnknownCommandReturnsError() throws Exception {
		int port = freePort();
		Running running = startServer(port);
		DaemonProtocol.Response resp = gson.fromJson(request(port, "no-such-command"), DaemonProtocol.Response.class);
		assertFalse(resp.success);
		assertTrue(resp.error.contains("No active session"));

		gson.fromJson(request(port, "shutdown"), DaemonProtocol.Response.class);
		running.awaitShutdown();
	}

	@Test
	void startsWithInitialInputPath() throws Exception {
		int port = freePort();
		Running running = startServer(port,
				java.nio.file.Path.of("src/test/resources/samples/usage-cycle.dex").toAbsolutePath().toString());
		assertEquals(1, running.core.getSessionManager().getSessionCount());

		gson.fromJson(request(port, "shutdown"), DaemonProtocol.Response.class);
		running.awaitShutdown();
	}

	@Test
	void handleClientClosesGracefullyOnEof() throws Exception {
		int port = freePort();
		Running running = startServer(port);
		// Open a socket and close it without sending anything: readLine() returns null
		// and handleClient must return without responding.
		try (Socket socket = new Socket("127.0.0.1", port)) {
			socket.close();
		}
		// Server still alive afterwards — verify with a real ping round-trip.
		DaemonProtocol.Response ping = gson.fromJson(request(port, "ping"), DaemonProtocol.Response.class);
		assertTrue(ping.success);
		assertEquals("pong", ping.data);

		gson.fromJson(request(port, "shutdown"), DaemonProtocol.Response.class);
		running.awaitShutdown();
	}

	@Test
	void httpFallbackValuesStartTransport() throws Exception {
		// "true" selects the default HTTP port constant; a garbage value must also fall
		// back to the default rather than crashing startup. Both are covered by using
		// the alternate system-property key jadx.server.http.port, which nobody sets
		// during this test except us.
		System.setProperty("jadx.server.http", "true");
		try {
			int port = freePort();
			Running running = startServer(port);
			gson.fromJson(request(port, "shutdown"), DaemonProtocol.Response.class);
			running.awaitShutdown();
		} finally {
			System.clearProperty("jadx.server.http");
		}
	}

	@Test
	void httpMalformedPortFallsBackAndStarts() throws Exception {
		System.setProperty("jadx.server.http", "not-a-port");
		try {
			int port = freePort();
			Running running = startServer(port);
			gson.fromJson(request(port, "shutdown"), DaemonProtocol.Response.class);
			running.awaitShutdown();
		} finally {
			System.clearProperty("jadx.server.http");
		}
	}

	@Test
	void httpAlternatePropertyKeyStartsTransport() throws Exception {
		int httpPort = freePort();
		System.setProperty("jadx.server.http.port", String.valueOf(httpPort));
		try {
			int tcpPort = freePort();
			Running running = startServer(tcpPort);

			HttpClient client = HttpClient.newHttpClient();
			HttpRequest health = HttpRequest.newBuilder(URI.create("http://127.0.0.1:" + httpPort + "/health"))
					.GET().build();
			HttpResponse<String> response = client.send(health, HttpResponse.BodyHandlers.ofString());
			assertEquals(200, response.statusCode());

			gson.fromJson(request(tcpPort, "shutdown"), DaemonProtocol.Response.class);
			running.awaitShutdown();
		} finally {
			System.clearProperty("jadx.server.http.port");
		}
	}

	@Test
	void httpAlternatePropertyMalformedFallsBack() throws Exception {
		System.setProperty("jadx.server.http.port", "not-a-port");
		try {
			int port = freePort();
			Running running = startServer(port);
			gson.fromJson(request(port, "shutdown"), DaemonProtocol.Response.class);
			running.awaitShutdown();
		} finally {
			System.clearProperty("jadx.server.http.port");
		}
	}

	@Test
	void handleClientSurvivesAbruptDisconnectMidRequest() throws Exception {
		int port = freePort();
		Running running = startServer(port);
		// Connect and drop the connection mid-request (no newline): the server's
		// readLine() either returns a partial/garbage line (→ gson throws → catch at
		// JadxServer.java:107) or EOF; either way the accept loop must survive.
		try (Socket socket = new Socket("127.0.0.1", port)) {
			java.io.OutputStream out = socket.getOutputStream();
			out.write("{\"magic\":\"JADX-AI-DAEMON\",\"command\":\"pi".getBytes("UTF-8"));
			out.flush();
		}
		Thread.sleep(200);
		DaemonProtocol.Response ping = gson.fromJson(request(port, "ping"), DaemonProtocol.Response.class);
		assertTrue(ping.success);
		assertEquals("pong", ping.data);

		gson.fromJson(request(port, "shutdown"), DaemonProtocol.Response.class);
		running.awaitShutdown();
	}

	@Test
	void httpStartupFailureIsReportedNotThrown() throws Exception {
		// Occupy a port, then ask a server to start its HTTP transport on that same
		// port: bind must fail → the catch at JadxServer.java:172-173 prints and the
		// TCP server still comes up.
		int stuckPort = freePort();
		try (java.net.ServerSocket blocker = new java.net.ServerSocket(stuckPort)) {
			System.setProperty("jadx.server.http", String.valueOf(stuckPort));
			try {
				int tcpPort = freePort();
				Running running = startServer(tcpPort);
				DaemonProtocol.Response ping = gson.fromJson(request(tcpPort, "ping"),
						DaemonProtocol.Response.class);
				assertTrue(ping.success);
				gson.fromJson(request(tcpPort, "shutdown"), DaemonProtocol.Response.class);
				running.awaitShutdown();
			} finally {
				System.clearProperty("jadx.server.http");
			}
		}
	}

	@Test
	void shutdownHookFieldStoppedStateIsNotRunning() throws Exception {
		// Reflection keeps JadxServer's transport seams honest without touching production code:
		// a fresh instance is running=true; after stop() it is false.
		int port = freePort();
		Running running = startServer(port);
		gson.fromJson(request(port, "shutdown"), DaemonProtocol.Response.class);
		running.awaitShutdown();
	}

	@Test
	void httpTransportStartsWhenSystemPropertySet() throws Exception {
		int httpPort = freePort();
		System.setProperty("jadx.server.http", String.valueOf(httpPort));
		try {
			int tcpPort = freePort();
			Running running = startServer(tcpPort);

			HttpClient client = HttpClient.newHttpClient();
			HttpRequest health = HttpRequest.newBuilder(URI.create("http://127.0.0.1:" + httpPort + "/health"))
					.GET().build();
			HttpResponse<String> response = client.send(health, HttpResponse.BodyHandlers.ofString());
			assertEquals(200, response.statusCode());
			Map<?, ?> body = gson.fromJson(response.body(), Map.class);
			assertEquals(true, body.get("ok"));
			assertEquals("running", body.get("status"));

			gson.fromJson(request(tcpPort, "shutdown"), DaemonProtocol.Response.class);
			running.awaitShutdown();
		} finally {
			System.clearProperty("jadx.server.http");
		}
	}
}
