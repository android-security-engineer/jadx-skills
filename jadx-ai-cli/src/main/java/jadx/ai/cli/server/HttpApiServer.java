package jadx.ai.cli.server;

import java.io.IOException;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.Executors;

import com.google.gson.Gson;
import com.google.gson.GsonBuilder;
import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;

/**
 * Stable HTTP/JSON transport for the headless {@link ServerCore}.  Unlike the
 * TCP daemon protocol, this is a normal REST surface that any HTTP client (curl,
 * an OpenAPI tool, an AI agent) can call without JADX or a GUI running.
 *
 * <p>Endpoints:
 * <ul>
 *   <li>{@code GET /health} — liveness.</li>
 *   <li>{@code GET /capabilities} — this instance's capability document.</li>
 *   <li>{@code GET /commands} — every dispatcher command name.</li>
 *   <li>{@code POST /execute} — run a command, JSON body
 *       {@code {"command": "...", "args": {}}}.</li>
 *   <li>{@code GET /openapi.json} — OpenAPI 3.0 description of this surface.</li>
 * </ul>
 *
 * <p>All responses use the same envelope so clients can branch on {@code ok}
 * uniformly across modes:
 * <pre>{@code
 * { "ok": true, "command": "...", "request_id": "...",
 *   "data": {...}, "cached": false, "duration_ms": 12 }
 * }</pre>
 */
public class HttpApiServer {

	private static final int MAX_THREADS = 8;

	private final ServerCore core;
	private final int port;
	private final Gson gson = new GsonBuilder().disableHtmlEscaping().create();
	private HttpServer server;

	public HttpApiServer(ServerCore core, int port) {
		this.core = core;
		this.port = port;
	}

	public void start() throws IOException {
		// Loopback unless explicitly overridden — the API runs arbitrary analysis commands
		// against a loaded APK and has no authentication.
		server = HttpServer.create(new InetSocketAddress(
				java.net.InetAddress.getByName(jadx.ai.cli.daemon.DaemonProtocol.listenAddress()), port), 0);
		server.setExecutor(Executors.newFixedThreadPool(MAX_THREADS));

		server.createContext("/health", this::handleHealth);
		server.createContext("/capabilities", this::handleCapabilities);
		server.createContext("/commands", this::handleCommands);
		server.createContext("/openapi.json", this::handleOpenApi);
		server.createContext("/execute", this::handleExecute);

		server.start();
	}

	public void stop() {
		if (server != null) {
			server.stop(0);
		}
	}

	// --- handlers -----------------------------------------------------------

	private void handleHealth(HttpExchange ex) throws IOException {
		Map<String, Object> body = new LinkedHashMap<>();
		body.put("ok", true);
		body.put("status", core.isRunning() ? "running" : "stopped");
		body.put("command", "health");
		body.put("request_id", newId());
		respond(ex, 200, body);
	}

	private void handleCapabilities(HttpExchange ex) throws IOException {
		Map<String, Object> body = new LinkedHashMap<>();
		body.put("ok", true);
		body.put("command", "capabilities");
		body.put("request_id", newId());
		body.put("data", core.capabilitiesDocument());
		respond(ex, 200, body);
	}

	private void handleCommands(HttpExchange ex) throws IOException {
		Map<String, Object> body = new LinkedHashMap<>();
		body.put("ok", true);
		body.put("command", "commands");
		body.put("request_id", newId());
		body.put("data", core.commandNames());
		respond(ex, 200, body);
	}

	private void handleOpenApi(HttpExchange ex) throws IOException {
		Map<String, Object> spec = OpenApiSpec.build();
		respond(ex, 200, spec);
	}

	@SuppressWarnings("unchecked")
	private void handleExecute(HttpExchange ex) throws IOException {
		if (!"POST".equalsIgnoreCase(ex.getRequestMethod())) {
			respond(ex, 405, Map.of("ok", false, "error", "POST required"));
			return;
		}
		String requestId = newId();
		Map<String, Object> envelope;
		try {
			String raw = new String(ex.getRequestBody().readAllBytes(), StandardCharsets.UTF_8);
			Map<String, Object> request = gson.fromJson(raw, Map.class);
			Object commandObj = request == null ? null : request.get("command");
			// Preserve null (do not let String.valueOf turn it into "null") so the
			// empty-command guard below is actually reachable.
			String command = commandObj == null ? null : String.valueOf(commandObj);
			Object argsObj = request == null ? null : request.get("args");
			Map<String, Object> args = argsObj instanceof Map ? (Map<String, Object>) argsObj : new LinkedHashMap<>();
			if (command == null || command.isBlank()) {
				respond(ex, 400, envelope(false, requestId, command, Map.of("code", "MISSING_COMMAND",
						"message", "Body must include a non-empty \"command\"."), 0L));
				return;
			}
			long start = System.currentTimeMillis();
			CommandResult result = core.executeCommand(command, args);
			long duration = System.currentTimeMillis() - start;
			if (result.isSuccess()) {
				envelope = envelope(true, requestId, command, Map.of("data", result.getData(),
						"cached", result.isCached()), duration);
			} else {
				envelope = envelope(false, requestId, command, Map.of("code", "COMMAND_ERROR",
						"message", result.getError()), duration);
			}
		} catch (Exception e) {
			envelope = envelope(false, requestId, null, Map.of("code", "BAD_REQUEST",
					"message", e.getMessage() == null ? e.getClass().getSimpleName() : e.getMessage()), 0L);
		}
		respond(ex, 200, envelope);
	}

	// --- helpers ------------------------------------------------------------

	private static Map<String, Object> envelope(boolean ok, String requestId, String command,
			Object payload, long durationMs) {
		Map<String, Object> env = new LinkedHashMap<>();
		env.put("ok", ok);
		env.put("request_id", requestId);
		if (command != null) {
			env.put("command", command);
		}
		if (ok) {
			env.putAll((Map<String, Object>) payload);
		} else {
			env.put("error", payload);
		}
		if (durationMs > 0) {
			env.put("duration_ms", durationMs);
		}
		return env;
	}

	private void respond(HttpExchange ex, int status, Object body) throws IOException {
		byte[] bytes = gson.toJson(body).getBytes(StandardCharsets.UTF_8);
		ex.getResponseHeaders().set("Content-Type", "application/json; charset=utf-8");
		ex.getResponseHeaders().set("Access-Control-Allow-Origin", "*");
		ex.getResponseHeaders().set("Access-Control-Allow-Methods", "GET, POST, OPTIONS");
		ex.getResponseHeaders().set("Access-Control-Allow-Headers", "Content-Type");
		if ("OPTIONS".equalsIgnoreCase(ex.getRequestMethod())) {
			ex.sendResponseHeaders(204, -1);
			ex.close();
			return;
		}
		ex.sendResponseHeaders(status, bytes.length);
		try (OutputStream os = ex.getResponseBody()) {
			os.write(bytes);
		}
	}

	private static String newId() {
		return UUID.randomUUID().toString();
	}
}