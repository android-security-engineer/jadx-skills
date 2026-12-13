package jadx.ai.cli.mcp;

import java.io.BufferedReader;
import java.io.InputStreamReader;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import com.google.gson.Gson;
import com.google.gson.GsonBuilder;
import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;

import jadx.api.JadxDecompiler;

/**
 * MCP server over stdio (JSON-RPC 2.0), following the Model Context Protocol lifecycle.
 *
 * <p>Protocol points that are easy to get wrong and are handled explicitly here:
 * <ul>
 *   <li><b>Notifications</b> (any message without an {@code id}, e.g. {@code notifications/initialized})
 *       must never be answered. A response to a notification desynchronises the client.</li>
 *   <li><b>Version negotiation</b>: the reply echoes the client's {@code protocolVersion} when we
 *       support it, and otherwise states ours — the client downgrades from there.</li>
 *   <li><b>Errors</b> carry the JSON-RPC code set (parse error, invalid request, method not found,
 *       invalid params, internal error) rather than one catch-all code.</li>
 *   <li><b>Tool failures</b> are reported inside the result with {@code isError:true}, because the
 *       MCP spec wants the model to see the failure as content, not as a transport error.</li>
 *   <li><b>stdout carries protocol bytes only</b>: all logging goes to the {@code log} stream
 *       (stderr by default). A stray stdout line corrupts the channel permanently.</li>
 * </ul>
 */
public class JadxMcpServer {

	/** Versions this server implements; negotiation picks the newest the client also wants. */
	private static final List<String> SUPPORTED_VERSIONS = List.of("2025-06-18", "2025-03-26", "2024-11-05");
	private static final String PROTOCOL_VERSION = SUPPORTED_VERSIONS.get(0);

	private static final int PARSE_ERROR = -32700;
	private static final int INVALID_REQUEST = -32600;
	private static final int METHOD_NOT_FOUND = -32601;
	private static final int INVALID_PARAMS = -32602;
	private static final int INTERNAL_ERROR = -32603;

	private final McpCommandDispatcher dispatcher;
	private final Gson gson = new GsonBuilder().disableHtmlEscaping().create();
	private final PrintStream out;
	private final PrintStream log;

	public JadxMcpServer(JadxDecompiler decompiler) {
		this(decompiler, System.out, System.err);
	}

	public JadxMcpServer(JadxDecompiler decompiler, PrintStream out, PrintStream log) {
		this.dispatcher = new McpCommandDispatcher(decompiler);
		this.out = out;
		this.log = log;
	}

	public void run() {
		try (BufferedReader reader = new BufferedReader(
				new InputStreamReader(System.in, StandardCharsets.UTF_8))) {
			String line;
			while ((line = reader.readLine()) != null) {
				String trimmed = line.trim();
				if (trimmed.isEmpty()) {
					continue;
				}
				try {
					handleRawLine(trimmed);
				} catch (Exception e) {
					// Never let one bad message kill the channel; log it out-of-band.
					log.println("MCP: failed to handle message: " + e.getMessage());
				}
			}
		} catch (Exception e) {
			log.println("MCP server I/O error: " + e.getMessage());
		}
	}

	/** Parses one protocol line and dispatches it. Package-visible so it can be unit-tested. */
	public void handleRawLine(String line) {
		JsonElement parsed;
		try {
			parsed = JsonParser.parseString(line);
		} catch (Exception e) {
			writeError(null, PARSE_ERROR, "Parse error: " + e.getMessage());
			return;
		}
		if (parsed.isJsonArray()) {
			for (JsonElement el : parsed.getAsJsonArray()) {
				handleElement(el);
			}
		} else {
			handleElement(parsed);
		}
	}

	private void handleElement(JsonElement element) {
		if (!element.isJsonObject()) {
			writeError(null, INVALID_REQUEST, "Request must be a JSON object");
			return;
		}
		JsonObject request = element.getAsJsonObject();
		JsonElement idElement = request.get("id");
		// No id ⇒ notification ⇒ MUST NOT answer, whatever the method is.
		boolean isNotification = idElement == null || idElement.isJsonNull();
		Object id = isNotification ? null : gson.fromJson(idElement, Object.class);

		String method = request.has("method") && request.get("method").isJsonPrimitive()
				? request.get("method").getAsString()
				: null;
		if (method == null) {
			if (!isNotification) {
				writeError(id, INVALID_REQUEST, "Missing 'method'");
			}
			return;
		}
		JsonObject params = request.has("params") && request.get("params").isJsonObject()
				? request.getAsJsonObject("params")
				: new JsonObject();

		switch (method) {
			case "initialize":
				if (!isNotification) {
					writeResult(id, buildInitializeResult(params));
				}
				return;
			case "notifications/initialized":
			case "notifications/cancelled":
			case "notifications/progress":
				// Lifecycle/telemetry notifications: acknowledge by silence.
				return;
			case "ping":
				if (!isNotification) {
					writeResult(id, new JsonObject());
				}
				return;
			case "tools/list":
				if (!isNotification) {
					writeResult(id, buildToolsListResult());
				}
				return;
			case "tools/call":
				if (!isNotification) {
					handleToolCall(id, params);
				}
				return;
			default:
				if (!isNotification) {
					writeError(id, METHOD_NOT_FOUND, "Method not found: " + method);
				}
		}
	}

	private JsonObject buildInitializeResult(JsonObject params) {
		String requested = params.has("protocolVersion")
				? params.get("protocolVersion").getAsString()
				: null;
		JsonObject result = new JsonObject();
		result.addProperty("protocolVersion", negotiateVersion(requested));
		JsonObject capabilities = new JsonObject();
		JsonObject tools = new JsonObject();
		tools.addProperty("listChanged", false);
		capabilities.add("tools", tools);
		result.add("capabilities", capabilities);
		JsonObject serverInfo = new JsonObject();
		serverInfo.addProperty("name", "jadx-mcp-server");
		serverInfo.addProperty("version", "1.1.0");
		result.add("serverInfo", serverInfo);
		return result;
	}

	/** Echo the client's version when supported; otherwise announce ours so the client adapts. */
	static String negotiateVersion(String requested) {
		if (requested != null && SUPPORTED_VERSIONS.contains(requested)) {
			return requested;
		}
		return PROTOCOL_VERSION;
	}

	private JsonObject buildToolsListResult() {
		JsonObject result = new JsonObject();
		result.add("tools", gson.toJsonTree(McpToolDefinitions.getAll()));
		return result;
	}

	private void handleToolCall(Object id, JsonObject params) {
		if (!params.has("name") || !params.get("name").isJsonPrimitive()) {
			writeError(id, INVALID_PARAMS, "tools/call requires 'name'");
			return;
		}
		String toolName = params.get("name").getAsString();
		JsonObject arguments = params.has("arguments") && params.get("arguments").isJsonObject()
				? params.getAsJsonObject("arguments")
				: new JsonObject();

		JsonObject result = new JsonObject();
		try {
			@SuppressWarnings("unchecked")
			Map<String, Object> argMap = gson.fromJson(arguments, Map.class);
			if (argMap == null) {
				argMap = new LinkedHashMap<>();
			}
			Object toolResult = dispatcher.dispatch(toolName, argMap);
			result.add("content", gson.toJsonTree(textContent(gson.toJson(toolResult))));
			result.addProperty("isError", false);
		} catch (IllegalArgumentException e) {
			// Unknown tool / bad arguments: a tool-level error the model should see.
			result.add("content", gson.toJsonTree(textContent(errorText("InvalidArguments", e))));
			result.addProperty("isError", true);
		} catch (Exception e) {
			result.add("content", gson.toJsonTree(textContent(errorText("ToolFailed", e))));
			result.addProperty("isError", true);
		}
		writeResult(id, result);
	}

	private static List<Map<String, Object>> textContent(String text) {
		Map<String, Object> item = new LinkedHashMap<>();
		item.put("type", "text");
		item.put("text", text);
		List<Map<String, Object>> list = new ArrayList<>(1);
		list.add(item);
		return list;
	}

	private String errorText(String errorType, Exception e) {
		Map<String, Object> err = new LinkedHashMap<>();
		err.put("success", false);
		err.put("errorType", errorType);
		err.put("errorMessage", e.getMessage() == null ? e.getClass().getSimpleName() : e.getMessage());
		return gson.toJson(err);
	}

	private void writeResult(Object id, JsonObject result) {
		JsonObject response = new JsonObject();
		response.addProperty("jsonrpc", "2.0");
		response.add("id", gson.toJsonTree(id));
		response.add("result", result);
		emit(response);
	}

	private void writeError(Object id, int code, String message) {
		JsonObject response = new JsonObject();
		response.addProperty("jsonrpc", "2.0");
		response.add("id", gson.toJsonTree(id));
		JsonObject error = new JsonObject();
		error.addProperty("code", code);
		error.addProperty("message", message);
		response.add("error", error);
		emit(response);
	}

	private void emit(JsonObject response) {
		out.println(gson.toJson(response));
		out.flush();
	}

	/** Protocol version this build implements. */
	public static String protocolVersion() {
		return PROTOCOL_VERSION;
	}

	/** Supported-version list, exposed for capability discovery. */
	public static List<String> supportedVersions() {
		return SUPPORTED_VERSIONS;
	}
}
