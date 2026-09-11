package jadx.ai.cli.server;

import java.util.LinkedHashMap;
import java.util.Map;

import jadx.ai.cli.commands.CommandDispatch;

/**
 * Static OpenAPI 3.0 description of the headless HTTP API ({@link HttpApiServer}).
 * Served at {@code GET /openapi.json} so general-purpose HTTP tooling and AI
 * clients can load the schema without shipping our own client library.
 */
final class OpenApiSpec {

	private OpenApiSpec() {
	}

	static Map<String, Object> build() {
		Map<String, Object> spec = new LinkedHashMap<>();
		spec.put("openapi", "3.0.3");
		spec.put("info", Map.of(
				"title", "JADX Headless Analysis API",
				"description", "Headless JADX analysis over HTTP. Load APKs into sessions and run static-analysis commands. No GUI required.",
				"version", "1.0.0"));
		spec.put("tags", java.util.List.of(Map.of("name", "analysis")));

		Map<String, Object> paths = new LinkedHashMap<>();

		paths.put("/health", Map.of("get", op(
				"Liveness check.",
				"200", "ok",
				Map.of("ok", "boolean", "status", "string", "request_id", "string"))));

		paths.put("/capabilities", Map.of("get", op(
				"This instance's capability document (mode, commands, requires_session, read_only).",
				"200", "capabilities",
				null)));

		paths.put("/commands", Map.of("get", op(
				"Every dispatchable command name.",
				"200", "commands",
				null)));

		Map<String, Object> executeReq = Map.of("type", "object", "required",
				java.util.List.of("command"),
				"properties", Map.of(
						"command", Map.of("type", "string", "description", "Command name, e.g. class-source or crypto-scan."),
						"args", Map.of("type", "object", "description",
								"Command arguments, e.g. {\"sessionId\": \"...\", \"className\": \"com.example.A\"}.")));

		Map<String, Object> execute = new LinkedHashMap<>();
		execute.put("tags", java.util.List.of("analysis"));
		execute.put("summary", "Execute one analysis command.");
		execute.put("requestBody", Map.of("required", true, "content",
				Map.of("application/json", Map.of("schema", executeReq))));
		execute.put("responses", Map.of("200", Map.of("description", "ok",
				"content", Map.of("application/json", Map.of("schema", envelopeSchema())))));
		paths.put("/execute", Map.of("post", execute));

		spec.put("paths", paths);
		return spec;
	}

	private static Map<String, Object> op(String summary, String statusDesc, String schemaName, Object extraRespSchema) {
		Map<String, Object> m = new LinkedHashMap<>();
		m.put("tags", java.util.List.of("analysis"));
		m.put("summary", summary);
		Map<String, Object> resp = Map.of("description", statusDesc,
				"content", Map.of("application/json", Map.of("schema", envelopeSchema())));
		m.put("responses", Map.of("200", resp));
		return m;
	}

	private static Map<String, Object> envelopeSchema() {
		return Map.of("type", "object",
				"properties", Map.of(
						"ok", Map.of("type", "boolean"),
						"request_id", Map.of("type", "string"),
						"command", Map.of("type", "string"),
						"error", Map.of("type", "object"),
						"duration_ms", Map.of("type", "integer")));
	}

	@SuppressWarnings("unused")
	private static Object commandCount() {
		return CommandDispatch.knownCommands().size();
	}
}