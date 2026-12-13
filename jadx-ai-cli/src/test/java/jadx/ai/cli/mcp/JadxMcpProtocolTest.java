package jadx.ai.cli.mcp;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;

import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

import com.google.gson.JsonObject;
import com.google.gson.JsonParser;

import jadx.api.JadxArgs;
import jadx.api.JadxDecompiler;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * MCP protocol conformance, exercised through the real server object with a captured stdout.
 *
 * <p>These are the failure modes that break a client silently: answering a notification (which
 * desynchronises the stream), returning the wrong {@code id}, refusing to negotiate a version,
 * collapsing every error into one code, speaking MCP over a polluted stdout, and reporting a tool
 * failure as a transport error. Each test pins one of them.
 */
class JadxMcpProtocolTest {

	private static File dex;

	@BeforeAll
	static void setup() {
		dex = new File("../jadx-static-analysis/src/test/resources/samples/engine.dex");
		assertTrue(dex.exists(), "fixture must exist: " + dex.getAbsolutePath());
	}

	/** Runs the given protocol lines through a fresh server and returns its emitted responses. */
	private List<JsonObject> exchange(String... lines) throws Exception {
		JadxArgs args = new JadxArgs();
		args.setInputFile(dex);
		args.setSkipResources(true);
		JadxDecompiler decompiler = new JadxDecompiler(args);
		decompiler.load();
		ByteArrayOutputStream buf = new ByteArrayOutputStream();
		ByteArrayOutputStream logBuf = new ByteArrayOutputStream();
		try (PrintStream out = new PrintStream(buf, true, StandardCharsets.UTF_8);
				PrintStream log = new PrintStream(logBuf, true, StandardCharsets.UTF_8)) {
			JadxMcpServer server = new JadxMcpServer(decompiler, out, log);
			for (String line : lines) {
				server.handleRawLine(line);
			}
		} finally {
			decompiler.close();
		}
		List<JsonObject> responses = new ArrayList<>();
		for (String line : buf.toString(StandardCharsets.UTF_8).split("\n")) {
			if (line.isBlank()) {
				continue;
			}
			responses.add(JsonParser.parseString(line).getAsJsonObject());
		}
		return responses;
	}

	@Test
	void notificationGetsNoResponse() throws Exception {
		List<JsonObject> r = exchange(
				"{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\",\"params\":{\"protocolVersion\":\"2025-06-18\"}}",
				"{\"jsonrpc\":\"2.0\",\"method\":\"notifications/initialized\"}");
		assertEquals(1, r.size(), "the notification must not be answered: " + r);
		assertEquals(1, r.get(0).get("id").getAsInt());
		assertTrue(r.get(0).has("result"));
	}

	@Test
	void idTypesRoundTrip() throws Exception {
		List<JsonObject> r = exchange("{\"jsonrpc\":\"2.0\",\"id\":\"abc-1\",\"method\":\"ping\"}");
		assertEquals("abc-1", r.get(0).get("id").getAsString(),
				"a string id must come back unchanged");
	}

	@Test
	void versionNegotiationEchoesSupportedClientVersion() throws Exception {
		List<JsonObject> r = exchange(
				"{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\",\"params\":{\"protocolVersion\":\"2024-11-05\"}}");
		String negotiated = r.get(0).getAsJsonObject("result").get("protocolVersion").getAsString();
		assertEquals("2024-11-05", negotiated, "a supported client version must be honoured");
	}

	@Test
	void versionNegotiationFallsBackToOwnVersion() throws Exception {
		List<JsonObject> r = exchange(
				"{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\",\"params\":{\"protocolVersion\":\"1999-01-01\"}}");
		String negotiated = r.get(0).getAsJsonObject("result").get("protocolVersion").getAsString();
		assertTrue(JadxMcpServer.supportedVersions().contains(negotiated),
				"an unknown client version must be answered with one we support, got " + negotiated);
		assertEquals(JadxMcpServer.protocolVersion(), negotiated);
	}

	@Test
	void declaredCapabilitiesMatchImplementation() throws Exception {
		List<JsonObject> r = exchange("{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\"}");
		JsonObject result = r.get(0).getAsJsonObject("result");
		assertTrue(result.getAsJsonObject("capabilities").has("tools"));
		assertEquals("jadx-mcp-server", result.getAsJsonObject("serverInfo").get("name").getAsString());
	}

	@Test
	void unknownMethodUsesMethodNotFoundCode() throws Exception {
		List<JsonObject> r = exchange("{\"jsonrpc\":\"2.0\",\"id\":7,\"method\":\"no/such/method\"}");
		JsonObject error = r.get(0).getAsJsonObject("error");
		assertEquals(-32601, error.get("code").getAsInt());
		assertEquals(7, r.get(0).get("id").getAsInt());
	}

	@Test
	void unknownNotificationIsAlsoSilent() throws Exception {
		List<JsonObject> r = exchange("{\"jsonrpc\":\"2.0\",\"method\":\"no/such/notification\"}");
		assertEquals(0, r.size(), "an unknown notification still gets no answer");
	}

	@Test
	void malformedJsonReportsParseError() throws Exception {
		List<JsonObject> r = exchange("{not json");
		assertEquals(1, r.size());
		assertEquals(-32700, r.get(0).getAsJsonObject("error").get("code").getAsInt());
	}

	@Test
	void missingNameIsInvalidParams() throws Exception {
		List<JsonObject> r = exchange("{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/call\",\"params\":{}}");
		JsonObject error = r.get(0).getAsJsonObject("error");
		assertEquals(-32602, error.get("code").getAsInt());
	}

	@Test
	void toolsListExposesAnalyzeWithSchema() throws Exception {
		List<JsonObject> r = exchange("{\"jsonrpc\":\"2.0\",\"id\":3,\"method\":\"tools/list\"}");
		JsonObject result = r.get(0).getAsJsonObject("result");
		boolean found = false;
		for (com.google.gson.JsonElement tool : result.getAsJsonArray("tools")) {
			JsonObject t = tool.getAsJsonObject();
			if (t.get("name").getAsString().equals("jadx_analyze")) {
				found = true;
				JsonObject schema = t.getAsJsonObject("inputSchema");
				assertEquals("object", schema.get("type").getAsString());
				assertTrue(schema.getAsJsonObject("properties").has("op"));
				assertTrue(schema.getAsJsonArray("required").toString().contains("op"));
			}
		}
		assertTrue(found, "jadx_analyze must be listed");
	}

	@Test
	void toolCallReturnsStructuredJsonContent() throws Exception {
		List<JsonObject> r = exchange(
				"{\"jsonrpc\":\"2.0\",\"id\":4,\"method\":\"tools/call\",\"params\":{\"name\":\"jadx_analyze\","
						+ "\"arguments\":{\"op\":\"call-graph\",\"class\":\"com.example.eng.Flow\","
						+ "\"method\":\"passesThrough\"}}}");
		JsonObject result = r.get(0).getAsJsonObject("result");
		assertFalse(result.get("isError").getAsBoolean(), "a valid call must not be an error");
		JsonObject payload = JsonParser.parseString(
				result.getAsJsonArray("content").get(0).getAsJsonObject().get("text").getAsString())
				.getAsJsonObject();
		assertTrue(payload.has("success"));
		assertTrue(payload.getAsJsonObject("data").has("callees"));
		assertEquals("structural", payload.getAsJsonObject("data").get("origin").getAsString());
	}

	@Test
	void toolFailureIsContentNotTransportError() throws Exception {
		List<JsonObject> r = exchange(
				"{\"jsonrpc\":\"2.0\",\"id\":5,\"method\":\"tools/call\",\"params\":{\"name\":\"jadx_no_such_tool\","
						+ "\"arguments\":{}}}");
		JsonObject result = r.get(0).getAsJsonObject("result");
		assertTrue(result.get("isError").getAsBoolean(),
				"tool failure must be reported in the result, not as a JSON-RPC error");
		assertFalse(r.get(0).has("error"));
		JsonObject payload = JsonParser.parseString(
				result.getAsJsonArray("content").get(0).getAsJsonObject().get("text").getAsString())
				.getAsJsonObject();
		assertEquals("InvalidArguments", payload.get("errorType").getAsString());
	}

	@Test
	void stdoutContainsOnlyProtocolBytes() throws Exception {
		List<JsonObject> r = exchange(
				"{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\"}",
				"{\"jsonrpc\":\"2.0\",\"method\":\"notifications/initialized\"}",
				"{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/list\"}");
		assertEquals(2, r.size());
		for (JsonObject resp : r) {
			assertEquals("2.0", resp.get("jsonrpc").getAsString());
			assertNotNull(resp.get("id"));
		}
	}

	@Test
	void manySequentialCallsStayInSync() throws Exception {
		String[] lines = new String[30];
		for (int i = 0; i < lines.length; i++) {
			lines[i] = "{\"jsonrpc\":\"2.0\",\"id\":" + i + ",\"method\":\"ping\"}";
		}
		List<JsonObject> r = exchange(lines);
		assertEquals(30, r.size(), "every request must get exactly one response");
		for (int i = 0; i < r.size(); i++) {
			assertEquals(i, r.get(i).get("id").getAsInt(), "responses must preserve request order/ids");
		}
	}
}
