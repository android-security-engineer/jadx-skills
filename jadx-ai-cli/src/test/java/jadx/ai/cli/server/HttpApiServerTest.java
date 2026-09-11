package jadx.ai.cli.server;

import static org.junit.jupiter.api.Assertions.*;

import java.net.HttpURLConnection;
import java.net.ServerSocket;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.util.Map;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import com.google.gson.Gson;
import com.google.gson.reflect.TypeToken;

/** Contract tests for the headless HTTP transport used by agents. */
class HttpApiServerTest {

	private ServerCore core;
	private HttpApiServer http;
	private HttpClient client;
	private String baseUrl;
	private final Gson gson = new Gson();

	@BeforeEach
	void setUp() throws Exception {
		core = new ServerCore();
		core.start();
		int port;
		try (ServerSocket socket = new ServerSocket(0)) {
			port = socket.getLocalPort();
		}
		http = new HttpApiServer(core, port);
		http.start();
		client = HttpClient.newHttpClient();
		baseUrl = "http://127.0.0.1:" + port;
	}

	@AfterEach
	void tearDown() {
		if (http != null) {
			http.stop();
		}
		if (core != null) {
			core.stop();
		}
	}

	@Test
	void discoveryEndpointsExposeHeadlessContract() throws Exception {
		Map<String, Object> health = getJson("/health");
		assertEquals(true, health.get("ok"));

		Map<String, Object> capabilities = getJson("/capabilities");
		assertEquals(true, capabilities.get("ok"));
		@SuppressWarnings("unchecked")
		Map<String, Object> document = (Map<String, Object>) capabilities.get("data");
		assertEquals("headless", document.get("mode"));
		assertEquals(false, document.get("requires_gui"));
		assertFalse(((java.util.List<?>) document.get("commands")).isEmpty());

		Map<String, Object> openApi = getJson("/openapi.json");
		assertEquals("3.0.3", openApi.get("openapi"));
		assertTrue(((Map<?, ?>) openApi.get("paths")).containsKey("/execute"));
	}

	@Test
	void executeUsesUniformEnvelopeAndReportsBadCommand() throws Exception {
		Map<String, Object> ping = postJson("/execute", "{\"command\":\"ping\",\"args\":{}}");
		assertEquals(true, ping.get("ok"));
		assertEquals("ping", ping.get("command"));
		assertNotNull(ping.get("request_id"));
		assertEquals("pong", ping.get("data"));

		Map<String, Object> bad = postJson("/execute", "{\"command\":\"not-a-command\",\"args\":{}}");
		assertEquals(false, bad.get("ok"));
		assertNotNull(bad.get("request_id"));
		assertTrue(((Map<?, ?>) bad.get("error")).containsKey("code"));
	}

	@Test
	void sessionOpenAndInfoWorkForBareDex() throws Exception {
		Path dex = Path.of("src/test/resources/samples/usage-cycle.dex").toAbsolutePath();
		String body = gson.toJson(Map.of("command", "session-open",
				"args", Map.of("inputPath", dex.toString())));
		Map<String, Object> opened = postJson("/execute", body);
		assertEquals(true, opened.get("ok"));

		Map<String, Object> infoEnvelope = postJson("/execute",
				"{\"command\":\"info\",\"args\":{}}");
		assertEquals(true, infoEnvelope.get("ok"));
		@SuppressWarnings("unchecked")
		Map<String, Object> result = (Map<String, Object>) infoEnvelope.get("data");
		@SuppressWarnings("unchecked")
		Map<String, Object> info = (Map<String, Object>) result.get("data");
		assertEquals("usage-cycle.dex", info.get("fileName"));
	}

	private Map<String, Object> getJson(String path) throws Exception {
		HttpRequest request = HttpRequest.newBuilder(URI.create(baseUrl + path)).GET().build();
		HttpResponse<String> response = client.send(request, HttpResponse.BodyHandlers.ofString());
		assertEquals(HttpURLConnection.HTTP_OK, response.statusCode());
		return gson.fromJson(response.body(), new TypeToken<Map<String, Object>>() { }.getType());
	}

	private Map<String, Object> postJson(String path, String body) throws Exception {
		HttpRequest request = HttpRequest.newBuilder(URI.create(baseUrl + path))
				.header("Content-Type", "application/json")
				.POST(HttpRequest.BodyPublishers.ofString(body, StandardCharsets.UTF_8)).build();
		HttpResponse<String> response = client.send(request, HttpResponse.BodyHandlers.ofString());
		assertEquals(HttpURLConnection.HTTP_OK, response.statusCode());
		return gson.fromJson(response.body(), new TypeToken<Map<String, Object>>() { }.getType());
	}
}
