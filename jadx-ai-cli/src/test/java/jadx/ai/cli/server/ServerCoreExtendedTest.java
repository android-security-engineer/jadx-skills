package jadx.ai.cli.server;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.HashMap;
import java.util.Map;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import jadx.api.JadxArgs;

/** Exercises the ServerCore paths the base {@link ServerCoreTest} does not reach. */
class ServerCoreExtendedTest {

	private static final Path DEX =
			Path.of("src/test/resources/samples/usage-cycle.dex").toAbsolutePath();

	private ServerCore core;

	@BeforeEach
	void setUp() throws Exception {
		core = new ServerCore();
		core.start();
	}

	@AfterEach
	void tearDown() {
		if (core != null) {
			core.stop();
		}
	}

	private Map<String, Object> args(Object... kv) {
		Map<String, Object> m = new HashMap<>();
		for (int i = 0; i < kv.length; i += 2) {
			m.put((String) kv[i], kv[i + 1]);
		}
		return m;
	}

	@Test
	void loadApkOpensAndExposesSessionManager() throws Exception {
		assertNotNull(core.getSessionManager());
		AnalysisSession session = core.loadApk(DEX.toString(), baseArgs());
		assertNotNull(session);
		assertEquals(1, core.getSessionManager().getSessionCount());
	}

	private static JadxArgs baseArgs() throws Exception {
		JadxArgs jadxArgs = new JadxArgs();
		jadxArgs.setInputFile(DEX.toFile());
		return jadxArgs;
	}

	@Test
	void capabilitiesSystemCommandReturnsDocument() {
		CommandResult result = core.executeCommand("capabilities", new HashMap<>());
		assertTrue(result.isSuccess());
		@SuppressWarnings("unchecked")
		Map<String, Object> doc = (Map<String, Object>) result.getData();
		assertEquals("headless", doc.get("mode"));
	}

	@Test
	void cacheHitsSecondReadOnlyExecutionOfSameArgs() throws Exception {
		core.loadApk(DEX.toString(), baseArgs());
		CommandResult first = core.executeCommand("info", new HashMap<>());
		assertTrue(first.isSuccess());
		assertFalse(first.isCached());
		CommandResult second = core.executeCommand("info", new HashMap<>());
		assertTrue(second.isSuccess());
		assertTrue(second.isCached(), "second identical read-only execution should hit cache");
	}

	@Test
	void mutationInvalidatesCache() throws Exception {
		core.loadApk(DEX.toString(), baseArgs());
		core.executeCommand("info", new HashMap<>()); // cache a read-only result
		// reload is a mutation; it runs (returns a JsonOutput) and invalidates the cache.
		CommandResult reload = core.executeCommand("reload", new HashMap<>());
		assertTrue(reload.isSuccess());
		CommandResult info = core.executeCommand("info", new HashMap<>());
		assertTrue(info.isSuccess());
		assertFalse(info.isCached(), "mutation should have invalidated the cached info result");
	}

	@Test
	void sessionOpenWithDeobfuscationFlag() {
		CommandResult result = core.executeCommand("session-open",
				args("inputPath", DEX.toString(), "deobfuscation", true));
		assertTrue(result.isSuccess());
	}

	@Test
	void cacheStatsAndCacheClearAgainstOpenSession() throws Exception {
		core.loadApk(DEX.toString(), baseArgs());
		CommandResult stats = core.executeCommand("cache-stats", new HashMap<>());
		assertTrue(stats.isSuccess());
		@SuppressWarnings("unchecked")
		Map<String, Object> stat = (Map<String, Object>) stats.getData();
		assertTrue(stat.containsKey("maxSize"));
		assertTrue(stat.containsKey("hitRate"));

		CommandResult cleared = core.executeCommand("cache-clear", new HashMap<>());
		assertTrue(cleared.isSuccess());
		@SuppressWarnings("unchecked")
		Map<String, Object> clear = (Map<String, Object>) cleared.getData();
		assertEquals("cleared", clear.get("status"));
	}

	@Test
	void sessionCloseAgainstOpenSession() throws Exception {
		AnalysisSession session = core.loadApk(DEX.toString(), baseArgs());
		CommandResult result = core.executeCommand("session-close",
				args("sessionId", session.getSessionId()));
		assertTrue(result.isSuccess());
		@SuppressWarnings("unchecked")
		Map<String, Object> body = (Map<String, Object>) result.getData();
		assertEquals(true, body.get("closed"));
	}

	@Test
	void dispatchExceptionWrapsIntoErrorResult() throws Exception {
		core.loadApk(DEX.toString(), baseArgs());
		// Unknown command with an active session → dispatch throws → wrapped as error result.
		CommandResult result = core.executeCommand("definitely-not-a-command", new HashMap<>());
		assertFalse(result.isSuccess());
		assertTrue(result.getError().contains("Unknown command"));
	}

	@Test
	void commandNamesSortedAndNonEmpty() {
		java.util.List<String> names = core.commandNames();
		assertFalse(names.isEmpty());
		assertEquals(names, names.stream().sorted().collect(java.util.stream.Collectors.toList()));
		assertTrue(names.contains("info"));
	}

	@Test
	void writeAndDeletePidFile() throws Exception {
		core.writePidFile(12345);
		Path pid = Path.of(System.getProperty("java.io.tmpdir"), "jadx-ai-server-12345.pid");
		assertTrue(Files.exists(pid));
		core.deletePidFile();
		assertFalse(Files.exists(pid));
	}

	@Test
	void duplicateSessionOpenViaExecuteWrapsError() throws Exception {
		core.loadApk(DEX.toString(), baseArgs());
		CommandResult dup = core.executeCommand("session-open",
				args("inputPath", DEX.toString()));
		assertFalse(dup.isSuccess());
		assertTrue(dup.getError().contains("Session already exists"));
	}

	@Test
	void cacheStatsAndCacheClearWithNoSessionReportError() {
		CommandResult stats = core.executeCommand("cache-stats", new HashMap<>());
		assertFalse(stats.isSuccess());
		assertTrue(stats.getError().contains("No active session"));

		CommandResult clear = core.executeCommand("cache-clear", new HashMap<>());
		assertFalse(clear.isSuccess());
		assertTrue(clear.getError().contains("No active session"));
	}
}
