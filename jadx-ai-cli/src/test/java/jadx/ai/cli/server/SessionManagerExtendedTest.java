package jadx.ai.cli.server;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.file.Path;
import java.util.List;
import java.util.Map;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import jadx.api.JadxArgs;

/** Exercises SessionManager resolution + default-session transitions that need real sessions. */
class SessionManagerExtendedTest {

	private static final Path DEX_A =
			Path.of("src/test/resources/samples/usage-cycle.dex").toAbsolutePath();
	private static final Path DEX_B =
			Path.of("src/test/resources/samples/fold-constants.dex").toAbsolutePath();

	private SessionManager manager;

	@BeforeEach
	void setUp() {
		manager = new SessionManager();
	}

	@AfterEach
	void tearDown() {
		manager.closeAll();
	}

	private JadxArgs argsFor(Path dex) throws Exception {
		JadxArgs a = new JadxArgs();
		a.setInputFile(dex.toFile());
		return a;
	}

	@Test
	void duplicateOpenThrows() throws Exception {
		manager.openSession(DEX_A.toString(), argsFor(DEX_A));
		assertThrows(IllegalStateException.class,
				() -> manager.openSession(DEX_A.toString(), argsFor(DEX_A)));
	}

	@Test
	void resolveByExplicitExistingSessionId() throws Exception {
		AnalysisSession s = manager.openSession(DEX_A.toString(), argsFor(DEX_A));
		assertNotNull(manager.resolveSession(Map.of("sessionId", s.getSessionId())));
	}

	@Test
	void resolveByInputPathMatchesNonDefaultSession() throws Exception {
		AnalysisSession defaultSession = manager.openSession(DEX_A.toString(), argsFor(DEX_A));
		AnalysisSession other = manager.openSession(DEX_B.toString(), argsFor(DEX_B));
		assertEquals(defaultSession, manager.getSession(manager.getDefaultSessionId()));
		// Requesting the non-default path resolves the non-default session.
		assertEquals(other, manager.resolveSession(Map.of("inputPath", DEX_B.toString())));
	}

	@Test
	void closingDefaultPicksFreshDefault() throws Exception {
		AnalysisSession first = manager.openSession(DEX_A.toString(), argsFor(DEX_A));
		manager.openSession(DEX_B.toString(), argsFor(DEX_B));
		assertEquals(first.getSessionId(), manager.getDefaultSessionId());

		assertTrue(manager.closeSession(first.getSessionId()));
		assertNotNull(manager.getDefaultSessionId());
		assertEquals(1, manager.getSessionCount());
	}

	@Test
	void resolveByUnknownInputPathFallsBackToDefault() throws Exception {
		AnalysisSession s = manager.openSession(DEX_A.toString(), argsFor(DEX_A));
		// inputPath lookup finds no match, so the loop exits and it falls back to default.
		assertEquals(s, manager.resolveSession(Map.of("inputPath", "/not/loaded.apk")));
	}

	/**
	 * An explicit sessionId that names no open session must NOT resolve to the default session.
	 * Doing so answers about a different APK while looking like a normal result — the caller
	 * then queries the class list of the wrong file and never notices.
	 */
	@Test
	void unknownExplicitSessionIdDoesNotFallBackToDefault() throws Exception {
		manager.openSession(DEX_A.toString(), argsFor(DEX_A));
		Map<String, Object> args = Map.of("sessionId", "does-not-exist");
		assertNull(manager.resolveSession(args));
		assertEquals("does-not-exist", manager.missingSessionId(args));
	}

	@Test
	void knownExplicitSessionIdReportsNoMissingSession() throws Exception {
		AnalysisSession s = manager.openSession(DEX_A.toString(), argsFor(DEX_A));
		assertNull(manager.missingSessionId(Map.of("sessionId", s.getSessionId())));
		assertNull(manager.missingSessionId(null));
		assertNull(manager.missingSessionId(Map.of()));
	}

	@Test
	void listSessionsMarksOnlyDefault() throws Exception {
		AnalysisSession first = manager.openSession(DEX_A.toString(), argsFor(DEX_A));
		manager.openSession(DEX_B.toString(), argsFor(DEX_B));
		List<Map<String, Object>> list = manager.listSessions();
		assertEquals(2, list.size());
		long marked = list.stream().filter(m -> Boolean.TRUE.equals(m.get("isDefault"))).count();
		assertEquals(1, marked);
		Map<String, Object> defaultEntry = list.stream()
				.filter(m -> Boolean.TRUE.equals(m.get("isDefault"))).findFirst().get();
		assertEquals(first.getSessionId(), defaultEntry.get("sessionId"));
	}
}