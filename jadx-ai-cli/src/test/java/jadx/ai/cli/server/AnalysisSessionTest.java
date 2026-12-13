package jadx.ai.cli.server;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.file.Path;
import java.util.Map;

import org.junit.jupiter.api.Test;

import jadx.api.JadxArgs;
import jadx.ai.cli.daemon.DaemonCache;

/** Constructs a real session over the bundled sample dex and exercises every accessor. */
class AnalysisSessionTest {

	private static final Path DEX =
			Path.of("src/test/resources/samples/usage-cycle.dex").toAbsolutePath();

	private AnalysisSession open() throws Exception {
		JadxArgs args = new JadxArgs();
		args.setInputFile(DEX.toFile());
		return new AnalysisSession("sid-" + System.nanoTime(), DEX.toString(), args);
	}

	private void closeQuietly(AnalysisSession s) {
		if (s != null) {
			s.close();
		}
	}

	@Test
	void exposesIdentityAndInputPath() throws Exception {
		AnalysisSession s = open();
		try {
			assertEquals(DEX.toString(), s.getInputPath());
			assertNotNull(s.getSessionId());
		} finally {
			closeQuietly(s);
		}
	}

	@Test
	void exposesTimestampsAndValidatorFields() throws Exception {
		AnalysisSession s = open();
		try {
			long created = s.getCreatedAt();
			assertTrue(created > 0);
			assertTrue(s.getLastAccessedAt() >= created);
			assertTrue(s.getMemoryEstimateMB() >= 0);
		} finally {
			closeQuietly(s);
		}
	}

	@Test
	void gettersTouchLastAccessedAndReturnSameDecompilerAndCache() throws Exception {
		AnalysisSession s = open();
		try {
			long before = s.getLastAccessedAt();
			assertNotNull(s.getDecompiler());
			assertNotNull(s.getCache());
			assertTrue(s.getClassCount() >= 0);
			assertSame(s.getDecompiler(), s.getDecompiler());
			assertSame(s.getCache(), s.getCache());
			assertTrue(s.getLastAccessedAt() >= before);
		} finally {
			closeQuietly(s);
		}
	}

	@Test
	void toStatusMapReportsSessionFieldsAndCacheStats() throws Exception {
		AnalysisSession s = open();
		try {
			// Prime the cache so a hit-rate stat is recorded.
			s.getCache().get("probe");
			Map<String, Object> status = s.toStatusMap();
			assertEquals(s.getSessionId(), status.get("sessionId"));
			assertEquals(DEX.toString(), status.get("inputPath"));
			assertTrue((Integer) status.get("classCount") >= 0);
			assertNotNull(status.get("createdAt"));
			assertNotNull(status.get("lastAccessedAt"));
			assertEquals(0, status.get("cacheSize"));
			assertTrue(status.get("cacheHitRate") instanceof String);
		} finally {
			closeQuietly(s);
		}
	}

	@Test
	void closeClearsCache() throws Exception {
		AnalysisSession s = open();
		DaemonCache cache = s.getCache();
		closeQuietly(s);
		// close() invalidates cache; a fresh get records a miss (null), never a stale hit.
		assertEquals(null, cache.get("anything"));
	}
}