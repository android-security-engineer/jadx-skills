package jadx.ai.cli.server;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.Map;

import org.junit.jupiter.api.Test;

/** Covers every factory + accessor branch of {@link CommandResult}. */
class CommandResultTest {

	@Test
	void successFactoryIsNotCached() {
		CommandResult r = CommandResult.success("data", 5L);
		assertTrue(r.isSuccess());
		assertEquals("data", r.getData());
		assertFalse(r.isCached());
		assertEquals(5L, r.getDurationMs());
		assertNull(r.getError());
	}

	@Test
	void cachedFactoryIsMarkedCached() {
		CommandResult r = CommandResult.cached("cached-data", 3L);
		assertTrue(r.isSuccess());
		assertEquals("cached-data", r.getData());
		assertTrue(r.isCached());
		assertEquals(3L, r.getDurationMs());
	}

	@Test
	void errorFromExceptionUsesMessage() {
		CommandResult r = CommandResult.error(new IllegalStateException("boom"), 2L);
		assertFalse(r.isSuccess());
		assertEquals("boom", r.getError());
		assertNull(r.getData());
		assertEquals(2L, r.getDurationMs());
	}

	@Test
	void errorFromExceptionFallsBackToClassNameWhenNullMessage() {
		CommandResult r = CommandResult.error(new IllegalStateException((String) null), 1L);
		assertFalse(r.isSuccess());
		assertEquals("java.lang.IllegalStateException", r.getError());
	}

	@Test
	void errorFromString() {
		CommandResult r = CommandResult.error("nope", 7L);
		assertFalse(r.isSuccess());
		assertEquals("nope", r.getError());
		assertNull(r.getData());
	}

	@Test
	void toMapForSuccessIncludesDataAndCached() {
		CommandResult r = CommandResult.cached(Map.of("k", "v"), 4L);
		Map<String, Object> map = r.toMap();
		assertEquals(true, map.get("success"));
		assertEquals(Map.of("k", "v"), map.get("data"));
		assertEquals(true, map.get("cached"));
		assertEquals(4L, map.get("durationMs"));
		assertFalse(map.containsKey("error"));
	}

	@Test
	void toMapForErrorIncludesErrorOnly() {
		CommandResult r = CommandResult.error("bad", 9L);
		Map<String, Object> map = r.toMap();
		assertEquals(false, map.get("success"));
		assertEquals("bad", map.get("error"));
		assertEquals(9L, map.get("durationMs"));
		assertFalse(map.containsKey("data"));
		assertFalse(map.containsKey("cached"));
	}
}
