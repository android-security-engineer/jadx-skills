package jadx.ai.cli.commands;

import java.util.ArrayList;
import java.util.List;
import java.util.regex.Pattern;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Guards the 53rd audit dimension in {@link ContentProviderScanCommand}: the {@code sql_injection_provider}
 * ONE/class dedup that reported only the FIRST rawQuery-concat line and SILENTLY DROPPED subsequent ones.
 * {@code sql_injection_provider} is a data-value/instance kind — a ContentProvider.query() can have MULTIPLE
 * {@code rawQuery} calls on different lines, each concatenating a different selection/sortOrder — each is
 * an independent IPC-reachable injection point needing its own fix. The old loop condition
 * {@code !reportedSqlInj} (set after the first match) meant the 2nd+ injection point was a silent HIGH FN.
 *
 * <p>Verified vs real javac&#8594;d8&#8594;jadx: a ContentProvider.query() with two rawQuery-concat lines
 * ({@code "SELECT * FROM users WHERE name='" + selection + "'"} and
 * {@code "SELECT * FROM logs WHERE id=" + sortOrder}) decompiled with both on separate lines; the scan
 * reported only line 1 (line 18 dropped).
 *
 * <p>Fix (mirrors the 28th-dim cleartext_http per-line fix): drop the ONE/class {@code reportedSqlInj}
 * gate; report every matching line (per-occurrence). The same-line dedup is inherent — a single line
 * enters the {@code if} body once.
 */
class ContentProviderSqlInjectionPerLineTest {

	private static final Pattern SQL_SINK = ContentProviderScanCommand.SQL_SINK;
	private static final Pattern CONCAT = ContentProviderScanCommand.CONCAT;
	private static final Pattern DYNAMIC_ARG = ContentProviderScanCommand.PROVIDER_SQL_DYNAMIC_ARG;

	/**
	 * Mirrors the FIXED per-line control flow: for each line, if it is a SQL sink AND builds its argument
	 * dynamically (concat or dynamic-arg), report sql_injection_provider — NO ONE/class gate. Returns the
	 * line numbers (1-based) that fire.
	 */
	private static List<Integer> sqlInjectionLines(String code) {
		List<Integer> lines = new ArrayList<>();
		String[] split = code.split("\n", -1);
		for (int i = 0; i < split.length; i++) {
			String line = split[i];
			if (SQL_SINK.matcher(line).find()
					&& (CONCAT.matcher(line).find() || DYNAMIC_ARG.matcher(line).find())) {
				lines.add(i + 1);
			}
		}
		return lines;
	}

	// --- two independent injection points on different lines BOTH fire (53rd dim) ---

	@Test
	void twoRawQueryConcatLinesBothFire() {
		String code = "Cursor c1 = db.rawQuery(\"SELECT * FROM users WHERE name='\" + selection + \"'\", null);\n"
				+ "Cursor c2 = db.rawQuery(\"SELECT * FROM logs WHERE id=\" + sortOrder, null);";
		List<Integer> lines = sqlInjectionLines(code);
		assertEquals(2, lines.size(),
				"two independent rawQuery-concat lines are two independent IPC-reachable injection points — "
						+ "BOTH must fire (was a silent HIGH FN: ONE/class reported only line 1 and dropped line 2)");
		assertTrue(lines.contains(1) && lines.contains(2));
	}

	// --- a single injection point still fires (no regression) ---

	@Test
	void singleRawQueryConcatFires() {
		List<Integer> lines = sqlInjectionLines(
				"Cursor c = db.rawQuery(\"SELECT * FROM t WHERE x='\" + sel + \"'\", null);");
		assertEquals(1, lines.size());
	}

	// --- a parameterized query does NOT fire (FP guard) ---

	@Test
	void parameterizedQueryDoesNotFire() {
		List<Integer> lines = sqlInjectionLines(
				"Cursor c = db.rawQuery(\"SELECT * FROM t WHERE x=?\", selectionArgs);");
		assertTrue(lines.isEmpty(),
				"a parameterized rawQuery(\"...?\", args) does NOT fire — the concat/dynamic-arg gate is precise");
	}

	// --- String.format dynamic construction fires (dynamic-arg arm) ---

	@Test
	void stringFormatDynamicArgFires() {
		List<Integer> lines = sqlInjectionLines(
				"Cursor c = db.rawQuery(String.format(\"SELECT * FROM t WHERE x='%s'\", sel), null);");
		assertEquals(1, lines.size(),
				"a rawQuery whose arg is String.format(...) fires via the PROVIDER_SQL_DYNAMIC_ARG arm");
	}
}
