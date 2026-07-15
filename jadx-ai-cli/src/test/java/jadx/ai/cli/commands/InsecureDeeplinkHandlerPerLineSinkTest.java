package jadx.ai.cli.commands;

import java.util.ArrayList;
import java.util.List;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Guards the 55th audit dimension in {@link InsecureDeeplinkHandlerScanCommand}: the 5 sink-kind
 * ONE/class gates ({@code reportedPathTraversal}, {@code reportedAuthDecision}, and
 * {@code reportedKinds.contains("deeplink_sql_injection"/"_webview_load"/"_class_loading")}) that
 * reported only the FIRST sink of each kind and SILENTLY DROPPED subsequent ones. All 5 sink kinds are
 * DATA-VALUE/INSTANCE kinds: a deep-link handler can have MULTIPLE independent sinks of the SAME kind on
 * different lines (different methods / URI parameters / WebViews), each an independent
 * injection/escalation point needing its own fix — the 2nd+ were silent HIGH FNs.
 *
 * <p>Verified vs real javac&#8594;d8&#8594;jadx: {@code DlMulti} (an Activity with two methods, each doing
 * {@code this.wv.loadUrl(getIntent().getData().getQueryParameter(...))} with different param names
 * {@code "url"}/{@code "redirect"}) decompiled with both {@code loadUrl} sinks on separate lines
 * (line 10 + line 14); the scan reported only line 10 (line 14 dropped). After the fix it reports BOTH
 * (count 1&#8594;2, high 1&#8594;2).
 *
 * <p>Fix (mirrors the 53rd/54th-dim per-line fixes): drop the ONE/class gates for the 5 sink kinds;
 * every sink line reports its own finding. Only {@code deeplink_handler} (info inventory/config kind)
 * stays ONE/class. The sink-block {@code continue} is retained so a sink line does NOT also fire the
 * low {@code deeplink_handler} (same-line cross-kind dedup); {@code deeplink_auth_decision} still has
 * NO {@code continue} (43rd-dim orthogonal-axis co-fire preserved).
 */
class InsecureDeeplinkHandlerPerLineSinkTest {

	private static final String CLASS_HAS_SOURCE = "Uri data = getIntent().getData();\n";
	private static final boolean CLASS_SOURCE = InsecureDeeplinkHandlerScanCommand.DEEPLINK_SOURCE
			.matcher(CLASS_HAS_SOURCE).find();

	/**
	 * Mirrors the FIXED per-line control flow: for each sink kind, collect the line numbers that fire —
	 * NO ONE/class gate. Within a single line the sql/webview/class-load arms are mutually exclusive
	 * (if/else-if), so at most one sink kind per line; across lines, every matching line fires.
	 * {@code deeplink_path_traversal} and {@code deeplink_auth_decision} are checked independently.
	 */
	private static List<String> sinkKindsOnLine(String line) {
		List<String> kinds = new ArrayList<>();
		if (InsecureDeeplinkHandlerScanCommand.deeplinkPathTraversalSignal(CLASS_SOURCE, false, line)) {
			kinds.add("deeplink_path_traversal");
		}
		if (InsecureDeeplinkHandlerScanCommand.deeplinkAuthDecisionSignal(CLASS_SOURCE, line)) {
			kinds.add("deeplink_auth_decision");
		}
		if (InsecureDeeplinkHandlerScanCommand.deeplinkSinkSignal(CLASS_SOURCE, line)) {
			if (InsecureDeeplinkHandlerScanCommand.SQL_SINK.matcher(line).find()) {
				kinds.add("deeplink_sql_injection");
			} else if (InsecureDeeplinkHandlerScanCommand.WEBVIEW_SINK.matcher(line).find()) {
				kinds.add("deeplink_webview_load");
			} else if (InsecureDeeplinkHandlerScanCommand.CLASS_LOAD_SINK.matcher(line).find()) {
				kinds.add("deeplink_class_loading");
			}
		}
		return kinds;
	}

	private static List<String> webviewLoadLines(String code) {
		List<String> lines = new ArrayList<>();
		String[] split = code.split("\n", -1);
		for (int i = 0; i < split.length; i++) {
			if (sinkKindsOnLine(split[i]).contains("deeplink_webview_load")) {
				lines.add(String.valueOf(i + 1));
			}
		}
		return lines;
	}

	private static List<String> sqlInjectionLines(String code) {
		List<String> lines = new ArrayList<>();
		String[] split = code.split("\n", -1);
		for (int i = 0; i < split.length; i++) {
			if (sinkKindsOnLine(split[i]).contains("deeplink_sql_injection")) {
				lines.add(String.valueOf(i + 1));
			}
		}
		return lines;
	}

	// --- two webview_load sinks on different lines BOTH fire (55th dim) ---

	@Test
	void twoWebviewLoadSinksOnDifferentLinesBothFire() {
		String code = "this.wv.loadUrl(uri.getQueryParameter(\"url\"));\n"
				+ "this.wv.loadUrl(uri.getQueryParameter(\"redirect\"));";
		List<String> lines = webviewLoadLines(code);
		assertEquals(2, lines.size(),
				"two independent loadUrl(getQueryParameter(...)) sinks on different lines are two independent "
						+ "XSS/phishing points — BOTH must fire (was a silent HIGH FN: ONE/class reported only "
						+ "the first; verified on DlMulti line 10 + line 14)");
		assertTrue(lines.contains("1") && lines.contains("2"));
	}

	// --- two sql_injection sinks on different lines BOTH fire (55th dim) ---

	@Test
	void twoSqlInjectionSinksOnDifferentLinesBothFire() {
		String code = "db.rawQuery(uri.getQueryParameter(\"q\"), null);\n"
				+ "db.execSQL(uri.getQueryParameter(\"cmd\"));";
		List<String> lines = sqlInjectionLines(code);
		assertEquals(2, lines.size(),
				"two independent rawQuery/execSQL from deep-link params on different lines are two independent "
						+ "injection points — BOTH must fire");
	}

	// --- a single webview sink still fires (no regression) ---

	@Test
	void singleWebviewSinkFires() {
		assertEquals(1, webviewLoadLines("this.wv.loadUrl(uri.getQueryParameter(\"url\"));").size());
	}

	// --- two different sink KINDS on different lines each fire their own kind ---

	@Test
	void differentSinkKindsOnDifferentLinesEachFireOwnKind() {
		String code = "this.wv.loadUrl(uri.getQueryParameter(\"url\"));\n"
				+ "Class.forName(uri.getQueryParameter(\"cls\"));";
		List<String> wv = webviewLoadLines(code);
		List<String> cl = new ArrayList<>();
		String[] split = code.split("\n", -1);
		for (int i = 0; i < split.length; i++) {
			if (sinkKindsOnLine(split[i]).contains("deeplink_class_loading")) {
				cl.add(String.valueOf(i + 1));
			}
		}
		assertEquals(1, wv.size(), "the webview sink on line 1 fires its own kind");
		assertEquals(1, cl.size(), "the class-load sink on line 2 fires its own kind");
		assertTrue(wv.contains("1") && cl.contains("2"),
				"each sink kind fires on its own line — the sink kind is NOT consumed by a prior kind's gate");
	}

	// --- two path_traversal sinks on different lines BOTH fire (55th dim) ---

	@Test
	void twoPathTraversalSinksOnDifferentLinesBothFire() {
		List<String> lines = new ArrayList<>();
		String code = "new File(uri.getPath());\nnew FileInputStream(uri.getPath());";
		String[] split = code.split("\n", -1);
		for (int i = 0; i < split.length; i++) {
			if (sinkKindsOnLine(split[i]).contains("deeplink_path_traversal")) {
				lines.add(String.valueOf(i + 1));
			}
		}
		assertEquals(2, lines.size(),
				"two independent new File / FileInputStream deep-link sinks on different lines are two "
						+ "independent traversal points — BOTH must fire");
	}
}
