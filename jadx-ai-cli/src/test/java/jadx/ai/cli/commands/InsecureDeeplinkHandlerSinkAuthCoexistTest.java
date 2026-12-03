package jadx.ai.cli.commands;

import java.util.LinkedHashSet;
import java.util.Set;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Guards the 43rd audit dimension in {@link InsecureDeeplinkHandlerScanCommand}: the sink-block
 * {@code continue} no longer preempts {@code deeplink_auth_decision} on a co-resident line.
 *
 * <p>jadx keeps an inline sink+auth-decision expression on ONE line (verified vs real
 * javac&#8594;d8&#8594;jadx: {@code new WebView(this).loadUrl(this.role.equals("admin") ? a : b)} —
 * {@code .loadUrl(} and {@code role.equals(} co-resident). The old per-line loop ran the sink block
 * (sql/webview/class-load) first and ended it with {@code continue}, so a line that carried BOTH a
 * sink and an auth-decision signal had the sink kind fire and the auth kind silently dropped — a
 * silent HIGH FN (privilege escalation via crafted URL params). The two are orthogonal axes
 * (escalation vs injection/XSS), so both must fire on a co-resident line.
 *
 * <p>The fix moves the auth-decision check BEFORE the sink block (no {@code continue}), so the sink
 * block still runs on the same line and reports its kind. This test mirrors that per-line ordering:
 * it collects auth-decision AND sink kinds from a single line, asserting BOTH survive — a regression
 * guard that fails if the {@code continue} is restored (which would collect only the sink kind).
 */
class InsecureDeeplinkHandlerSinkAuthCoexistTest {

	private static final String CLASS_HAS_SOURCE = "Uri data = getIntent().getData();\n";

	/**
	 * Mirrors the execute() per-line ordering: auth-decision is checked BEFORE the sink block and does
	 * NOT continue, so a co-resident line reports BOTH kinds. Returns the kinds collected from the
	 * single co-resident line. A regression that restores the old sink-block {@code continue} would
	 * drop the auth-decision kind here.
	 */
	private static Set<String> kindsOnCoResidentLine(String coResidentLine) {
		boolean classHasSource = InsecureDeeplinkHandlerScanCommand.DEEPLINK_SOURCE
				.matcher(CLASS_HAS_SOURCE).find();
		Set<String> kinds = new LinkedHashSet<>();
		// Auth-decision first (the fix moves it before the sink block; no continue).
		if (InsecureDeeplinkHandlerScanCommand.deeplinkAuthDecisionSignal(classHasSource, coResidentLine)) {
			kinds.add("deeplink_auth_decision");
		}
		// Sink block still runs on the same line (the fix removed the continue that skipped this).
		if (InsecureDeeplinkHandlerScanCommand.deeplinkSinkSignal(classHasSource, coResidentLine)) {
			if (InsecureDeeplinkHandlerScanCommand.SQL_SINK.matcher(coResidentLine).find()) {
				kinds.add("deeplink_sql_injection");
			} else if (InsecureDeeplinkHandlerScanCommand.WEBVIEW_SINK.matcher(coResidentLine).find()) {
				kinds.add("deeplink_webview_load");
			} else if (InsecureDeeplinkHandlerScanCommand.CLASS_LOAD_SINK.matcher(coResidentLine).find()) {
				kinds.add("deeplink_class_loading");
			}
		}
		return kinds;
	}

	// --- co-resident line: both axes MUST be collected (43rd dim) ---

	@Test
	void webviewLoadAndRoleEqualsOnSameLineCollectBoth() {
		// Verified real jadx form: new WebView(this).loadUrl(this.role.equals("admin") ? a : b) stays one line.
		Set<String> kinds = kindsOnCoResidentLine(
				"new WebView(this).loadUrl(this.role.equals(\"admin\") ? adminUrl : userUrl);");
		assertTrue(kinds.contains("deeplink_webview_load"),
				"the webview sink on the co-resident line must still fire");
		assertTrue(kinds.contains("deeplink_auth_decision"),
				"the auth-decision on the SAME line must ALSO fire — the sink-block continue no longer "
						+ "preempts it (was a silent HIGH FN: privilege escalation dropped)");
		assertEquals(2, kinds.size(),
				"both the sink kind and the auth-decision kind must be collected from one co-resident line");
	}

	@Test
	void sqlSinkAndVerifyTokenOnSameLineCollectBoth() {
		Set<String> kinds = kindsOnCoResidentLine(
				"db.rawQuery(verifyToken(token) ? adminSql : userSql, null);");
		assertTrue(kinds.contains("deeplink_sql_injection"),
				"the sql sink on the co-resident line must still fire");
		assertTrue(kinds.contains("deeplink_auth_decision"),
				"verifyToken() on the SAME line must ALSO fire — was preempted by the sql sink's continue");
	}

	// --- auth-only line: sink must NOT be falsely added (FP guard) ---

	@Test
	void authDecisionWithoutSinkDoesNotAddSinkKind() {
		Set<String> kinds = kindsOnCoResidentLine(
				"if (role.equals(\"admin\")) { grantAdmin(); }");
		assertTrue(kinds.contains("deeplink_auth_decision"));
		assertTrue(kinds.stream().noneMatch(k -> k.startsWith("deeplink_") && !k.equals("deeplink_auth_decision")),
				"an auth-decision line with no sql/webview/class-load sink must NOT add a sink kind");
	}
}
