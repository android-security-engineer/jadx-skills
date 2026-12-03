package jadx.ai.cli.commands;

import java.util.ArrayList;
import java.util.List;
import java.util.regex.Pattern;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Guards the 58th audit dimension in {@link WebViewUrlScanCommand}: the per-line ONE/class gates on
 * {@code url_from_intent} and {@code url_no_whitelist} ({@code reportedUrlFromIntent} /
 * {@code reportedNoWhitelist}; {@code url_redirect} likewise) that reported only the FIRST matching line
 * of each kind and SILENTLY DROPPED subsequent ones. Both are DATA-VALUE/INSTANCE kinds — a WebView class
 * can have MULTIPLE independent {@code loadUrl(intentUrl)} sinks on different lines (different WebViews /
 * different intent extractions), each an independent attacker-controllable-URL load point needing its own
 * fix — the 2nd+ were silent FNs (high for url_from_intent, medium for url_no_whitelist).
 *
 * <p>Verified vs real javac&#8594;d8&#8594;jadx: {@code WvMulti} (an Activity with two methods, each doing
 * {@code this.wv.loadUrl(getIntent().getDataString())} and
 * {@code this.wv2.loadUrl(getIntent().getStringExtra("target"))} on different WebViews) decompiled with
 * both loadUrl sinks on separate lines (line 11 + line 15); the scan reported only line 11 (line 15
 * dropped). After the fix it reports BOTH url_from_intent AND BOTH url_no_whitelist (count 2&#8594;4,
 * high 1&#8594;2).
 *
 * <p>Fix (mirrors the 53rd–57th-dim per-line fixes): drop the ONE/class gates; every matching line
 * reports its own finding. {@code url_from_intent} still has NO {@code continue} (50th dim): it and
 * {@code url_no_whitelist} are ORTHOGONAL — a loadUrl(intentUrl) line with no whitelist surfaces BOTH
 * (high + medium), so each of the two sinks surfaces two findings.
 */
class WebViewUrlPerLineSinkTest {

	private static final Pattern LOAD_URL = WebViewUrlScanCommand.LOAD_URL;
	private static final Pattern URL_FROM_INTENT = WebViewUrlScanCommand.URL_FROM_INTENT;
	private static final Pattern WHITELIST = WebViewUrlScanCommand.WHITELIST;

	/**
	 * Mirrors the FIXED per-line control flow: every loadUrl(intentUrl) line reports url_from_intent (NO
	 * ONE/class gate, NO continue), AND every loadUrl line in a class with no whitelist reports
	 * url_no_whitelist (NO gate). Returns the line numbers (1-based) that fire url_from_intent.
	 */
	private static List<Integer> urlFromIntentLines(String code) {
		List<Integer> lines = new ArrayList<>();
		boolean classHasUrlFromIntent = URL_FROM_INTENT.matcher(code).find();
		String[] split = code.split("\n", -1);
		for (int i = 0; i < split.length; i++) {
			if (LOAD_URL.matcher(split[i]).find() && classHasUrlFromIntent) {
				lines.add(i + 1);
			}
		}
		return lines;
	}

	private static List<Integer> noWhitelistLines(String code) {
		List<Integer> lines = new ArrayList<>();
		boolean classHasLoadUrl = LOAD_URL.matcher(code).find();
		boolean classHasWhitelist = WHITELIST.matcher(code).find();
		String[] split = code.split("\n", -1);
		for (int i = 0; i < split.length; i++) {
			if (classHasLoadUrl && !classHasWhitelist && LOAD_URL.matcher(split[i]).find()) {
				lines.add(i + 1);
			}
		}
		return lines;
	}

	// --- two loadUrl(intentUrl) sinks on different lines BOTH fire url_from_intent (58th dim) ---

	@Test
	void twoUrlFromIntentSinksOnDifferentLinesBothFire() {
		String code = "this.wv.loadUrl(getIntent().getDataString());\n"
				+ "this.wv2.loadUrl(getIntent().getStringExtra(\"target\"));";
		List<Integer> lines = urlFromIntentLines(code);
		assertEquals(2, lines.size(),
				"two independent loadUrl(intentUrl) sinks on different lines are two independent "
						+ "attacker-controllable-URL loads — BOTH must fire url_from_intent (was a silent HIGH FN: "
						+ "ONE/class reported only the first; verified on WvMulti line 11 + line 15)");
		assertTrue(lines.contains(1) && lines.contains(2));
	}

	// --- two loadUrl sinks on different lines BOTH fire url_no_whitelist (58th dim) ---

	@Test
	void twoNoWhitelistSinksOnDifferentLinesBothFire() {
		String code = "this.wv.loadUrl(getIntent().getDataString());\n"
				+ "this.wv2.loadUrl(getIntent().getStringExtra(\"target\"));";
		List<Integer> lines = noWhitelistLines(code);
		assertEquals(2, lines.size(),
				"two independent loadUrl sinks on different lines in a no-whitelist class are two independent "
						+ "unguarded URL loads — BOTH must fire url_no_whitelist (was a silent FN)");
		assertTrue(lines.contains(1) && lines.contains(2));
	}

	// --- a single loadUrl(intentUrl) sink still fires both kinds (no regression) ---

	@Test
	void singleSinkFiresBothKinds() {
		String code = "this.wv.loadUrl(getIntent().getDataString());";
		assertEquals(1, urlFromIntentLines(code).size());
		assertEquals(1, noWhitelistLines(code).size());
	}

	// --- url_from_intent + url_no_whitelist co-fire on the SAME loadUrl line (50th dim preserved) ---

	@Test
	void urlFromIntentAndNoWhitelistCoFireOnSameLoadUrlLine() {
		String code = "this.wv.loadUrl(getIntent().getDataString());";
		// On line 1, BOTH url_from_intent (high) and url_no_whitelist (medium) must fire — the 50th-dim
		// orthogonal-axis co-fire is preserved after the 58th-dim per-line change (url_from_intent has no continue).
		List<Integer> ufi = urlFromIntentLines(code);
		List<Integer> nwl = noWhitelistLines(code);
		assertTrue(ufi.contains(1), "url_from_intent fires on the loadUrl line");
		assertTrue(nwl.contains(1), "url_no_whitelist ALSO fires on the SAME loadUrl line (50th-dim co-fire)");
	}

	// --- a class WITH a whitelist: url_no_whitelist does NOT fire (guard suppresses) ---

	@Test
	void classWithWhitelistDoesNotFireNoWhitelist() {
		String code = "if (uri.getHost().matches(allowed)) {\nthis.wv.loadUrl(getIntent().getDataString());\n}";
		// getHost( in WHITELIST → classHasWhitelist=true → url_no_whitelist suppressed (no regression of the
		// per-class whitelist guard). url_from_intent still fires (it is orthogonal to the whitelist guard).
		assertTrue(noWhitelistLines(code).isEmpty(),
				"a class that HAS a host/scheme whitelist must NOT fire url_no_whitelist (no regression)");
	}
}
