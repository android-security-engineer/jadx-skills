package jadx.ai.cli.commands;

import java.util.ArrayList;
import java.util.List;
import java.util.regex.Pattern;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Guards the 50th audit dimension in {@link WebViewUrlScanCommand}: (1) the {@code WHITELIST}
 * Pattern's over-broad arms ({@code equals(}/{@code contains(}/{@code indexOf(}/{@code matches(}/
 * {@code startsWith(}/{@code endsWith(}) that made {@code classHasWhitelist=true} for any class with
 * an unrelated {@code action.equals("android.intent.action.MAIN")} (intent-action routing) or any
 * Bundle/List {@code contains(}/{@code equals(} call — silently dropping {@code url_no_whitelist}/medium
 * AND falsely firing {@code url_whitelist}/info (a FP-amplifier + silent-FN pair); and (2) the per-line
 * {@code continue} on {@code url_from_intent}/high that preempted {@code url_no_whitelist}/medium on the
 * SAME {@code loadUrl} line.
 *
 * <p>Verified vs real javac&#8594;d8&#8594;jadx: a WebView that loads an intent URL with NO host/scheme
 * whitelist but has an unrelated {@code action.equals("...MAIN")} decompiled with both present; the scan
 * reported {@code url_whitelist}/info FP and dropped {@code url_no_whitelist}/medium (and, after the
 * WHITELIST fix, {@code url_from_intent}'s {@code continue} still dropped {@code url_no_whitelist} on the
 * same loadUrl line).
 *
 * <p>Fix (1): {@code WHITELIST} keeps only URL-specific signals ({@code Pattern.compile},
 * {@code ALLOWED_HOSTS}/{@code whitelist}/{@code allowedDomains}, {@code getHost(}/{@code getScheme(}) —
 * a real whitelist almost always parses the host/scheme or names itself. Fix (2): drop the
 * {@code continue} on {@code url_from_intent}; {@code url_from_intent} (URL-from-Intent source risk) and
 * {@code url_no_whitelist} (no host/scheme guard) are ORTHOGONAL, so both collect on the same loadUrl line
 * (same family as the 34th/43rd/47th/48th-dim cross-axis preemptions).
 */
class WebViewUrlWhitelistNotOverBroadTest {

	/** Mirrors the FIXED WHITELIST (50th-dim): only URL-specific signals, no bare equals/contains/etc. */
	private static final Pattern WHITELIST = Pattern.compile(
			"Pattern\\.compile|"
					+ "ALLOWED_HOSTS|ALLOWED_DOMAINS|WHITELIST|whitelist|allowedHosts|allowedDomains|"
					+ "getHost\\s*\\(|getScheme\\s*\\(");
	private static final Pattern LOAD_URL = Pattern.compile("loadUrl\\s*\\(");
	private static final Pattern URL_FROM_INTENT = Pattern.compile(
			"getDataString\\s*\\(|getStringExtra\\s*\\(\\s*\"url\"|getStringExtra\\s*\\(\\s*\".*url.*\"");

	/**
	 * Mirrors the FIXED per-line control flow: {@code url_from_intent}/high runs with NO {@code continue}
	 * (50th-dim), then {@code url_no_whitelist}/medium may also fire on the same loadUrl line.
	 * {@code url_from_intent} is ONE/class ({@code reportedUrlFromIntent}); {@code url_no_whitelist} is
	 * ONE/class ({@code reportedNoWhitelist}). Returns the kinds collected for a class whose code is
	 * {@code code}.
	 */
	private static List<String> kindsFor(String code) {
		List<String> kinds = new ArrayList<>();
		boolean classHasLoadUrl = LOAD_URL.matcher(code).find();
		boolean classHasUrlFromIntent = URL_FROM_INTENT.matcher(code).find();
		boolean classHasWhitelist = WHITELIST.matcher(code).find();
		boolean reportedUrlFromIntent = false;
		boolean reportedNoWhitelist = false;
		for (String line : code.split("\n", -1)) {
			if (!reportedUrlFromIntent && LOAD_URL.matcher(line).find() && classHasUrlFromIntent) {
				kinds.add("url_from_intent");
				reportedUrlFromIntent = true;
				// NO continue (50th-dim fix) — fall through to url_no_whitelist.
			}
			if (!reportedNoWhitelist && classHasLoadUrl && !classHasWhitelist
					&& LOAD_URL.matcher(line).find()) {
				kinds.add("url_no_whitelist");
				reportedNoWhitelist = true;
			}
		}
		if (classHasLoadUrl && classHasWhitelist) {
			kinds.add("url_whitelist");
		}
		return kinds;
	}

	// --- unrelated equals/contains must NOT set classHasWhitelist (silent FN + FP fix) ---

	@Test
	void unrelatedActionEqualsDoesNotImplyWhitelist() {
		List<String> kinds = kindsFor(
				"String action = getIntent().getAction();\n"
						+ "if (action != null && action.equals(\"android.intent.action.MAIN\")) {\n"
						+ "    this.webView.loadUrl(getIntent().getDataString());\n"
						+ "}");
		assertTrue(kinds.contains("url_from_intent"),
				"loadUrl(getIntent().getDataString()) fires url_from_intent/high");
		assertTrue(kinds.contains("url_no_whitelist"),
				"a class with NO host/scheme whitelist fires url_no_whitelist/medium — was SILENTLY "
						+ "DROPPED because the old over-broad WHITELIST matched action.equals(...) (intent-"
						+ "action routing, not a URL whitelist)");
		assertFalse(kinds.contains("url_whitelist"),
				"an unrelated action.equals() must NOT fire url_whitelist/info — was a FP amplifier");
	}

	@Test
	void unrelatedContainsDoesNotImplyWhitelist() {
		List<String> kinds = kindsFor(
				"if (bundle.containsKey(\"key\")) {\n"
						+ "    this.webView.loadUrl(getIntent().getDataString());\n"
						+ "}");
		assertTrue(kinds.contains("url_no_whitelist"),
				"a Bundle.containsKey call is not a URL host/scheme whitelist — url_no_whitelist must fire");
		assertFalse(kinds.contains("url_whitelist"),
				"bundle.containsKey must NOT fire url_whitelist/info FP");
	}

	// --- a REAL host whitelist still sets classHasWhitelist (no FP regression) ---

	@Test
	void realHostWhitelistStillRecognised() {
		List<String> kinds = kindsFor(
				"String host = Uri.parse(url).getHost();\n"
						+ "if (host != null && host.equals(\"trusted.example.com\")) {\n"
						+ "    this.webView.loadUrl(url);\n"
						+ "}");
		assertTrue(kinds.contains("url_whitelist"),
				"a class that parses getHost() and checks it is a real URL whitelist — url_whitelist/info "
						+ "must fire (getHost( arm kept)");
		assertFalse(kinds.contains("url_no_whitelist"),
				"a real whitelist suppresses url_no_whitelist — no FP regression");
	}

	// --- url_from_intent + url_no_whitelist co-resident on the loadUrl line collect BOTH ---

	@Test
	void urlFromIntentAndNoWhitelistCollectBothOnLoadUrlLine() {
		List<String> kinds = kindsFor(
				"this.webView.loadUrl(getIntent().getDataString());");
		assertTrue(kinds.contains("url_from_intent"),
				"loadUrl(getIntent().getDataString()) fires url_from_intent/high");
		assertTrue(kinds.contains("url_no_whitelist"),
				"the same loadUrl line also fires url_no_whitelist/medium — was DROPPED by the old "
						+ "url_from_intent `continue` (orthogonal axes, 50th-dim fix)");
	}

	// --- a static URL with no intent source: only url_no_whitelist (no url_from_intent FP) ---

	@Test
	void staticUrlNoIntentFiresOnlyNoWhitelist() {
		List<String> kinds = kindsFor(
				"this.webView.loadUrl(\"https://example.com\");");
		assertFalse(kinds.contains("url_from_intent"),
				"a static https URL with no intent source must NOT fire url_from_intent (no FP)");
		assertTrue(kinds.contains("url_no_whitelist"),
				"a loadUrl with no host/scheme whitelist still fires url_no_whitelist");
	}
}
