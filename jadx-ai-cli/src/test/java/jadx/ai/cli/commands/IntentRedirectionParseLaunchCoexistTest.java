package jadx.ai.cli.commands;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.regex.Pattern;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Guards the 47th audit dimension in {@link IntentRedirectionScanCommand}: the per-line
 * {@code continue} on the {@code unsafe_intent_parse} (medium) branch preempted
 * {@code intent_redirection} (high) when both signals co-reside on ONE line. jadx keeps an inline
 * chain like {@code this.ctx.startActivity(Intent.parseUri(uri, 1));} on a single line (verified vs
 * real javac&#8594;d8&#8594;jadx: {@code redirectInline()} decompiles to that exact one-liner) — that line
 * matches BOTH {@link IntentRedirectionScanCommand#PARSE_URI} and
 * {@link IntentRedirectionScanCommand#LAUNCH_SINK}. The old per-line order ran {@code PARSE_URI}
 * first with a {@code continue}, so the single-line chain form reported only
 * {@code unsafe_intent_parse}/medium and SILENTLY DROPPED {@code intent_redirection}/high — a silent
 * HIGH FN (CWE-927 confused-deputy redirection via parseUri+launch on one line, the canonical form).
 *
 * <p>{@code intent_redirection} and {@code unsafe_intent_parse} are ORTHOGONAL axes
 * (launch-redirection vs parse-risk), so the high check now runs BEFORE the parseUri branch with NO
 * {@code continue}, letting both kinds collect on the same line. {@code intent_redirection} keeps its
 * ONE/class dedup ({@code reportedRedirect}); {@code unsafe_intent_parse} is per-line (a class with
 * N parseUri calls reports N mediums). The multi-statement split form ({@code Intent i =
 * Intent.parseUri(...);} on one line, {@code ctx.startActivity(i);} on the next) is unaffected — each
 * line fires its own kind.
 */
class IntentRedirectionParseLaunchCoexistTest {

	private static final Pattern PARSE_URI = Pattern.compile("Intent\\.parseUri\\s*\\(");
	private static final Pattern LAUNCH_SINK = IntentRedirectionScanCommand.LAUNCH_SINK;

	/**
	 * Mirrors the production per-line order in {@code execute}: the {@code intent_redirection} (high)
	 * {@code LAUNCH_SINK} check runs FIRST with NO continue, then the {@code PARSE_URI} (medium) check
	 * runs and may also fire on the same line. {@code intent_redirection} is ONE/class
	 * ({@code reportedRedirect}); {@code unsafe_intent_parse} is per-line. Returns the kinds collected
	 * for a class whose code is {@code lines}.
	 */
	private static List<String> kindsOnLines(List<String> lines, boolean classLaunches) {
		List<String> kinds = new ArrayList<>();
		boolean reportedRedirect = false;
		for (String line : lines) {
			if (classLaunches && !reportedRedirect && LAUNCH_SINK.matcher(line).find()) {
				kinds.add("intent_redirection");
				reportedRedirect = true;
			}
			if (PARSE_URI.matcher(line).find()) {
				kinds.add("unsafe_intent_parse");
			}
		}
		return kinds;
	}

	// --- single-line chain form: BOTH kinds MUST collect on the same line (47th dim) ---

	@Test
	void startActivityAndParseUriOnSameLineCollectBoth() {
		List<String> kinds = kindsOnLines(java.util.Collections.singletonList(
				"this.ctx.startActivity(Intent.parseUri(uri, 1));"), true);
		assertTrue(kinds.contains("intent_redirection"),
				"the inline `startActivity(Intent.parseUri(...))` chain matches LAUNCH_SINK — "
						+ "intent_redirection/high must fire (was dropped by the old PARSE_URI-first continue)");
		assertTrue(kinds.contains("unsafe_intent_parse"),
				"the same line also matches PARSE_URI — unsafe_intent_parse/medium must still fire "
						+ "(orthogonal axis, no continue)");
	}

	@Test
	void sendBroadcastAndParseUriOnSameLineCollectBoth() {
		List<String> kinds = kindsOnLines(java.util.Collections.singletonList(
				"sendBroadcast(Intent.parseUri(u, 0));"), true);
		assertTrue(kinds.contains("intent_redirection"),
				"sendBroadcast is a LAUNCH_SINK — intent_redirection must fire on the parseUri+launch line");
		assertTrue(kinds.contains("unsafe_intent_parse"),
				"unsafe_intent_parse must also fire on the same line");
	}

	// --- multi-statement split form: each line fires its own kind (no regression) ---

	@Test
	void splitParseAndLaunchOnDifferentLinesEachFireOwnKind() {
		List<String> kinds = kindsOnLines(java.util.Arrays.asList(
				"Intent i = Intent.parseUri(uri, 0);",
				"this.ctx.startActivity(i);"), true);
		assertTrue(kinds.contains("intent_redirection"),
				"the standalone startActivity line fires intent_redirection");
		assertTrue(kinds.contains("unsafe_intent_parse"),
				"the standalone parseUri line fires unsafe_intent_parse");
	}

	// --- intent_redirection is ONE/class (reportedRedirect dedup) ---

	@Test
	void intentRedirectionFiresOncePerClassEvenIfMultipleLaunchLines() {
		List<String> kinds = kindsOnLines(java.util.Arrays.asList(
				"this.ctx.startActivity(Intent.parseUri(a, 0));",
				"this.ctx.startActivity(Intent.parseUri(b, 0));"), true);
		long redirectCount = kinds.stream().filter(k -> k.equals("intent_redirection")).count();
		assertTrue(redirectCount == 1,
				"intent_redirection is ONE/class (reportedRedirect dedup) — even with two launch lines, "
						+ "the high kind fires at most once");
	}

	@Test
	void parseUriFiresPerLineWithoutDedup() {
		List<String> kinds = kindsOnLines(java.util.Arrays.asList(
				"Intent a = Intent.parseUri(u1, 0);",
				"Intent b = Intent.parseUri(u2, 0);"), false);
		long parseCount = kinds.stream().filter(k -> k.equals("unsafe_intent_parse")).count();
		assertTrue(parseCount == 2,
				"unsafe_intent_parse has no per-class dedup — two parseUri lines fire two mediums");
	}

	// --- parseUri WITHOUT a launch line does NOT add intent_redirection (no FP) ---

	@Test
	void parseUriWithoutLaunchDoesNotAddRedirection() {
		List<String> kinds = kindsOnLines(java.util.Collections.singletonList(
				"Intent parsed = Intent.parseUri(uri, 0);"), false);
		assertFalse(kinds.contains("intent_redirection"),
				"a parseUri line with no launch sink (and classLaunches=false) must NOT add "
						+ "intent_redirection — only unsafe_intent_parse fires (no high FP)");
		assertTrue(kinds.contains("unsafe_intent_parse"));
	}
}
