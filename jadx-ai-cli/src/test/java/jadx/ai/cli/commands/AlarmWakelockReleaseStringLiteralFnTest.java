package jadx.ai.cli.commands;

import java.util.regex.Pattern;

import org.junit.jupiter.api.Test;

import jadx.ai.cli.util.CodeScanUtil;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Guards the 73rd audit dimension (string-literal-FP family, 6th candidate, FALSE-NEGATIVE subtype):
 * {@link AlarmWakelockScanCommand#wakelockReleased(String)} matched a {@code <var>.release()} call and a
 * fallback {@code .release()} sink via bare {@code Pattern.find()}/{@code code.contains("release()")} —
 * which ALSO matched a STRING LITERAL mentioning the release call, SILENTLY SWALLOWING a real wakelock leak.
 *
 * <p><b>Root cause.</b> jadx preserves string-literal values (verified vs real javac→d8→jadx). A class that
 * really calls {@code this.wakeLock.acquire()} with NO real {@code this.wakeLock.release()} (a genuine
 * wakelock leak) but carries a note string {@code "TODO: always call this.wakeLock.release() in onDestroy"}
 * had the var-release pattern match the string-literal {@code this.wakeLock.release()} substring →
 * {@code wakelockReleased} returned true → {@code partialWakeLockWithoutRelease} stayed false → the leak
 * was suppressed (FALSE-NEGATIVE). Verified vs a paired probe/ctrl: identical leak logic (real acquire, no
 * real release), only the string literal differed — the probe (mentions {@code this.wakeLock.release()})
 * reported no leak; the ctrl (literal {@code "cleanup the wakelock"}) reported the leak. Same shape as
 * {@code classHasIvSpec} (71st) / {@code hasAlwaysOn} (72nd) — the 3rd FALSE-NEGATIVE member.
 *
 * <p><b>Fix.</b> Both paths in {@code wakelockReleased} now route through
 * {@link CodeScanUtil#sinkOutsideStrings}: the main path's dynamic var-release pattern and the fallback
 * path's {@link AlarmWakelockScanCommand#RELEASE_SINK} ({@code .release()}) match on CODE spans only.
 * A string-literal mention no longer satisfies the gate; a real {@code .release()} call still does.
 */
class AlarmWakelockReleaseStringLiteralFnTest {

	private static final Pattern RELEASE_SINK = AlarmWakelockScanCommand.RELEASE_SINK;

	// --- String-literal mention of release() must NOT satisfy wakelockReleased (73rd-dim FN fix) ---

	@Test
	void releaseInStringLiteralDoesNotFireFallback() {
		// Fallback path (no assignment var): a string-literal mention of release() must NOT satisfy
		// wakelockReleased.
		assertFalse(CodeScanUtil.sinkOutsideStrings(
				"String note = \"TODO: call release() in onDestroy\";", RELEASE_SINK),
				"a string-literal mention of release() must NOT satisfy the fallback has-release arm (was a wakelock-leak FN)");
	}

	@Test
	void varReleaseInStringLiteralDoesNotFire() {
		// Main path (bound var): a string literal mentioning this.wakeLock.release() must NOT satisfy the
		// var-release arm. The dynamic var-release pattern is (?:this\.)?wakeLock\s*\.\s*release\s*\(\s*\).
		Pattern varRelease = java.util.regex.Pattern.compile(
				"(?:this\\.)?wakeLock\\s*\\.\\s*release\\s*\\(\\s*\\)");
		assertFalse(CodeScanUtil.sinkOutsideStrings(
				"private static final String NOTE = \"always call this.wakeLock.release() in onDestroy\";",
				varRelease),
				"a string-literal mention of this.wakeLock.release() must NOT satisfy the var-release arm");
	}

	@Test
	void releaseInLogStringDoesNotFire() {
		assertFalse(CodeScanUtil.sinkOutsideStrings(
				"Log.w(\"wl\", \"forgot wakeLock.release() again\");", RELEASE_SINK),
				"a string-literal mention in a log message must NOT satisfy the has-release arm");
	}

	// --- Real release calls still satisfy the gate (no regression) ---

	@Test
	void realVarReleaseFires() {
		Pattern varRelease = java.util.regex.Pattern.compile(
				"(?:this\\.)?wakeLock\\s*\\.\\s*release\\s*\\(\\s*\\)");
		assertTrue(CodeScanUtil.sinkOutsideStrings(
				"this.wakeLock.release();", varRelease),
				"a real this.wakeLock.release() call must satisfy the var-release arm (in code)");
	}

	@Test
	void realBareReleaseFires() {
		assertTrue(CodeScanUtil.sinkOutsideStrings(
				"wl.release();", RELEASE_SINK),
				"a real wl.release() call must satisfy the fallback RELEASE_SINK");
	}

	@Test
	void realReleaseWithSpacesFires() {
		assertTrue(CodeScanUtil.sinkOutsideStrings(
				"this.wakeLock .release ( );", RELEASE_SINK),
				"a real release ( ) with spaces must match");
	}

	// --- wakelockReleased end-to-end (main path with bound var) ---

	@Test
	void wakelockReleasedFalseWhenLeakAndStringMention() {
		// The probe shape: real acquire, NO real release, but a string mentions this.wakeLock.release().
		// wakelockReleased must return FALSE (leak surfaces), verified vs the WlLeak probe.
		String code = "public class WlLeak {\n"
				+ "  private static final String NOTE = \"TODO: always call this.wakeLock.release() in onDestroy\";\n"
				+ "  private WakeLock wakeLock;\n"
				+ "  protected void onCreate() {\n"
				+ "    this.wakeLock = pm.newWakeLock(1, \"mytag\");\n"
				+ "    this.wakeLock.acquire();\n"
				+ "  }\n"
				+ "}";
		assertFalse(AlarmWakelockScanCommand.wakelockReleased(code),
				"a real wakelock leak with a string-literal release() mention must NOT be suppressed (FN fix)");
	}

	@Test
	void wakelockReleasedTrueWhenRealRelease() {
		// A class that really releases its wakelock — wakelockReleased must return TRUE (correctly suppresses).
		String code = "public class WlOk {\n"
				+ "  private WakeLock wakeLock;\n"
				+ "  protected void onDestroy() {\n"
				+ "    this.wakeLock.release();\n"
				+ "  }\n"
				+ "}";
		assertTrue(AlarmWakelockScanCommand.wakelockReleased(code),
				"a real this.wakeLock.release() must satisfy wakelockReleased (no false leak report)");
	}

	@Test
	void wakelockReleasedFalseWhenLeakAndNoMention() {
		// Control: real leak, string does NOT mention release() → wakelockReleased false (leak reported).
		String code = "public class WlLeak {\n"
				+ "  private static final String NOTE = \"cleanup the wakelock in onDestroy\";\n"
				+ "  private WakeLock wakeLock;\n"
				+ "  protected void onCreate() {\n"
				+ "    this.wakeLock = pm.newWakeLock(1, \"mytag\");\n"
				+ "    this.wakeLock.acquire();\n"
				+ "  }\n"
				+ "}";
		assertFalse(AlarmWakelockScanCommand.wakelockReleased(code),
				"a real leak with no release() mention (control) must report the leak (wakelockReleased false)");
	}

	// --- Null / edge robustness ---

	@Test
	void nullOrEmptyDoesNotFire() {
		assertFalse(AlarmWakelockScanCommand.wakelockReleased(null),
				"null code must not satisfy wakelockReleased (robustness)");
		assertFalse(AlarmWakelockScanCommand.wakelockReleased(""),
				"empty code must not satisfy wakelockReleased");
		assertFalse(AlarmWakelockScanCommand.wakelockReleased("int x = 1;"),
				"a class with no wakelock must not satisfy wakelockReleased");
	}
}
