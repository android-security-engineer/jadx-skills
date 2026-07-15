package jadx.ai.cli.commands;

import java.util.regex.Pattern;

import org.junit.jupiter.api.Test;

import jadx.ai.cli.util.CodeScanUtil;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Guards the 72nd audit dimension (string-literal-FP family, 5th candidate, FALSE-NEGATIVE subtype):
 * {@link SensorScanCommand}'s {@code hasAlwaysOn} gate used
 * {@code code.contains("registerListener") && !code.contains("unregisterListener")} — bare substring
 * matches that ALSO matched a STRING LITERAL mentioning the method name, SILENTLY SWALLOWING the real
 * always-on sensor-leak signal.
 *
 * <p><b>Root cause.</b> jadx preserves string-literal values (verified vs real javac→d8→jadx). A class that
 * really calls {@code sm.registerListener(...)} with NO real {@code unregisterListener(...)} (a genuine
 * always-on sensor leak) but carries a note string {@code "TODO: call unregisterListener() in onPause"} had
 * {@code contains("unregisterListener")=true} → {@code hasAlwaysOn} stayed false → the leak signal was
 * suppressed (FALSE-NEGATIVE). Verified vs a paired probe/ctrl: identical logic (real register, no real
 * unregister), only the string literal differed — the probe (mentions unregisterListener) had
 * {@code hasAlwaysOn=false}; the ctrl (literal "stop listener") had {@code hasAlwaysOn=true}. Same shape as
 * {@code classHasIvSpec} (71st dim) — the 2nd FALSE-NEGATIVE member of the string-literal family.
 *
 * <p><b>Fix.</b> The gate now uses {@link CodeScanUtil#sinkOutsideStrings} against
 * {@link SensorScanCommand#REGISTER_LISTENER_SINK} ({@code registerListener(}) /
 * {@link SensorScanCommand#UNREGISTER_LISTENER_SINK} ({@code unregisterListener(}) — real method calls
 * matched on CODE spans only. A string-literal mention no longer sets the gate; a real call still does.
 */
class SensorScanUnregisterListenerStringLiteralFnTest {

	private static final Pattern REGISTER = SensorScanCommand.REGISTER_LISTENER_SINK;
	private static final Pattern UNREGISTER = SensorScanCommand.UNREGISTER_LISTENER_SINK;

	// --- String-literal mention of unregisterListener must NOT satisfy the "has unregister" arm (71st-shape FN) ---

	@Test
	void unregisterListenerInStringLiteralDoesNotFire() {
		// Real jadx form (verified vs SensorLeak probe): a note string mentioning unregisterListener, no real call.
		assertFalse(CodeScanUtil.sinkOutsideStrings(
				"private static final String NOTE = \"TODO: call unregisterListener() in onPause\";",
				UNREGISTER),
				"a string-literal mention of unregisterListener must NOT satisfy the has-unregister arm (was a hasAlwaysOn FN)");
	}

	@Test
	void unregisterListenerInLogStringDoesNotFire() {
		assertFalse(CodeScanUtil.sinkOutsideStrings(
				"Log.w(\"sensor\", \"must unregisterListener() before exit\");", UNREGISTER),
				"a string-literal mention in a log message must NOT satisfy the has-unregister arm");
	}

	// --- Real method calls still match (no regression) ---

	@Test
	void realRegisterListenerCallFires() {
		assertTrue(CodeScanUtil.sinkOutsideStrings(
				"this.sm.registerListener(this, sensor, 3);", REGISTER),
				"a real sm.registerListener(...) call must match (the call is in code)");
	}

	@Test
	void realUnregisterListenerCallFires() {
		assertTrue(CodeScanUtil.sinkOutsideStrings(
				"this.sm.unregisterListener(this);", UNREGISTER),
				"a real sm.unregisterListener(...) call must match");
	}

	@Test
	void registerListenerWithSpaceBeforeParenFires() {
		assertTrue(CodeScanUtil.sinkOutsideStrings(
				"sm.registerListener (this, s, 3);", REGISTER),
				"a real registerListener ( with a space before ( must match");
	}

	// --- Whole-class scope (the real hasAlwaysOn input) ---

	@Test
	void classWithRealLeakAndStringMentionReportsLeak() {
		// Real always-on leak: registerListener called, NO real unregisterListener call, but a note string
		// mentions unregisterListener. hasAlwaysOn must be TRUE (the string does NOT satisfy the unregister arm).
		String code = "public class C {\n"
				+ "  String note = \"TODO: call unregisterListener() in onPause\";\n"
				+ "  protected void onCreate() {\n"
				+ "    sm.registerListener(this, sensor, 3);\n"
				+ "  }\n"
				+ "}";
		assertTrue(CodeScanUtil.sinkOutsideStrings(code, REGISTER),
				"registerListener arm: a real register call must set the register side of the gate");
		assertFalse(CodeScanUtil.sinkOutsideStrings(code, UNREGISTER),
				"unregisterListener arm: a string-literal mention must NOT set the unregister side (so hasAlwaysOn stays true)");
	}

	@Test
	void classWithRealRegisterAndRealUnregisterDoesNotReportLeak() {
		// A class that really registers AND really unregisters — hasAlwaysOn=false (correctly, no leak).
		String code = "public class C {\n"
				+ "  protected void onResume() { sm.registerListener(this, s, 3); }\n"
				+ "  protected void onPause() { sm.unregisterListener(this); }\n"
				+ "}";
		assertTrue(CodeScanUtil.sinkOutsideStrings(code, REGISTER),
				"register arm: real register call present");
		assertTrue(CodeScanUtil.sinkOutsideStrings(code, UNREGISTER),
				"unregister arm: real unregister call present → hasAlwaysOn correctly false (no leak)");
	}

	@Test
	void classWithStringOnlyRegisterAndRealUnregisterNoLeak() {
		// A class whose registerListener is ONLY in a string but which really calls unregister — no leak,
		// and the register arm must NOT fire on the string.
		String code = "public class C {\n"
				+ "  String note = \"see registerListener() usage\";\n"
				+ "  protected void onPause() { sm.unregisterListener(this); }\n"
				+ "}";
		assertFalse(CodeScanUtil.sinkOutsideStrings(code, REGISTER),
				"register arm: a string-literal-only mention of registerListener must NOT fire");
		assertTrue(CodeScanUtil.sinkOutsideStrings(code, UNREGISTER),
				"unregister arm: a real unregister call fires");
	}

	// --- Null / edge robustness ---

	@Test
	void nullOrEmptyDoesNotFire() {
		assertFalse(CodeScanUtil.sinkOutsideStrings(null, REGISTER),
				"null code must not fire (robustness)");
		assertFalse(CodeScanUtil.sinkOutsideStrings("", REGISTER),
				"empty code must not fire");
		assertFalse(CodeScanUtil.sinkOutsideStrings("int x = 1;", REGISTER),
				"a class with no register/unregister call must not fire");
	}
}
