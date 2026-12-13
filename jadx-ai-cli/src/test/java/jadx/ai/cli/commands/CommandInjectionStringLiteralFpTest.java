package jadx.ai.cli.commands;

import java.util.regex.Pattern;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Guards the 68th audit dimension in {@link CommandInjectionScanCommand}: the {@code EXEC}
 * ({@code .exec(}) and {@code PROCESS_BUILDER} ({@code ProcessBuilder(}) sink regexes false-matched
 * the sink text inside a STRING LITERAL, reporting {@code process_exec} where no real process is spawned.
 *
 * <p><b>Root cause.</b> {@code EXEC = \\.exec\\s*\\(} matches the substring {@code .exec(} anywhere on the
 * line, including inside a double-quoted string literal. Verified vs real javac→d8→jadx: a probe {@code Str}
 * that NEVER calls exec but mentions {@code "Avoid calling Runtime.exec() with user input"} and
 * {@code "Do not use Runtime.exec() here"} in string literals (an error message / constant) decompiled with
 * those string literals intact (jadx preserves string-literal values), and the scan reported
 * {@code process_exec/info} on both string-literal lines (FP — no process is spawned). A real
 * {@code Runtime.getRuntime().exec(cmd)} decompiles with {@code .exec(} in CODE (not a string), so it still
 * matches.
 *
 * <p><b>Fix.</b> {@link CommandInjectionScanCommand#sinkOutsideStringLiteral} walks the line toggling
 * in-string state on unescaped {@code "} (handling {@code \"} escapes) and runs the sink pattern only on the
 * CODE spans. {@code SHELL}/{@code SU} still use plain {@code .find()} — they key on string-literal VALUES
 * ({@code "sh"}, {@code "su"}), so stripping strings would break them. These tests pin the walker against
 * string-literal FP suppression + real-call no-regression + escape/edge cases.
 */
class CommandInjectionStringLiteralFpTest {

	private static final Pattern EXEC = Pattern.compile("\\.exec\\s*\\(");
	private static final Pattern PB = Pattern.compile("new\\s+ProcessBuilder\\s*\\(|ProcessBuilder\\s*\\(");

	// --- String-literal FP suppression (the 68th-dim fix) ---

	@Test
	void execInStringLiteralDoesNotFire() {
		// Real jadx form (verified vs Str probe): a string literal containing "Runtime.exec()" — no real call.
		assertFalse(CommandInjectionScanCommand.sinkOutsideStringLiteral(
				"throw new IllegalArgumentException(\"Do not use Runtime.exec() here\");", EXEC),
				"\".exec(\" inside a string literal must NOT fire (was process_exec FP, 68th dim)");
	}

	@Test
	void execInStringConstantDoesNotFire() {
		assertFalse(CommandInjectionScanCommand.sinkOutsideStringLiteral(
				"private static final String WARNING = \"Avoid calling Runtime.exec() with user input\";", EXEC),
				"a string constant mentioning Runtime.exec() must NOT fire (no process spawned)");
	}

	@Test
	void processBuilderInStringLiteralDoesNotFire() {
		assertFalse(CommandInjectionScanCommand.sinkOutsideStringLiteral(
				"String note = \"use new ProcessBuilder(...) instead\";", PB),
				"\"ProcessBuilder(\" inside a string literal must NOT fire");
	}

	// --- Real-call no-regression (sink in CODE still matches) ---

	@Test
	void realExecCallStillFires() {
		// Real jadx form (verified vs Rc probe): Runtime.getRuntime().exec(str) — .exec( is in CODE.
		assertTrue(CommandInjectionScanCommand.sinkOutsideStringLiteral(
				"Runtime.getRuntime().exec(str);", EXEC),
				"a real Runtime.exec() call must still match (.exec( is in code, not a string)");
	}

	@Test
	void realProcessBuilderCallStillFires() {
		// new ProcessBuilder("sh", "-c", str).start() — ProcessBuilder( is in CODE; the "sh"/"-c" are
		// string-literal ARGS but the sink token ProcessBuilder( itself sits in code.
		assertTrue(CommandInjectionScanCommand.sinkOutsideStringLiteral(
				"new ProcessBuilder(\"sh\", \"-c\", str).start();", PB),
				"a real new ProcessBuilder(...) call must still match (the sink token is in code; "
						+ "only the args are strings)");
	}

	@Test
	void execAfterStringLiteralStillFires() {
		// A string literal BEFORE the real call: the code span after the closing quote must still match.
		assertTrue(CommandInjectionScanCommand.sinkOutsideStringLiteral(
				"String msg = \"starting\"; Runtime.getRuntime().exec(cmd);", EXEC),
				"a real exec call AFTER a string literal must still match (code span after the closing quote)");
	}

	@Test
	void execBeforeStringLiteralStillFires() {
		// A real call BEFORE a string literal that happens to also contain ".exec(" — the code span before
		// the opening quote must match (and the string-literal ".exec(" must NOT double-report).
		assertTrue(CommandInjectionScanCommand.sinkOutsideStringLiteral(
				"Runtime.getRuntime().exec(cmd); // \"Runtime.exec()\" note", EXEC),
				"a real exec call BEFORE a string-literal-with-.exec( must match the code span");
	}

	// --- Escape / edge cases ---

	@Test
	void escapedQuoteInStringKeepsInStringState() {
		// A string literal containing an escaped quote: \"Do not use \"Runtime.exec()\"\" — the escaped
		// quote must NOT end the string, so .exec( inside stays suppressed.
		assertFalse(CommandInjectionScanCommand.sinkOutsideStringLiteral(
				"String s = \"\\\"Runtime.exec()\\\" is bad\";", EXEC),
				"an escaped quote inside a string must not end the string → .exec( stays suppressed");
	}

	@Test
	void execAfterClosedStringWithEscapedQuoteFires() {
		// The escaped quote keeps the string open until the real closing quote; the real exec after it fires.
		assertTrue(CommandInjectionScanCommand.sinkOutsideStringLiteral(
				"String s = \"a \\\" b\"; Runtime.getRuntime().exec(cmd);", EXEC),
				"after a string with an escaped quote closes, a real exec call must fire");
	}

	@Test
	void noStringLiteralFiresNormally() {
		// A line with no string literal at all — the whole line is a code span, normal matching. This line
		// DOES contain .exec( (a real, code-level call), so it must fire.
		assertTrue(CommandInjectionScanCommand.sinkOutsideStringLiteral(
				"Runtime.getRuntime().exec(cmd);", EXEC),
				"a line with no string literal must match normally (whole line is a code span)");
	}

	@Test
	void noSinkNoStringReturnsFalse() {
		assertFalse(CommandInjectionScanCommand.sinkOutsideStringLiteral(
				"int x = 1 + 2;", EXEC),
				"a line with no sink token and no string must return false");
	}

	@Test
	void noSinkReturnsFalse() {
		assertFalse(CommandInjectionScanCommand.sinkOutsideStringLiteral(
				"int x = 1 + 2;", EXEC),
				"a line with no sink token must return false");
	}

	@Test
	void nullGuards() {
		assertFalse(CommandInjectionScanCommand.sinkOutsideStringLiteral(null, EXEC),
				"null line → false (no NPE)");
		assertFalse(CommandInjectionScanCommand.sinkOutsideStringLiteral("Runtime.exec()", null),
				"null pattern → false (no NPE)");
	}
}
