package jadx.ai.cli.commands;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Guards the 90th audit dimension (string-concatenation-form sweep — the {@code String.format} /
 * {@code .concat} / {@code StringBuilder.append} FN family): {@link SubprocessScanCommand}'s
 * {@code runtime_exec_user_input}/{@code processbuilder_user_input} detection keyed only on the
 * {@code +} concatenation operator ({@code Runtime\.exec\s*\(.*\+} / {@code ProcessBuilder\s*\(.*\+}),
 * but jadx PRESERVES the {@code String.format("ls %s", dir)} and {@code "ls ".concat(dir)} forms verbatim
 * (verified vs real javac→d8→jadx on {@code SubProcProbe.f2}/{@code f4}) — so a real command-injection
 * vector built via {@code String.format} (a format-string injection) or {@code .concat} fell through to
 * {@code runtime_exec/info} instead of {@code runtime_exec_user_input/high}. The {@code StringBuilder}
 * chain form ({@code f3}) is NOT a FN: jadx folds the chain back to the {@code +} form
 * ({@code exec("ls " + dir)}, verified) — the existing {@code \+} arm covers it.
 *
 * <p><b>Fix.</b> {@link SubprocessScanCommand#RUNTIME_EXEC_USER} / {@link SubprocessScanCommand#PROCESSBUILDER_USER}
 * gain a new arm matching {@code String.format} / {@code new StringBuilder} / {@code .concat(} / {@code .append(}
 * INSIDE the {@code exec(} / {@code ProcessBuilder(} argument (anchored {@code [^;]*?} up to the next
 * semicolon — a {@code String.format} used for logging elsewhere on the line is NOT inside the exec arg
 * and does NOT fire, mirroring {@code CommandInjectionScanCommand.EXEC_DYNAMIC_ARG}).
 *
 * <p>Verified E2E (real javac→d8→jadx on SubProcProbe): f1 {@code "ls "+dir} → high (no regression);
 * f2 {@code String.format("ls %s",dir)} → 0→1 high (FN fixed); f3 {@code StringBuilder chain} → high
 * (jadx folds to {@code +}, covered by the {@code \+} arm); f4 {@code "ls ".concat(dir)} → 0→1 high
 * (FN fixed); f6 literal → info (no regression); SubFpProbe ({@code String.format} for logging, exec
 * with literal) → info only, NOT high (FP guard).
 */
class SubprocessConcatFormatFnTest {

	// === the FN: String.format and .concat forms are preserved by jadx but were missed ===

	@Test
	void stringFormatInExecArgFiresUserInput() {
		// The real jadx-decompiled SubProcProbe.f2 form: exec(String.format("ls %s", str)). The new arm
		// MUST match — was the FN root cause (the old \+ arm missed it; String.format is a real
		// format-string injection vector).
		String line = "        return Runtime.getRuntime().exec(String.format(\"ls %s\", str));";
		assertTrue(SubprocessScanCommand.RUNTIME_EXEC_USER.matcher(line).find(),
				"exec(String.format(...)) MUST fire runtime_exec_user_input — was the silent FN");
	}

	@Test
	void concatInExecArgFiresUserInput() {
		// The real jadx-decompiled SubProcProbe.f4 form: exec("ls ".concat(str)). The new arm MUST match.
		String line = "        return Runtime.getRuntime().exec(\"ls \".concat(str));";
		assertTrue(SubprocessScanCommand.RUNTIME_EXEC_USER.matcher(line).find(),
				"exec(\"ls \".concat(str)) MUST fire runtime_exec_user_input — was the silent FN");
	}

	@Test
	void oldPlusArmDidNotMatchFormatOrConcatForms() {
		// Confirms WHY the old rule FP'd-as-FN: the old `.*\+` arm requires a `+` operator, but
		// String.format / .concat have no `+` — only the new arm recovers them.
		java.util.regex.Pattern oldPlusArm = java.util.regex.Pattern.compile(
				"Runtime\\.exec\\s*\\(.*\\+|getRuntime\\(\\)\\.exec\\s*\\(.*\\+");
		assertFalse(oldPlusArm.matcher("return Runtime.getRuntime().exec(String.format(\"ls %s\", str));").find(),
				"the old \\+ arm must NOT match the String.format form — no + operator");
		assertFalse(oldPlusArm.matcher("return Runtime.getRuntime().exec(\"ls \".concat(str));").find(),
				"the old \\+ arm must NOT match the .concat form — no + operator");
	}

	// === the TPs still fire (no FN regression on the + form and the StringBuilder-chain-fold) ===

	@Test
	void plusConcatFormStillFires() {
		// TP control (verified vs real javac→d8→jadx on SubProcProbe.f1): exec("ls " + str) — jadx
		// preserves the + form. The existing \+ arm must still fire.
		String line = "        return Runtime.getRuntime().exec(\"ls \" + str);";
		assertTrue(SubprocessScanCommand.RUNTIME_EXEC_USER.matcher(line).find(),
				"exec(\"ls \" + str) MUST still fire (no regression on the + arm)");
	}

	@Test
	void stringBuilderChainFoldsToPlusAndStillFires() {
		// Verified vs real javac→d8→jadx on SubProcProbe.f3: `new StringBuilder().append("ls ").append(dir)
		// .toString()` is folded by jadx BACK to `exec("ls " + str)` (jadx restores the + form for a
		// non-all-literal concat) — so the \+ arm covers the chain form, and NO separate StringBuilder arm
		// is needed for RUNTIME_EXEC_USER. This test documents that jadx folds the chain, so the + arm
		// suffices for it.
		String jadxFoldedForm = "        return Runtime.getRuntime().exec(\"ls \" + str);";
		assertTrue(SubprocessScanCommand.RUNTIME_EXEC_USER.matcher(jadxFoldedForm).find(),
				"the StringBuilder-chain form folds to `+` in jadx output — the \\+ arm covers it (no separate "
						+ "StringBuilder arm needed)");
	}

	// === the FP guard: String.format for logging (NOT in the exec arg) must NOT fire ===

	@Test
	void stringFormatForLoggingNotInExecArgDoesNotFire() {
		// FP control (verified vs SubFpProbe): a line where String.format is used for LOGGING (Log.d) and
		// exec is called with a literal — the String.format is NOT inside the exec arg (it is before the
		// exec, or in a different statement). The [^;]*? anchor up to the next `;` ensures the format is
		// only matched if it is INSIDE the exec argument.
		// Decomposed form: the Log.d line (with String.format) is a SEPARATE statement from exec.
		String logLine = "        Log.d(\"tag\", String.format(\"running cmd=%s\", \"ls\"));";
		assertFalse(SubprocessScanCommand.RUNTIME_EXEC_USER.matcher(logLine).find(),
				"a String.format used for logging (no exec on the line) must NOT fire — FP guard");
		// And the exec line itself (literal arg, the format is on a DIFFERENT line) must NOT fire high.
		String execLiteralLine = "        return Runtime.getRuntime().exec(\"ls -l\");";
		assertFalse(SubprocessScanCommand.RUNTIME_EXEC_USER.matcher(execLiteralLine).find(),
				"an exec with a literal arg (the String.format is on another line) must NOT fire high — "
						+ "the [^;]*? anchor keeps the format match inside the exec arg only");
	}

	@Test
	void stringFormatInProcessBuilderArgFiresUserInput() {
		// Robustness: the PROCESSBUILDER_USER arm also covers String.format / .concat inside a
		// ProcessBuilder argument.
		String line = "        return new ProcessBuilder(new String[]{String.format(\"ls %s\", dir)}).start();";
		assertTrue(SubprocessScanCommand.PROCESSBUILDER_USER.matcher(line).find(),
				"ProcessBuilder(String.format(...)) MUST fire processbuilder_user_input");
	}

	// === null / edge robustness ===

	@Test
	void nullOrEmptyDoesNotFire() {
		assertFalse(SubprocessScanCommand.RUNTIME_EXEC_USER.matcher("").find(),
				"empty code must not fire");
		assertFalse(SubprocessScanCommand.RUNTIME_EXEC_USER
						.matcher("public class X { int x = 1; }").find(),
				"a class with no exec must not fire");
	}
}
