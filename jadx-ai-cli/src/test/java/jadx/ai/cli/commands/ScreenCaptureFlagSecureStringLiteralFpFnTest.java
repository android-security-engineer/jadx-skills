package jadx.ai.cli.commands;

import java.util.List;
import java.util.regex.Pattern;

import org.junit.jupiter.api.Test;

import jadx.ai.cli.util.CodeScanUtil;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Guards the 78th audit dimension (string-literal-FP family, 11th candidate, FN+FP subtype):
 * {@link ScreenCaptureScanCommand}'s FLAG_SECURE posture detection used bare
 * {@code FLAG_SECURE_ON_WINDOW.matcher(code).find()} / {@code .matcher(line).find()} and a
 * {@code windowFlagsLiteralHasSecureBit} that looped {@code WINDOW_FLAGS_CALL.matcher(code)} — ALL matching
 * inside STRING LITERAL content, so a doc string mentioning the {@code setFlags(FLAG_SECURE, FLAG_SECURE)}
 * idiom made the class look defended when it was NOT.
 *
 * <p><b>Root cause.</b> jadx preserves string-literal values (verified vs real javac→d8→jadx). An
 * {@code Activity} that NEVER sets {@code FLAG_SECURE} but carries a note string
 * {@code "call getWindow().setFlags(FLAG_SECURE, FLAG_SECURE) to block screenshots"} satisfied
 * {@link ScreenCaptureScanCommand#FLAG_SECURE_ON_WINDOW} (the {@code FLAG_SECURE.*setFlags} arm matched
 * inside the string) AND {@code windowFlagsLiteralHasSecureBit} (the {@code setFlags(8192, 8192)} mention in
 * the string yielded the 8192 literal) → {@code classHasFlagSecure=true} → the real
 * {@code flag_secure_absent}/high finding was SWALLOWED (silent FN — a CVE-class screenshot-exposure missed)
 * AND a spurious {@code flag_secure_set}/info was reported (FP — "defence present" on an undefended class).
 * Verified vs paired probe/ctrl: identical Activity body (no real setFlags call), only the doc string
 * differed — the probe (doc string with the setFlags(FLAG_SECURE) idiom) reported {@code flag_secure_set}/info
 * + 0 absent (FN+FP); the ctrl (clean doc string) reported neither (the ctrl also fails the SCREEN_MARKER
 * gate — a separate SCREEN_MARKER-too-narrow issue, NOT this dim's concern). Same FN+FP shape as
 * insecure-keystore 74th (FP+FN) / intent-scan 77th (FN+FP).
 *
 * <p><b>Fix.</b> Both {@code FLAG_SECURE_ON_WINDOW} arms route through
 * {@link CodeScanUtil#sinkOutsideStrings} (class-scope) / {@link CodeScanUtil#sinkOutsideStringLiteral}
 * (per-line) — matched on CODE spans only. {@code windowFlagsLiteralHasSecureBit} now iterates
 * {@link CodeScanUtil#findOutsideStrings} so the bit-test runs only on real {@code setFlags/addFlags} calls
 * (a doc-string mention yields no calls). A doc-string idiom no longer counts as defended; a real
 * {@code setFlags(8192, 8192)} / {@code setFlags(8320, 8320)} still does.
 */
class ScreenCaptureFlagSecureStringLiteralFpFnTest {

	private static final Pattern FLAG_SECURE_ON_WINDOW = ScreenCaptureScanCommand.FLAG_SECURE_ON_WINDOW;
	private static final Pattern WINDOW_FLAGS_CALL = ScreenCaptureScanCommand.WINDOW_FLAGS_CALL;

	// --- FLAG_SECURE_ON_WINDOW in a string literal must NOT fire (class-scope + per-line) ---

	@Test
	void setFlagsIdiomInDocStringDoesNotFireClassScope() {
		assertFalse(CodeScanUtil.sinkOutsideStrings(
				"private static final String NOTE = \"call getWindow().setFlags(FLAG_SECURE, FLAG_SECURE) to block screenshots\";",
				FLAG_SECURE_ON_WINDOW),
				"a doc-string setFlags(FLAG_SECURE) idiom must NOT satisfy the class-scope gate (was FN+FP)");
	}

	@Test
	void setFlagsIdiomInDocStringDoesNotFirePerLine() {
		assertFalse(CodeScanUtil.sinkOutsideStringLiteral(
				"private static final String NOTE = \"call setFlags(FLAG_SECURE, FLAG_SECURE)\";", FLAG_SECURE_ON_WINDOW),
				"a doc-string setFlags(FLAG_SECURE) idiom must NOT satisfy the per-line gate");
	}

	@Test
	void bareFlagSecureInStringDoesNotFire() {
		assertFalse(CodeScanUtil.sinkOutsideStrings(
				"String note = \"remember FLAG_SECURE (8192) for window flags\";", FLAG_SECURE_ON_WINDOW),
				"a bare FLAG_SECURE mention in a string literal must NOT satisfy the gate");
	}

	// --- A real setFlags/addFlags FLAG_SECURE application in CODE still fires (no regression) ---

	@Test
	void realSetFlags8192Fires() {
		assertTrue(CodeScanUtil.sinkOutsideStrings("getWindow().setFlags(8192, 8192);", FLAG_SECURE_ON_WINDOW),
				"a real setFlags(8192, 8192) must fire (in code)");
	}

	@Test
	void realAddFlags8192Fires() {
		assertTrue(CodeScanUtil.sinkOutsideStrings("getWindow().addFlags(8192);", FLAG_SECURE_ON_WINDOW),
				"a real addFlags(8192) must fire (in code)");
	}

	@Test
	void realSetFlagsIdentifierFires() {
		assertTrue(CodeScanUtil.sinkOutsideStrings(
				"getWindow().setFlags(WindowManager.LayoutParams.FLAG_SECURE, WindowManager.LayoutParams.FLAG_SECURE);",
				FLAG_SECURE_ON_WINDOW),
				"a real setFlags(...FLAG_SECURE...) with the identifier must fire (in code)");
	}

	@Test
	void realSetFlagsAfterFlagSecureFires() {
		// The FLAG_SECURE.*setFlags arm: the identifier precedes the call (a named-constant arg form).
		assertTrue(CodeScanUtil.sinkOutsideStringLiteral(
				"setFlags(FLAG_SECURE, FLAG_SECURE);", FLAG_SECURE_ON_WINDOW),
				"a real setFlags(FLAG_SECURE, FLAG_SECURE) in code must fire");
	}

	// --- windowFlagsLiteralHasSecureBit: string-literal mention must NOT yield the bit ---

	@Test
	void bitTestIgnoresDocStringMention() {
		// The FpFn probe: a doc string mentioning setFlags(8192, 8192). The bit-test must NOT find 8192 here.
		String code = "private static final String NOTE = \"call setFlags(8192, 8192) to block screenshots\";";
		assertFalse(ScreenCaptureScanCommand.windowFlagsLiteralHasSecureBit(code),
				"a doc-string setFlags(8192, 8192) mention must NOT set the FLAG_SECURE bit (was FN)");
	}

	@Test
	void bitTestFiresOnRealSetFlags8192() {
		assertTrue(ScreenCaptureScanCommand.windowFlagsLiteralHasSecureBit("getWindow().setFlags(8192, 8192);"),
				"a real setFlags(8192, 8192) must set the FLAG_SECURE bit");
	}

	@Test
	void bitTestFiresOnFoldedCombo8320() {
		// FLAG_SECURE|FLAG_KEEP_SCREEN_ON folds to 8320 — the bit-test must still find the secure bit.
		assertTrue(ScreenCaptureScanCommand.windowFlagsLiteralHasSecureBit("getWindow().setFlags(8320, 8320);"),
				"a real setFlags(8320, 8320) (folded FLAG_SECURE|FLAG_KEEP_SCREEN_ON) must set the bit");
	}

	@Test
	void bitTestIgnoresNonSecureFlag() {
		// setFlags(128, 128) = FLAG_KEEP_SCREEN_ON only — the secure bit is NOT set.
		assertFalse(ScreenCaptureScanCommand.windowFlagsLiteralHasSecureBit("getWindow().setFlags(128, 128);"),
				"setFlags(128, 128) (FLAG_KEEP_SCREEN_ON only) must NOT set the FLAG_SECURE bit");
	}

	// --- findOutsideStrings returns ONLY code-span WINDOW_FLAGS_CALL matches ---

	@Test
	void findOutsideStringsReturnsRealCallNotDocString() {
		String code = "public class C {\n"
				+ "  String note = \"call setFlags(8192, 8192)\";\n"
				+ "  void f() { getWindow().setFlags(8192, 8192); }\n"
				+ "}";
		List<String> hits = CodeScanUtil.findOutsideStrings(code, WINDOW_FLAGS_CALL);
		assertEquals(1, hits.size(), "only the REAL setFlags call (line 3) must be found, not the doc string");
		assertTrue(hits.get(0).contains("setFlags(8192, 8192)"),
				"the found call must be the real one");
	}

	@Test
	void findOutsideStringsEmptyOnDocStringOnly() {
		String code = "String note = \"call setFlags(8192, 8192) to block screenshots\";";
		assertTrue(CodeScanUtil.findOutsideStrings(code, WINDOW_FLAGS_CALL).isEmpty(),
				"a doc-string-only setFlags mention must yield no code-span matches");
	}

	// --- Null / edge robustness ---

	@Test
	void nullOrEmptyDoesNotFire() {
		assertFalse(CodeScanUtil.sinkOutsideStrings(null, FLAG_SECURE_ON_WINDOW),
				"null code must not fire (robustness)");
		assertFalse(CodeScanUtil.sinkOutsideStrings("", FLAG_SECURE_ON_WINDOW),
				"empty code must not fire");
		assertFalse(CodeScanUtil.sinkOutsideStrings("int x = 1;", FLAG_SECURE_ON_WINDOW),
				"a class with no window-flag call must not fire");
		assertFalse(ScreenCaptureScanCommand.windowFlagsLiteralHasSecureBit(null),
				"null code must not set the bit");
		assertFalse(ScreenCaptureScanCommand.windowFlagsLiteralHasSecureBit(""),
				"empty code must not set the bit");
	}
}
