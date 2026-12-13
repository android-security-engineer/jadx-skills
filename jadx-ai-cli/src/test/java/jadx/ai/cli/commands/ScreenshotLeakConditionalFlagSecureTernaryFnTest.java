package jadx.ai.cli.commands;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Guards the 89th audit dimension (constant-fold sweep — the conditional-FLAG_SECURE ternary-literal FN,
 * 88th-dim sibling): {@link ScreenshotLeakScanCommand}'s {@code flag_secure_conditional} detection keyed on
 * the {@code FLAG_SECURE} <em>identifier</em> in an {@code if(...)} / ternary, but jadx folds the
 * {@code FLAG_SECURE} identifier (a class {@code static final int}) to the literal {@code 8192}, so on real
 * decompiled output the per-line {@link ScreenshotLeakScanCommand#FLAG_SECURE_CONDITIONAL} arms
 * ({@code if\s*\(.*FLAG_SECURE}, {@code \?.*FLAG_SECURE}) are DEAD — they match NEITHER the folded
 * {@code if (z) { setFlags(8192, 8192); }} form NOR the folded ternary {@code return z ? 8192 : 0;} form
 * (both verified vs real javac→d8→jadx on {@code FlagSecProbe}). A real conditional-FLAG_SECURE pattern
 * (sensitive content gated on a runtime state) was a silent medium FN — only {@code flag_secure_set}/info
 * (the unconditional form) fired.
 *
 * <p><b>Fix.</b> A new class-scope Pattern {@link ScreenshotLeakScanCommand#FLAG_SECURE_CONDITIONAL_LITERAL}
 * matches a ternary whose arms include the {@code 8192} literal ({@code \?\s*8192\s*:} or
 * {@code :\s*8192\s*\?}), and a class-scope check (after the per-line loop) reports
 * {@code flag_secure_conditional}/medium when that ternary is present AND the class is already a FLAG_SECURE
 * user ({@code classHasFlagSecure} — the gate is the FP guard: a bare {@code cond ? 8192 : 0} in a class
 * that does NOT otherwise touch FLAG_SECURE would be an unrelated int, e.g. a pixel/timeout constant, and
 * must NOT fire). ONE/class, only if the per-line loop did not already report the kind. The multi-line
 * {@code if (z) { setFlags(8192, 8192); }} form still needs data-flow (is the setFlags inside the if?) and
 * remains a documented limitation.
 *
 * <p>Verified E2E (real javac→d8→jadx): FlagSecProbe (ternary {@code z ? 8192 : 0} + unconditional
 * {@code setFlags(8192,8192)}) → {@code flag_secure_conditional}/medium @ the ternary line +
 * {@code flag_secure_set}/info @ the unconditional line (0→1, FN fixed, no regression); FpProbe (an
 * unrelated {@code isLarge() ? 8192 : 4096} timeout ternary, NO setFlags) → 0 findings (the
 * {@code classHasFlagSecure} gate suppresses the FP).
 */
class ScreenshotLeakConditionalFlagSecureTernaryFnTest {

	// === the FN: jadx folds FLAG_SECURE → 8192, so the ternary `z ? 8192 : 0` is the real decompiled form ===

	@Test
	void foldedTernaryWith8192LiteralMatchesConditionalLiteralPattern() {
		// The real jadx-decompiled FlagSecProbe.conditionalTernary form: `return z ? 8192 : 0;`. The
		// FLAG_SECURE_CONDITIONAL_LITERAL Pattern MUST match — was the FN root cause (the old
		// \?.*FLAG_SECURE arm missed it because the identifier was folded to 8192).
		String line = "        return z ? 8192 : 0;";
		assertTrue(ScreenshotLeakScanCommand.FLAG_SECURE_CONDITIONAL_LITERAL.matcher(line).find(),
				"a ternary `z ? 8192 : 0` MUST match the conditional-literal Pattern — was the silent FN");
	}

	@Test
	void oldIdentifierTernaryArmDoesNotMatchFoldedLiteral() {
		// Confirms WHY the old per-line rule FP'd-as-FN: the old `\?.*FLAG_SECURE` arm keys on the
		// identifier, which jadx folds to 8192 — no match. Only the new literal Pattern recovers it.
		java.util.regex.Pattern oldTernaryArm = java.util.regex.Pattern.compile("\\?.*FLAG_SECURE");
		assertFalse(oldTernaryArm.matcher("return z ? 8192 : 0;").find(),
				"the old ternary identifier arm must NOT match the folded literal — identifier was folded to 8192");
	}

	@Test
	void ternaryWith8192OnTheElseArmAlsoMatches() {
		// Robustness: `cond ? 0 : 8192` (8192 on the else arm) must also match — the bit is set on one arm.
		String line = "        int f = enable ? 0 : 8192;";
		assertTrue(ScreenshotLeakScanCommand.FLAG_SECURE_CONDITIONAL_LITERAL.matcher(line).find(),
				"a ternary with 8192 on the else arm must match (the flag is conditionally applied)");
	}

	// === the FP guard: a ternary on 8192 that is NOT a FLAG_SECURE usage must NOT fire ===
	// (the class-scope check gates on classHasFlagSecure — mirrored here by asserting the Pattern alone
	// would match but a class with NO setFlags/window is gated out; the Pattern itself is value-neutral.)

	@Test
	void unrelatedTernaryStillMatchesThePatternButIsGatedByClassHasFlagSecure() {
		// The Pattern is value-neutral — it matches ANY ternary on 8192, including an unrelated timeout
		// `isLarge() ? 8192 : 4096`. The FP guard is the class-scope `classHasFlagSecure` gate (a class
		// with NO setFlags(8192)/FLAG_SECURE identifier/windowFlags-bit does NOT fire). This test asserts
		// the Pattern matches (so the gate is what suppresses the FP, not the Pattern) — documenting that
		// the gate is load-bearing.
		String unrelatedTimeoutTernary = "postDelayed(r, isLarge() ? 8192 : 4096);";
		assertTrue(ScreenshotLeakScanCommand.FLAG_SECURE_CONDITIONAL_LITERAL.matcher(unrelatedTimeoutTernary).find(),
				"the Pattern is value-neutral — it matches an unrelated 8192 ternary too; the classHasFlagSecure "
						+ "gate (NOT the Pattern) is what suppresses this FP (gate is load-bearing)");
	}

	@Test
	void ternaryWithout8192DoesNotMatch() {
		// A ternary on a DIFFERENT value (e.g. `cond ? 128 : 0`) must NOT match — the Pattern is specific
		// to the 8192 (FLAG_SECURE) literal.
		assertFalse(ScreenshotLeakScanCommand.FLAG_SECURE_CONDITIONAL_LITERAL
						.matcher("return z ? 128 : 0;").find(),
				"a ternary on 128 (not 8192) must NOT match — the Pattern is specific to FLAG_SECURE's 8192");
		assertFalse(ScreenshotLeakScanCommand.FLAG_SECURE_CONDITIONAL_LITERAL
						.matcher("return z ? 4096 : 2048;").find(),
				"a ternary with no 8192 arm must NOT match");
	}

	@Test
	void plain8192WithoutTernaryDoesNotMatch() {
		// A plain `setFlags(8192, 8192)` (unconditional, no ternary) must NOT match the conditional-literal
		// Pattern — that's the UNCONDITIONAL form (flag_secure_set), not conditional. The conditional
		// signal is the ternary operator itself.
		assertFalse(ScreenshotLeakScanCommand.FLAG_SECURE_CONDITIONAL_LITERAL
						.matcher("window.setFlags(8192, 8192);").find(),
				"a plain setFlags(8192, 8192) (no ternary) must NOT match — that's the unconditional form");
	}

	// === null / edge robustness ===

	@Test
	void nullOrEmptyDoesNotMatch() {
		assertFalse(ScreenshotLeakScanCommand.FLAG_SECURE_CONDITIONAL_LITERAL.matcher("").find(),
				"empty code must not match");
		assertFalse(ScreenshotLeakScanCommand.FLAG_SECURE_CONDITIONAL_LITERAL
						.matcher("public class X { int x = 1; }").find(),
				"a class with no ternary must not match");
	}
}
