package jadx.ai.cli.commands;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Guards the 62nd audit dimension in {@link ScreenCaptureScanCommand}: the javac-folded OR-combined window
 * flags value. {@code WindowManager.LayoutParams.FLAG_SECURE} is a {@code static final int} (= 8192 = 0x2000).
 * The single-value {@code \b8192\b} arm (added batch-31/52nd-dim) cannot cover a folded OR-combination of two
 * COMPILE-TIME constants — javac folds {@code FLAG_SECURE | FLAG_KEEP_SCREEN_ON} (8192 | 128) into the SINGLE
 * new decimal {@code 8320}, so jadx emits {@code setFlags(8320, 8320)}. The {@code \b8192\b} arm misses 8320 (the
 * token "8192" does not appear) and the identifier is gone, so a defended "secure + keep-on" Activity had
 * {@code classHasFlagSecure=false} → falsely flagged {@code flag_secure_absent}/high (FP-amplifier), AND
 * {@code flag_secure_set}/info was a silent FN. Same family as the 59th/60th/61st-dim OR-combos.
 *
 * <p>Verified vs real javac/d8/jadx: {@code ScFold2}
 * ({@code setFlags(FLAG_SECURE | FLAG_KEEP_SCREEN_ON, ...)}) decompiled to {@code setFlags(8320, 8320)};
 * the scan reported {@code count=0} (silent FN + gate skip). {@code ScFold} (no MediaProjection) was skipped
 * at the {@code SCREEN_MARKER} gate entirely. After the fix: both report {@code flag_secure_set}/info +
 * {@code hasFlagSecure=true}. {@code ScSingle} ({@code setFlags(8192, 8192)}, single value) still reports
 * {@code flag_secure_set}/info (no regression of the single-value arm).
 *
 * <p>Fix (mirrors the 60th-dim ScreenshotLeak bit-test): test the bitmask bit directly via
 * {@link ScreenCaptureScanCommand#windowFlagsLiteralHasSecureBit} — a {@code setFlags(...)}/{@code addFlags(...)}
 * call whose folded literal has the FLAG_SECURE bit (0x2000) set IS securing the window. Covers every
 * OR-combination (the bit survives any OR with non-overlapping flags) without enumerating each combo. Applied
 * to {@code classHasFlagSecure} (gates {@code flag_secure_absent}), the per-line {@code flag_secure_set} rule,
 * AND the {@code SCREEN_MARKER} gate (now also matches {@code setFlags/addFlags} so a defended Activity with a
 * folded combo is not skipped before the bit-test runs).
 */
class ScreenCaptureFlagsFoldedComboTest {

	// --- the folded-combo value (verified vs real javac/d8/jadx) must be recognised ---

	@Test
	void secureKeepScreenOnComboHasSecureBit() {
		// FLAG_SECURE(8192) | FLAG_KEEP_SCREEN_ON(128) = 8320 — the "secure + keep-on" form.
		assertTrue(ScreenCaptureScanCommand.windowFlagsLiteralHasSecureBit("getWindow().setFlags(8320, 8320);"),
				"setFlags(8320, 8320) (FLAG_SECURE|FLAG_KEEP_SCREEN_ON) has the FLAG_SECURE bit set — must be "
						+ "recognised as securing the window (was a FP-amplifier + silent FN)");
	}

	@Test
	void addFlagsComboHasSecureBit() {
		assertTrue(ScreenCaptureScanCommand.windowFlagsLiteralHasSecureBit("getWindow().addFlags(8320);"),
				"addFlags(8320) (the folded combo) has the FLAG_SECURE bit set — must be recognised");
	}

	// --- the single-value form still works (no regression of the batch-31/52nd-dim fix) ---

	@Test
	void singleSecureValueHasBit() {
		assertTrue(ScreenCaptureScanCommand.windowFlagsLiteralHasSecureBit("getWindow().setFlags(8192, 8192);"),
				"setFlags(8192, 8192) (FLAG_SECURE alone) has the bit set — the single-value form");
	}

	@Test
	void hexSecureValueHasBit() {
		// 0x2000 = 8192 — the hex literal form.
		assertTrue(ScreenCaptureScanCommand.windowFlagsLiteralHasSecureBit("getWindow().setFlags(0x2000, 0x2000);"),
				"setFlags(0x2000, 0x2000) (hex) has the bit set — must be recognised");
	}

	// --- a non-secure flags value does NOT have the bit (FP guard / no FN regression) ---

	@Test
	void keepScreenOnAloneDoesNotHaveSecureBit() {
		// FLAG_KEEP_SCREEN_ON alone (128) has NO FLAG_SECURE bit — must NOT be recognised as secure (an Activity
		// with only keep-screen-on still fires flag_secure_absent/high).
		assertFalse(ScreenCaptureScanCommand.windowFlagsLiteralHasSecureBit("getWindow().setFlags(128, 128);"),
				"setFlags(128, 128) (FLAG_KEEP_SCREEN_ON alone) has NO FLAG_SECURE bit — must not be recognised");
	}

	@Test
	void zeroDoesNotHaveSecureBit() {
		assertFalse(ScreenCaptureScanCommand.windowFlagsLiteralHasSecureBit("getWindow().setFlags(0, 0);"),
				"setFlags(0, 0) has no FLAG_SECURE bit — must not be recognised (flag cleared)");
	}

	// --- a setFlags call with non-secure args does NOT fire ---

	@Test
	void nonSecureSetFlagsDoesNotFire() {
		assertFalse(ScreenCaptureScanCommand.windowFlagsLiteralHasSecureBit(
				"getWindow().setFlags(WindowManager.LayoutParams.FLAG_FULLSCREEN, 1024);"),
				"a setFlags call whose literals do NOT have the FLAG_SECURE bit must not fire — only a literal "
						+ "with the bit set fires (a non-numeric Window flag arg like FLAG_FULLSCREEN is ignored)");
	}

	@Test
	void noSetFlagsCallDoesNotFire() {
		assertFalse(ScreenCaptureScanCommand.windowFlagsLiteralHasSecureBit("int flags = 8320;"),
				"an int assignment that is NOT a setFlags/addFlags call must not fire");
	}
}
