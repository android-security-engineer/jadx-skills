package jadx.ai.cli.commands;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Guards the 60th audit dimension in {@link ScreenshotLeakScanCommand}: the javac-folded OR-combined window
 * flags value. {@code WindowManager.LayoutParams.FLAG_SECURE} is a {@code static final int} (= 8192 = 0x2000).
 * The batch-31 fix added the single-value decimal arm ({@code \b8192\b}), but javac folds an OR-combination
 * of two COMPILE-TIME constants into a SINGLE NEW decimal whose value has the FLAG_SECURE bit set but is
 * neither 8192 nor the identifier — e.g. {@code FLAG_SECURE | FLAG_KEEP_SCREEN_ON} (8192 | 128) folds to
 * {@code 8320}, so jadx emits {@code setFlags(8320, 8320)}. The {@code \b8192\b} arm AND the identifier arm
 * BOTH miss 8320, so {@code classHasFlagSecure} was false and a payment Activity that DID set FLAG_SECURE
 * (the common "secure + keep-on" form) was flagged {@code flag_secure_missing}/high — a FP-amplifier.
 *
 * <p>Verified vs real javac&#8594;d8&#8594;jadx: {@code PayActivity}
 * ({@code setFlags(FLAG_SECURE | FLAG_KEEP_SCREEN_ON, FLAG_SECURE | FLAG_KEEP_SCREEN_ON)}) decompiled to
 * {@code setFlags(8320, 8320)}; the scan reported {@code flag_secure_missing}/high (FP). {@code Insecure}
 * (sensitive content, no FLAG_SECURE) still reported {@code flag_secure_missing}/high (no FN regression).
 * {@code SecureSingle} (FLAG_SECURE alone, =8192) still reported {@code flag_secure_set}/info (no
 * regression of the batch-31 single-value arm).
 *
 * <p>Fix (mirrors the 59th-dim PendingIntent bit-test): test the bitmask bit directly — a
 * {@code setFlags(...)}/{@code addFlags(...)} call whose folded literal has the FLAG_SECURE bit (0x2000)
 * set IS securing the window. Covers every OR-combination (the bit survives any OR with non-overlapping
 * flags) without enumerating each combo.
 */
class ScreenshotLeakFlagsFoldedComboTest {

	// --- the folded-combo value (verified vs real javac→d8→jadx) must be recognised ---

	@Test
	void secureKeepScreenOnComboHasSecureBit() {
		// FLAG_SECURE(8192) | FLAG_KEEP_SCREEN_ON(128) = 8320 — the "secure + keep-on" form.
		assertTrue(ScreenshotLeakScanCommand.windowFlagsLiteralHasSecureBit("getWindow().setFlags(8320, 8320);"),
				"setFlags(8320, 8320) (FLAG_SECURE|FLAG_KEEP_SCREEN_ON) has the FLAG_SECURE bit set — must be "
						+ "recognised as securing the window (was a FP-amplifier: flagged flag_secure_missing/high)");
	}

	@Test
	void addFlagsComboHasSecureBit() {
		assertTrue(ScreenshotLeakScanCommand.windowFlagsLiteralHasSecureBit("getWindow().addFlags(8320);"),
				"addFlags(8320) (the folded combo) has the FLAG_SECURE bit set — must be recognised");
	}

	// --- the single-value form still works (no regression of the batch-31 fix) ---

	@Test
	void singleSecureValueHasBit() {
		assertTrue(ScreenshotLeakScanCommand.windowFlagsLiteralHasSecureBit("getWindow().setFlags(8192, 8192);"),
				"setFlags(8192, 8192) (FLAG_SECURE alone) has the bit set — the batch-31 single-value form");
	}

	// --- a non-secure flags value does NOT have the bit (FP guard) ---

	@Test
	void keepScreenOnAloneDoesNotHaveSecureBit() {
		// FLAG_KEEP_SCREEN_ON alone (128) has NO FLAG_SECURE bit — must NOT be recognised as secure (no FN
		// regression: an Activity with only keep-screen-on still fires flag_secure_missing/high).
		assertFalse(ScreenshotLeakScanCommand.windowFlagsLiteralHasSecureBit("getWindow().setFlags(128, 128);"),
				"setFlags(128, 128) (FLAG_KEEP_SCREEN_ON alone) has NO FLAG_SECURE bit — must not be recognised");
	}

	@Test
	void zeroDoesNotHaveSecureBit() {
		assertFalse(ScreenshotLeakScanCommand.windowFlagsLiteralHasSecureBit("getWindow().setFlags(0, 0);"),
				"setFlags(0, 0) has no FLAG_SECURE bit — must not be recognised (flag cleared)");
	}

	// --- a setFlags call with non-secure args does NOT fire ---

	@Test
	void nonSecureSetFlagsDoesNotFire() {
		assertFalse(ScreenshotLeakScanCommand.windowFlagsLiteralHasSecureBit(
				"getWindow().setFlags(WindowManager.LayoutParams.FLAG_FULLSCREEN, 1024);"),
				"a setFlags call whose literals do NOT have the FLAG_SECURE bit must not fire — only a literal "
						+ "with the bit set fires (a non-numeric Window flag arg like FLAG_FULLSCREEN is ignored)");
	}
}
