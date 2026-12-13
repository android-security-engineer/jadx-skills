package jadx.ai.cli.commands;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Guards the 59th audit dimension in {@link PendingIntentScanCommand}: the javac-folded OR-combined flags
 * value. {@code PendingIntent.FLAG_IMMUTABLE} and {@code FLAG_MUTABLE} are {@code static final int}
 * constants (67108864 / 33554432). The batch-31 fix added the single-value decimal arms
 * ({@code 67108864}/{@code 33554432}), but javac folds an OR-combination of two COMPILE-TIME constants
 * into a SINGLE NEW decimal whose value has the IMMUTABLE/MUTABLE bit set but is neither the single value
 * nor the identifier — e.g. {@code FLAG_IMMUTABLE | FLAG_UPDATE_CURRENT} (67108864 | 134217728) folds to
 * {@code 201326592}, and {@code FLAG_MUTABLE | FLAG_UPDATE_CURRENT} (33554432 | 134217728) folds to
 * {@code 167772160}. The identifier arm AND the single-value decimal arm BOTH miss the combined value, so
 * an explicitly-IMMUTABLE PendingIntent (the Android-12+ recommended safe form, used by almost every
 * modern app) was flagged {@code implicitly_mutable_pending_intent}/high — a FP-amplifier.
 *
 * <p>Verified vs real javac&#8594;d8&#8594;jadx: {@code PiFold} ({@code FLAG_IMMUTABLE | FLAG_UPDATE_CURRENT})
 * decompiled to {@code getActivity(..., 201326592)}; the scan reported {@code implicitly_mutable}/high
 * (FP). {@code PiMut} ({@code FLAG_MUTABLE | FLAG_UPDATE_CURRENT}) decompiled to {@code 167772160};
 * correctly reported {@code mutable_pending_intent}/high. {@code PiSafe2}
 * ({@code FLAG_IMMUTABLE | FLAG_NO_CREATE}) decompiled to {@code 603979776}; correctly NOT reported.
 *
 * <p>Fix: test the bitmask bit directly via {@link PendingIntentScanCommand#flagsLiteralHasBit} — any
 * decimal/hex literal in the flags argument whose value has the IMMUTABLE bit (0x04000000) set means the
 * creator is explicitly immutable; the MUTABLE bit (0x02000000) means explicitly mutable. This covers
 * every OR-combination (the bit survives any OR with non-overlapping flags) without enumerating each combo.
 */
class PendingIntentFlagsFoldedComboTest {

	// --- the folded-combo values (verified vs real javac→d8→jadx) must be recognised ---

	@Test
	void immutableUpdateCurrentComboHasImmutableBit() {
		// FLAG_IMMUTABLE(67108864) | FLAG_UPDATE_CURRENT(134217728) = 201326592 — the Android-12+ safe form.
		assertTrue(PendingIntentScanCommand.flagsLiteralHasBit("201326592", PendingIntentScanCommand.IMMUTABLE_BIT),
				"the folded IMMUTABLE|UPDATE_CURRENT combo (201326592) has the IMMUTABLE bit set — must be "
						+ "recognised as explicitly immutable (was a FP-amplifier: flagged implicitly_mutable/high)");
		assertFalse(PendingIntentScanCommand.flagsLiteralHasBit("201326592", PendingIntentScanCommand.MUTABLE_BIT),
				"201326592 does NOT have the MUTABLE bit — must not be flagged mutable");
	}

	@Test
	void immutableNoCreateComboHasImmutableBit() {
		// FLAG_IMMUTABLE | FLAG_NO_CREATE, verified vs real javac→d8→jadx on PiSafe2 → folded to 603979776.
		assertTrue(PendingIntentScanCommand.flagsLiteralHasBit("603979776", PendingIntentScanCommand.IMMUTABLE_BIT),
				"the folded IMMUTABLE|NO_CREATE combo (603979776) has the IMMUTABLE bit set — must be recognised");
	}

	@Test
	void mutableUpdateCurrentComboHasMutableBit() {
		// FLAG_MUTABLE(33554432) | FLAG_UPDATE_CURRENT(134217728) = 167772160 — explicitly mutable.
		assertTrue(PendingIntentScanCommand.flagsLiteralHasBit("167772160", PendingIntentScanCommand.MUTABLE_BIT),
				"the folded MUTABLE|UPDATE_CURRENT combo (167772160) has the MUTABLE bit set — must still be "
						+ "flagged mutable_pending_intent/high (no FN regression on the unsafe combo)");
		assertFalse(PendingIntentScanCommand.flagsLiteralHasBit("167772160", PendingIntentScanCommand.IMMUTABLE_BIT),
				"167772160 does NOT have the IMMUTABLE bit — must not be recognised as immutable");
	}

	// --- the single-value forms still work (no regression of the batch-31 fix) ---

	@Test
	void singleImmutableValueHasBit() {
		assertTrue(PendingIntentScanCommand.flagsLiteralHasBit("67108864", PendingIntentScanCommand.IMMUTABLE_BIT));
	}

	@Test
	void hexImmutableValueHasBit() {
		assertTrue(PendingIntentScanCommand.flagsLiteralHasBit("0x04000000", PendingIntentScanCommand.IMMUTABLE_BIT),
				"the hex form 0x04000000 (if jadx ever emits it) has the IMMUTABLE bit set");
	}

	// --- a zero / non-immutable value does NOT have the bit (FP guard) ---

	@Test
	void zeroDoesNotHaveImmutableBit() {
		assertFalse(PendingIntentScanCommand.flagsLiteralHasBit("0", PendingIntentScanCommand.IMMUTABLE_BIT),
				"flags=0 (implicit mutable) does NOT have the IMMUTABLE bit — must NOT be recognised as immutable "
						+ "(no FN regression: PiImpl flags=0 still fires implicitly_mutable/high)");
	}

	@Test
	void updateCurrentAloneDoesNotHaveImmutableBit() {
		// FLAG_UPDATE_CURRENT alone (134217728) has NEITHER the IMMUTABLE nor the MUTABLE bit.
		assertFalse(PendingIntentScanCommand.flagsLiteralHasBit("134217728", PendingIntentScanCommand.IMMUTABLE_BIT),
				"FLAG_UPDATE_CURRENT alone (134217728) has no IMMUTABLE bit — must not be recognised as immutable");
		assertFalse(PendingIntentScanCommand.flagsLiteralHasBit("134217728", PendingIntentScanCommand.MUTABLE_BIT),
				"FLAG_UPDATE_CURRENT alone has no MUTABLE bit either");
	}

	// --- a full getActivity(...) arg string with the folded combo is recognised ---

	@Test
	void foldedComboInsideFullArgString() {
		// The real jadx form: getActivity(this.ctx, 0, new Intent("X"), 201326592)
		String args = "this.ctx, 0, new Intent(\"X\"), 201326592";
		assertTrue(PendingIntentScanCommand.flagsLiteralHasBit(args, PendingIntentScanCommand.IMMUTABLE_BIT),
				"the folded combo inside the full creator arg string (incl. requestCode 0 and the Intent) is "
						+ "recognised — the requestCode 0 and non-numeric Intent arg do not interfere");
	}
}
