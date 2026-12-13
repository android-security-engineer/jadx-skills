package jadx.ai.cli.commands;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Guards the 87th audit dimension (hex/bitwise literal-folding FP — the bit-OR-combo family,
 * batch-31 sibling): {@link IntentScanCommand}'s PendingIntent mutability check used only the
 * {@code FLAG_IMMUTABLE}/{@code FLAG_MUTABLE} Pattern (identifier|decimal-literal) and a string-literal
 * guard, so a flags value OR-combined with another compile-time constant — folded by javac into a SINGLE
 * new decimal whose value HAS the IMMUTABLE bit set but is neither {@code 67108864} nor the identifier —
 * was missed, and a PendingIntent that DOES carry {@code FLAG_IMMUTABLE} was FP'd as implicitly
 * mutable / high.
 *
 * <p><b>Root cause.</b> javac folds {@code PendingIntent.FLAG_IMMUTABLE | PendingIntent.FLAG_UPDATE_CURRENT}
 * (= {@code 67108864 | 134217728} = {@code 201326592}) into a single decimal in the bytecode; jadx
 * preserves that decimal ({@code getActivity(ctx, 0, intent, 201326592)}, verified vs real javac→d8→jadx
 * on {@code PiProbe.makeImmutableOr}). The {@code FLAG_IMMUTABLE} Pattern ({@code FLAG_IMMUTABLE|67108864})
 * did NOT match {@code 201326592}, so {@code immutable} stayed false → the line FP'd
 * {@code mutable_pending_intent}/{@code high} ("PendingIntent without FLAG_IMMUTABLE") even though the
 * IMMUTABLE bit IS set. Verified pre-fix: {@code intent-scan} reported {@code mutable_pending_intent/high}
 * on the {@code 201326592} line; {@code pending-intent-scan} correctly suppressed it (it already had the
 * bit-test fix from batch-31).
 *
 * <p><b>Fix.</b> {@code immutable}/{@code mutable} now also OR in
 * {@link PendingIntentScanCommand#flagsLiteralHasBit(String, long)} against
 * {@link PendingIntentScanCommand#IMMUTABLE_BIT} / {@link PendingIntentScanCommand#MUTABLE_BIT} — the SAME
 * bit-test proven on {@code PendingIntentScanCommand} (batch-31). It parses every int literal on the line
 * (incl. {@code 0x…}) and AND-tests the bit, so {@code 201326592 & 0x04000000 != 0} → immutable=true → no
 * FP. NOTE hex literals ({@code 0x04000000}) are NOT a separate FN: jadx folds them to decimal
 * {@code 67108864} too (verified — {@code makeHex} → {@code 67108864}, the FLAG_IMMUTABLE arm already
 * matches), but the bit-test covers them as well for robustness. Verified post-fix: explicitMutable
 * (33554432) → medium; implicitMutable (0) → high; immutableOrCombo (201326592) → 0 (FP fixed);
 * plainImmutable (67108864) → 0.
 */
class IntentScanPendingIntentBitOrComboFpTest {

	// === the FP: a bit-OR-combo folded to a single decimal with the IMMUTABLE bit set ===

	@Test
	void immutableOrComboFoldedTo201326592HasImmutableBit() {
		// FLAG_IMMUTABLE | FLAG_UPDATE_CURRENT = 67108864 | 134217728 = 201326592 (verified vs real
		// javac→d8→jadx). The bit-test must see the IMMUTABLE bit in this folded decimal.
		String line = "        return PendingIntent.getActivity(context, 0, new Intent(\"com.example.ACT\"), 201326592);";
		assertTrue(PendingIntentScanCommand.flagsLiteralHasBit(line, PendingIntentScanCommand.IMMUTABLE_BIT),
				"201326592 (FLAG_IMMUTABLE | FLAG_UPDATE_CURRENT) MUST register the IMMUTABLE bit — was the FP "
						+ "root cause (immutable stayed false → mutable_pending_intent/high FP'd)");
		assertFalse(PendingIntentScanCommand.flagsLiteralHasBit(line, PendingIntentScanCommand.MUTABLE_BIT),
				"201326592 must NOT register the MUTABLE bit (UPDATE_CURRENT is not MUTABLE)");
	}

	@Test
	void immutableOrComboValueDoesNotMatchTheFlagImmutablePattern() {
		// Confirms WHY the old Pattern-only check FP'd: 201326592 matches neither the identifier nor the
		// 67108864 decimal arm — only the bit-test recovers it.
		java.util.regex.Pattern flagImmutable = IntentScanCommand.FLAG_IMMUTABLE;
		assertFalse(flagImmutable.matcher("getActivity(context, 0, intent, 201326592)").find(),
				"the folded combo 201326592 does NOT match the FLAG_IMMUTABLE Pattern (identifier|67108864) — "
						+ "the bit-test fallback is required");
	}

	// === the TPs still fire (no FN regression) ===

	@Test
	void explicitMutableDecimalHasMutableBit() {
		// FLAG_MUTABLE = 33554432 — verified vs real javac→d8→jadx (PiTp.explicitMutable → 33554432).
		String line = "        return PendingIntent.getActivity(context, 0, new Intent(\"com.example.ACT\"), 33554432);";
		assertTrue(PendingIntentScanCommand.flagsLiteralHasBit(line, PendingIntentScanCommand.MUTABLE_BIT),
				"33554432 (FLAG_MUTABLE) MUST register the MUTABLE bit — TP must still fire");
		assertFalse(PendingIntentScanCommand.flagsLiteralHasBit(line, PendingIntentScanCommand.IMMUTABLE_BIT),
				"33554432 must NOT register the IMMUTABLE bit");
	}

	@Test
	void implicitMutableZeroFlagsHasNeitherBit() {
		// No flags (0) = implicitly mutable — neither bit set → immutable=false, mutable=false → high FP-class
		// finding (the correct TP for an implicitly-mutable PendingIntent).
		String line = "        return PendingIntent.getActivity(context, 0, new Intent(\"com.example.ACT\"), 0);";
		assertFalse(PendingIntentScanCommand.flagsLiteralHasBit(line, PendingIntentScanCommand.IMMUTABLE_BIT),
				"flags=0 must NOT register the IMMUTABLE bit (implicitly mutable → high TP fires)");
		assertFalse(PendingIntentScanCommand.flagsLiteralHasBit(line, PendingIntentScanCommand.MUTABLE_BIT),
				"flags=0 must NOT register the MUTABLE bit");
	}

	@Test
	void plainImmutableDecimalHasImmutableBit() {
		// FLAG_IMMUTABLE = 67108864 — verified (PiTp.plainImmutable → 67108864). The bit-test AND the Pattern
		// arm both match; no regression.
		String line = "        return PendingIntent.getActivity(context, 0, new Intent(\"com.example.ACT\"), 67108864);";
		assertTrue(PendingIntentScanCommand.flagsLiteralHasBit(line, PendingIntentScanCommand.IMMUTABLE_BIT),
				"67108864 (plain FLAG_IMMUTABLE) MUST register the IMMUTABLE bit");
	}

	// === hex literals fold to decimal (not a separate FN), but the bit-test covers hex too ===

	@Test
	void hexImmutableLiteralHasImmutableBit() {
		// jadx folds 0x04000000 to decimal 67108864 (verified — makeHex → 67108864), so the FLAG_IMMUTABLE
		// decimal arm already matches. But if jadx ever preserved the hex form, the bit-test (Long.decode
		// parses 0x) would still catch it — robustness.
		String hexLine = "getActivity(context, 0, intent, 0x04000000);";
		assertTrue(PendingIntentScanCommand.flagsLiteralHasBit(hexLine, PendingIntentScanCommand.IMMUTABLE_BIT),
				"a hex 0x04000000 literal must register the IMMUTABLE bit (Long.decode parses 0x)");
	}

	// === the bit-test does not over-match unrelated decimals ===

	@Test
	void unrelatedDecimalWithoutTheBitDoesNotFire() {
		// A flags value like 134217728 (FLAG_UPDATE_CURRENT alone — no IMMUTABLE, no MUTABLE) must NOT
		// register either bit (it's implicitly mutable → high TP, not suppressed).
		String line = "getActivity(context, 0, intent, 134217728);";
		assertFalse(PendingIntentScanCommand.flagsLiteralHasBit(line, PendingIntentScanCommand.IMMUTABLE_BIT),
				"134217728 (FLAG_UPDATE_CURRENT alone) must NOT register the IMMUTABLE bit");
		assertFalse(PendingIntentScanCommand.flagsLiteralHasBit(line, PendingIntentScanCommand.MUTABLE_BIT),
				"134217728 must NOT register the MUTABLE bit");
	}

	// === null / edge robustness ===

	@Test
	void nullOrEmptyOrZeroBitDoesNotFire() {
		assertFalse(PendingIntentScanCommand.flagsLiteralHasBit(null, PendingIntentScanCommand.IMMUTABLE_BIT),
				"null code must not fire (robustness)");
		assertFalse(PendingIntentScanCommand.flagsLiteralHasBit("", PendingIntentScanCommand.IMMUTABLE_BIT),
				"empty code must not fire");
		assertFalse(PendingIntentScanCommand.flagsLiteralHasBit("getActivity(ctx, 0, i, 67108864)", 0L),
				"a zero bit must not fire (robustness guard)");
	}
}
