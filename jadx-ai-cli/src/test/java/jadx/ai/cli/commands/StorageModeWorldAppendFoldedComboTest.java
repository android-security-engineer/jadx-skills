package jadx.ai.cli.commands;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Guards the 63rd audit dimension in {@link StorageScanCommand}: the javac-folded OR-combined file-mode value.
 * {@code Context.MODE_WORLD_READABLE} (1) and {@code MODE_WORLD_WRITEABLE} (2) are {@code static final int}
 * constants. The single-value literal arms ({@code (?:1|3)} / {@code (?:2|3)}) cannot cover a folded
 * OR-combination with {@code MODE_APPEND} (32768) — javac folds {@code MODE_WORLD_READABLE | MODE_APPEND}
 * (1 | 32768) into the SINGLE new decimal {@code 32769}, so jadx emits {@code openFileOutput("f", 32769)}.
 * The {@code (?:1|3)} arm does not match 32769 (the token "1" is not a standalone word in "32769") and the
 * identifier is gone, so {@code world_readable}/high was a SILENT FN on the (deprecated but still-seen in
 * legacy malware) "world-readable + append" form. Same family as the 59th-62nd-dim OR-combos.
 *
 * <p>Verified vs real javac/d8/jadx: {@code StFold}
 * ({@code openFileOutput("secret", MODE_WORLD_READABLE | MODE_APPEND)}) decompiled to
 * {@code openFileOutput("secret", 32769)}; the scan reported {@code count=0} (silent FN). {@code StMulti}
 * confirms: {@code openFileOutput("f1", 1)} (single value) still fires {@code world_readable} (no regression);
 * {@code openFileOutput("f2", 32770)} (MODE_WORLD_WRITEABLE|MODE_APPEND) fires {@code world_writable};
 * {@code openFileOutput("f3", 0)} (MODE_PRIVATE) and {@code openFileOutput("f4", 32768)} (MODE_APPEND alone)
 * do NOT fire (FP guards — the world bits are not set).
 *
 * <p>Fix (mirrors the 59th-62nd-dim bit-test): test the bitmask bit directly via
 * {@link StorageScanCommand#fileModeCallHasWorldBit} — a file-mode-taking call (openFileOutput /
 * getSharedPreferences / getDir / openOrCreateDatabase) whose folded decimal/hex mode literal has the
 * WORLD_READABLE bit (0x1) or WORLD_WRITEABLE bit (0x2) set IS world-accessible. Covers every OR-combination
 * (the bit survives any OR with non-overlapping flags like MODE_APPEND) without enumerating each combo. Applied
 * as a per-line supplement in {@code execute} that fires ONLY when the literal arms did not already report the
 * same kind on that line (avoids double-reporting the single-value form). The call-context restriction avoids
 * a bare {@code 32769} elsewhere false-positive-ing.
 */
class StorageModeWorldAppendFoldedComboTest {

	// --- the folded-combo values (verified vs real javac/d8/jadx) must be recognised ---

	@Test
	void worldReadableAppendComboHasReadableBit() {
		// MODE_WORLD_READABLE(1) | MODE_APPEND(32768) = 32769 — the "world-readable + append" form.
		assertTrue(StorageScanCommand.fileModeCallHasWorldBit(
				"openFileOutput(\"secret\", 32769);", StorageScanCommand.READABLE_BIT),
				"openFileOutput(..., 32769) (MODE_WORLD_READABLE|MODE_APPEND) has the WORLD_READABLE bit set "
						+ "— must be recognised (was a silent FN: world_readable/high missing)");
		assertFalse(StorageScanCommand.fileModeCallHasWorldBit(
				"openFileOutput(\"secret\", 32769);", StorageScanCommand.WRITEABLE_BIT),
				"32769 does NOT have the WORLD_WRITEABLE bit — must not be flagged world_writable");
	}

	@Test
	void worldWritableAppendComboHasWriteableBit() {
		// MODE_WORLD_WRITEABLE(2) | MODE_APPEND(32768) = 32770 — the "world-writable + append" form.
		assertTrue(StorageScanCommand.fileModeCallHasWorldBit(
				"openFileOutput(\"f\", 32770);", StorageScanCommand.WRITEABLE_BIT),
				"openFileOutput(..., 32770) (MODE_WORLD_WRITEABLE|MODE_APPEND) has the WORLD_WRITEABLE bit set "
						+ "— must be recognised");
		assertFalse(StorageScanCommand.fileModeCallHasWorldBit(
				"openFileOutput(\"f\", 32770);", StorageScanCommand.READABLE_BIT),
				"32770 does NOT have the WORLD_READABLE bit — must not be flagged world_readable");
	}

	@Test
	void worldReadableWritableAppendComboHasBothBits() {
		// MODE_WORLD_READABLE(1) | MODE_WORLD_WRITEABLE(2) | MODE_APPEND(32768) = 32771 — both world bits.
		assertTrue(StorageScanCommand.fileModeCallHasWorldBit(
				"openOrCreateDatabase(\"d\", 32771, null);", StorageScanCommand.READABLE_BIT),
				"32771 (RW|APPEND) has the WORLD_READABLE bit set");
		assertTrue(StorageScanCommand.fileModeCallHasWorldBit(
				"openOrCreateDatabase(\"d\", 32771, null);", StorageScanCommand.WRITEABLE_BIT),
				"32771 (RW|APPEND) has the WORLD_WRITEABLE bit set");
	}

	@Test
	void comboOnSharedPreferencesCall() {
		assertTrue(StorageScanCommand.fileModeCallHasWorldBit(
				"getSharedPreferences(\"p\", 32769);", StorageScanCommand.READABLE_BIT),
				"getSharedPreferences with the folded combo must be recognised (the call-context covers prefs)");
	}

	// --- the single-value forms still work (no regression of the batch-31 arms) ---

	@Test
	void singleReadableValueHasBit() {
		assertTrue(StorageScanCommand.fileModeCallHasWorldBit(
				"openFileOutput(\"f\", 1);", StorageScanCommand.READABLE_BIT),
				"openFileOutput(..., 1) (MODE_WORLD_READABLE alone) has the bit set — the single-value form");
	}

	@Test
	void singleWritableValueHasBit() {
		assertTrue(StorageScanCommand.fileModeCallHasWorldBit(
				"openFileOutput(\"f\", 2);", StorageScanCommand.WRITEABLE_BIT),
				"openFileOutput(..., 2) (MODE_WORLD_WRITEABLE alone) has the bit set — the single-value form");
	}

	// --- non-world mode values do NOT have the bit (FP guard / no FN regression) ---

	@Test
	void modePrivateDoesNotHaveWorldBit() {
		// MODE_PRIVATE (0) has NO world bit — must NOT fire (an app using MODE_PRIVATE is sandboxed).
		assertFalse(StorageScanCommand.fileModeCallHasWorldBit(
				"openFileOutput(\"f\", 0);", StorageScanCommand.READABLE_BIT),
				"mode 0 (MODE_PRIVATE) has NO WORLD_READABLE bit — must not be recognised");
		assertFalse(StorageScanCommand.fileModeCallHasWorldBit(
				"openFileOutput(\"f\", 0);", StorageScanCommand.WRITEABLE_BIT),
				"mode 0 (MODE_PRIVATE) has NO WORLD_WRITEABLE bit — must not be recognised");
	}

	@Test
	void appendAloneDoesNotHaveWorldBit() {
		// MODE_APPEND alone (32768) has NO world bit — must NOT fire (append is not world-access).
		assertFalse(StorageScanCommand.fileModeCallHasWorldBit(
				"openFileOutput(\"f\", 32768);", StorageScanCommand.READABLE_BIT),
				"mode 32768 (MODE_APPEND alone) has NO WORLD_READABLE bit — must not be recognised");
		assertFalse(StorageScanCommand.fileModeCallHasWorldBit(
				"openFileOutput(\"f\", 32768);", StorageScanCommand.WRITEABLE_BIT),
				"mode 32768 (MODE_APPEND alone) has NO WORLD_WRITEABLE bit — must not be recognised");
	}

	// --- a bare literal outside a file-mode call does NOT fire (call-context FP guard) ---

	@Test
	void bareLiteralOutsideCallDoesNotFire() {
		assertFalse(StorageScanCommand.fileModeCallHasWorldBit(
				"int mode = 32769;", StorageScanCommand.READABLE_BIT),
				"a bare int assignment that is NOT an openFileOutput/getSharedPreferences/getDir/"
						+ "openOrCreateDatabase call must not fire (only the mode arg of these calls counts)");
	}
}
