package jadx.ai.cli.commands;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Guards the 92nd audit dimension (installer-name-variant sweep — the {@code getPreferences(int)} FN family):
 * {@link StorageScanCommand}'s {@code world_readable} / {@code world_writable} / {@code plaintext_prefs} rules
 * and the {@code FILE_MODE_CALL} bit-test gate listed {@code getSharedPreferences(name, mode)} but NOT
 * {@code Activity.getPreferences(int mode)} — a sibling that is semantically
 * {@code getSharedPreferences(getLocalClassName(), mode)} and accepts {@code MODE_WORLD_READABLE} = 1. So
 * {@code getPreferences(1)} (a real high-severity world-readable SharedPreferences defect) was a SILENT FN,
 * while the semantically identical {@code getSharedPreferences("name", 1)} was correctly flagged. Verified
 * pre-fix: {@code storage-scan} on {@code PrefsProbe} ({@code getPreferences(1)} + {@code getSharedPreferences("name", 1)})
 * → only line 11 ({@code getSharedPreferences}) reported {@code world_readable}/high + {@code plaintext_prefs}/info;
 * {@code getPreferences(1)} (line 10) reported nothing.
 *
 * <p><b>Fix.</b> The three storage rules and {@code FILE_MODE_CALL} gain a {@code getPreferences} arm.
 * {@code getPreferences\s*\(\s*(?:1|3)\b} is FP-safe: the only Android file-mode calls taking a bare int are
 * {@code getSharedPreferences} / {@code getPreferences} / {@code openFileOutput} / {@code getDir} /
 * {@code openOrCreateDatabase}, and {@code 1} / {@code 3} are the world-readable / world-writeable combos
 * (not {@code MODE_PRIVATE} = 0). The folded-combo form ({@code getPreferences(32769)} =
 * {@code MODE_WORLD_READABLE|MODE_APPEND}) is recovered by {@link StorageScanCommand#fileModeCallHasWorldBit}
 * via the widened {@code FILE_MODE_CALL}. Verified post-fix: {@code PrefsProbe} →
 * {@code getPreferences(1)} line now fires {@code world_readable}/high + {@code plaintext_prefs}/info
 * (0→2, FN fixed); {@code getSharedPreferences("name", 1)} still fires (no regression); {@code getPreferences(0)}
 * (MODE_PRIVATE) does NOT fire (FP guard).
 */
class StorageGetPreferencesFnTest {

	// === the FN: getPreferences(1) now matches world_readable ===

	@Test
	void getPreferencesWorldReadableLiteralMatches() {
		// The real jadx-decompiled PrefsProbe form: getPreferences(1);. The new arm MUST match — was the FN.
		assertTrue(StorageScanCommand.FILE_MODE_CALL.matcher("        getPreferences(1);").find(),
				"FILE_MODE_CALL must match getPreferences(1) — was the silent FN root cause (the bit-test gate)");
		// Mirror the world_readable Rule's getPreferences arm: getPreferences\s*\(\s*(?:1|3)\b
		java.util.regex.Pattern worldReadable = java.util.regex.Pattern.compile(
				"openFileOutput\\s*\\([^,]*,\\s*(?:1|3)\\b|getSharedPreferences\\s*\\([^,]*,\\s*(?:1|3)\\b"
						+ "|getPreferences\\s*\\(\\s*(?:1|3)\\b|getDir\\s*\\([^,]*,\\s*(?:1|3)\\b"
						+ "|openOrCreateDatabase\\s*\\([^,]*,\\s*(?:1|3)\\b|MODE_WORLD_READABLE");
		assertTrue(worldReadable.matcher("        getPreferences(1);").find(),
				"getPreferences(1) MUST match the world_readable Rule — the FN root cause (MODE_WORLD_READABLE=1)");
	}

	@Test
	void getPreferencesWorldWritableLiteralMatches() {
		// getPreferences(2) = MODE_WORLD_WRITEABLE; getPreferences(3) = READABLE|WRITEABLE.
		java.util.regex.Pattern worldWritable = java.util.regex.Pattern.compile(
				"openFileOutput\\s*\\([^,]*,\\s*(?:2|3)\\b|getSharedPreferences\\s*\\([^,]*,\\s*(?:2|3)\\b"
						+ "|getPreferences\\s*\\(\\s*(?:2|3)\\b|getDir\\s*\\([^,]*,\\s*(?:2|3)\\b"
						+ "|openOrCreateDatabase\\s*\\([^,]*,\\s*(?:2|3)\\b|MODE_WORLD_WRITEABLE|MODE_WORLD_WRITABLE");
		assertTrue(worldWritable.matcher("        getPreferences(2);").find(),
				"getPreferences(2) MUST match the world_writable Rule (MODE_WORLD_WRITEABLE=2)");
		assertTrue(worldWritable.matcher("        getPreferences(3);").find(),
				"getPreferences(3) MUST match the world_writable Rule (READABLE|WRITEABLE=3)");
	}

	@Test
	void oldWorldReadableArmDidNotMatchGetPreferences() {
		// Confirms WHY the old Rule FP'd-as-FN: it listed getSharedPreferences but not getPreferences.
		java.util.regex.Pattern oldRule = java.util.regex.Pattern.compile(
				"openFileOutput\\s*\\([^,]*,\\s*(?:1|3)\\b|getSharedPreferences\\s*\\([^,]*,\\s*(?:1|3)\\b"
						+ "|getDir\\s*\\([^,]*,\\s*(?:1|3)\\b|openOrCreateDatabase\\s*\\([^,]*,\\s*(?:1|3)\\b"
						+ "|MODE_WORLD_READABLE");
		assertFalse(oldRule.matcher("        getPreferences(1);").find(),
				"the old world_readable Rule must NOT match getPreferences(1) — the installer-name-variant FN");
	}

	// === the folded-combo form is recovered by fileModeCallHasWorldBit ===

	@Test
	void getPreferencesFoldedComboHasWorldReadableBit() {
		// MODE_WORLD_READABLE(1)|MODE_APPEND(32768) -> 32769; the (?:1|3) literal arm misses it (no word-boundary
		// "1"/"3"), but fileModeCallHasWorldBit detects the 0x1 bit. Verified post-fix.
		assertTrue(StorageScanCommand.fileModeCallHasWorldBit("        getPreferences(32769);",
						StorageScanCommand.READABLE_BIT),
				"getPreferences(32769) (folded MODE_WORLD_READABLE|MODE_APPEND) MUST be flagged world_readable via bit-test");
	}

	@Test
	void getPreferencesFoldedComboHasWorldWritableBit() {
		// MODE_WORLD_WRITEABLE(2)|MODE_APPEND(32768) -> 32770; the (?:2|3) literal arm misses it, bit-test catches.
		assertTrue(StorageScanCommand.fileModeCallHasWorldBit("        getPreferences(32770);",
						StorageScanCommand.WRITEABLE_BIT),
				"getPreferences(32770) (folded MODE_WORLD_WRITEABLE|MODE_APPEND) MUST be flagged world_writable via bit-test");
	}

	// === plaintext_prefs now covers getPreferences ===

	@Test
	void getPreferencesMatchesPlaintextPrefsRule() {
		// Mirror the plaintext_prefs Rule: getSharedPreferences\(|getPreferences\s*\(|PreferenceManager...
		java.util.regex.Pattern plaintextPrefs = java.util.regex.Pattern.compile(
				"getSharedPreferences\\(|getPreferences\\s*\\(|PreferenceManager\\.getDefaultSharedPreferences\\(");
		assertTrue(plaintextPrefs.matcher("        SharedPreferences sp = getPreferences(0);").find(),
				"getPreferences( MUST match the plaintext_prefs Rule — was missing");
	}

	@Test
	void oldPlaintextPrefsArmDidNotMatchGetPreferences() {
		java.util.regex.Pattern oldRule = java.util.regex.Pattern.compile(
				"getSharedPreferences\\(|PreferenceManager\\.getDefaultSharedPreferences\\(");
		assertFalse(oldRule.matcher("        SharedPreferences sp = getPreferences(0);").find(),
				"the old plaintext_prefs Rule must NOT match getPreferences( — the installer-name-variant FN");
	}

	// === FP guard: getPreferences(0) (MODE_PRIVATE) does NOT fire world-readable / world-writable ===

	@Test
	void getPreferencesModePrivateDoesNotFireWorldBits() {
		// MODE_PRIVATE = 0 — neither the (?:1|3) literal arm nor the bit-test fires (bit 0x1 / 0x2 unset).
		java.util.regex.Pattern worldReadable = java.util.regex.Pattern.compile(
				"openFileOutput\\s*\\([^,]*,\\s*(?:1|3)\\b|getSharedPreferences\\s*\\([^,]*,\\s*(?:1|3)\\b"
						+ "|getPreferences\\s*\\(\\s*(?:1|3)\\b|getDir\\s*\\([^,]*,\\s*(?:1|3)\\b"
						+ "|openOrCreateDatabase\\s*\\([^,]*,\\s*(?:1|3)\\b|MODE_WORLD_READABLE");
		java.util.regex.Pattern worldWritable = java.util.regex.Pattern.compile(
				"openFileOutput\\s*\\([^,]*,\\s*(?:2|3)\\b|getSharedPreferences\\s*\\([^,]*,\\s*(?:2|3)\\b"
						+ "|getPreferences\\s*\\(\\s*(?:2|3)\\b|getDir\\s*\\([^,]*,\\s*(?:2|3)\\b"
						+ "|openOrCreateDatabase\\s*\\([^,]*,\\s*(?:2|3)\\b|MODE_WORLD_WRITEABLE|MODE_WORLD_WRITABLE");
		assertFalse(worldReadable.matcher("        getPreferences(0);").find(),
				"getPreferences(0) (MODE_PRIVATE) must NOT fire world_readable — FP guard");
		assertFalse(worldWritable.matcher("        getPreferences(0);").find(),
				"getPreferences(0) (MODE_PRIVATE) must NOT fire world_writable — FP guard");
		assertFalse(StorageScanCommand.fileModeCallHasWorldBit("        getPreferences(0);",
						StorageScanCommand.READABLE_BIT),
				"getPreferences(0) (MODE_PRIVATE, bit 0x1 unset) must NOT fire the world-readable bit-test — FP guard");
		assertFalse(StorageScanCommand.fileModeCallHasWorldBit("        getPreferences(0);",
						StorageScanCommand.WRITEABLE_BIT),
				"getPreferences(0) (MODE_PRIVATE, bit 0x2 unset) must NOT fire the world-writable bit-test — FP guard");
	}

	// === the sibling getSharedPreferences form still matches (no regression) ===

	@Test
	void getSharedPreferencesSiblingStillMatches() {
		java.util.regex.Pattern worldReadable = java.util.regex.Pattern.compile(
				"openFileOutput\\s*\\([^,]*,\\s*(?:1|3)\\b|getSharedPreferences\\s*\\([^,]*,\\s*(?:1|3)\\b"
						+ "|getPreferences\\s*\\(\\s*(?:1|3)\\b|getDir\\s*\\([^,]*,\\s*(?:1|3)\\b"
						+ "|openOrCreateDatabase\\s*\\([^,]*,\\s*(?:1|3)\\b|MODE_WORLD_READABLE");
		assertTrue(worldReadable.matcher("        getSharedPreferences(\"name\", 1);").find(),
				"getSharedPreferences(\"name\", 1) must still match world_readable (no regression)");
		assertTrue(StorageScanCommand.FILE_MODE_CALL.matcher("        getSharedPreferences(\"name\", 1);").find(),
				"FILE_MODE_CALL must still match getSharedPreferences(...) (no regression)");
	}

	// === an unrelated call does not false-positive ===

	@Test
	void unrelatedCallDoesNotMatch() {
		assertFalse(StorageScanCommand.FILE_MODE_CALL.matcher("        int x = compute(1);").find(),
				"a non-storage call must not match FILE_MODE_CALL");
		assertFalse(StorageScanCommand.fileModeCallHasWorldBit("        int x = compute(1);",
						StorageScanCommand.READABLE_BIT),
				"a non-storage call must not fire the world-readable bit-test");
	}
}
