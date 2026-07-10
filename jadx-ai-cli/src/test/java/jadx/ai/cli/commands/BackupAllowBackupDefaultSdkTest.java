package jadx.ai.cli.commands;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;

/**
 * Guards the {@code targetSdkVersion}-aware default of {@code android:allowBackup} in
 * {@link BackupScanCommand}.
 *
 * <p>Android 12 (API 31) changed the default: an app that does NOT declare
 * {@code android:allowBackup} defaults to <b>false</b> when {@code targetSdkVersion >= 31}, and
 * <b>true</b> when {@code targetSdkVersion < 31}. The old code unconditionally reported
 * "defaults to true / adb backup extracts the whole data dir" and set {@code allowsBackup=true}
 * for any missing {@code allowBackup} attribute — false-positiving every modern (targetSdk >= 31)
 * app as backup-extractable. The fix reads {@code <uses-sdk android:targetSdkVersion>} and only
 * reports the default-true behavior for targetSdk &lt; 31 (or minSdk fallback). (33rd audit dim.)
 */
class BackupAllowBackupDefaultSdkTest {

	@Test
	void parsesTargetSdkVersion() {
		assertEquals(33, BackupScanCommand.parseSdkVersion(
				"<uses-sdk android:minSdkVersion=\"21\" android:targetSdkVersion=\"33\"/>",
				"android:targetSdkVersion"));
	}

	@Test
	void parsesMinSdkVersion() {
		assertEquals(21, BackupScanCommand.parseSdkVersion(
				"<uses-sdk android:minSdkVersion=\"21\"/>",
				"android:minSdkVersion"));
	}

	@Test
	void targetAbsentReturnsNull() {
		assertNull(BackupScanCommand.parseSdkVersion(
				"<uses-sdk android:minSdkVersion=\"21\"/>",
				"android:targetSdkVersion"),
				"absent targetSdkVersion returns null (caller falls back to minSdk)");
	}

	@Test
	void noUsesSdkReturnsNull() {
		assertNull(BackupScanCommand.parseSdkVersion(
				"<application android:name=\".App\"/>",
				"android:targetSdkVersion"));
	}

	@Test
	void defaultMinFallsBackToMinSdkWhenTargetAbsent() {
		assertEquals(21, BackupScanCommand.parseSdkDefaultMin(
				"<uses-sdk android:minSdkVersion=\"21\"/>"));
	}

	@Test
	void defaultMinFallsBackToOneWhenNoUsesSdk() {
		// No <uses-sdk> at all → conservative legacy default 1 (pre-31 behavior) so a bare manifest
		// still reports the legacy default-true backup exposure.
		assertEquals(1, BackupScanCommand.parseSdkDefaultMin(
				"<application android:name=\".App\"/>"));
	}

	@Test
	void unparseableSdkReturnsNull() {
		// A non-numeric targetSdkVersion (shouldn't happen, but be defensive) yields null, not a crash.
		assertNull(BackupScanCommand.parseSdkVersion(
				"<uses-sdk android:targetSdkVersion=\"R\"/>",
				"android:targetSdkVersion"));
	}
}
