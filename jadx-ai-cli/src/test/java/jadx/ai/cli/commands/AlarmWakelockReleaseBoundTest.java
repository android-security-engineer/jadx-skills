package jadx.ai.cli.commands;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Guards the 51st audit dimension in {@link AlarmWakelockScanCommand}: the missing-release() check
 * was a bare class-scope {@code !code.contains("release()")} that matched ANY {@code release()} call.
 * {@code release()} is a generic resource-release method (MediaPlayer/Camera/Surface/SoundPool/
 * ImageReader.release), and a class holding an UNRELEASED partial wakelock that ALSO manages a
 * MediaPlayer (common — A/V playback is the typical wakelock use case) had {@code code.contains(
 * "release()")=true} → {@code partialWakeLockWithoutRelease} was SILENTLY DROPPED (verified vs real
 * javac&#8594;d8&#8594;jadx: {@code AwWakelockMediaPlayer} acquires a wakelock and only calls
 * {@code player.release()}, never {@code wakeLock.release()}; the flag was false).
 *
 * <p>Fix: bind the release check to the wakelock variable. jadx keeps the assignment form
 * {@code this.wakeLock = (...).newWakeLock(1, "tag");} (verified), so {@link AlarmWakelockScanCommand#WAKELOCK_VAR}
 * captures the receiver-side variable name ({@code wakeLock}, with optional {@code this.} prefix), and
 * {@link AlarmWakelockScanCommand#wakelockReleased(String)} checks THAT variable's {@code .release()} —
 * an unrelated {@code player.release()} no longer suppresses. When no assignment variable is found (a
 * chain like {@code pm.newWakeLock(...).acquire()}), falls back to the bare {@code contains()} check
 * (conservative — avoids a new FP where the release genuinely is present). Same name-binding idiom as
 * the 40th/41st/44th/45th-dim field-indirect family.
 */
class AlarmWakelockReleaseBoundTest {

	// --- an UNRELEASED wakelock + an UNRELATED release() MUST NOT suppress (silent FN fix) ---

	@Test
	void unreleasedWakelockWithUnrelatedMediaPlayerReleaseFires() {
		assertFalse(AlarmWakelockScanCommand.wakelockReleased(
				"this.wakeLock = ((PowerManager) ctx.getSystemService(\"power\")).newWakeLock(1, \"mytag\");\n"
						+ "this.wakeLock.acquire();\n"
						+ "this.player = MediaPlayer.create(ctx, 42);\n"
						+ "this.player.release();"),
				"a wakelock that is acquired but never released — player.release() is an UNRELATED "
						+ "MediaPlayer release; it must NOT count as the wakelock's release (was a silent "
						+ "FN: partialWakeLockWithoutRelease was false for AwWakelockMediaPlayer)");
	}

	// --- a REAL wakelock release MUST suppress (no FP regression) ---

	@Test
	void realWakelockFieldReleaseSuppresses() {
		assertTrue(AlarmWakelockScanCommand.wakelockReleased(
				"this.wakeLock = ((PowerManager) ctx.getSystemService(\"power\")).newWakeLock(1, \"tag\");\n"
						+ "this.wakeLock.acquire();\n"
						+ "this.wakeLock.release();"),
				"a real this.wakeLock.release() suppresses the flag (WAKELOCK_VAR captures wakeLock, "
						+ "this.wakeLock.release() matches) — no FP regression");
	}

	@Test
	void realWakelockLocalReleaseSuppresses() {
		assertTrue(AlarmWakelockScanCommand.wakelockReleased(
				"PowerManager.WakeLock wl = ((PowerManager) ctx.getSystemService(\"power\")).newWakeLock(1, \"t\");\n"
						+ "wl.acquire();\n"
						+ "wl.release();"),
				"a real wl.release() (local variable form) suppresses the flag — WAKELOCK_VAR captures "
						+ "the local 'wl' and wl.release() matches");
	}

	// --- wakelock acquired, no release at all (the original signal) ---

	@Test
	void wakelockAcquiredNoReleaseAtAllFires() {
		assertFalse(AlarmWakelockScanCommand.wakelockReleased(
				"this.wakeLock = ((PowerManager) ctx.getSystemService(\"power\")).newWakeLock(1, \"tag\");\n"
						+ "this.wakeLock.acquire();"),
				"a wakelock acquired with NO release() anywhere must fire (the original signal)");
	}

	// --- a different-named variable's release does NOT count ---

	@Test
	void differentVariableReleaseDoesNotCount() {
		assertFalse(AlarmWakelockScanCommand.wakelockReleased(
				"this.wakeLock = pm.newWakeLock(1, \"tag\");\n"
						+ "this.wakeLock.acquire();\n"
						+ "this.otherLock.release();"),
				"a release() on a DIFFERENT variable (otherLock, not the wakelock variable) must NOT count "
						+ "— name-binding requires the release on the very variable that received newWakeLock");
	}

	// --- no assignment variable (chain form): fall back to bare contains() ---

	@Test
	void noAssignmentFallsBackToBareContains() {
		// pm.newWakeLock(...).acquire() — no assignment target, so WAKELOCK_VAR finds nothing;
		// falls back to code.contains("release()").
		assertTrue(AlarmWakelockScanCommand.wakelockReleased(
				"pm.newWakeLock(1, \"t\").acquire();\n"
						+ "something.release();"),
				"with no assignment variable, the bare contains() fallback fires when release() is present "
						+ "(conservative — avoids a new FP where the release genuinely is present)");
		assertFalse(AlarmWakelockScanCommand.wakelockReleased(
				"pm.newWakeLock(1, \"t\").acquire();"),
				"with no assignment variable and no release() at all, the fallback does not suppress — fires");
	}
}
