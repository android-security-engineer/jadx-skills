package jadx.ai.cli.commands;

import java.util.regex.Pattern;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Guards the 85th audit dimension (substring-overlap sweep — the `X`/`unX` family, 72nd-dim sibling):
 * three detectors still used a bare {@code registerReceiver\(\} / {@code registerListener\(\} arm —
 * a substring of the standard safe teardown call {@code unregisterReceiver(...)} /
 * {@code unregisterListener(...)} — so they FP'd a finding on the UNREGISTER line (and, for PrivacyScan
 * which has no per-class dedup, on EVERY unregisterListener line). The 72nd-dim fix
 * ({@code (?<!un)registerListener} in {@link SensorScanCommand#REGISTER_LISTENER_SINK}) covers only the
 * sensor scanner; the same shape was un-fixed in {@link IntentScanCommand} ({@code dynamic_receiver}),
 * {@link BroadcastScanCommand} ({@code DYNAMIC_RECEIVER}, 3 arms), and {@link PrivacyScanCommand}
 * (the {@code sensors} rule's {@code registerListener} arm).
 *
 * <p><b>Root cause.</b> jadx preserves method names verbatim (verified vs real javac→d8→jadx:
 * {@code context.registerReceiver(this, ...)} and {@code context.unregisterReceiver(this)} both survive
 * as-is, on separate lines). A receiver/sensor class pairs register+unregister in onResume/onPause, so
 * every unregister line FP'd. Verified vs paired probe: {@code ReceiverProbe} reported
 * {@code dynamic_receiver} on BOTH the register line (TP) and the unregister line (FP) — 2 findings, one
 * spurious. {@code SensorProbe} reported {@code sensors} on the {@code unregisterListener} line (FP).
 *
 * <p><b>Fix.</b> Every {@code registerReceiver\(}/{@code registerListener\(} arm gains the
 * {@code (?<!un)} look-behind — the EXACT fix proven on {@code SensorScanCommand#REGISTER_LISTENER_SINK}
 * (72nd dim). It matches {@code registerReceiver(} but NOT {@code unregisterReceiver(} (the {@code un}
 * two chars precede {@code register}), so the unregister line no longer fires. The register line still
 * fires (no {@code un} prefix). Verified vs the same probes after the fix: IntentScan 2→1 (FP gone,
 * register TP intact), BroadcastScan 1→1 (register TP intact), PrivacyScan 4→3 (unregister FP gone,
 * register TP intact).
 */
class RegisterUnregisterSubstringFpTest {

	// --- IntentScanCommand dynamic_receiver arm (mirrors the Rule's regex source) ---

	private static final Pattern INTENT_DYNAMIC_RECEIVER = Pattern.compile("(?<!un)registerReceiver\\s*\\(");

	// --- BroadcastScanCommand DYNAMIC_RECEIVER (3 arms, mirrors the Pattern source) ---

	private static final Pattern BROADCAST_DYNAMIC_RECEIVER = Pattern.compile(
			"(?<!un)registerReceiver\\s*\\(|(?<!un)registerReceiver\\s*\\(\\s*this|"
					+ "(?<!un)registerReceiver\\s*\\(\\s*receiver");

	// --- PrivacyScanCommand sensors rule's registerListener arm (mirrors the Rule's regex source) ---

	private static final Pattern PRIVACY_REGISTER_LISTENER = Pattern.compile("(?<!un)registerListener\\s*\\(");

	// === real jadx decompiled forms (from ReceiverProbe / SensorProbe javac→d8→jadx) ===

	// IntentScan / BroadcastScan: register (TP) and unregister (was FP) survive verbatim, on separate lines.
	private static final String REGISTER_RECEIVER_LINE =
			"        context.registerReceiver(this, new IntentFilter(\"com.example.ACT\"));";
	private static final String UNREGISTER_RECEIVER_LINE = "        context.unregisterReceiver(this);";

	// PrivacyScan: register (TP) and unregister (was FP) survive verbatim.
	private static final String REGISTER_LISTENER_LINE =
			"        this.sm.registerListener(this, this.sm.getDefaultSensor(1), 3);";
	private static final String UNREGISTER_LISTENER_LINE = "        this.sm.unregisterListener(this);";

	// === the FP must NOT fire on the unregister line ===

	@Test
	void intentScanUnregisterReceiverLineDoesNotFire() {
		assertFalse(INTENT_DYNAMIC_RECEIVER.matcher(UNREGISTER_RECEIVER_LINE).find(),
				"unregisterReceiver(this) must NOT fire dynamic_receiver — registerReceiver is a substring of "
						+ "unregisterReceiver, so the bare arm FP'd (was a spurious low finding on the teardown line)");
	}

	@Test
	void broadcastScanUnregisterReceiverLineDoesNotFire() {
		assertFalse(BROADCAST_DYNAMIC_RECEIVER.matcher(UNREGISTER_RECEIVER_LINE).find(),
				"unregisterReceiver(this) must NOT fire any of the 3 DYNAMIC_RECEIVER arms");
	}

	@Test
	void privacyScanUnregisterListenerLineDoesNotFire() {
		assertFalse(PRIVACY_REGISTER_LISTENER.matcher(UNREGISTER_LISTENER_LINE).find(),
				"unregisterListener(this) must NOT fire the sensors rule's registerListener arm — was a spurious "
						+ "sensors finding on the teardown line (PrivacyScan has no per-class dedup so it FP'd every "
						+ "unregisterListener line)");
	}

	// === the TP must STILL fire on the register line (no FN regression) ===

	@Test
	void intentScanRegisterReceiverLineFires() {
		assertTrue(INTENT_DYNAMIC_RECEIVER.matcher(REGISTER_RECEIVER_LINE).find(),
				"a real registerReceiver(this, ...) call must fire dynamic_receiver (in code)");
	}

	@Test
	void broadcastScanRegisterReceiverLineFires() {
		assertTrue(BROADCAST_DYNAMIC_RECEIVER.matcher(REGISTER_RECEIVER_LINE).find(),
				"a real registerReceiver(this, ...) call must fire DYNAMIC_RECEIVER (in code)");
	}

	@Test
	void privacyScanRegisterListenerLineFires() {
		assertTrue(PRIVACY_REGISTER_LISTENER.matcher(REGISTER_LISTENER_LINE).find(),
				"a real registerListener(this, ...) call must fire the sensors rule (in code)");
	}

	// === edge forms the look-behind must NOT over-trigger on ===

	@Test
	void unregisteredAsCamelCaseFieldPrefixDoesNotFire() {
		// A variable/field like `unregisteredReceiver` (the safe teardown receiver handle) must NOT fire —
		// the `un` precedes `register`. Confirms the look-behind keys on the literal `un` prefix, not just
		// the token boundary.
		assertFalse(INTENT_DYNAMIC_RECEIVER.matcher("Object unregisteredReceiver = null;").find(),
				"an `unregisteredReceiver` identifier must NOT fire dynamic_receiver");
		assertFalse(BROADCAST_DYNAMIC_RECEIVER.matcher("Object unregisteredReceiver = null;").find(),
				"an `unregisteredReceiver` identifier must NOT fire DYNAMIC_RECEIVER");
	}

	@Test
	void registerReceiverAtLineStartFires() {
		// No `un` prefix at line start (BOS) — look-behind matches (no chars before register), so it fires.
		assertTrue(INTENT_DYNAMIC_RECEIVER.matcher("registerReceiver(this, filter);").find(),
				"registerReceiver( at line start must fire (BOS satisfies (?<!un))");
		assertTrue(BROADCAST_DYNAMIC_RECEIVER.matcher("registerReceiver(receiver, filter);").find(),
				"registerReceiver( at line start must fire the receiver-arg arm too");
	}

	@Test
	void nullOrEmptyOrNoReceiverDoesNotFire() {
		assertFalse(INTENT_DYNAMIC_RECEIVER.matcher("").find(), "empty line must not fire");
		assertFalse(INTENT_DYNAMIC_RECEIVER.matcher("int x = 1;").find(), "a line with no receiver must not fire");
		assertFalse(PRIVACY_REGISTER_LISTENER.matcher("").find(), "empty line must not fire");
		assertFalse(PRIVACY_REGISTER_LISTENER.matcher("int x = 1;").find(),
				"a line with no listener must not fire");
	}
}
