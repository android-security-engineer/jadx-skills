package jadx.ai.cli.commands;

import java.util.regex.Pattern;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Guards the 88th audit dimension (constant-fold sweep — the {@code static final String} field-fold family,
 * batch-31's sibling): {@link BluetoothScanCommand}'s adapter-init detection keyed on the
 * {@code Context.BLUETOOTH_SERVICE} <em>identifier</em> ({@code getSystemService(.*BLUETOOTH)}), but
 * {@code Context.BLUETOOTH_SERVICE} is a {@code static final String} whose VALUE is the lowercase
 * {@code "bluetooth"} — and javac folds the field reference at the call site, so jadx renders
 * {@code ctx.getSystemService(Context.BLUETOOTH_SERVICE)} as {@code ctx.getSystemService("bluetooth")}
 * (verified vs real javac→d8→jadx on {@code BtProbe}). The uppercase identifier arm did NOT match the
 * lowercase folded literal, so a class that obtains its BluetoothAdapter via
 * {@code getSystemService("bluetooth")} — a common, legal pattern — was a silent FN: the BT_MARKER gate
 * skipped the whole class ({@code usesBluetooth} stayed false) and no {@code bt_adapter_init} finding fired.
 *
 * <p><b>Fix.</b> The {@link BluetoothScanCommand#BT_MARKER} gate adds the {@code "bluetooth"} folded arm
 * (so the class is no longer skipped — it genuinely touches a Bluetooth concept), and the
 * {@link BluetoothScanCommand#BT_ADAPTER_INIT} rule adds a {@code getSystemService\s*\(\s*"bluetooth"\s*\)}
 * arm (the folded-literal form). The identifier arm is kept for non-d8 toolchains that preserve the
 * source form. Verified post-fix: BtProbe ({@code getSystemService("bluetooth")}) → {@code bt_adapter_init}/low,
 * {@code usesBluetooth=true} (0→1); BtTp ({@code BluetoothAdapter.getDefaultAdapter()}) → still fires (no
 * regression); BtFp (a bare {@code "bluetooth"} log-tag string, NO {@code getSystemService} call) →
 * {@code usesBluetooth=true} (the class DOES mention Bluetooth) but NO {@code bt_adapter_init} finding
 * (the rule requires the {@code getSystemService(} call form — the FP guard).
 *
 * <p>NOTE the related-but-distinct folded literals verified in the same probe run:
 * {@code Intent.ACTION_BOOT_COMPLETED} → {@code "android.intent.action.BOOT_COMPLETED"} (the
 * {@code BOOT_COMPLETED} identifier is a SUBSTRING of the folded value, so the existing alarm-wakelock
 * {@code BOOT_COMPLETED} arm already matches it — NO FN, verified); {@code Telephony.Sms.Intents
 * .SMS_RECEIVED_ACTION} → {@code "android.provider.Telephony.SMS_RECEIVED"} (same substring situation —
 * the {@code SMS_RECEIVED} identifier arm already matches; the otp-interception 0-finding on the probe
 * was due to a missing {@code getMessageBody} cofactor, NOT the fold); {@code Sensor.TYPE_ACCELEROMETER}
 * → {@code 1} (the {@code getDefaultSensor\s*\(} method-name arm matches regardless of the argument —
 * NO FN). The Bluetooth {@code "bluetooth"} case is the ONLY one where the folded value's CASE differs
 * from the identifier, breaking the substring-overlap that rescues the others — hence the only real FN.
 */
class BluetoothServiceStringFoldFnTest {

	// === the FN: getSystemService("bluetooth") — the folded literal form of Context.BLUETOOTH_SERVICE ===

	@Test
	void foldedBluetoothServiceLiteralPassesGate() {
		// The real jadx-decompiled BtProbe form: ctx.getSystemService("bluetooth"). The "bluetooth" arm of
		// BT_MARKER MUST match — was the FN root cause (the class was skipped by the gate entirely).
		String decompiledLine = "        return context.getSystemService(\"bluetooth\");";
		assertTrue(BluetoothScanCommand.BT_MARKER.matcher(decompiledLine).find(),
				"the folded \"bluetooth\" literal MUST pass the BT_MARKER gate — was the silent FN root cause "
						+ "(the class was skipped, usesBluetooth stayed false)");
	}

	@Test
	void foldedBluetoothServiceLiteralFiresAdapterInitRule() {
		// The folded form getSystemService("bluetooth") MUST fire the bt_adapter_init rule's middle arm.
		String decompiledLine = "        return context.getSystemService(\"bluetooth\");";
		assertTrue(BluetoothScanCommand.BT_ADAPTER_INIT.matcher(decompiledLine).find(),
				"getSystemService(\"bluetooth\") MUST fire bt_adapter_init — the folded-literal arm was the fix");
	}

	@Test
	void oldIdentifierArmDoesNotMatchFoldedLowercaseLiteral() {
		// Confirms WHY the old rule FP'd-as-FN: the old `getSystemService\s*\(.*BLUETOOTH` arm keys on the
		// UPPERCASE identifier, but the folded value is lowercase "bluetooth" — case mismatch → no match.
		// Only the new folded-literal arm recovers it.
		Pattern oldIdentifierArm = Pattern.compile("getSystemService\\s*\\(.*BLUETOOTH");
		assertFalse(oldIdentifierArm.matcher("getSystemService(\"bluetooth\")").find(),
				"the old uppercase-BLUETOOTH identifier arm must NOT match the lowercase folded literal — "
						+ "case mismatch was the FN root cause");
	}

	// === the TPs still fire (no FN regression on the other arms) ===

	@Test
	void getDefaultAdapterIdentifierArmStillFires() {
		// TP control (verified vs real javac→d8→jadx on BtTp): BluetoothAdapter.getDefaultAdapter() is a
		// method call jadx preserves verbatim — the first arm must still fire.
		String line = "        return BluetoothAdapter.getDefaultAdapter();";
		assertTrue(BluetoothScanCommand.BT_ADAPTER_INIT.matcher(line).find(),
				"BluetoothAdapter.getDefaultAdapter() MUST still fire (no regression on the identifier arm)");
	}

	@Test
	void sourceFormGetSystemServiceContextBluetoothStillFires() {
		// Robustness: a non-d8 toolchain that preserves the source form getSystemService(Context.BLUETOOTH_SERVICE)
		// still fires via the third (uppercase-identifier) arm.
		String line = "        return ctx.getSystemService(Context.BLUETOOTH_SERVICE);";
		assertTrue(BluetoothScanCommand.BT_ADAPTER_INIT.matcher(line).find(),
				"the source-form getSystemService(Context.BLUETOOTH_SERVICE) MUST still fire via the "
						+ "uppercase-identifier arm (kept for non-d8 toolchains)");
	}

	// === the FP guard: a bare "bluetooth" literal that is NOT a getSystemService call must NOT fire ===

	@Test
	void bareBluetoothLogTagLiteralDoesNotFireAdapterInit() {
		// FP control (verified vs BtFp): a class whose ONLY "bluetooth" mention is a log-tag string constant
		// passes the BT_MARKER gate (it DOES touch a Bluetooth concept — a tag) but MUST NOT fire the
		// bt_adapter_init RULE, because the rule requires the getSystemService( call form, not just the bare
		// literal. This is the FP-amplifier guard: the gate loosened to "bluetooth" must not make every
		// log-tag class invent a BluetoothAdapter finding.
		String logTagLine = "    private static final String TAG = \"bluetooth\";";
		assertTrue(BluetoothScanCommand.BT_MARKER.matcher(logTagLine).find(),
				"a \"bluetooth\" log tag passes the gate (the class touches a Bluetooth concept) — acceptable");
		assertFalse(BluetoothScanCommand.BT_ADAPTER_INIT.matcher(logTagLine).find(),
				"a bare \"bluetooth\" log-tag literal (no getSystemService call) MUST NOT fire bt_adapter_init — "
						+ "the rule requires the getSystemService( call form (the FP guard)");
	}

	@Test
	void getSystemServiceWithUnrelatedStringDoesNotFire() {
		// A getSystemService call for a NON-bluetooth service (e.g. "window" / "alarm" / "wifi") must NOT
		// fire the bluetooth adapter-init rule — the folded-literal arm is value-specific to "bluetooth".
		assertFalse(BluetoothScanCommand.BT_ADAPTER_INIT
						.matcher("return ctx.getSystemService(\"window\");").find(),
				"getSystemService(\"window\") must NOT fire the bluetooth adapter-init rule (wrong service)");
		assertFalse(BluetoothScanCommand.BT_ADAPTER_INIT
						.matcher("return ctx.getSystemService(\"alarm\");").find(),
				"getSystemService(\"alarm\") must NOT fire the bluetooth adapter-init rule (wrong service)");
	}

	// === null / edge robustness ===

	@Test
	void nullOrEmptyDoesNotFire() {
		assertFalse(BluetoothScanCommand.BT_MARKER.matcher("").find(),
				"empty code must not pass the gate");
		assertFalse(BluetoothScanCommand.BT_ADAPTER_INIT.matcher("").find(),
				"empty code must not fire the rule");
		assertFalse(BluetoothScanCommand.BT_MARKER.matcher("public class X { int x = 1; }").find(),
				"a class with no Bluetooth concept must not pass the gate");
	}
}
