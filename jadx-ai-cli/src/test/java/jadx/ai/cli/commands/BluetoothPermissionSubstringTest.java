package jadx.ai.cli.commands;

import org.junit.jupiter.api.Test;

import java.util.List;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Guards the exact-name Bluetooth permission inventory in {@link BluetoothScanCommand}.
 *
 * <p>{@code "BLUETOOTH"} is a SUBSTRING of {@code "BLUETOOTH_SCAN"} / {@code "BLUETOOTH_CONNECT"} /
 * {@code "BLUETOOTH_ADVERTISE"}, so the old {@code manifest.contains("BLUETOOTH")} falsely inventoried
 * a modern Android 12+ BLE app (which only declares BLUETOOTH_SCAN/CONNECT, NOT the legacy
 * android.permission.BLUETOOTH) as also declaring the legacy permission. The fix matches declared
 * permissions by their exact short name (suffix after the last dot). (33rd audit dimension — substring FP.)
 */
class BluetoothPermissionSubstringTest {

	@Test
	void modernBleAppDoesNotInventLegacyBluetooth() {
		// A modern Android 12+ BLE app declares BLUETOOTH_SCAN + BLUETOOTH_CONNECT, NOT the legacy
		// android.permission.BLUETOOTH. The old `contains("BLUETOOTH")` matched the SCAN/CONNECT substring
		// and falsely inventoried BLUETOOTH. Exact-name matching must NOT.
		String manifest = "<manifest>"
				+ "<uses-permission android:name=\"android.permission.BLUETOOTH_SCAN\"/>"
				+ "<uses-permission android:name=\"android.permission.BLUETOOTH_CONNECT\"/>"
				+ "</manifest>";
		List<String> perms = BluetoothScanCommand.collectBluetoothPermissions(manifest);
		assertTrue(perms.contains("BLUETOOTH_SCAN"), "BLUETOOTH_SCAN must be inventoried");
		assertTrue(perms.contains("BLUETOOTH_CONNECT"), "BLUETOOTH_CONNECT must be inventoried");
		assertFalse(perms.contains("BLUETOOTH"),
				"legacy BLUETOOTH must NOT be inventoried (substring FP) — was never declared");
	}

	@Test
	void legacyAppInventsBluetoothAndAdmin() {
		// A legacy app (pre-Android 12) declares the real android.permission.BLUETOOTH + BLUETOOTH_ADMIN.
		String manifest = "<manifest>"
				+ "<uses-permission android:name=\"android.permission.BLUETOOTH\"/>"
				+ "<uses-permission android:name=\"android.permission.BLUETOOTH_ADMIN\"/>"
				+ "</manifest>";
		List<String> perms = BluetoothScanCommand.collectBluetoothPermissions(manifest);
		assertTrue(perms.contains("BLUETOOTH"), "legacy BLUETOOTH must be inventoried when actually declared");
		assertTrue(perms.contains("BLUETOOTH_ADMIN"), "BLUETOOTH_ADMIN must be inventoried");
		assertFalse(perms.contains("BLUETOOTH_SCAN"),
				"BLUETOOTH_SCAN must NOT be inventoried — substring of BLUETOOTH_SCAN is not BLUETOOTH");
	}

	@Test
	void advertiseAndConnectBothInventoredDistinctly() {
		// BLUETOOTH_ADVERTISE and BLUETOOTH_CONNECT are both present — both must be inventoried, and
		// neither must pull in BLUETOOTH (substring) or each other (distinct short names).
		String manifest = "<manifest>"
				+ "<uses-permission android:name=\"android.permission.BLUETOOTH_ADVERTISE\"/>"
				+ "<uses-permission android:name=\"android.permission.BLUETOOTH_CONNECT\"/>"
				+ "</manifest>";
		List<String> perms = BluetoothScanCommand.collectBluetoothPermissions(manifest);
		assertTrue(perms.contains("BLUETOOTH_ADVERTISE"));
		assertTrue(perms.contains("BLUETOOTH_CONNECT"));
		assertFalse(perms.contains("BLUETOOTH"));
		assertFalse(perms.contains("BLUETOOTH_SCAN"));
	}

	@Test
	void noBluetoothPermissionsReturnsEmpty() {
		String manifest = "<manifest>"
				+ "<uses-permission android:name=\"android.permission.INTERNET\"/>"
				+ "<uses-permission android:name=\"android.permission.ACCESS_FINE_LOCATION\"/>"
				+ "</manifest>";
		List<String> perms = BluetoothScanCommand.collectBluetoothPermissions(manifest);
		assertTrue(perms.isEmpty(), "no Bluetooth permissions declared → empty inventory");
	}
}
