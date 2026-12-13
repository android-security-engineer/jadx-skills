package jadx.ai.cli.commands;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.regex.Pattern;

import picocli.CommandLine.Command;
import picocli.CommandLine.Option;

import jadx.ai.cli.output.JsonOutput;
import jadx.api.JadxDecompiler;
import jadx.api.JavaClass;
import jadx.api.ResourceFile;

/**
 * Scans for Bluetooth capability use — a privacy and exfiltration surface (device discovery,
 * pairing, GATT data transfer) and a coarse-location side-channel historically (BLE scanning
 * before Android 12 needed no location permission). Covers {@link android.bluetooth.
 * BluetoothAdapter}/{@code BluetoothGatt}/{@code BluetoothServerSocket} and the BLE scan APIs
 * ({@code startScan / startLeScan / ScanCallback}), plus the manifest {@code BLUETOOTH_*
 * } permissions. Reports the scan/connect/data classes and whether the app pairs or accepts
 * inbound connections. MASVS MSTG-PRIVACY / MSTG-NETWORK. Distinct from {@code nfc-scan}
 * (near-field channel) and {@code network-traffic-scan} (IP traffic) — this is the
 * Bluetooth/BLE channel.
 *
 * <p>Returns {@code {findings, count, highSeverityCount, usesBluetooth, bleScan,
 * acceptsConnections, bluetoothPermissions}}.
 */
@Command(name = "bluetooth-scan",
		description = "Scan for Bluetooth capability (adapter/gatt/socket, BLE scan, BLUETOOTH_* permissions)")
public class BluetoothScanCommand extends AbstractCommand {

	@Option(names = { "-p", "--package" }, description = "Only scan classes under this package prefix")
	protected String packageFilter;

	@Option(names = { "--limit" }, description = "Maximum number of findings", defaultValue = "200")
	protected int limit = 200;

	// Gate: only scan classes that touch any Bluetooth concept. Includes the folded STRING-LITERAL value
	// of Context.BLUETOOTH_SERVICE (88th audit dim): Context.BLUETOOTH_SERVICE is a `static final String`
	// whose value is the lowercase "bluetooth", and javac folds the field reference at the call site — so
	// jadx renders `ctx.getSystemService(Context.BLUETOOTH_SERVICE)` as `ctx.getSystemService("bluetooth")`
	// (verified vs real javac→d8→jadx on BtProbe). Without the "bluetooth" arm, the gate missed a class
	// that obtains its BluetoothAdapter via getSystemService("bluetooth") — a common, legal pattern — and
	// the whole class was skipped (usesBluetooth stayed false, no bt_adapter_init finding).
	// Package-private for testing (88th audit dim): the gate's "bluetooth" arm is the FP/FN-critical surface —
	// a test mirrors it to assert the folded-literal form passes the gate while an unrelated literal does
	// not pass the bt_adapter_init RULE (which requires the getSystemService( call form).
	static final Pattern BT_MARKER = Pattern.compile(
			"BluetoothAdapter|BluetoothGatt|BluetoothDevice|BluetoothSocket|BluetoothServerSocket|"
					+ "BluetoothManager|BluetoothLeScanner|startLeScan|startScan|ScanCallback|android\\.bluetooth|"
					+ "\"bluetooth\"");

	// bt_adapter_init rule pattern (88th audit dim): the middle arm matches the folded STRING-LITERAL form of
	// Context.BLUETOOTH_SERVICE — `getSystemService("bluetooth")` (javac folds the static-final-String field
	// reference at the call site; verified vs real javac→d8→jadx on BtProbe). The old rule had only
	// `getSystemService\s*\(.*BLUETOOTH` (the identifier arm, which matches the SOURCE form
	// `getSystemService(Context.BLUETOOTH_SERVICE)` but NOT the folded `"bluetooth"` form — the value is
	// lowercase, the identifier is uppercase). Package-private so a test can mirror the three arms
	// (getDefaultAdapter identifier / folded "bluetooth" literal / BLUETOOTH identifier) and assert the
	// folded form fires while an unrelated `"bluetooth"` log-tag literal does NOT (the rule requires the
	// getSystemService( call form, not just the bare literal — that distinction is the FP guard).
	static final Pattern BT_ADAPTER_INIT = Pattern.compile(
			"BluetoothAdapter\\.getDefaultAdapter\\s*\\(|getSystemService\\s*\\(\\s*\"bluetooth\"\\s*\\)|getSystemService\\s*\\(.*BLUETOOTH");

	private static final class Rule {
		final Pattern pattern;
		final String kind;
		final String severity;
		final String detail;

		Rule(String regex, String kind, String severity, String detail) {
			this.pattern = Pattern.compile(regex);
			this.kind = kind;
			this.severity = severity;
			this.detail = detail;
		}

		// Pattern overload — used by the bt_adapter_init rule so it can share a package-private Pattern
		// constant (BT_ADAPTER_INIT) that a test mirrors (88th audit dim).
		Rule(Pattern pattern, String kind, String severity, String detail) {
			this.pattern = pattern;
			this.kind = kind;
			this.severity = severity;
			this.detail = detail;
		}
	}

	private static final List<Rule> RULES = List.of(
			new Rule("startLeScan\\s*\\(|startScan\\s*\\(|\\.startScan\\s*\\(",
					"bt_ble_scan", "medium",
					"BLE scan (startLeScan / BluetoothLeScanner.startScan) — discovers nearby Bluetooth beacons; pre-Android 12 this was a coarse-location side-channel needing no location permission"),
			new Rule("BluetoothGatt|connectGatt\\s*\\(|\\.connect\\s*\\(.*Bluetooth|discoverServices\\s*\\(",
					"bt_gatt_connect", "medium",
					"BluetoothGatt connect/discoverServices — connects to a GATT server device and enumerates services/characteristics (read/write data over BLE)"),
			new Rule("writeCharacteristic\\s*\\(|readCharacteristic\\s*\\(|onCharacteristicChanged",
					"bt_gatt_io", "medium",
					"BluetoothGatt write/readCharacteristic — data transfer over BLE; verify the characteristic is not exfiltrating sensitive data"),
			new Rule("listenUsingRfcommWithServiceRecord\\s*\\(|listenUsing\\s*\\w+\\s*\\(|BluetoothServerSocket",
					"bt_accept_connection", "high",
					"BluetoothServerSocket / listenUsing* — accepts inbound Bluetooth connections; an externally-reachable server surface over the Bluetooth channel"),
			new Rule("createRfcommSocketToServiceRecord\\s*\\(|BluetoothSocket|\\.connect\\s*\\(.*Socket",
					"bt_connect", "medium",
					"BluetoothSocket connect — opens an RFCOMM/L2CAP channel to a peer device; pairing + data exfiltration path"),
			new Rule("startDiscovery\\s*\\(|getBondedDevices\\s*\\(|getBondedDevice",
					"bt_discovery", "low",
					"BluetoothAdapter.startDiscovery / getBondedDevices — enumerates discoverable and already-paired devices (privacy: device fingerprint)"),
			new Rule(BT_ADAPTER_INIT,
					"bt_adapter_init", "low",
					"Obtains the BluetoothAdapter — the entry point for any Bluetooth operation; corroborates an active (not just imported) Bluetooth flow"));

	@Override
	protected void applyArgs(Map<String, Object> args) {
		this.packageFilter = (String) args.get("package");
		if (args.containsKey("limit") && args.get("limit") != null) {
			this.limit = ((Number) args.get("limit")).intValue();
		}
	}

	@Override
	protected Object execute(JadxDecompiler decompiler) throws Exception {
		List<Map<String, Object>> findings = new ArrayList<>();
		int highSeverityCount = 0;
		boolean usesBluetooth = false;
		boolean bleScan = false;
		boolean acceptsConnections = false;
		List<String> bluetoothPermissions = new ArrayList<>();

		String manifest = loadManifest(decompiler);
		if (manifest != null) {
			bluetoothPermissions.addAll(collectBluetoothPermissions(manifest));
		}

		for (JavaClass cls : decompiler.getClasses()) {
			if (findings.size() >= limit) {
				break;
			}
			String fullName = cls.getFullName();
			if (packageFilter != null && !fullName.startsWith(packageFilter)) {
				continue;
			}
			String code;
			try {
				code = cls.getCode();
			} catch (Exception e) {
				continue;
			}
			if (code == null || code.isEmpty() || !BT_MARKER.matcher(code).find()) {
				continue;
			}
			usesBluetooth = true;

			String[] lines = code.split("\n", -1);
			for (int i = 0; i < lines.length && findings.size() < limit; i++) {
				String line = lines[i];
				for (Rule r : RULES) {
					if (!r.pattern.matcher(line).find()) {
						continue;
					}
					findings.add(finding(fullName, i + 1, r.kind, r.severity, r.detail));
					if ("high".equals(r.severity)) {
						highSeverityCount++;
					}
					if ("bt_ble_scan".equals(r.kind)) {
						bleScan = true;
					}
					if ("bt_accept_connection".equals(r.kind)) {
						acceptsConnections = true;
					}
					break;
				}
			}
		}

		Map<String, Object> data = new LinkedHashMap<>();
		data.put("findings", findings);
		data.put("count", findings.size());
		data.put("highSeverityCount", highSeverityCount);
		data.put("usesBluetooth", usesBluetooth);
		data.put("bleScan", bleScan);
		data.put("acceptsConnections", acceptsConnections);
		data.put("bluetoothPermissions", bluetoothPermissions);
		data.put("truncated", findings.size() >= limit);
		return JsonOutput.ok(data);
	}

	private static Map<String, Object> finding(String cls, int line, String kind, String severity, String detail) {
		Map<String, Object> f = new LinkedHashMap<>();
		f.put("kind", kind);
		f.put("severity", severity);
		f.put("className", cls);
		f.put("lineNumber", line);
		f.put("detail", detail);
		return f;
	}

	/**
	 * Collect declared Bluetooth-family permissions from the manifest, matching by EXACT short name
	 * (suffix after the last dot) rather than bare {@code manifest.contains("BLUETOOTH")}. "BLUETOOTH" is
	 * a SUBSTRING of "BLUETOOTH_SCAN"/"BLUETOOTH_CONNECT"/"BLUETOOTH_ADVERTISE", so a modern Android 12+ BLE
	 * app that only declares BLUETOOTH_SCAN/CONNECT was falsely inventoried as also declaring the legacy
	 * android.permission.BLUETOOTH. {@link jadx.ai.cli.util.ManifestUtil#extractPermissions} returns the
	 * full declared names (android.permission.X); we match the exact suffix. Package-private for testing.
	 * (33rd audit dimension — substring permission FP.)
	 */
	static java.util.List<String> collectBluetoothPermissions(String manifest) {
		java.util.List<String> out = new java.util.ArrayList<>();
		if (manifest == null) {
			return out;
		}
		java.util.List<String> declared = jadx.ai.cli.util.ManifestUtil.extractPermissions(manifest);
		for (String perm : new String[] { "BLUETOOTH", "BLUETOOTH_ADMIN", "BLUETOOTH_CONNECT",
				"BLUETOOTH_SCAN", "BLUETOOTH_ADVERTISE" }) {
			for (String declaredPerm : declared) {
				int dot = declaredPerm.lastIndexOf('.');
				String shortName = dot >= 0 ? declaredPerm.substring(dot + 1) : declaredPerm;
				if (shortName.equals(perm)) {
					out.add(perm);
					break;
				}
			}
		}
		return out;
	}

	private static String loadManifest(JadxDecompiler decompiler) {
		for (ResourceFile res : decompiler.getResources()) {
			String name = res.getOriginalName();
			if (name != null && name.replace('\\', '/').endsWith("AndroidManifest.xml")) {
				try {
					return res.loadContent().getText().toString();
				} catch (Exception e) {
					return null;
				}
			}
		}
		return null;
	}

	@Override
	protected String getDaemonCommandName() {
		return "bluetooth-scan";
	}

	@Override
	protected Map<String, Object> buildDaemonArgs() {
		Map<String, Object> args = new HashMap<>();
		if (packageFilter != null) {
			args.put("package", packageFilter);
		}
		args.put("limit", limit);
		return args;
	}
}
