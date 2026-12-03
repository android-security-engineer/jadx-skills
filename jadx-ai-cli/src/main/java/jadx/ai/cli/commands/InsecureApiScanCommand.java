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

/**
 * Insecure Android API usage scanner — MASVS MSTG-CODE-6.
 * Native: reads jadx's parsed model, no external tool.
 *
 * <p>A catch-all for unsafe Android API patterns not covered by the more specific scanners.
 * Each pattern represents a real-world vulnerability class observed in mobile security audits.
 *
 * <p>Categories (first-match-wins per line):
 * <ul>
 *   <li>{@code component_toggle} — {@code setComponentEnabledSetting} can dynamically enable/
 *       disable components, potentially bypassing permission checks</li>
 *   <li>{@code settings_secure_read} — {@code Settings.Secure/Settings.Global} reads device
 *       identifiers (ADB_ENABLED, INSTALL_NON_MARKET_APPS, USB_MASS_STORAGE_ENABLED)</li>
 *   <li>{@code device_admin_misuse} — {@code DevicePolicyManager} used to lock/wipe the device
 *       — verify it is a legitimate MDM/parental control app</li>
 *   <li>{@code usage_stats_spy} — {@code UsageStatsManager} queries app usage history —
 *       can surveil user behavior across all apps</li>
 *   <li>{@code keyguard_dismiss} — {@code KeyguardManager.dismissKeyguard} — bypasses the
 *       lock screen</li>
 *   <li>{@code package_install} — {@code PackageInstaller} / {@code ACTION_INSTALL_PACKAGE} —
 *       the app can install other APKs without user confirmation</li>
 *   <li>{@code device_identifier} — {@code Build.SERIAL} / {@code Settings.Secure.ANDROID_ID}
 *       / {@code getDeviceId()} — persistent device fingerprinting</li>
 * </ul>
 *
 * Returns {@code {findings:[{kind,severity,className,lineNumber,detail}], count,
 * highSeverityCount, truncated}}.
 */
@Command(name = "insecure-api-scan",
		description = "Detect insecure Android API usage (MASVS MSTG-CODE-6): component toggle, Settings.Secure reads, DevicePolicyManager misuse, UsageStatsManager surveillance, keyguard dismiss, package install, device identifiers. Catch-all for patterns not covered by specific scanners")
public class InsecureApiScanCommand extends AbstractCommand {

	@Option(names = { "-p", "--package" }, description = "Only scan classes under this package prefix")
	protected String packageFilter;

	@Option(names = { "--limit" }, description = "Maximum number of findings", defaultValue = "200")
	protected int limit = 200;

	/**
	 * Gate: only scan classes that touch potentially insecure APIs. Kept in sync with the RULES set —
	 * every rule's anchors must appear here or a class exercising only that rule is skipped at the gate
	 * and the finding is silently dropped. (This regressed for {@code getImei} — present in
	 * {@link #DEVICE_ID_REGEX} but absent here, so a pure {@code tm.getImei()} class was skipped — and
	 * for {@code queryUsageStats} / {@code DeviceAdminReceiver}.) Package-private so a test can assert
	 * the gate covers every rule anchor.
	 */
	static final Pattern API_MARKER = Pattern.compile(
			"setComponentEnabledSetting|Settings\\.Secure|Settings\\.Global|DevicePolicyManager|DeviceAdminReceiver|"
					+ "UsageStatsManager|queryUsageStats|dismissKeyguard|KeyguardManager|PackageInstaller|"
					+ "ACTION_INSTALL_PACKAGE|Build\\.SERIAL|Build\\.getSerial|ANDROID_ID|getDeviceId|getImei|"
					+ "getSubscriberId|getSimSerialNumber|getMeid|getIccSerialNumber|MediaDrm|"
					// Folded form of Intent.ACTION_INSTALL_PACKAGE — the identifier arm misses a legacy
					// startActivity(new Intent("android.intent.action.INSTALL_PACKAGE")) class that has no
					// PackageInstaller token, so the gate would skip the whole class. (19th audit dimension.)
					+ "getWidevineDeviceId|getPropertyMediaDrm|"
					+ "\"android\\.intent\\.action\\.INSTALL_PACKAGE\"");

	/**
	 * Persistent device-identifier APIs — {@code Build.SERIAL} (the deprecated field) AND its API 26+
	 * replacement {@code Build.getSerial()} (modern code calls the method; the field was deprecated in
	 * API 26). Both are abused for device fingerprinting (CWE-1039); Google Play restricts them.
	 * {@code getMeid()} (CDMA twin of {@code getImei()}) and {@code getIccSerialNumber()} (synonym of
	 * {@code getSimSerialNumber()}) are the same hardware-identifier class and were missing.
	 * {@code MediaDrm} Widevine device-unique IDs are a well-known fingerprinting fallback used to
	 * evade the ANDROID_ID/Serial restrictions. Package-private so a test can assert coverage.
	 */
	static final String DEVICE_ID_REGEX =
			"Build\\.SERIAL|Build\\.getSerial\\s*\\(|getDeviceId\\s*\\(|getImei\\s*\\(|getMeid\\s*\\(|"
					+ "getSubscriberId|getSimSerialNumber|getIccSerialNumber|"
					+ "Settings\\.Secure\\.getString.*android_id|ANDROID_ID|"
					+ "getWidevineDeviceId|getPropertyMediaDrm";

	/**
	 * The CODE-form arms of {@link #DEVICE_ID_REGEX} — method calls and bare identifiers ({@code Build.SERIAL},
	 * {@code ANDROID_ID}) that decompile in CODE, matched OUTSIDE string literals (81st audit dim). The bare
	 * {@code ANDROID_ID} identifier FP'd inside a doc string like {@code "avoid ANDROID_ID / getDeviceId for
	 * tracking"} — {@code device_identifier}/medium invented where no real device-id read exists. codeSink=true.
	 * NOTE: real {@code Settings.Secure.ANDROID_ID} access decompiles with the identifier FOLDED to the
	 * string-literal value {@code "android_id"} (verified vs real javac→d8→jadx), so the bare identifier is
	 * matched here ONLY on code that keeps it (non-d8 toolchains / a static-imported constant) — the folded
	 * form is caught by {@link #DEVICE_ID_STRING_VALUE_REGEX} below.
	 */
	static final String DEVICE_ID_CODE_REGEX =
			"Build\\.SERIAL|Build\\.getSerial\\s*\\(|getDeviceId\\s*\\(|getImei\\s*\\(|getMeid\\s*\\(|"
					+ "getSubscriberId|getSimSerialNumber|getIccSerialNumber|"
					+ "ANDROID_ID|"
					+ "getWidevineDeviceId|getPropertyMediaDrm";

	/**
	 * The string-VALUE arm of {@link #DEVICE_ID_REGEX} — {@code Settings.Secure.getString(..., "android_id")},
	 * where {@code Settings.Secure.ANDROID_ID} (a {@code static final String}) folds to the string-literal
	 * {@code "android_id"} in the decompiled output. This arm keys on that string-literal VALUE, so it MUST
	 * stay codeSink=false (plain find) — stripping strings would swallow the real {@code "android_id"} and FN
	 * a genuine device-id read (same algorithm-string-value trap as unsafe-encryption DES_USAGE 80th /
	 * command-injection SHELL/SU 68th). Package-private for testing.
	 */
	static final String DEVICE_ID_STRING_VALUE_REGEX = "Settings\\.Secure\\.getString.*android_id";

	private static final class Rule {
		final Pattern pattern;
		final String kind;
		final String severity;
		final String detail;
		/** True if this rule's arms are CODE-form tokens (method calls, identifiers) that must be matched
		 * OUTSIDE string literals (81st audit dim). False for rules that key on a string-literal VALUE
		 * (e.g. the {@code "android_id"} constant that {@code Settings.Secure.ANDROID_ID} folds to) — those
		 * must keep a plain find() because stripping strings would swallow the real match (FN). */
		final boolean codeSink;
		Rule(String regex, String kind, String severity, String detail) {
			this(regex, kind, severity, detail, false);
		}
		Rule(String regex, String kind, String severity, String detail, boolean codeSink) {
			this.pattern = Pattern.compile(regex);
			this.kind = kind;
			this.severity = severity;
			this.detail = detail;
			this.codeSink = codeSink;
		}
		Rule(Pattern pattern, String kind, String severity, String detail) {
			this(pattern, kind, severity, detail, false);
		}
		Rule(Pattern pattern, String kind, String severity, String detail, boolean codeSink) {
			this.pattern = pattern;
			this.kind = kind;
			this.severity = severity;
			this.detail = detail;
			this.codeSink = codeSink;
		}
		/** True if this rule fires on {@code line}. codeSink rules match CODE spans only (string literals
		 * excluded); string-VALUE rules match the whole line. */
		boolean matches(String line) {
			return codeSink
					? jadx.ai.cli.util.CodeScanUtil.sinkOutsideStringLiteral(line, pattern)
					: pattern.matcher(line).find();
		}
	}

	/**
	 * Keyguard-bypass API. {@code isKeyguardLocked()} was removed from this rule: it is a read-only
	 * boolean query ("is the keyguard currently showing?"), not a bypass — every app that checks
	 * lock state (e.g. to decide whether to show a lock-screen notification) was flagged
	 * {@code keyguard_dismiss} <b>high</b>. Only the dismiss APIs ({@code dismissKeyguard} /
	 * {@code requestDismissKeyguard}) actually bypass the lock. Package-private for testing.
	 */
	static final Pattern KEYGUARD_DISMISS = Pattern.compile("dismissKeyguard|requestDismissKeyguard");

	/**
	 * Package-install capability. {@code Intent.ACTION_INSTALL_PACKAGE} is a compile-time String
	 * constant that jadx folds to {@code "android.intent.action.INSTALL_PACKAGE"}, so
	 * {@code new Intent(Intent.ACTION_INSTALL_PACKAGE)} decompiles as
	 * {@code new Intent("android.intent.action.INSTALL_PACKAGE")} — the identifier vanishes. The
	 * identifier arms alone missed the legacy {@code startActivity(new Intent(ACTION_INSTALL_PACKAGE))}
	 * form (no PackageInstaller fallback). Package-private for testing (19th audit dimension).
	 */
	static final Pattern PACKAGE_INSTALL = Pattern.compile(
			"PackageInstaller|ACTION_INSTALL_PACKAGE|Intent\\.ACTION_INSTALL_PACKAGE|"
					+ "\"android\\.intent\\.action\\.INSTALL_PACKAGE\"");

	private static final Rule[] RULES = {
		new Rule("setComponentEnabledSetting", "component_toggle", "medium",
				"setComponentEnabledSetting() — can dynamically enable/disable components; "
						+ "could bypass permission checks or hide malicious components from the launcher"),
		new Rule("UsageStatsManager|queryUsageStats", "usage_stats_spy", "medium",
				"UsageStatsManager — queries app usage history; can surveil user behavior "
						+ "across all installed apps; verify this is a legitimate feature"),
		new Rule(KEYGUARD_DISMISS, "keyguard_dismiss", "high",
				"KeyguardManager.dismissKeyguard()/requestDismissKeyguard() — bypasses the lock "
						+ "screen; an app can dismiss the device lock without user authentication. "
						+ "(isKeyguardLocked() was removed — it is a read-only query, not a bypass)"),
		new Rule(PACKAGE_INSTALL,
				"package_install", "high",
				"PackageInstaller / ACTION_INSTALL_PACKAGE — the app can install other APKs; "
						+ "verify it does not silently install malware"),
		new Rule("DevicePolicyManager|DeviceAdminReceiver", "device_admin_misuse", "medium",
				"DevicePolicyManager / DeviceAdminReceiver — device administration capabilities; "
						+ "can lock screen, wipe data, set password policies; verify this is a legitimate "
						+ "MDM/parental control app, not ransomware"),
		// device_identifier is SPLIT into two rules of the same kind (81st audit dim): the CODE-form arms
		// (method calls / bare identifiers, codeSink=true — matched OUTSIDE string literals) and the
		// string-VALUE arm (Settings.Secure.ANDROID_ID folds to "android_id", codeSink=false — must keep
		// plain find or the folded value is stripped and a real read FNs). reportedKinds dedupes the kind,
		// so whichever arm matches first on a line reports once per class. The CODE arm comes first so a
		// real getDeviceId()/Build.SERIAL line reports via the CODE rule; a real folded "android_id" line
		// reports via the string-value rule (the CODE arm's bare ANDROID_ID won't match a folded string).
		new Rule(DEVICE_ID_CODE_REGEX, "device_identifier", "medium",
				"Persistent device identifier (Build.SERIAL / Build.getSerial() / ANDROID_ID / getDeviceId / "
						+ "getImei / getMeid / getSubscriberId / getSimSerialNumber / getIccSerialNumber / "
						+ "MediaDrm Widevine device ID) — enables device fingerprinting; Google Play restricts "
						+ "these APIs; MediaDrm is a common fallback to evade the restrictions; prefer instance "
						+ "IDs or advertising ID", true),
		new Rule(DEVICE_ID_STRING_VALUE_REGEX, "device_identifier", "medium",
				"Persistent device identifier (Settings.Secure.ANDROID_ID, folded to the \"android_id\" "
						+ "string literal) — enables device fingerprinting; Google Play restricts it; "
						+ "prefer instance IDs or advertising ID", false),
		new Rule("Settings\\.Secure|Settings\\.Global", "settings_secure_read", "info",
				"Settings.Secure / Settings.Global read — accesses device settings; verify "
						+ "the app does not read sensitive settings (ADB_ENABLED, "
						+ "INSTALL_NON_MARKET_APPS) for malicious purposes"),
	};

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
			if (code == null || code.isEmpty() || !API_MARKER.matcher(code).find()) {
				continue;
			}

			// Per-line rule detection. Each line reports AT MOST one finding per kind (first-match-wins
			// within a line via `break`), but the SAME kind on DIFFERENT lines is reported per-occurrence —
			// every insecure-API call is an independent point. The old per-CLASS-per-kind
			// `TreeSet<String> reportedKinds` reported only the first keyguard_dismiss in a class, so a class
			// calling requestDismissKeyguard() in TWO methods reported only the first (the 2nd was silently
			// dropped) — a silent high FN hiding an additional lock-screen bypass (101st audit dim, same family
			// as the 28th-dim SubprocessScan + 93rd-100th-dim per-class→per-line fixes). No class-scope
			// supplement gate here, so a per-line HashSet suffices (cleanest fix, like the 95th-dim
			// UnsafeEncryptionScan). The 81st-dim device_identifier split (CODE + string-value arms of the
			// SAME kind) still dedupes correctly: first-match-wins per line means whichever arm matches first
			// on a line reports ONCE for that line, and a 2nd device_identifier read on a DIFFERENT line
			// reports per-occurrence (correct — each identifier read is an independent fingerprinting point).
			String[] lines = code.split("\n", -1);
			for (int i = 0; i < lines.length && findings.size() < limit; i++) {
				String line = lines[i];
				java.util.Set<String> reportedOnLine = new java.util.HashSet<>();
				for (Rule r : RULES) {
					if (reportedOnLine.contains(r.kind)) {
						continue;
					}
					if (r.matches(line)) {
						findings.add(finding(r.kind, r.severity, fullName, i + 1, r.detail));
						reportedOnLine.add(r.kind);
						if ("high".equals(r.severity)) {
							highSeverityCount++;
						}
						break; // first matching rule wins per line
					}
				}
			}
		}

		Map<String, Object> data = new LinkedHashMap<>();
		data.put("findings", findings);
		data.put("count", findings.size());
		data.put("highSeverityCount", highSeverityCount);
		data.put("truncated", findings.size() >= limit);
		return JsonOutput.ok(data);
	}

	private static Map<String, Object> finding(String kind, String severity, String className, int line, String detail) {
		Map<String, Object> f = new LinkedHashMap<>();
		f.put("kind", kind);
		f.put("severity", severity);
		f.put("className", className);
		f.put("lineNumber", line);
		f.put("detail", detail);
		return f;
	}

	@Override
	protected String getDaemonCommandName() {
		return "insecure-api-scan";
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
