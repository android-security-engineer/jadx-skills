package jadx.ai.cli.commands;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.TreeSet;
import java.util.regex.Pattern;

import picocli.CommandLine.Command;
import picocli.CommandLine.Option;

import jadx.ai.cli.output.JsonOutput;
import jadx.api.JadxDecompiler;
import jadx.api.JavaClass;

/**
 * Data-residue scanner — MASVS MSTG-STORAGE-8.
 * Native: reads jadx's parsed model, no external tool.
 *
 * <p>Detects data that persists after app uninstall: external storage writes,
 * SD card files, AccountManager account registration, ContentProvider data
 * not cleared on delete, and shared-external IDs. Distinct from
 * {@code storage-scan} (generic insecure storage) and {@code privacy-scan}
 * (PII collection) — this scanner focuses on <b>data that survives uninstall</b>.
 *
 * <p>Categories (first-match-wins per line, ONE/class per kind):
 * <ul>
 *   <li>{@code external_storage_write} — getExternalStorageDirectory /
 *       getExternalFilesDir / Environment.getExternalStoragePublicDirectory —
 *       files written to shared external storage survive uninstall</li>
 *   <li>{@code sdcard_direct} — Direct /sdcard/ or /mnt/sdcard/ path —
 *       bypasses Android's per-app external storage sandbox</li>
 *   <li>{@code account_manager_register} — AccountManager.addAccountExplicitly —
 *       registered accounts survive uninstall and leak credentials</li>
 *   <li>{@code content_provider_residue} — ContentProvider with insert/update but
 *       no delete — data added to provider is never cleaned up on uninstall</li>
 *   <li>{@code clipboard_sensitive} — ClipboardManager.setPrimaryClip with
 *       sensitive data — clipboard contents persist across app lifecycle</li>
 *   <li>{@code shared_user_id} — android:sharedUserId in manifest — data shared
 *       with other apps via shared UID survives uninstall</li>
 * </ul>
 *
 * Returns {@code {findings:[{kind,severity,className,lineNumber,detail}], count,
 * highSeverityCount, hasExternalStorageWrite, hasAccountRegister, truncated}}.
 */
@Command(name = "data-residue-scan",
		description = "Detect data surviving app uninstall (MASVS MSTG-STORAGE-8): external storage writes, SD card paths, AccountManager registration, ContentProvider residue, clipboard sensitive data, sharedUserId")
public class DataResidueScanCommand extends AbstractCommand {

	@Option(names = { "-p", "--package" }, description = "Only scan classes under this package prefix")
	protected String packageFilter;

	@Option(names = { "--limit" }, description = "Maximum number of findings", defaultValue = "200")
	protected int limit = 200;

	/**
	 * Gate: only scan classes with data-residue markers. Kept in sync with the RULES set — every rule's
	 * anchor must appear here or a class exercising only that rule is skipped at the gate and the
	 * finding is silently dropped. {@code /storage/emulated/0/} (the {@code sdcard_direct} rule) is the
	 * modern default external-storage path and can appear hard-coded in a class with NO
	 * {@code getExternalStorage*}/{@code Environment} call — so a pure path-literal class was skipped
	 * and {@code sdcard_direct} never fired. Package-private so a test can assert the gate covers it.
	 */
	static final Pattern RESIDUE_MARKER = Pattern.compile(
			"getExternalStorage|getExternalFilesDir|getExternalCacheDir|"
					+ "/sdcard/|/mnt/sdcard|/storage/emulated|Environment\\.getExternal|"
					+ "AccountManager|addAccountExplicitly|"
					+ "ClipboardManager|setPrimaryClip|"
					+ "ContentProvider|insert|update|delete|"
					+ "sharedUserId|sharedUserLabel");

	// Package-private for the per-kind-dedup unit test (28th audit dim) to mirror the per-line loop.
	static final Pattern EXTERNAL_STORAGE = Pattern.compile(
			"getExternalStorageDirectory|getExternalFilesDir|getExternalCacheDir|"
					+ "getExternalStoragePublicDirectory|Environment\\.getExternal|"
					+ "isExternalStorageEmulated|isExternalStorageRemovable");
	private static final Pattern SDCARD_DIRECT = Pattern.compile(
			"/sdcard/|/mnt/sdcard/|/storage/emulated/0/|"
					+ "\"/sdcard|\"/mnt/sdcard|\"/storage/emulated");
	private static final Pattern ACCOUNT_MANAGER = Pattern.compile(
			"AccountManager|addAccountExplicitly|getAccounts|"
					+ "Account\\s*\\(\\s*\"|AccountAuthenticator|"
					+ "AbstractAccountAuthenticator");
	private static final Pattern CLIPBOARD_SENSITIVE = Pattern.compile(
			"ClipboardManager|setPrimaryClip|ClipData\\.newPlainText|"
					+ "clipboardManager\\.setPrimaryClip|"
					+ "ClipData\\.newRawUri|ClipData\\.newIntent");
	private static final Pattern SHARED_USER_ID = Pattern.compile(
			"sharedUserId|sharedUserLabel|android:sharedUserId");

	/**
	 * A ContentProvider class — either {@code extends ContentProvider} or it declares the canonical
	 * ContentProvider method signatures ({@code query(Uri,…)}, {@code getType(Uri)}, {@code insert(Uri,…)}).
	 * Scoping {@code insert}/{@code update} to a provider class avoids flagging every SQLiteDatabase
	 * call site that happens to lack a {@code delete}. Package-private for the residue test.
	 */
	static final Pattern CONTENT_PROVIDER_MARKER = Pattern.compile(
			"extends\\s+ContentProvider|"
					+ "(?:public|protected|private)?\\s*Cursor\\s+query\\s*\\(\\s*Uri|"
					+ "(?:public|protected|private)?\\s+String\\s+getType\\s*\\(\\s*Uri|"
					+ "(?:public|protected|private)?\\s+Uri\\s+insert\\s*\\(\\s*Uri");
	/** A write operation on the provider (insert or update). */
	static final Pattern PROVIDER_WRITE = Pattern.compile("\\binsert\\s*\\(|\\bupdate\\s*\\(");
	/** A delete operation on the provider — its presence means data IS cleaned up. */
	static final Pattern PROVIDER_DELETE = Pattern.compile("\\bdelete\\s*\\(");

	/**
	 * True iff the class is a ContentProvider that writes (insert/update) but never deletes — data
	 * added to the provider is never cleaned up and survives uninstall. Package-private for testing.
	 *
	 * <p>All three gates matched OUTSIDE string literals (79th audit dim): the bare
	 * {@code .matcher(code).find()} on CONTENT_PROVIDER_MARKER / PROVIDER_WRITE / PROVIDER_DELETE matched
	 * tokens inside a STRING LITERAL. The {@code hasDelete} gate is a SUPPRESSION gate — a doc/todo string
	 * like {@code "todo: call repository.delete(TABLE, where, args) in cleanup"} set {@code hasDelete=true}
	 * → {@code !hasDelete} false → the real {@code content_provider_residue}/medium finding was SWALLOWED
	 * (silent FN, verified vs real javac→d8→jadx probe+ctrl). The {@code hasWrite} gate (detection) had the
	 * converse FP. jadx PRESERVES string-literal values; routing all three through
	 * {@link jadx.ai.cli.util.CodeScanUtil#sinkOutsideStrings} tests CODE spans only.
	 */
	static boolean contentProviderResidueSignal(String code) {
		if (code == null || code.isEmpty()) {
			return false;
		}
		boolean isProvider = jadx.ai.cli.util.CodeScanUtil.sinkOutsideStrings(code, CONTENT_PROVIDER_MARKER);
		boolean hasWrite = jadx.ai.cli.util.CodeScanUtil.sinkOutsideStrings(code, PROVIDER_WRITE);
		boolean hasDelete = jadx.ai.cli.util.CodeScanUtil.sinkOutsideStrings(code, PROVIDER_DELETE);
		return isProvider && hasWrite && !hasDelete;
	}

	private static final class Rule {
		final Pattern pattern;
		final String kind;
		final String severity;
		final String detail;
		Rule(Pattern pattern, String kind, String severity, String detail) {
			this.pattern = pattern;
			this.kind = kind;
			this.severity = severity;
			this.detail = detail;
		}
	}

	private static final Rule[] RULES = {
		new Rule(SDCARD_DIRECT, "sdcard_direct", "high",
				"Direct /sdcard/ path — bypasses Android's per-app external storage sandbox; "
						+ "files persist after uninstall and are accessible to any app with "
						+ "storage permission"),
		new Rule(ACCOUNT_MANAGER, "account_manager_register", "high",
				"AccountManager usage — registered accounts survive uninstall; credential "
						+ "data may leak to other apps or persist across reinstall"),
		new Rule(SHARED_USER_ID, "shared_user_id", "medium",
				"android:sharedUserId — data shared with other apps via shared UID; "
						+ "shared data survives uninstall of any single app in the group"),
		new Rule(EXTERNAL_STORAGE, "external_storage_write", "medium",
				"External storage write — files on external storage (getExternalStorageDirectory/"
						+ "getExternalFilesDir) persist after uninstall; use internal storage "
						+ "or encrypted storage for sensitive data"),
		new Rule(CLIPBOARD_SENSITIVE, "clipboard_sensitive", "info",
				"ClipboardManager usage — clipboard contents persist across app lifecycle "
						+ "and are readable by any app with clipboard access; avoid putting "
						+ "sensitive data (passwords, tokens) in clipboard"),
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
		boolean hasExternalStorageWrite = false;
		boolean hasAccountRegister = false;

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
			if (code == null || code.isEmpty() || !RESIDUE_MARKER.matcher(code).find()) {
				continue;
			}

			// Per-line rule detection. Each line reports AT MOST one finding per kind, but the SAME kind on
			// DIFFERENT lines is reported per-occurrence — every external-storage write / residue point is an
			// independent exposure. The old per-CLASS-per-kind `TreeSet<String> reportedKinds` reported only
			// the first external_storage_write, so a class writing TWO external files reported only the first
			// — a silent FN on a second residue point. (28th audit dimension.)
			String[] lines = code.split("\n", -1);
			for (int i = 0; i < lines.length && findings.size() < limit; i++) {
				String line = lines[i];
				java.util.Set<String> reportedOnLine = new java.util.HashSet<>();
				for (Rule r : RULES) {
					if (reportedOnLine.contains(r.kind)) {
						continue;
					}
					if (r.pattern.matcher(line).find()) {
						findings.add(finding(r.kind, r.severity, fullName, i + 1, r.detail));
						reportedOnLine.add(r.kind);
						if ("high".equals(r.severity)) {
							highSeverityCount++;
						}
						if ("external_storage_write".equals(r.kind) || "sdcard_direct".equals(r.kind)) {
							hasExternalStorageWrite = true;
						}
						if ("account_manager_register".equals(r.kind)) {
							hasAccountRegister = true;
						}
					}
				}
			}

			// Class-level: a ContentProvider that writes (insert/update) but never deletes — the
			// content_provider_residue finding the class doc promises but RULES never emitted. Data
			// added to such a provider survives uninstall (the provider's rows are not cleaned up).
			if (findings.size() < limit && contentProviderResidueSignal(code)) {
				findings.add(finding("content_provider_residue", "medium", fullName, 0,
						"ContentProvider defines insert/update but no delete — data added to the "
								+ "provider is never cleaned up and survives uninstall; override "
								+ "delete() or clear rows in onUninstall / account-removal"));
			}
		}

		// Manifest: check for sharedUserId
		try {
			String manifest = jadx.ai.cli.util.ManifestUtil.loadManifestText(decompiler);
			if (manifest != null) {
				if (SHARED_USER_ID.matcher(manifest).find() && findings.stream()
						.noneMatch(f -> "shared_user_id".equals(f.get("kind")))) {
					findings.add(finding("shared_user_id", "medium", "AndroidManifest.xml", 0,
							"android:sharedUserId in manifest — data shared with other apps "
									+ "via shared UID persists after uninstall"));
					highSeverityCount++; // not high but counted
				}
			}
		} catch (Exception ignored) {
			// manifest may not be available
		}

		Map<String, Object> data = new LinkedHashMap<>();
		data.put("findings", findings);
		data.put("count", findings.size());
		data.put("highSeverityCount", highSeverityCount);
		data.put("hasExternalStorageWrite", hasExternalStorageWrite);
		data.put("hasAccountRegister", hasAccountRegister);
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
		return "data-residue-scan";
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
