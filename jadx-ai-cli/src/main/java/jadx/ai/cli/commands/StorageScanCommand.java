package jadx.ai.cli.commands;

import java.util.ArrayList;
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
 * Scans decompiled code for insecure local data storage — the MASVS MSTG-STORAGE category, the
 * single most common real-world Android finding and one no other scanner here covers
 * ({@code manifest-audit} flags {@code allowBackup} at the app level, but never the in-code storage
 * sinks). Native capability: reads jadx's parsed model, no external tool.
 *
 * <p>Flags, per source line:
 * <ul>
 *   <li><b>World-accessible files</b> — {@code MODE_WORLD_READABLE}/{@code MODE_WORLD_WRITEABLE}
 *       passed to {@code openFileOutput}/{@code getSharedPreferences}/{@code openOrCreateDatabase}.
 *       Deprecated since API 17 precisely because any other app can read/clobber the data (high).</li>
 *   <li><b>Sensitive data on shared/external storage</b> — {@code getExternalStorageDirectory},
 *       {@code getExternalFilesDir}, {@code getExternalStoragePublicDirectory},
 *       {@code getExternalCacheDir}: world-readable on legacy devices, survives uninstall, not
 *       protected by the app sandbox (medium).</li>
 *   <li><b>Unencrypted SharedPreferences</b> — {@code getSharedPreferences}/{@code PreferenceManager}
 *       without the EncryptedSharedPreferences wrapper (info; downgraded when Jetpack Security is
 *       present in the class).</li>
 *   <li><b>Unencrypted SQLite</b> — {@code openOrCreateDatabase}/{@code SQLiteOpenHelper}/
 *       {@code SQLiteDatabase} without SQLCipher (info; downgraded when {@code net.sqlcipher} present).</li>
 *   <li><b>Temp files</b> — {@code File.createTempFile} (low; world-readable temp dir on some OEMs).</li>
 * </ul>
 *
 * Returns {@code {findings:[{kind,severity,className,lineNumber,detail}], count, usesEncryptedPrefs,
 * usesSqlCipher, truncated}}. The two booleans tell a reviewer at a glance whether the app even has
 * the secure-storage primitives available — an app with zero EncryptedSharedPreferences usage and a
 * dozen plain {@code getSharedPreferences} calls is a very different risk profile from one that has
 * adopted Jetpack Security everywhere.
 */
@Command(name = "storage-scan",
		description = "Scan code for insecure local data storage (MODE_WORLD_*, external storage, unencrypted SharedPreferences/SQLite)")
public class StorageScanCommand extends AbstractCommand {

	@Option(names = { "-p", "--package" }, description = "Only scan classes under this package prefix")
	protected String packageFilter;

	@Option(names = { "--limit" }, description = "Maximum number of findings", defaultValue = "300")
	protected int limit = 300;

	/** A single line-level rule: a compiled pattern plus how to report a match. */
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
	}

	private static final List<Rule> RULES = List.of(
			// MODE_WORLD_READABLE = 1 (static final int, folds to literal). Verified via javac→d8→jadx:
			// openFileOutput("f", MODE_WORLD_READABLE) -> openFileOutput("f", 1); same for getSharedPreferences /
			// openOrCreateDatabase. The bare identifier never appears in real decompiled output, so a
			// name-only Rule was a SILENT FN on high-severity world-readable storage. Call-context arms
			// (openFileOutput/getSharedPreferences/getDir/openOrCreateDatabase with mode 1|3) avoid false
			// positives on a bare `1` (which is also MODE_PRIVATE). Mirrors InsecureFileIoScan's arms +
			// adds openOrCreateDatabase (also folds, InsecureFileIoScan omits it).
			//
			// The `(?:1|3)` literal arms cannot cover a folded OR-combination with MODE_APPEND (63rd audit
			// dim, same family as the 59th-62nd-dim OR-combos): MODE_WORLD_READABLE(1) | MODE_APPEND(32768)
			// folds to 32769 — the token "1" does not appear as a standalone word in "32769" and `\b(?:1|3)\b`
			// does not match it, so `world_readable`/high was a SILENT FN on the (deprecated but still-seen
			// in legacy malware) "world-readable + append" form. The per-line bit-test supplement below
			// (fileModeCallHasWorldBit(line, READABLE_BIT)) covers the folded combo.
			new Rule("openFileOutput\\s*\\([^,]*,\\s*(?:1|3)\\b|getSharedPreferences\\s*\\([^,]*,\\s*(?:1|3)\\b|getPreferences\\s*\\(\\s*(?:1|3)\\b|getDir\\s*\\([^,]*,\\s*(?:1|3)\\b|openOrCreateDatabase\\s*\\([^,]*,\\s*(?:1|3)\\b|MODE_WORLD_READABLE", "world_readable", "high",
					"MODE_WORLD_READABLE — any app on the device can read this file/prefs/db (folds to 1)"),
			// MODE_WORLD_WRITEABLE = 2; mode 2 (WRITABLE), 3 (READABLE|WRITABLE). Folded combos with MODE_APPEND:
			// MODE_WORLD_WRITEABLE(2)|MODE_APPEND(32768) -> 32770; bit-test supplement covers it (63rd dim).
			new Rule("openFileOutput\\s*\\([^,]*,\\s*(?:2|3)\\b|getSharedPreferences\\s*\\([^,]*,\\s*(?:2|3)\\b|getPreferences\\s*\\(\\s*(?:2|3)\\b|getDir\\s*\\([^,]*,\\s*(?:2|3)\\b|openOrCreateDatabase\\s*\\([^,]*,\\s*(?:2|3)\\b|MODE_WORLD_WRITEABLE|MODE_WORLD_WRITABLE", "world_writable", "high",
					"MODE_WORLD_WRITEABLE — any app on the device can overwrite this file/prefs/db (folds to 2)"),
			new Rule("getExternalStorageDirectory\\(", "external_storage", "medium",
					"Writes to shared external storage (world-readable on legacy, survives uninstall, outside sandbox)"),
			new Rule("getExternalStoragePublicDirectory\\(", "external_storage", "medium",
					"Writes to public external storage directory (shared, not sandbox-protected)"),
			new Rule("getExternalFilesDir\\(", "external_storage", "low",
					"App-specific external storage — not sandbox-protected; avoid for sensitive data"),
			new Rule("getExternalCacheDir\\(", "external_storage", "low",
					"External cache dir — shared storage; do not cache sensitive data here"),
			new Rule("getSharedPreferences\\(|getPreferences\\s*\\(|PreferenceManager\\.getDefaultSharedPreferences\\(", "plaintext_prefs", "info",
					"SharedPreferences stored in plaintext — prefer EncryptedSharedPreferences for sensitive data"),
			new Rule("openOrCreateDatabase\\(|extends\\s+SQLiteOpenHelper|SQLiteDatabase\\.openDatabase\\(", "plaintext_db", "info",
					"Unencrypted SQLite database — prefer SQLCipher for sensitive data"),
			new Rule("File\\.createTempFile\\(", "temp_file", "low",
					"Temp file created — verify it holds no sensitive data and is deleted"));

	/** Presence of these in a class means the secure alternative is in play; downgrade noise. */
	private static final Pattern ENCRYPTED_PREFS_MARKER =
			Pattern.compile("EncryptedSharedPreferences|androidx\\.security\\.crypto|MasterKey");
	private static final Pattern SQLCIPHER_MARKER =
			Pattern.compile("net\\.sqlcipher|SQLiteDatabase\\.loadLibs|net/sqlcipher");

	/**
	 * The {@code MODE_WORLD_READABLE} bitmask (0x1). {@code MODE_WORLD_READABLE | MODE_APPEND} (1 | 32768) and
	 * similar OR-combinations of {@code static final int} file-mode constants are folded by javac into a SINGLE
	 * new decimal (e.g. 32769) whose value has the 0x1 bit set but is neither 1 nor 3 — so the Rule's
	 * {@code (?:1|3)} literal arms miss it (63rd audit dim, same family as the 59th-62nd-dim OR-combos).
	 * A file-mode call whose folded mode value has this bit set IS world-readable. Package-private for testing.
	 */
	static final long READABLE_BIT = 0x1L;
	/** The {@code MODE_WORLD_WRITEABLE} bitmask (0x2). Folded {@code MODE_WORLD_WRITEABLE|MODE_APPEND} → 32770. */
	static final long WRITEABLE_BIT = 0x2L;
	/**
	 * A file-mode-taking call (openFileOutput / getSharedPreferences / getPreferences / getDir /
	 * openOrCreateDatabase) — its mode-argument literal is tested for the world-readable / world-writable
	 * bit. {@code Activity.getPreferences(int)} is semantically
	 * {@code getSharedPreferences(getLocalClassName(), mode)} (92nd audit dim — installer-name-variant
	 * family: a sibling of {@code getSharedPreferences(name, mode)} taking MODE_WORLD_READABLE = 1 that the
	 * old alternation missed). Package-private for testing.
	 */
	static final Pattern FILE_MODE_CALL = Pattern.compile(
			"(?:openFileOutput|getSharedPreferences|getPreferences|getDir|openOrCreateDatabase)\\s*\\([^)]*\\)");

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
		boolean usesEncryptedPrefs = false;
		boolean usesSqlCipher = false;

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
			if (code == null || code.isEmpty()) {
				continue;
			}

			boolean classHasEncPrefs = ENCRYPTED_PREFS_MARKER.matcher(code).find();
			boolean classHasSqlCipher = SQLCIPHER_MARKER.matcher(code).find();
			usesEncryptedPrefs |= classHasEncPrefs;
			usesSqlCipher |= classHasSqlCipher;

			String[] lines = code.split("\n", -1);
			for (int i = 0; i < lines.length && findings.size() < limit; i++) {
				String line = lines[i];
				int ln = i + 1;
				boolean reportedWorldReadable = false;
				boolean reportedWorldWritable = false;
				for (Rule rule : RULES) {
					if (!rule.pattern.matcher(line).find()) {
						continue;
					}
					// Suppress the "plaintext" info findings when the class clearly uses the
					// encrypted/SQLCipher alternative — the match is almost certainly the secure path.
					if ("plaintext_prefs".equals(rule.kind) && classHasEncPrefs) {
						continue;
					}
					if ("plaintext_db".equals(rule.kind) && classHasSqlCipher) {
						continue;
					}
					findings.add(finding(fullName, ln, rule.kind, rule.severity, rule.detail));
					if ("world_readable".equals(rule.kind)) {
						reportedWorldReadable = true;
					} else if ("world_writable".equals(rule.kind)) {
						reportedWorldWritable = true;
					}
					if (findings.size() >= limit) {
						break;
					}
				}
				// Folded-combo supplement (63rd audit dim): a file-mode call whose folded mode value has the
				// WORLD_READABLE / WORLD_WRITEABLE bit set (e.g. MODE_WORLD_READABLE|MODE_APPEND -> 32769) is
				// missed by the `(?:1|3)`/`(?:2|3)` literal arms — surface it here if not already reported
				// by the literal arms on this line.
				if (findings.size() < limit && !reportedWorldReadable
						&& fileModeCallHasWorldBit(line, READABLE_BIT)) {
					findings.add(finding(fullName, ln, "world_readable", "high",
							"MODE_WORLD_READABLE — any app on the device can read this file/prefs/db (folds to 1; "
									+ "detected via the folded mode value's WORLD_READABLE bit, e.g. "
									+ "MODE_WORLD_READABLE|MODE_APPEND -> 32769)"));
				}
				if (findings.size() < limit && !reportedWorldWritable
						&& fileModeCallHasWorldBit(line, WRITEABLE_BIT)) {
					findings.add(finding(fullName, ln, "world_writable", "high",
							"MODE_WORLD_WRITEABLE — any app on the device can overwrite this file/prefs/db "
									+ "(folds to 2; detected via the folded mode value's WORLD_WRITEABLE bit, e.g. "
									+ "MODE_WORLD_WRITEABLE|MODE_APPEND -> 32770)"));
				}
			}
		}

		Map<String, Object> data = new LinkedHashMap<>();
		data.put("findings", findings);
		data.put("count", findings.size());
		data.put("usesEncryptedPrefs", usesEncryptedPrefs);
		data.put("usesSqlCipher", usesSqlCipher);
		data.put("truncated", findings.size() >= limit);
		return JsonOutput.ok(data);
	}

	/**
	 * True iff a file-mode-taking call (openFileOutput / getSharedPreferences / getDir / openOrCreateDatabase)
	 * in {@code line} has a decimal/hex literal argument with the given world bit set — i.e. a javac-folded
	 * OR-combination of file-mode constants that includes MODE_WORLD_READABLE (bit 0x1) or MODE_WORLD_WRITEABLE
	 * (bit 0x2), e.g. {@code openFileOutput("f", 32769)} = MODE_WORLD_READABLE|MODE_APPEND. Covers the folded-
	 * combo form the {@code (?:1|3)}/{@code (?:2|3)} literal arms miss (63rd audit dim). The call-context
	 * restriction avoids a bare {@code 32769} elsewhere false-positive-ing. Package-private for testing.
	 */
	static boolean fileModeCallHasWorldBit(String line, long bit) {
		if (line == null || bit == 0) {
			return false;
		}
		java.util.regex.Matcher cm = FILE_MODE_CALL.matcher(line);
		while (cm.find()) {
			String call = cm.group();
			java.util.regex.Matcher im = java.util.regex.Pattern.compile("\\b0x[0-9a-fA-F]+\\b|\\b\\d+\\b").matcher(call);
			while (im.find()) {
				try {
					long v = Long.decode(im.group());
					if ((v & bit) != 0) {
						return true;
					}
				} catch (NumberFormatException e) {
					// skip
				}
			}
		}
		return false;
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

	@Override
	protected String getDaemonCommandName() {
		return "storage-scan";
	}

	@Override
	protected Map<String, Object> buildDaemonArgs() {
		Map<String, Object> args = new java.util.HashMap<>();
		if (packageFilter != null) {
			args.put("package", packageFilter);
		}
		args.put("limit", limit);
		return args;
	}
}
