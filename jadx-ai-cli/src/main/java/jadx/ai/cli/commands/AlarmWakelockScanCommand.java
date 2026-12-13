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
 * Scans for background persistence / keep-alive primitives that malware and aggressive
 * telemetry use to stay running: periodic {@link android.app.AlarmManager} alarms
 * ({@code setRepeating / setExactAndAllowWhileIdle / setAlarmClock} — the Doze-bypassing
 * variants), {@link android.os.PowerManager} wake locks (especially {@code PARTIAL_WAKE_LOCK}
 * held without a matching release), and {@code BOOT_COMPLETED} receivers that auto-start a
 * service. Each is dual-use, but together they sketch a "runs forever, phones home on a
 * schedule" shape. MASVS MSTG-RESILIENCE / MSTG-CODE. Distinct from
 * {@code runtime-integrity-scan} (self-checks) — this is the persistence/keep-alive surface.
 *
 * <p>Returns {@code {findings, count, highSeverityCount, usesAlarmManager, usesWakeLock,
 * hasBootReceiver, partialWakeLockWithoutRelease}}.
 */
@Command(name = "alarm-wakelock-scan",
		description = "Scan for background persistence: AlarmManager repeating/Doze-bypass alarms, PARTIAL_WAKE_LOCK, BOOT_COMPLETED auto-start")
public class AlarmWakelockScanCommand extends AbstractCommand {

	@Option(names = { "-p", "--package" }, description = "Only scan classes under this package prefix")
	protected String packageFilter;

	@Option(names = { "--limit" }, description = "Maximum number of findings", defaultValue = "200")
	protected int limit = 200;

	private static final Pattern MARKER = Pattern.compile(
			"AlarmManager|PowerManager|WakeLock|newWakeLock|BOOT_COMPLETED|setRepeating|setExact|RECEIVE_BOOT_COMPLETED");
	/**
	 * PARTIAL_WAKE_LOCK detector. The {@code newWakeLock\\s*\\(.*PARTIAL_WAKE_LOCK} and bare
	 * {@code PARTIAL_WAKE_LOCK} arms cover the identifier form. The {@code newWakeLock\\s*\\(\\s*1\\b}
	 * arm covers the CONSTANT-FOLDED form: {@code PARTIAL_WAKE_LOCK} is a {@code static final int}
	 * (=0x00000001) that javac/d8 folds to the integer literal {@code 1}, so jadx emits
	 * {@code newWakeLock(1, "tag")} and the identifier never appears — without this arm every real
	 * decompiled wakelock is a silent FN (the same class as FLAG_SECURE/MODE_WORLD_READABLE folding).
	 * Verified via real javac&#8594;d8&#8594;jadx. Package-private for testing.
	 */
	static final Pattern WAKELOCK_PARTIAL = Pattern.compile(
			"newWakeLock\\s*\\(.*PARTIAL_WAKE_LOCK|PARTIAL_WAKE_LOCK|newWakeLock\\s*\\(\\s*1\\b");
	/**
	 * Captures the variable a {@code newWakeLock(...)} result is assigned to, so the missing-release()
	 * check can be BOUND to that variable (51st audit dim). jadx keeps the assignment form
	 * {@code this.wakeLock = (...).newWakeLock(1, "tag");} (verified vs real javac&#8594;d8&#8594;jadx) — the
	 * receiver-side variable name ({@code wakeLock}) is captured here (the {@code this.} prefix is
	 * optional). Package-private for testing.
	 */
	static final Pattern WAKELOCK_VAR = Pattern.compile(
			"(?:this\\.)?(\\w+)\\s*=\\s*[^=;{}]*newWakeLock\\s*\\(");

	/**
	 * A REAL {@code .release()} call — CODE-sink, matched OUTSIDE string literals. Package-private for
	 * testing (73rd audit dim). Used by the {@code wakelockReleased} fallback path (the no-assignment
	 * chain form {@code pm.newWakeLock(...).acquire()}): the old {@code code.contains("release()")}
	 * bare-substring check ALSO matched a string literal like
	 * {@code "TODO: call this.wakeLock.release() in onDestroy"} (jadx preserves string-literal values),
	 * SILENTLY SWALLOWING a real wakelock leak (FALSE-NEGATIVE, same shape as classHasIvSpec 71st /
	 * hasAlwaysOn 72nd). The main path (var-release on a bound variable) is fixed in {@code wakelockReleased}
	 * to also route its dynamic var-release pattern through {@link jadx.ai.cli.util.CodeScanUtil}.
	 */
	static final Pattern RELEASE_SINK = Pattern.compile("\\.release\\s*\\(\\s*\\)");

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
		Rule(Pattern pattern, String kind, String severity, String detail) {
			this.pattern = pattern;
			this.kind = kind;
			this.severity = severity;
			this.detail = detail;
		}
	}

	private static final List<Rule> RULES = List.of(
			new Rule("setRepeating\\s*\\(|setInexactRepeating\\s*\\(",
					"alarm_repeating", "medium",
					"AlarmManager.setRepeating / setInexactRepeating — schedules a recurring alarm; the classic background-keep-alive / periodic-phone-home primitive"),
			new Rule("setExactAndAllowWhileIdle\\s*\\(|setExact\\s*\\(|setAlarmClock\\s*\\(",
					"alarm_doze_bypass", "high",
					"AlarmManager setExactAndAllowWhileIdle / setExact / setAlarmClock — fires precisely even in Doze; abused to defeat idle-mode battery optimisation for covert wake-ups"),
			new Rule(WAKELOCK_PARTIAL,
					"wakelock_partial", "medium",
					"PowerManager.newWakeLock(PARTIAL_WAKE_LOCK) — keeps the CPU running with screen off; long-held partial wake locks drain battery and keep background work alive. The `newWakeLock(1` arm covers the constant-folded form: PARTIAL_WAKE_LOCK is a `static final int` (=0x1) that javac/d8 folds to the integer literal `1`, so jadx emits `newWakeLock(1, \"tag\")` and the identifier never appears — without this arm every real decompiled wakelock is a silent FN"),
			new Rule("setExactAndAllowWhileIdle.*\\n.*\\.acquire\\s*\\(|\\.acquire\\s*\\(",
					"wakelock_acquire", "low",
					"WakeLock.acquire() — takes the lock; verify a matching release() exists or it is held indefinitely"),
			new Rule("BOOT_COMPLETED|RECEIVE_BOOT_COMPLETED",
					"boot_completed", "medium",
					"BOOT_COMPLETED / RECEIVE_BOOT_COMPLETED — app starts itself on device boot; combined with a service this is the auto-start-on-reboot persistence primitive"),
			new Rule("JobScheduler|JobInfo\\.Builder|FirebaseJobDispatcher|WorkManager",
					"background_scheduler", "low",
					"Modern background scheduler (JobScheduler/WorkManager) — the legitimate alternative to raw alarms; presence lowers the likelihood of malicious keep-alive"));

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
		boolean usesAlarmManager = false;
		boolean usesWakeLock = false;
		boolean hasBootReceiver = false;
		boolean partialWakeLockWithoutRelease = false;

		// Manifest: RECEIVE_BOOT_COMPLETED permission + BOOT_COMPLETED receiver.
		String manifest = loadManifest(decompiler);
		boolean manifestBootPermission = manifest != null
				&& manifest.contains("RECEIVE_BOOT_COMPLETED");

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
			if (code == null || code.isEmpty() || !MARKER.matcher(code).find()) {
				continue;
			}

			if (code.contains("AlarmManager")) {
				usesAlarmManager = true;
			}
			if (code.contains("WakeLock") || code.contains("newWakeLock")) {
				usesWakeLock = true;
				// PARTIAL_WAKE_LOCK is a static final int (=0x1) that javac/d8 folds to the literal `1`,
				// so jadx emits `newWakeLock(1, "tag")` and the identifier never appears — a bare
				// `code.contains("PARTIAL_WAKE_LOCK")` was therefore ALWAYS false on real decompiled
				// output, so partialWakeLockWithoutRelease was a silent always-false flag. Reuse the
				// WAKELOCK_PARTIAL detector (covers both the identifier and the folded `1` form) to
				// detect a partial wakelock, then check for a missing release(). Verified via
				// javac→d8→jadx: newWakeLock(1, "tag") now sets the flag when no release() is present.
				// 51st audit dim: the release() check is BOUND to the wakelock variable. The old bare
				// `!code.contains("release()")` matched ANY release() — MediaPlayer/Camera/Surface/
				// SoundPool.release() are generic resource-release methods, and a class holding an
				// unreleased partial wakelock that ALSO manages a MediaPlayer (common — A/V playback is
				// the typical wakelock use case) had `code.contains("release()")=true` → the flag was
				// SILENTLY DROPPED (verified vs real javac→d8→jadx: AwWakelockMediaPlayer acquires a
				// wakelock and only calls player.release(), never wakeLock.release(); the flag was false).
				// jadx keeps `this.wakeLock = (...).newWakeLock(1, "tag")`, so WAKELOCK_VAR captures the
				// receiver variable and wakelockReleased() checks THAT variable's .release() — an
				// unrelated player.release() no longer suppresses. When no assignment variable is found
				// (a chain like pm.newWakeLock(...).acquire()), fall back to the bare contains() check
				// (conservative — avoids a new FP where the release genuinely is present).
				if (WAKELOCK_PARTIAL.matcher(code).find() && !wakelockReleased(code)) {
					partialWakeLockWithoutRelease = true;
				}
			}
			if (code.contains("BOOT_COMPLETED")) {
				hasBootReceiver = true;
			}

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
					break;
				}
			}
		}

		Map<String, Object> data = new LinkedHashMap<>();
		data.put("findings", findings);
		data.put("count", findings.size());
		data.put("highSeverityCount", highSeverityCount);
		data.put("usesAlarmManager", usesAlarmManager);
		data.put("usesWakeLock", usesWakeLock);
		data.put("hasBootReceiver", hasBootReceiver || manifestBootPermission);
		data.put("hasBootPermission", manifestBootPermission);
		data.put("partialWakeLockWithoutRelease", partialWakeLockWithoutRelease);
		data.put("truncated", findings.size() >= limit);
		return JsonOutput.ok(data);
	}

	/**
	 * True iff the wakelock variable is released. Binds the release() check to the variable that received
	 * {@code newWakeLock(...)} (51st audit dim): captures the assignment target via {@link #WAKELOCK_VAR}
	 * (jadx keeps {@code this.wakeLock = (...).newWakeLock(1, "tag")}), then checks whether THAT variable
	 * has a {@code .release()} call — so an unrelated {@code player.release()} (MediaPlayer/Camera/...)
	 * no longer suppresses the missing-release flag. When no assignment variable is found (a chain like
	 * {@code pm.newWakeLock(...).acquire()} with no assignment), falls back to the bare
	 * {@code code.contains("release()")} check (conservative — avoids a new FP where the release is
	 * genuinely present). Package-private for testing.
	 */
	static boolean wakelockReleased(String code) {
		if (code == null || code.isEmpty()) {
			return false;
		}
		java.util.regex.Matcher vm = WAKELOCK_VAR.matcher(code);
		boolean foundVar = false;
		while (vm.find()) {
			foundVar = true;
			String varName = vm.group(1);
			// Match <var>.release() OR this.<var>.release() (jadx keeps the this. prefix for fields).
			String quoted = java.util.regex.Pattern.quote(varName);
			java.util.regex.Pattern varRelease = java.util.regex.Pattern.compile(
					"(?:this\\.)?" + quoted + "\\s*\\.\\s*release\\s*\\(\\s*\\)");
			// Match the var-release call OUTSIDE string literals (73rd audit dim): the old
			// varRelease.matcher(code).find() bare find ALSO matched a string literal like
			// "TODO: call this.wakeLock.release()" (jadx preserves string-literal values), returning true
			// and SILENTLY SWALLOWING a real wakelock leak (FALSE-NEGATIVE, same shape as classHasIvSpec
			// 71st / hasAlwaysOn 72nd).
			if (jadx.ai.cli.util.CodeScanUtil.sinkOutsideStrings(code, varRelease)) {
				return true;
			}
		}
		// No assignment variable found — fall back to a CODE-sink release() check OUTSIDE string
		// literals (73rd dim): the old code.contains("release()") bare-substring check matched a string
		// literal mentioning "release()", suppressing a real leak (FN).
		if (!foundVar) {
			return jadx.ai.cli.util.CodeScanUtil.sinkOutsideStrings(code, RELEASE_SINK);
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
		return "alarm-wakelock-scan";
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
