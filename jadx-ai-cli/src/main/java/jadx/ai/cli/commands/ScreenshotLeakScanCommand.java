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
 * Screenshot/recent-apps leak scanner — MASVS MSTG-STORAGE-9/PLATFORM-4.
 * Native: reads jadx's parsed model, no external tool.
 *
 * <p>Detects activities that display sensitive content without
 * FLAG_SECURE (allows screenshots and recent-apps preview leaks),
 * activities that set FLAG_SECURE but clear it conditionally, and
 * sensitive views not cleared in onStop/onDestroy.
 *
 * <p>Distinct from {@code screen-capture-scan} (screen capture/recording
 * API detection — MediaProjection, screenshot API) — this scanner
 * focuses on <b>FLAG_SECURE posture and recent-apps preview leakage</b>.
 *
 * <p>Categories (first-match-wins per line, ONE/class per kind):
 * <ul>
 *   <li>{@code flag_secure_missing} — Activity with sensitive content markers
 *       (password/banking/payment) but no FLAG_SECURE — screenshots and
 *       recent-apps previews leak sensitive data</li>
 *   <li>{@code flag_secure_conditional} — FLAG_SECURE set only conditionally
 *       (if/when) — may be disabled in certain states</li>
 *   <li>{@code flag_secure_cleared} — FLAG_SECURE cleared after being set —
 *       window becomes capturable again</li>
 *   <li>{@code sensitive_view_not_cleared} — Sensitive view (password/credit
 *       card) not cleared in onStop/onDestroy — data persists in recent-apps
 *       preview</li>
 *   <li>{@code notification_lockscreen_leak} — Notification/NotificationChannel with sensitive
 *       content (OTP/auth/payment) but no setVisibility(VISIBILITY_PRIVATE) /
 *       setLockscreenVisibility — full body shown on the lockscreen (CWE-200, MSTG-STORAGE-7)</li>
 *   <li>{@code flag_secure_set} — FLAG_SECURE properly set — positive indicator</li>
 * </ul>
 *
 * Returns {@code {findings:[{kind,severity,className,lineNumber,detail}], count,
 * highSeverityCount, hasFlagSecure, hasMissingFlagSecure, truncated}}.
 */
@Command(name = "screenshot-leak-scan",
		description = "Detect screenshot/recent-apps/lockscreen leaks (MASVS MSTG-STORAGE-9/PLATFORM-4/STORAGE-7): missing FLAG_SECURE on sensitive activities, conditional FLAG_SECURE, sensitive views not cleared, notification lockscreen leak (CWE-200). Distinct from screen-capture-scan (capture API detection)")
public class ScreenshotLeakScanCommand extends AbstractCommand {

	@Option(names = { "-p", "--package" }, description = "Only scan classes under this package prefix")
	protected String packageFilter;

	@Option(names = { "--limit" }, description = "Maximum number of findings", defaultValue = "200")
	protected int limit = 200;

	/** Gate: only scan Activity classes with window/content markers OR classes building notifications. */
	private static final Pattern ACTIVITY_MARKER = Pattern.compile(
			"Activity|FLAG_SECURE|setFlags|addFlags|getWindow|"
					+ "password|Password|login|Login|banking|payment|"
					+ "credit|card|pin|PIN|onCreate|setContentView|"
					+ "NotificationCompat|Notification\\.Builder|NotificationChannel|createNotificationChannel");

	/** Sensitive content markers. Package-private for the notification-leak test. */
	static final Pattern SENSITIVE_CONTENT = Pattern.compile(
			"password|Password|passwd|login|Login|signin|signIn|"
					+ "banking|payment|Payment|credit|Credit|card_number|"
					+ "pin_entry|PinEntry|otp|OTP|auth|Auth|credential|"
					+ "ssn|social_security|account_balance");

	/**
	 * {@code FLAG_SECURE} actually applied to a window. {@code WindowManager.LayoutParams.FLAG_SECURE}
	 * is a {@code static final int} (= 8192 = 0x2000), folded to the integer literal by javac/d8, so
	 * jadx emits {@code setFlags(8192, 8192)} / {@code addFlags(8192)} and the identifier NEVER appears.
	 * The old identifier-only pattern made {@code classHasFlagSecure} always false, so every sensitive
	 * Activity was flagged {@code flag_secure_missing} high — a false-positive amplifier (the same
	 * failure class as PendingIntentScan's FLAG_IMMUTABLE). Now matches the literal 8192 within a
	 * setFlags/addFlags call (call context avoids a bare-8192 false positive); the identifier / XML
	 * {@code flag_secure} arms remain for source-form / resource code. Package-private for testing.
	 */
	static final Pattern FLAG_SECURE_SET = Pattern.compile(
			"setFlags\\s*\\([^)]*\\b8192\\b|addFlags\\s*\\(\\s*\\b8192\\b|FLAG_SECURE|flag_secure");
	/**
	 * The FLAG_SECURE bitmask (0x2000 = 8192). {@code FLAG_SECURE | FLAG_KEEP_SCREEN_ON} (8192 | 128) and
	 * similar OR-combinations of {@code static final int} window flags are folded by javac into a SINGLE new
	 * decimal (e.g. 8320) whose value has the FLAG_SECURE bit set but is neither 8192 nor the identifier —
	 * so {@link #FLAG_SECURE_SET}'s {@code \b8192\b} arm AND the identifier arm BOTH miss it (60th audit
	 * dim, same family as the 59th-dim PendingIntent OR-combo). A setFlags/addFlags call whose folded
	 * literal has this bit set IS securing the window. Package-private for testing.
	 */
	static final long FLAG_SECURE_BIT = 0x2000L;
	/** A setFlags/addFlags call — its argument literal is tested for the FLAG_SECURE bit. Package-private. */
	static final Pattern WINDOW_FLAGS_CALL = Pattern.compile(
			"(?:setFlags|addFlags)\\s*\\([^)]*\\)");
	/**
	 * {@code FLAG_SECURE} cleared after being set — {@code setFlags(0, …)} (mask-out) or
	 * {@code clearFlags(8192)}. The {@code clearFlags(…FLAG_SECURE)} arm was dead code (the identifier
	 * is folded to 8192); now matches {@code clearFlags(8192)}. The boolean-flag arms
	 * ({@code flagSecure = false}) are for non-Android custom guards and stay. Package-private for testing.
	 */
	static final Pattern FLAG_SECURE_CLEARED = Pattern.compile(
			"setFlags\\s*\\(\\s*0\\s*,|clearFlags\\s*\\(\\s*\\b8192\\b|"
					+ "FLAG_SECURE.*false|flagSecure.*=.*false");
	/**
	 * {@code FLAG_SECURE} applied conditionally (only in some states). NOTE: the literal-8192 form cannot
	 * be matched reliably here ({@code if (x) setFlags(8192, 8192)} vs a plain {@code setFlags(8192, 8192)}
	 * is indistinguishable to a per-line regex without data-flow), so this rule keeps the identifier /
	 * boolean-flag arms only — it fires on source-form code or a custom {@code flagSecure} boolean, and
	 * is best-effort for the decompiled literal form. Documented limitation, not dead code.
	 *
	 * <p>The {@code if\s*\(.*FLAG_SECURE} and {@code \?.*FLAG_SECURE} arms are DEAD on real decompiled
	 * output (89th audit dim): jadx folds the {@code FLAG_SECURE} identifier to {@code 8192} (class
	 * {@code static final int}, verified vs real javac→d8→jadx on FlagSecProbe — {@code if (z) setFlags(
	 * FLAG_SECURE, FLAG_SECURE)} → {@code if (z) { setFlags(8192, 8192); }}; {@code return cond ?
	 * FLAG_SECURE : 0} → {@code return z ? 8192 : 0}). So the identifier arms match NEITHER form. The
	 * ternary-literal form {@code z ? 8192 : 0} is recovered by the class-scope
	 * {@link #FLAG_SECURE_CONDITIONAL_LITERAL} check (gated on {@code classHasFlagSecure} — the class is
	 * already a FLAG_SECURE user, so a {@code 8192} in a ternary here is the FLAG_SECURE bit, not an
	 * unrelated int). The multi-line {@code if (z) { setFlags(8192, 8192); }} form STILL needs data-flow
	 * (is the setFlags inside the if?) and remains a documented limitation.
	 */
	private static final Pattern FLAG_SECURE_CONDITIONAL = Pattern.compile(
			"if\\s*\\(.*FLAG_SECURE|if\\s*\\(.*flagSecure|"
					+ "\\?.*FLAG_SECURE|FLAG_SECURE.*\\?.*:");
	/**
	 * The folded-literal ternary form of conditional FLAG_SECURE (89th audit dim): jadx preserves a
	 * ternary {@code cond ? 8192 : 0} (verified vs real javac→d8→jadx on FlagSecProbe.conditionalTernary
	 * → {@code return z ? 8192 : 0;}) but folds the {@code FLAG_SECURE} identifier to {@code 8192}, so the
	 * {@link #FLAG_SECURE_CONDITIONAL} {@code \?.*FLAG_SECURE} arm misses it. This Pattern matches a
	 * ternary whose arms include the {@code 8192} literal. Used ONLY as a class-scope signal gated on
	 * {@code classHasFlagSecure} (the class is already a FLAG_SECURE user) — a bare {@code cond ? 8192 :
	 * 0} in an unrelated class would FP, so the gate is required. Package-private for testing.
	 */
	static final Pattern FLAG_SECURE_CONDITIONAL_LITERAL = Pattern.compile(
			"\\?\\s*\\b8192\\b|:\\s*\\b8192\\b");
	/**
	 * A sensitive input view (password / card / pin field). The {@code setInputType(TYPE_*_PASSWORD)}
	 * arms are interface-constant-fold dead code on decompiled output: {@code TYPE_TEXT_VARIATION_PASSWORD}
	 * (=128) and {@code TYPE_CLASS_TEXT} (=1) are {@code static final int} constants, folded by javac/d8,
	 * so jadx emits {@code setInputType(129)} (= {@code TYPE_CLASS_TEXT|TYPE_TEXT_VARIATION_PASSWORD}) /
	 * {@code setInputType(18)} (= {@code TYPE_CLASS_NUMBER|TYPE_NUMBER_VARIATION_PASSWORD}) and the
	 * identifiers NEVER appear. The literal arms {@code setInputType(129)} / {@code setInputType(18)}
	 * catch the real decompiled form; the identifier arms remain for source-form; the
	 * {@code EditText.*password} / {@code passwordInput} / {@code android:password} arms stay. Package-private for testing.
	 */
	static final Pattern SENSITIVE_VIEW = Pattern.compile(
			"setInputType\\s*\\(\\s*(?:129|18)\\b|"
					+ "EditText.*password|TextInputLayout.*password|"
					+ "passwordInput|cardNumberInput|pinInput|"
					+ "setInputType.*TYPE_TEXT_VARIATION_PASSWORD|"
					+ "setInputType.*TYPE_NUMBER_VARIATION_PASSWORD|"
					+ "android:password\\s*=\\s*\"true\"");
	private static final Pattern ON_STOP_DESTROY = Pattern.compile(
			"onStop\\s*\\(|onDestroy\\s*\\(|onPause\\s*\\(");

	/**
	 * Builds a Notification or creates a NotificationChannel — the lockscreen-visible surface. A
	 * notification's content is shown on the lockscreen by default unless
	 * {@link #LOCKSCREEN_PRIVATE} (setVisibility(VISIBILITY_PRIVATE) / setLockscreenVisibility /
	 * VISIBILITY_SECRET) is applied. Package-private for testing.
	 */
	static final Pattern NOTIFICATION_BUILD = Pattern.compile(
			"NotificationCompat\\.Builder|Notification\\.Builder|createNotificationChannel|"
					+ "NotificationChannel\\s*\\(|setContentText\\s*\\(|setContentTitle\\s*\\(");

	/**
	 * Lockscreen redaction applied — {@code setVisibility(VISIBILITY_PRIVATE)} /
	 * {@code setLockscreenVisibility(VISIBILITY_PRIVATE|SECRET)} / the {@code VISIBILITY_SECRET} or
	 * {@code VISIBILITY_PRIVATE} constant. Its presence means the notification body is hidden on the
	 * lockscreen (only "Notification" / redacted public version shown). Package-private for testing.
	 */
	static final Pattern LOCKSCREEN_PRIVATE = Pattern.compile(
			// VISIBILITY_PRIVATE = 0, VISIBILITY_SECRET = -1 (static final int, fold to literals; verified
			// via javac→d8→jadx: builder.setVisibility(VISIBILITY_PRIVATE) -> setVisibility(0); SECRET -> -1).
			// The bare identifiers never appear on real decompiled output, so the name-only arms were dead
			// and this Pattern (used as a NEGATED gate for notification_lockscreen_leak) became a
			// FALSE-POSITIVE AMPLIFIER: an app that DID setVisibility(VISIBILITY_PRIVATE) -> setVisibility(0)
			// wasn't recognised as redacted -> falsely flagged. setVisibility only takes these 3 constants,
			// so setVisibility(0) is unambiguously PRIVATE and setVisibility(-1) is SECRET.
			"setVisibility\\s*\\(\\s*(?:0|-1)\\s*\\)|"
					+ "setVisibility\\s*\\([^)]*VISIBILITY_PRIVATE|"
					+ "setVisibility\\s*\\([^)]*VISIBILITY_SECRET|"
					+ "setLockscreenVisibility|"
					+ "VISIBILITY_PRIVATE|VISIBILITY_SECRET");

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
		new Rule(FLAG_SECURE_CLEARED, "flag_secure_cleared", "high",
				"FLAG_SECURE cleared after being set — window becomes capturable "
						+ "again; keep FLAG_SECURE for the entire activity lifecycle"),
		new Rule(FLAG_SECURE_CONDITIONAL, "flag_secure_conditional", "medium",
				"FLAG_SECURE set conditionally — may be disabled in certain states; "
						+ "always set FLAG_SECURE for activities with sensitive content"),
		new Rule(FLAG_SECURE_SET, "flag_secure_set", "info",
				"FLAG_SECURE properly set — positive indicator; prevents screenshots "
						+ "and recent-apps preview leaks"),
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
		boolean hasFlagSecure = false;
		boolean hasMissingFlagSecure = false;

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
			if (code == null || code.isEmpty() || !ACTIVITY_MARKER.matcher(code).find()) {
				continue;
			}

			// Class-level checks
			boolean classHasSensitiveContent = SENSITIVE_CONTENT.matcher(code).find();
			boolean classHasFlagSecure = FLAG_SECURE_SET.matcher(code).find()
					|| windowFlagsLiteralHasSecureBit(code);
			boolean classHasOnStopDestroy = ON_STOP_DESTROY.matcher(code).find();
			boolean classHasSensitiveView = SENSITIVE_VIEW.matcher(code).find();

			if (classHasFlagSecure) {
				hasFlagSecure = true;
			}

			// Sensitive activity without FLAG_SECURE
			if (classHasSensitiveContent && !classHasFlagSecure) {
				findings.add(finding("flag_secure_missing", "high", fullName, 0,
						"Activity with sensitive content (password/banking/payment) without "
								+ "FLAG_SECURE — screenshots and recent-apps previews leak "
								+ "sensitive data; add getWindow().setFlags(FLAG_SECURE, FLAG_SECURE)"));
				hasMissingFlagSecure = true;
				highSeverityCount++;
				continue; // already reported for this class
			}

			// Sensitive view not cleared in onStop/onDestroy
			if (classHasSensitiveView && !classHasOnStopDestroy) {
				findings.add(finding("sensitive_view_not_cleared", "medium", fullName, 0,
						"Sensitive view (password/credit card input) not cleared in "
								+ "onStop/onDestroy — data persists in recent-apps preview; "
								+ "clear sensitive fields in lifecycle methods"));
			}

			// Notification lockscreen leak: a Notification/NotificationChannel carrying sensitive content
			// (OTP/auth/payment/message preview) but without setVisibility(VISIBILITY_PRIVATE)/
			// setLockscreenVisibility — the full body shows on the lockscreen to anyone holding the device
			// (CWE-200, MASVS MSTG-STORAGE-7). Distinct from FLAG_SECURE (window capture) — this is the
			// notification-shade/lockscreen channel. ONE/class.
			if (findings.size() < limit
					&& NOTIFICATION_BUILD.matcher(code).find()
					&& classHasSensitiveContent
					&& !LOCKSCREEN_PRIVATE.matcher(code).find()) {
				findings.add(finding("notification_lockscreen_leak", "medium", fullName, 0,
						"Notification with sensitive content (OTP/auth/payment) but no "
								+ "setVisibility(VISIBILITY_PRIVATE) / setLockscreenVisibility — the full "
								+ "notification body is shown on the lockscreen (CWE-200, MSTG-STORAGE-7); "
								+ "redact with VISIBILITY_PRIVATE or a public redacted version"));
				// notification leak is medium (not high), so highSeverityCount unchanged
			}

			if (findings.size() >= limit) {
				break;
			}

			// Per-line rule detection. Each line reports AT MOST one finding per kind (first-match-wins
			// within a line via `break`), but the SAME kind on DIFFERENT lines is reported per-occurrence —
			// every FLAG_SECURE-clear is an independent "window becomes capturable again" point. The old
			// per-CLASS-per-kind `TreeSet<String> reportedKinds` reported only the first flag_secure_cleared
			// in a class, so a class clearing FLAG_SECURE in TWO methods (setFlags(0, 8192) + clearFlags(8192))
			// reported only the first (the 2nd was silently dropped) — a silent high FN hiding an additional
			// screenshot-leak point (100th audit dim, same family as the 28th-dim SubprocessScan + 93rd-99th-dim
			// per-class→per-line fixes). `reportedKinds` (class-scope) is still tracked so the 89th-dim
			// ternary-literal `flag_secure_conditional` supplement gate below
			// (`!reportedKinds.contains("flag_secure_conditional")`) knows whether per-line already covered the
			// kind — that supplement fires only when per-line MISSED the form.
			TreeSet<String> reportedKinds = new TreeSet<>();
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
						reportedKinds.add(r.kind);
						if ("high".equals(r.severity)) {
							highSeverityCount++;
						}
						break;
					}
				}
			}

			// Class-scope conditional-FLAG_SECURE recovery (89th audit dim). jadx folds the FLAG_SECURE
			// identifier to 8192, so the per-line FLAG_SECURE_CONDITIONAL identifier arms are dead on real
			// decompiled output; but jadx PRESERVES a ternary `cond ? 8192 : 0` (verified vs real
			// javac→d8→jadx on FlagSecProbe.conditionalTernary → `return z ? 8192 : 0;`). Recover it as a
			// class-scope signal, gated on classHasFlagSecure (the class is already a FLAG_SECURE user, so a
			// 8192 in a ternary here is the FLAG_SECURE bit — the gate is the FP guard: a bare
			// `cond ? 8192 : 0` in an unrelated class would FP). ONE/class, only if the per-line loop did
			// not already report flag_secure_conditional (reportedKinds check). The multi-line
			// `if (z) { setFlags(8192, 8192); }` form still needs data-flow and remains a documented
			// limitation.
			if (findings.size() < limit
					&& !reportedKinds.contains("flag_secure_conditional")
					&& classHasFlagSecure
					&& FLAG_SECURE_CONDITIONAL_LITERAL.matcher(code).find()) {
				// Report at the first line where the ternary-literal form appears (the conditional set site).
				int condLine = 0;
				for (int i = 0; i < lines.length; i++) {
					if (FLAG_SECURE_CONDITIONAL_LITERAL.matcher(lines[i]).find()) {
						condLine = i + 1;
						break;
					}
				}
				findings.add(finding("flag_secure_conditional", "medium", fullName, condLine,
						"FLAG_SECURE set conditionally (ternary on the 8192 literal) — may be disabled in "
								+ "certain states; always set FLAG_SECURE for activities with sensitive content"));
			}
		}

		Map<String, Object> data = new LinkedHashMap<>();
		data.put("findings", findings);
		data.put("count", findings.size());
		data.put("highSeverityCount", highSeverityCount);
		data.put("hasFlagSecure", hasFlagSecure);
		data.put("hasMissingFlagSecure", hasMissingFlagSecure);
		data.put("truncated", findings.size() >= limit);
		return JsonOutput.ok(data);
	}

	/**
	 * True iff a {@code setFlags(...)}/ {@code addFlags(...)} call in {@code code} has a decimal/hex literal
	 * argument with the {@link #FLAG_SECURE_BIT} set — i.e. a javac-folded OR-combination of window flags
	 * that includes FLAG_SECURE (e.g. {@code setFlags(8320, 8320)} = FLAG_SECURE|FLAG_KEEP_SCREEN_ON). Covers
	 * the folded-combo form the {@link #FLAG_SECURE_SET} {@code \b8192\b} arm misses (60th audit dim).
	 * Package-private for testing.
	 */
	static boolean windowFlagsLiteralHasSecureBit(String code) {
		if (code == null) {
			return false;
		}
		java.util.regex.Matcher cm = WINDOW_FLAGS_CALL.matcher(code);
		while (cm.find()) {
			String call = cm.group();
			java.util.regex.Matcher im = java.util.regex.Pattern.compile("\\b0x[0-9a-fA-F]+\\b|\\b\\d+\\b").matcher(call);
			while (im.find()) {
				try {
					long v = Long.decode(im.group());
					if ((v & FLAG_SECURE_BIT) != 0) {
						return true;
					}
				} catch (NumberFormatException e) {
					// skip
				}
			}
		}
		return false;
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
		return "screenshot-leak-scan";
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
