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
 * Screen-capture / screen-recording security scanner — MASVS MSTG-PLATFORM-4.
 * Native: reads jadx's parsed model, no external tool.
 *
 * <p>Distinct from {@code tapjacking-scan} (overlay-based UI hijacking) and
 * {@code tamper-detection-scan} (anti-hook / anti-tamper defences). This scanner focuses on
 * <b>screen-content leakage</b>: whether the app protects its screen from being captured
 * (screenshot / screen recording), and whether it <em>itself</em> records screens via
 * {@code MediaProjection} / {@code VirtualDisplay} (a potential spyware indicator).
 *
 * <p>Categories:
 * <ul>
 *   <li>{@code flag_secure_absent} — Activity that displays sensitive data but does not set
 *       {@code FLAG_SECURE} on its window — screenshots and screen recordings capture the content</li>
 *   <li>{@code flag_secure_set} — Activity sets {@code FLAG_SECURE} — screen-capture defence
 *       present (inventory, not a vulnerability)</li>
 *   <li>{@code media_projection} — {@code MediaProjection} / {@code createVirtualDisplay} usage —
 *       the app can record the screen; check for proper user consent and scope</li>
 *   <li>{@code screenshot_api} — {@code Screenshot} / {@code PixelCopy} / {@code takeScreenshot}
 *       usage — programmatic screen capture capability</li>
 * </ul>
 *
 * <p>Mixed shape: defence inventory (flag_secure_set) + vulnerability flags (flag_secure_absent)
 * + capability inventory (media_projection, screenshot_api).
 *
 * Returns {@code {findings:[{kind,severity,className,lineNumber,detail}], count,
 * highSeverityCount, hasFlagSecure, hasMediaProjection, hasScreenshotApi, truncated}}.
 */
@Command(name = "screen-capture-scan",
		description = "Detect screen-capture / screen-recording risks (MASVS MSTG-PLATFORM-4): FLAG_SECURE absence (screenshot exposure), FLAG_SECURE presence (defence inventory), MediaProjection/VirtualDisplay usage (screen recording capability), Screenshot/PixelCopy API usage. Distinct from tapjacking-scan and tamper-detection-scan")
public class ScreenCaptureScanCommand extends AbstractCommand {

	@Option(names = { "-p", "--package" }, description = "Only scan classes under this package prefix")
	protected String packageFilter;

	@Option(names = { "--limit" }, description = "Maximum number of findings", defaultValue = "200")
	protected int limit = 200;

	/** Gate: only scan classes touching screen-capture related APIs OR window-flag calls (FLAG_SECURE posture). */
	private static final Pattern SCREEN_MARKER = Pattern.compile(
			"FLAG_SECURE|\\b8192\\b|MediaProjection|VirtualDisplay|createVirtualDisplay|Screenshot|PixelCopy|takeScreenshot|ScreenCapture"
					// A setFlags/addFlags call may carry a folded OR-combo of window flags (e.g. 8320 =
					// FLAG_SECURE|FLAG_KEEP_SCREEN_ON) whose decimal has NO "8192" token and whose
					// identifier is folded away — so it would otherwise be skipped at the gate (62nd dim).
					// Match any setFlags/addFlags call so the bit-test below can decide.
					+ "|setFlags\\s*\\(|addFlags\\s*\\(");

	/**
	 * A real {@code FLAG_SECURE} application to a window — {@code setFlags(8192, 8192)} /
	 * {@code addFlags(8192)} (the decompiled literal form) OR the identifier form
	 * {@code setFlags(…, FLAG_SECURE)} / {@code addFlags(FLAG_SECURE)} (source-form / a constant jadx
	 * did not fold). {@code WindowManager.LayoutParams.FLAG_SECURE} is a {@code static final int}
	 * (= 8192 = 0x2000), so javac/d8 fold it to the integer literal; jadx decompiles the call as
	 * {@code setFlags(8192, 8192)} and the identifier usually does NOT appear. The old pattern matched
	 * ONLY the identifier, so {@code hasFlagSecure} was always false on real decompiled output — every
	 * Activity (even a defended one) was flagged {@code flag_secure_absent} high (false-positive
	 * amplifier), and {@code flag_secure_set} never fired. Now the literal-8192 arms (within a
	 * setFlags/addFlags call, so a bare 8192 elsewhere does not false-positive) come FIRST; the
	 * identifier arms remain for source-form code. Package-private so a test can assert it.
	 * <p>The single-value {@code \b8192\b} arm cannot cover a folded OR-combination of window flags
	 * (62nd audit dim, same family as the 59th/60th/61st-dim OR-combos): {@code FLAG_SECURE | FLAG_KEEP_SCREEN_ON}
	 * (8192 | 128) folds to {@code 8320}, so jadx emits {@code setFlags(8320, 8320)} — {@code \b8192\b} does
	 * not match 8320 and the identifier is gone. A defended "secure + keep-on" Activity would then have
	 * {@code classHasFlagSecure=false} → falsely flagged {@code flag_secure_absent}/high, AND {@code flag_secure_set}
	 * /info would be a silent FN. The {@link #windowFlagsLiteralHasSecureBit} bit-test covers the folded combo
	 * (the 0x2000 bit survives any OR with non-overlapping flags) without enumerating each combo.
	 */
	static final Pattern FLAG_SECURE_ON_WINDOW = Pattern.compile(
			"setFlags\\s*\\([^)]*\\b8192\\b|addFlags\\s*\\(\\s*\\b8192\\b"
					+ "|setFlags\\s*\\(.*FLAG_SECURE|addFlags\\s*\\(.*FLAG_SECURE"
					+ "|FLAG_SECURE.*setFlags|FLAG_SECURE.*addFlags");
	/**
	 * The FLAG_SECURE bitmask (0x2000 = 8192). {@code FLAG_SECURE | FLAG_KEEP_SCREEN_ON} (8192 | 128) and
	 * similar OR-combinations of {@code static final int} window flags are folded by javac into a SINGLE new
	 * decimal (e.g. 8320) whose value has the FLAG_SECURE bit set but is neither 8192 nor the identifier —
	 * so {@link #FLAG_SECURE_ON_WINDOW}'s {@code \b8192\b} arm misses it (62nd audit dim, same family as the
	 * 59th/60th/61st-dim OR-combos). A setFlags/addFlags call whose folded literal has this bit set IS securing
	 * the window. Package-private for testing.
	 */
	static final long FLAG_SECURE_BIT = 0x2000L;
	/** A setFlags/addFlags call — its argument literal is tested for the FLAG_SECURE bit. Package-private. */
	static final Pattern WINDOW_FLAGS_CALL = Pattern.compile(
			"(?:setFlags|addFlags)\\s*\\([^)]*\\)");
	/** An Activity-class marker — only Activity windows are candidates for FLAG_SECURE absence. */
	static final Pattern ACTIVITY_MARKER = Pattern.compile(
			"extends\\s+(Activity|AppCompatActivity|FragmentActivity|BaseActivity|ActionBarActivity)"
					+ "|setContentView\\s*\\(");
	private static final Pattern MEDIA_PROJECTION = Pattern.compile(
			"MediaProjection|createVirtualDisplay|VirtualDisplay|MediaProjectionManager");
	private static final Pattern SCREENSHOT_API = Pattern.compile(
			"PixelCopy|takeScreenshot|Screenshot\\.capture|screenshot\\s*\\(");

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
		boolean hasMediaProjection = false;
		boolean hasScreenshotApi = false;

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
			if (code == null || code.isEmpty() || !SCREEN_MARKER.matcher(code).find()) {
				continue;
			}

			// Class-level checks
			// hasFlagSecure uses the REAL setFlags/addFlags application, not the bare FLAG_SECURE literal —
			// a comment or a mask-only setFlags(0, ...) mentioning FLAG_SECURE must NOT count as defended.
			// FLAG_SECURE_ON_WINDOW matched OUTSIDE string literals (78th audit dim): the bare
			// FLAG_SECURE_ON_WINDOW.matcher(code).find() also matched a FLAG_SECURE+setFlags idiom inside a
			// doc string (e.g. "call getWindow().setFlags(FLAG_SECURE, FLAG_SECURE) to block screenshots"),
			// so classHasFlagSecure=true → the real flag_secure_absent/high was SWALLOWED (silent FN) AND a
			// spurious flag_secure_set/info was reported (FP). sinkOutsideStrings tests CODE spans only.
			boolean classHasFlagSecure = jadx.ai.cli.util.CodeScanUtil.sinkOutsideStrings(code, FLAG_SECURE_ON_WINDOW)
				|| windowFlagsLiteralHasSecureBit(code);
			boolean classIsActivity = ACTIVITY_MARKER.matcher(code).find();
			boolean classHasMediaProjection = MEDIA_PROJECTION.matcher(code).find();
			boolean classHasScreenshotApi = SCREENSHOT_API.matcher(code).find();

			if (classHasFlagSecure) {
				hasFlagSecure = true;
			}
			if (classHasMediaProjection) {
				hasMediaProjection = true;
			}
			if (classHasScreenshotApi) {
				hasScreenshotApi = true;
			}

			// FLAG_SECURE absent on an Activity — the documented high-severity finding that was promised
			// in the class doc but never emitted. An Activity window without FLAG_SECURE is captured by
			// screenshots / screen recordings; one per class.
			if (classIsActivity && !classHasFlagSecure && findings.size() < limit) {
				findings.add(finding("flag_secure_absent", "high", fullName, 0,
						"Activity does not set FLAG_SECURE — its content is captured by screenshots and "
								+ "screen recordings (MASVS MSTG-PLATFORM-4); add getWindow().setFlags("
								+ "WindowManager.LayoutParams.FLAG_SECURE, FLAG_SECURE) for screens showing "
								+ "sensitive data"));
				highSeverityCount++;
			}

			// Per-line detection
			boolean reportedFlagSecure = false;
			boolean reportedMediaProjection = false;
			boolean reportedScreenshot = false;

			String[] lines = code.split("\n", -1);
			for (int i = 0; i < lines.length && findings.size() < limit; i++) {
				String line = lines[i];

				// FLAG_SECURE set on window — defence inventory (the bit-test covers the folded OR-combo,
				// e.g. setFlags(8320, 8320) = FLAG_SECURE|FLAG_KEEP_SCREEN_ON, that the \b8192\b arm misses).
				// FLAG_SECURE_ON_WINDOW matched OUTSIDE string literals (78th audit dim): per-line sinkOutsideStringLiteral.
				if (!reportedFlagSecure
						&& (jadx.ai.cli.util.CodeScanUtil.sinkOutsideStringLiteral(line, FLAG_SECURE_ON_WINDOW)
								|| windowFlagsLiteralHasSecureBit(line))) {
					findings.add(finding("flag_secure_set", "info", fullName, i + 1,
							"FLAG_SECURE set on window — screen-capture defence present; "
									+ "screenshots and screen recordings will show a black canvas"));
					reportedFlagSecure = true;
					continue;
				}

				// MediaProjection / VirtualDisplay — screen recording capability
				if (!reportedMediaProjection && MEDIA_PROJECTION.matcher(line).find()) {
					findings.add(finding("media_projection", "medium", fullName, i + 1,
							"MediaProjection / VirtualDisplay usage — the app can record the device screen; "
									+ "verify proper user consent (MediaProjection requires a system permission dialog) "
									+ "and that the recording scope is limited"));
					reportedMediaProjection = true;
					continue;
				}

				// Screenshot API
				if (!reportedScreenshot && SCREENSHOT_API.matcher(line).find()) {
					findings.add(finding("screenshot_api", "info", fullName, i + 1,
							"PixelCopy / takeScreenshot / Screenshot API — programmatic screen-capture capability; "
									+ "verify this is used for legitimate purposes (e.g., in-app feedback) "
									+ "and does not silently capture other apps' content"));
					reportedScreenshot = true;
				}
			}
		}

		Map<String, Object> data = new LinkedHashMap<>();
		data.put("findings", findings);
		data.put("count", findings.size());
		data.put("highSeverityCount", highSeverityCount);
		data.put("hasFlagSecure", hasFlagSecure);
		data.put("hasMediaProjection", hasMediaProjection);
		data.put("hasScreenshotApi", hasScreenshotApi);
		data.put("truncated", findings.size() >= limit);
		return JsonOutput.ok(data);
	}

	/**
	 * True iff a {@code setFlags(...)}/ {@code addFlags(...)} call in {@code code} has a decimal/hex literal
	 * argument with the {@link #FLAG_SECURE_BIT} set — i.e. a javac-folded OR-combination of window flags
	 * that includes FLAG_SECURE (e.g. {@code setFlags(8320, 8320)} = FLAG_SECURE|FLAG_KEEP_SCREEN_ON). Covers
	 * the folded-combo form the {@link #FLAG_SECURE_ON_WINDOW} {@code \b8192\b} arm misses (62nd audit dim,
	 * same family as the 60th-dim ScreenshotLeak fix). Package-private for testing.
	 */
	static boolean windowFlagsLiteralHasSecureBit(String code) {
		if (code == null) {
			return false;
		}
		// WINDOW_FLAGS_CALL matches matched OUTSIDE string literals (78th audit dim): the old
		// WINDOW_FLAGS_CALL.matcher(code) loop also matched a setFlags(...) / 8192 mention inside a string
		// literal (e.g. a doc string "call setFlags(8192, 8192) to block screenshots"), so the bit-test then
		// found 8192 in the string content and returned true → classHasFlagSecure=true → the real
		// flag_secure_absent/high finding was SWALLOWED (silent FN). findOutsideStrings returns ONLY code-span
		// matches; a string-literal mention yields no calls to bit-test.
		for (String call : jadx.ai.cli.util.CodeScanUtil.findOutsideStrings(code, WINDOW_FLAGS_CALL)) {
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
		return "screen-capture-scan";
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
