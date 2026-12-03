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
 * Scans for AccessibilityService abuse — MASVS MSTG-PLATFORM. Native: reads jadx's parsed model,
 * no external tool.
 *
 * <p>{@code AccessibilityService} is the single most abused Android capability in banking trojans
 * (Anatsa, Cerberus, SharkBot, Xenomorph, …). With the user tricked into granting it, the service
 * can <em>read every word on screen</em> (including other apps' password fields) and
 * <em>synthesise taps and gestures</em> — together that is a screen-reading keylogger plus a remote
 * UI robot that auto-grants its own permissions, dismisses warnings, and drives fund transfers. The
 * dangerous shape is a class that BOTH scrapes window content AND automates the UI; this scanner
 * surfaces each half and the summary booleans so the pairing is obvious. Pairs with
 * {@code tapjacking-scan} (overlays) — overlay + accessibility is the full trojan kit.
 * <ul>
 *   <li><b>screen_scrape</b> (high) — {@code getRootInActiveWindow} /
 *       {@code findAccessibilityNodeInfosByText|ByViewId}: reads arbitrary on-screen content of
 *       any app, the keylogging / overlay-targeting primitive.</li>
 *   <li><b>keylogger</b> (high) — handles {@code TYPE_VIEW_TEXT_CHANGED}: captures keystrokes /
 *       field edits across apps.</li>
 *   <li><b>ui_automation</b> (high) — {@code performGlobalAction} / {@code dispatchGesture} /
 *       {@code GLOBAL_ACTION_*}: synthesises back/home/recents, taps and gestures — auto-grants
 *       permissions, dismisses dialogs, drives transfers.</li>
 *   <li><b>node_action</b> (medium) — {@code AccessibilityNodeInfo.performAction} /
 *       {@code ACTION_CLICK|SET_TEXT|PASTE}: programmatically clicks/fills other apps' widgets.</li>
 *   <li><b>window_content_capability</b> (info) — declares
 *       {@code canRetrieveWindowContent} / {@code flagRetrieveInteractiveWindows}.</li>
 * </ul>
 *
 * Returns {@code {findings:[{kind,severity,className,lineNumber,detail}], count, highSeverityCount,
 * readsScreen, automatesUi, truncated}}.
 */
@Command(name = "accessibility-scan",
		description = "Scan for AccessibilityService abuse (MASVS MSTG-PLATFORM): screen scraping, cross-app keylogging (TYPE_VIEW_TEXT_CHANGED), UI automation (performGlobalAction/dispatchGesture) — the banking-trojan kit")
public class AccessibilityScanCommand extends AbstractCommand {

	@Option(names = { "-p", "--package" }, description = "Only scan classes under this package prefix")
	protected String packageFilter;

	@Option(names = { "--limit" }, description = "Maximum number of findings", defaultValue = "300")
	protected int limit = 300;

	/** Class-level gate: only classes that touch the accessibility framework. */
	private static final Pattern ACCESSIBILITY_MARKER = Pattern.compile(
			"AccessibilityService|onAccessibilityEvent|AccessibilityNodeInfo|"
					+ "BIND_ACCESSIBILITY_SERVICE|android\\.accessibilityservice|AccessibilityEvent");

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

	/**
	 * The {@code window_content_capability} rule regex, extracted as a Pattern so {@code execute} can also
	 * track whether the per-line arm already fired (for the class-scope folded-combo supplement below).
	 * Package-private for testing.
	 */
	static final Pattern WINDOW_CONTENT_CAP = Pattern.compile(
			"canRetrieveWindowContent|flagRetrieveInteractiveWindows|FLAG_RETRIEVE_INTERACTIVE_WINDOWS"
					+ "|\\.flags\\s*\\|=\\s*64\\b|\\.flags\\s*=\\s*[^;]*\\b64\\b");
	/**
	 * The FLAG_RETRIEVE_INTERACTIVE_WINDOWS bitmask (0x40 = 64). {@code DEFAULT | FLAG_RETRIEVE_INTERACTIVE_WINDOWS}
	 * (1 | 64) and similar OR-combinations of {@code static final int} accessibility flags are folded by javac
	 * into a SINGLE new decimal (e.g. {@code 65}) whose value has the 0x40 bit set but is neither 64 nor the
	 * identifier — so {@link #WINDOW_CONTENT_CAP}'s {@code \b64\b} arm AND the identifier arm BOTH miss it
	 * (61st audit dim, same family as the 59th/60th-dim OR-combos). An {@code info.flags = <literal>}
	 * assignment whose folded value has this bit set IS requesting window-content retrieval. Package-private.
	 */
	static final long FLAG_RETRIEVE_BIT = 0x40L;
	/** An {@code info.flags = <literal>} assignment — the literal is tested for the FLAG_RETRIEVE bit. */
	static final Pattern FLAGS_ASSIGN = Pattern.compile("\\.flags\\s*=\\s*[^;]+");

	/**
	 * Read-primitive rules (screen scraping / keylogging / window-content capability). These are a
	 * <em>different threat axis</em> from the write primitives below: a banking trojan's signature
	 * shape is to read a node AND then act on it. jadx collapses the read-then-act chain onto a
	 * single line (e.g. {@code node.findAccessibilityNodeInfosByText("password").get(0).performAction(2097152);}),
	 * so a first-match-wins {@code break} loop would let the read rule preempt the write rule on that
	 * line. The two axes are reported independently per line instead. Package-private for testing.
	 */
	static final List<Rule> READ_RULES = List.of(
			new Rule("getRootInActiveWindow|findAccessibilityNodeInfosByText|findAccessibilityNodeInfosByViewId|getWindows\\s*\\(",
					"screen_scrape", "high",
					"Reads arbitrary on-screen content of any app (getRootInActiveWindow / findAccessibilityNodeInfos...) — the keylogging / overlay-targeting primitive abused by banking trojans"),
			new Rule("getEventType\\s*\\(\\s*\\)\\s*==\\s*16\\b|case\\s+16\\b|TYPE_VIEW_TEXT_CHANGED",
					"keylogger", "high",
					"Handles TYPE_VIEW_TEXT_CHANGED (=16) — captures keystrokes / field edits across apps via "
							+ "the accessibility event stream. The constant is a `static final int` folded to 16 "
							+ "by javac/d8, so jadx emits `getEventType() == 16` / `case 16:`"),
			new Rule(WINDOW_CONTENT_CAP.pattern(), "window_content_capability", "info",
					"Requests window-content retrieval capability (canRetrieveWindowContent / flagRetrieveInteractiveWindows) — broad read access to other apps' UI. "
							+ "FLAG_RETRIEVE_INTERACTIVE_WINDOWS is a `static final int` (=64, 0x40) that javac/d8 folds to the "
							+ "decimal literal `64`, so jadx emits `info.flags |= 64` and the identifier never appears — the "
							+ "folded-form arms (flags |= 64 / flags = ...64) cover the programmatic-set path (52nd audit dim, "
							+ "same family as the batch-31 FLAG_SECURE/FLAG_IMMUTABLE folds; verified vs real javac/d8/jadx). "
							+ "A folded OR-combo (e.g. DEFAULT|FLAG_RETRIEVE -> flags=65) is covered by the class-scope "
							+ "bit-test supplement in execute (61st audit dim)"));

	/**
	 * Write-primitive rules (UI automation / node actions). Orthogonal to the read axis above, so
	 * scanned separately per line — a line that both reads a node and acts on it must surface BOTH
	 * signals. Package-private for testing.
	 */
	static final List<Rule> WRITE_RULES = List.of(
			new Rule("performGlobalAction\\s*\\(|dispatchGesture\\s*\\(|GLOBAL_ACTION_",
					"ui_automation", "high",
					"Synthesises UI actions (performGlobalAction / dispatchGesture / GLOBAL_ACTION_*) — auto-grants permissions, dismisses warnings, drives taps/gestures programmatically"),
			new Rule("\\.performAction\\s*\\(|ACTION_CLICK|ACTION_SET_TEXT|ACTION_PASTE",
					"node_action", "medium",
					"Programmatically actions another app's widget (AccessibilityNodeInfo.performAction / ACTION_CLICK|SET_TEXT|PASTE) — clicks/fills UI without user input"));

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
		boolean readsScreen = false;
		boolean automatesUi = false;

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
			if (code == null || code.isEmpty() || !ACCESSIBILITY_MARKER.matcher(code).find()) {
				continue;
			}

			String[] lines = code.split("\n", -1);
			for (int i = 0; i < lines.length && findings.size() < limit; i++) {
				String line = lines[i];
				int lineNo = i + 1;
				// Read and write are orthogonal threat axes — a line may both read a node and act on
				// it (jadx collapses the chain to one line), so each axis is scanned independently.
				// Within an axis, first (highest-severity) match wins to avoid duplicate noise.
				matchFirst(READ_RULES, line, lineNo, fullName, findings);
				if (findings.size() < limit) {
					matchFirst(WRITE_RULES, line, lineNo, fullName, findings);
				}
			}

			// Class-scope folded-combo supplement (61st audit dim, same family as the 59th/60th-dim
			// OR-combos): javac folds DEFAULT|FLAG_RETRIEVE_INTERACTIVE_WINDOWS (1|64) and similar
			// OR-combinations of static final int accessibility flags into a SINGLE new decimal (e.g.
			// 65) whose value has the 0x40 bit set but is neither 64 nor the identifier — so the
			// per-line WINDOW_CONTENT_CAP arms (|= 64 / = ...64 / identifier) ALL miss it (silent info
			// FN). If no per-line window_content_capability fired for this class but a flags=<literal>
			// assignment whose folded value has the 0x40 bit set IS present, surface it as an info
			// finding at line 0 so the capability is not silently missed.
			if (findings.size() < limit && flagsAssignmentHasRetrieveBit(code)) {
				boolean perLineReportedCap = false;
				for (Map<String, Object> f : findings) {
					if ("window_content_capability".equals(f.get("kind")) && fullName.equals(f.get("className"))) {
						perLineReportedCap = true;
						break;
					}
				}
				if (!perLineReportedCap) {
					findings.add(finding(fullName, 0, "window_content_capability", "info",
							"Requests window-content retrieval capability (info.flags = <folded OR-combo>, e.g. "
									+ "DEFAULT|FLAG_RETRIEVE_INTERACTIVE_WINDOWS -> 65) — the folded combined value has the "
									+ "FLAG_RETRIEVE bit (0x40) set, requesting broad read access to other apps' UI. "
									+ "(61st audit dim; the per-line arms miss the combined decimal.)"));
				}
			}
		}
		// Summaries are derived from the collected findings so they reflect BOTH axes even when a
		// read+write share a single line (the old first-match-wins loop dropped the write side).
		for (Map<String, Object> f : findings) {
			if ("high".equals(f.get("severity"))) {
				highSeverityCount++;
			}
			String kind = (String) f.get("kind");
			if ("screen_scrape".equals(kind) || "keylogger".equals(kind)) {
				readsScreen = true;
			} else if ("ui_automation".equals(kind) || "node_action".equals(kind)) {
				automatesUi = true;
			}
		}

		Map<String, Object> data = new LinkedHashMap<>();
		data.put("findings", findings);
		data.put("count", findings.size());
		data.put("highSeverityCount", highSeverityCount);
		data.put("readsScreen", readsScreen);
		data.put("automatesUi", automatesUi);
		data.put("truncated", findings.size() >= limit);
		return JsonOutput.ok(data);
	}

	/**
	 * Appends the first (highest-severity) rule in {@code rules} whose pattern matches {@code line}.
	 * One finding per axis per line — the caller runs this once for the read axis and once for the
	 * write axis so a line carrying both a read primitive and a write primitive surfaces both.
	 * Package-private for testing.
	 */
	static void matchFirst(List<Rule> rules, String line, int lineNo, String fullName,
			List<Map<String, Object>> findings) {
		for (Rule r : rules) {
			if (!r.pattern.matcher(line).find()) {
				continue;
			}
			findings.add(finding(fullName, lineNo, r.kind, r.severity, r.detail));
			return;
		}
	}

	/**
	 * True iff an {@code info.flags = <literal>} assignment in {@code code} has a decimal/hex literal
	 * whose value has the {@link #FLAG_RETRIEVE_BIT} (0x40) set — i.e. a javac-folded OR-combination of
	 * accessibility flags that includes FLAG_RETRIEVE_INTERACTIVE_WINDOWS (e.g. {@code flags = 65} =
	 * {@code DEFAULT|FLAG_RETRIEVE_INTERACTIVE_WINDOWS}). Covers the folded-combo form the per-line
	 * {@link #WINDOW_CONTENT_CAP} arms miss (61st audit dim). Mirrors the 59th/60th-dim bit-test pattern.
	 * Package-private for testing.
	 */
	static boolean flagsAssignmentHasRetrieveBit(String code) {
		if (code == null) {
			return false;
		}
		java.util.regex.Matcher am = FLAGS_ASSIGN.matcher(code);
		while (am.find()) {
			String assign = am.group();
			java.util.regex.Matcher im = java.util.regex.Pattern.compile("\\b0x[0-9a-fA-F]+\\b|\\b\\d+\\b").matcher(assign);
			while (im.find()) {
				try {
					long v = Long.decode(im.group());
					if ((v & FLAG_RETRIEVE_BIT) != 0) {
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
		return "accessibility-scan";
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
