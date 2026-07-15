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
 * Scans decompiled code for OS command injection and unsafe native-process execution — MASVS
 * MSTG-CODE, the sibling sink to {@link SqlInjectionScanCommand} (a query string injected vs a shell
 * command injected). Native: reads jadx's parsed model, no external tool.
 *
 * <p>The vulnerability is a process launched from a command line assembled by string concatenation
 * with untrusted input. Detections, per source line:
 * <ul>
 *   <li>{@code Runtime.getRuntime().exec(...)} / {@code new ProcessBuilder(...)} whose argument is
 *       built with string concatenation — high (attacker controls the command/args)</li>
 *   <li>execution of a shell ({@code "sh"}, {@code "/bin/sh"}, {@code "sh", "-c"}, {@code "bash"})
 *       — high when concatenated, medium otherwise (shell interpretation amplifies injection)</li>
 *   <li>{@code exec}/{@code ProcessBuilder} with a static, non-concatenated argument — info (a
 *       process is still spawned; worth a look but not injectable)</li>
 *   <li>a {@code "su"} / {@code "/system/xbin/su"} invocation — info (root-shell attempt; common in
 *       both malware and legitimate root-aware apps, flagged for triage)</li>
 * </ul>
 *
 * Returns {@code {findings:[{kind,severity,className,lineNumber,detail}], count, highSeverityCount,
 * truncated}}.
 */
@Command(name = "command-injection-scan",
		description = "Scan code for OS command injection (Runtime.exec/ProcessBuilder built via string concatenation, shell -c, su)")
public class CommandInjectionScanCommand extends AbstractCommand {

	@Option(names = { "-p", "--package" }, description = "Only scan classes under this package prefix")
	protected String packageFilter;

	@Option(names = { "--limit" }, description = "Maximum number of findings", defaultValue = "300")
	protected int limit = 300;

	/** A class that spawns processes at all — scope the scan here to keep signal high. */
	private static final Pattern EXEC_MARKER =
			Pattern.compile("Runtime|ProcessBuilder|\\.exec\\s*\\(|getRuntime\\s*\\(");

	/** Two fragments joined by {@code +} — the literal-variable concatenation that makes a command injectable. */
	private static final Pattern CONCAT = Pattern.compile("\"\\s*\\+|\\+\\s*\"");

	/**
	 * A command argument built dynamically on the same line as the exec/ProcessBuilder sink, but NOT via
	 * {@code +} — {@code String.format}, {@code StringBuilder.append}, {@code .concat}, or
	 * {@code MessageFormat}. These are the same injection class (attacker-controlled format-arg / append
	 * payload) but were missed by the {@code CONCAT} regex, so the line fell through to
	 * {@code process_exec/info} instead of {@code command_injection/high}. Matched only inside an
	 * {@code exec(}/ {@code new ProcessBuilder(} argument (up to the next {@code ;}) so a
	 * {@code String.format} used for logging elsewhere on the line is not a false positive.
	 */
	static final Pattern EXEC_DYNAMIC_ARG = Pattern.compile(
			"(?:\\.exec\\s*\\(|new\\s+ProcessBuilder\\s*\\(|ProcessBuilder\\s*\\()[^;]*?"
					+ "(?:String\\.format|MessageFormat|new\\s+StringBuilder)"
					+ "|(?:\\.exec\\s*\\(|new\\s+ProcessBuilder\\s*\\(|ProcessBuilder\\s*\\()[^;]*?"
					+ "\\.(?:concat|append)\\s*\\(");

	private static final Pattern EXEC = Pattern.compile("\\.exec\\s*\\(");
	private static final Pattern PROCESS_BUILDER = Pattern.compile("new\\s+ProcessBuilder\\s*\\(|ProcessBuilder\\s*\\(");
	private static final Pattern SHELL = Pattern.compile(
			"\"(/system/bin/|/bin/)?(sh|bash)\"|\"-c\"|\"/system/bin/sh\"");
	private static final Pattern SU = Pattern.compile("\"su\"|\"/system/(xbin|bin)/su\"|\"which\"\\s*,\\s*\"su\"");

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
			if (code == null || code.isEmpty() || !EXEC_MARKER.matcher(code).find()) {
				continue;
			}

			String[] lines = code.split("\n", -1);
			for (int i = 0; i < lines.length && findings.size() < limit; i++) {
				String line = lines[i];
				int ln = i + 1;
				// EXEC / PROCESS_BUILDER are CODE-sink regexes — match only OUTSIDE string literals, else a
				// string like "Do not use Runtime.exec() here" (an error message) would FP as process_exec
				// (68th audit dim). SHELL / SU below intentionally DO match string-literal values (they key
				// on the command-name string "sh"/"su"), so they stay as plain .find().
				boolean isExec = sinkOutsideStringLiteral(line, EXEC);
				boolean isPb = sinkOutsideStringLiteral(line, PROCESS_BUILDER);
				if (!isExec && !isPb) {
					continue;
				}
				boolean concat = isCommandConcatenation(line);
				boolean shell = SHELL.matcher(line).find();
				boolean su = SU.matcher(line).find();

				Map<String, Object> f;
				if (concat) {
					String sink = isPb ? "ProcessBuilder" : "Runtime.exec";
					f = finding(fullName, ln, "command_injection", "high",
							sink + " command built with string concatenation"
									+ (shell ? " through a shell (-c) — direct OS command injection" : " — validate/escape all untrusted input"));
				} else if (su) {
					f = finding(fullName, ln, "root_shell", "info",
							"Invokes 'su' — root-shell execution (triage: malware or root-aware app)");
				} else if (shell) {
					f = finding(fullName, ln, "shell_exec", "medium",
							"Spawns a shell interpreter (sh/bash -c) — any later concatenation here is injectable");
				} else {
					f = finding(fullName, ln, "process_exec", "info",
							(isPb ? "ProcessBuilder" : "Runtime.exec") + " with a static command — a process is spawned, verify the args are trusted");
				}

				if ("high".equals(f.get("severity"))) {
					highSeverityCount++;
				}
				findings.add(f);
			}
		}

		Map<String, Object> data = new LinkedHashMap<>();
		data.put("findings", findings);
		data.put("count", findings.size());
		data.put("highSeverityCount", highSeverityCount);
		data.put("truncated", findings.size() >= limit);
		return JsonOutput.ok(data);
	}

	/**
	 * True if the line builds a command argument dynamically — either literal-variable {@code +}
	 * concatenation, or a {@code String.format}/{@code StringBuilder.append}/{@code .concat}/
	 * {@code MessageFormat} form feeding an exec/ProcessBuilder sink. Package-private so a test can
	 * assert both forms fire and a static exec does not.
	 */
	static boolean isCommandConcatenation(String line) {
		if (line == null) {
			return false;
		}
		return CONCAT.matcher(line).find() || EXEC_DYNAMIC_ARG.matcher(line).find();
	}

	/**
	 * True if {@code pattern} matches {@code line} at a position that is NOT inside a double-quoted string
	 * literal. Guards sink regexes (e.g. {@code .exec(}, {@code ProcessBuilder(}) against FALSE POSITIVES where
	 * the sink text appears only inside a string literal — e.g. {@code "Do not use Runtime.exec() here"}
	 * (an error message / doc string) would match {@code .exec(} and falsely report {@code process_exec}.
	 * Verified vs real javac→d8→jadx: a class that only mentions {@code Runtime.exec()} inside string literals
	 * (no real call) was reported {@code process_exec/info} on those string lines (FP, 68th audit dim); a class
	 * with a real {@code Runtime.getRuntime().exec(cmd)} still matches because {@code .exec(} sits in CODE,
	 * not inside a string. The walker only tests CODE spans (the text between string literals); string-literal
	 * CONTENT is never tested. Toggles in-string state on unescaped {@code "} (handling {@code \"} escapes);
	 * char literals ({@code '"'}) are not tracked (rare for sink tokens, and a {@code '} inside a string is just
	 * data). Package-private for testing.
	 */
	static boolean sinkOutsideStringLiteral(String line, Pattern pattern) {
		if (line == null || pattern == null) {
			return false;
		}
		java.util.regex.Matcher m = pattern.matcher(line);
		boolean inString = false;
		boolean escaped = false;
		// codeStart = start of the current CODE span (text not inside a string literal). String-literal
		// content between codeStart..quotePos is the CODE before the string opens, NOT the string itself.
		int codeStart = 0;
		for (int i = 0; i < line.length(); i++) {
			char c = line.charAt(i);
			if (inString) {
				if (escaped) {
					escaped = false;
				} else if (c == '\\') {
					escaped = true;
				} else if (c == '"') {
					// Closing quote — the code resumes after it. (Do NOT test the string content.)
					inString = false;
					codeStart = i + 1;
				}
			} else if (c == '"') {
				// Opening quote — test the CODE span up to it, then enter the string.
				if (m.region(codeStart, i).find()) {
					return true;
				}
				inString = true;
				escaped = false;
			}
		}
		// Tail CODE span after the last string literal (or the whole line if no strings).
		if (!inString && m.region(codeStart, line.length()).find()) {
			return true;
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
		return "command-injection-scan";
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
