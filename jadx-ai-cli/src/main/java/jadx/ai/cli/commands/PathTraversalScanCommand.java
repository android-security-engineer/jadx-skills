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
 * Scans decompiled code for path-traversal and Zip Slip sinks — MASVS MSTG-CODE / MSTG-PLATFORM.
 * Native: reads jadx's parsed model, no external tool.
 *
 * <p>Two distinct bug classes share the same root cause (a file path built from attacker-controlled
 * data and used without canonicalising/validating it against a base directory):
 * <ul>
 *   <li><b>Zip Slip</b> — when a class unpacks an archive ({@code ZipInputStream}/{@code ZipEntry}/
 *       {@code ZipFile}, using {@code entry.getName()}) and writes entries to a {@code File} path
 *       <em>without</em> a canonical-path guard, a crafted entry name like {@code ../../x} escapes
 *       the extraction directory. High.</li>
 *   <li><b>Untrusted path</b> — a file sink ({@code new File}, {@code FileInputStream/OutputStream},
 *       {@code RandomAccessFile}, {@code openFileOutput}) on a line that also reads an untrusted
 *       source ({@code getStringExtra}, {@code getQueryParameter}, {@code Uri.parse}, ...) with no
 *       canonical check. High.</li>
 *   <li>A literal {@code ../} path segment in code — low (smell / possible traversal payload).</li>
 * </ul>
 *
 * <p>Per-class suppression: a {@code getCanonicalPath()}/{@code getCanonicalFile()}/{@code toRealPath()}
 * /{@code normalize()} anywhere in the class is treated as a validation guard and drops the high-severity
 * zip/untrusted findings to avoid false positives on code that does validate. A bare {@code .startsWith(}
 * is intentionally NOT a guard — it is routing logic, not path canonicalisation (49th audit dim; same
 * fix as the 42nd-dim {@code ExportedProviderScanCommand.CANONICAL_GUARD}).
 *
 * Returns {@code {findings:[{kind,severity,className,lineNumber,detail}], count, highSeverityCount,
 * zipSlipCount, truncated}}.
 */
@Command(name = "path-traversal-scan",
		description = "Scan code for path traversal & Zip Slip (untrusted file paths, archive entry extraction without canonicalisation)")
public class PathTraversalScanCommand extends AbstractCommand {

	@Option(names = { "-p", "--package" }, description = "Only scan classes under this package prefix")
	protected String packageFilter;

	@Option(names = { "--limit" }, description = "Maximum number of findings", defaultValue = "300")
	protected int limit = 300;

	/** Class must touch the filesystem at all to be worth scanning. */
	private static final Pattern FILE_MARKER = Pattern.compile(
			"new\\s+File\\s*\\(|FileInputStream|FileOutputStream|RandomAccessFile|openFileOutput\\s*\\(|FileReader|FileWriter|ZipEntry|ZipInputStream|ZipFile");

	/** Archive-extraction context (Zip Slip only applies here). */
	private static final Pattern ZIP_MARKER = Pattern.compile(
			"ZipInputStream|ZipEntry|ZipFile|getNextEntry\\s*\\(|java\\.util\\.zip|TarArchiveInputStream|ArchiveEntry");

	private static final Pattern ENTRY_NAME = Pattern.compile("\\.getName\\s*\\(");

	/** A canonicalisation guard anywhere in the class suppresses the high findings. Only the REAL
	 *  canonicalisation APIs — a bare {@code .startsWith(} is intentionally NOT a guard (49th audit dim):
	 *  an unrelated {@code str.startsWith("default_channel")} on a routing line matched the old arm and
	 *  made {@code hasGuard=true}, suppressing {@code path_traversal}/high for a class that read an
	 *  untrusted path straight into {@code new File(...)} (verified vs real javac→d8→jadx). Same defect
	 *  family as the 42nd-dim {@code ExportedProviderScanCommand.CANONICAL_GUARD} {@code .startsWith(}
	 *  removal. {@code .startsWith(} on an authority/host is routing logic, not path canonicalisation. */
	static final Pattern CANONICAL_GUARD = Pattern.compile(
			"getCanonicalPath\\s*\\(|getCanonicalFile\\s*\\(|toRealPath\\s*\\(|normalize\\s*\\(\\s*\\)");

	/** File-system sinks that consume a path/name. */
	private static final Pattern FILE_SINK = Pattern.compile(
			"new\\s+File\\s*\\(|new\\s+FileInputStream\\s*\\(|new\\s+FileOutputStream\\s*\\(|new\\s+RandomAccessFile\\s*\\(|openFileOutput\\s*\\(|new\\s+FileReader\\s*\\(|new\\s+FileWriter\\s*\\(");

	/** Attacker-controllable sources of a path/name — matched at CLASS scope for path_traversal: a real
	 * handler reads the untrusted input (getStringExtra/getQueryParameter/Uri.parse/...) on one line
	 * and opens the File on another, so a same-line sink∧source AND would miss the common form.
	 * Package-private so a test can assert the cross-line fix. */
	static final Pattern UNTRUSTED = Pattern.compile(
			"getStringExtra\\s*\\(|getQueryParameter\\s*\\(|getParameter\\s*\\(|getIntent\\s*\\(\\s*\\)|getData\\s*\\(\\s*\\)|getExtras\\s*\\(|getHeader\\s*\\(|Uri\\.parse\\s*\\(|getLastPathSegment\\s*\\(|getPath\\s*\\(\\s*\\)|getInputStream\\s*\\(");

	/**
	 * True iff the line is a file sink and the class takes an attacker-controlled path with no
	 * canonical guard in the SAME METHOD as the sink — the cross-line path_traversal signal. The
	 * {@code methodGuardsPath} arg is METHOD-SCOPED (103rd audit dim): a canonical guard in the sink's
	 * own method suppresses THAT sink (jadx keeps `new File(...).getCanonicalPath()` on one line when
	 * inlined, and a `File f = new File(...); if (!f.getCanonicalPath()...)` split stays within one
	 * method — both suppressed); a guard in a DIFFERENT method does NOT (canonical guard is per-sink,
	 * not whole-class). Package-private for testing.
	 */
	static boolean untrustedPathSignal(boolean classHasUntrusted, boolean methodGuardsPath, String line) {
		return classHasUntrusted && !methodGuardsPath && line != null && FILE_SINK.matcher(line).find();
	}

	/**
	 * Method-declaration line (103rd audit dim): a jadx-decompiled method signature like
	 * {@code public FileInputStream load(Intent intent) throws IOException {}. Used to delimit method
	 * bodies so a canonical guard is only credited to a sink in the SAME method. Matches the common
	 * jadx form: optional modifiers, a return type (identifier incl. dots/generics), a method name,
	 * a {@code (...)} param list, an optional {@code throws ...}, and a trailing {@code {}. Does NOT
	 * match field declarations (no {@code ()}), {@code if/for/while/switch} blocks (keyword not a type),
	 * or {@code new AnonymousClass() {} (anonymous — no method name before {@code ()} on a fresh line
	 * at method-decl indentation). Package-private for testing.
	 */
	static final Pattern METHOD_DECL = Pattern.compile(
			"^\\s*(?:public|private|protected|static|final|synchronized|abstract|default|native|strictfp)\\s+"
					+ "(?:[A-Za-z_][\\w.<>\\[\\]?]*(?:\\s*<[^>]*>)?\\s+)?[A-Za-z_]\\w*\\s*\\([^)]*\\)"
					+ "(?:\\s*throws\\s+[^{]+)?\\s*\\{\\s*$");

	/**
	 * True iff the decompiled method body enclosing {@code lines[sinkIdx]} contains a canonical guard.
	 * Walks UP from the sink line to the enclosing method-declaration line (METHOD_DECL), then checks
	 * every line from that declaration through the sink line (the guard is usually the line(s) right
	 * after the sink, e.g. {@code File f = new File(...); if (!f.getCanonicalPath()...)}) — actually
	 * walks the full method body: from the method-decl line to the method's closing brace (matched
	 * brace depth from the decl's opening {@code {}). Returns true if ANY line in that body matches
	 * CANONICAL_GUARD. If no enclosing method-decl is found (sink at class-init/static block), falls
	 * back to the class-scope guard (conservative — avoids FN on a sink whose guard we can't scope).
	 * Package-private for testing.
	 */
	static boolean methodGuardsPath(String[] lines, int sinkIdx) {
		if (lines == null || sinkIdx < 0 || sinkIdx >= lines.length) {
			return false;
		}
		// Walk up to the enclosing method declaration.
		int declIdx = -1;
		for (int i = sinkIdx; i >= 0; i--) {
			if (METHOD_DECL.matcher(lines[i]).matches()) {
				declIdx = i;
				break;
			}
		}
		if (declIdx < 0) {
			// No method decl found above (static init / field init / synthetic) — conservatively
			// credit a class-scope guard to avoid FN on a guarded sink we can't scope to a method.
			return false;
		}
		// Walk the method body from declIdx, tracking brace depth (the decl line opens at depth 1).
		int depth = 0;
		for (int i = declIdx; i < lines.length; i++) {
			String l = lines[i];
			// Count braces on this line (naive but adequate for decompiled method bodies — no brace
			// chars appear inside the code spans we care about except string literals, and a
			// canonical guard method name like getCanonicalPath( has no brace).
			for (int c = 0; c < l.length(); c++) {
				char ch = l.charAt(c);
				if (ch == '{') {
					depth++;
				} else if (ch == '}') {
					depth--;
				}
			}
			if (CANONICAL_GUARD.matcher(l).find()) {
				return true;
			}
			// Method body ends when depth returns to 0 (after the decl's opening brace was counted).
			if (i > declIdx && depth <= 0) {
				break;
			}
		}
		return false;
	}

	private static final Pattern TRAVERSAL_LITERAL = Pattern.compile("\"[^\"]*\\.\\./[^\"]*\"|\"\\.\\.\"");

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
		int zipSlipCount = 0;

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
			if (code == null || code.isEmpty() || !FILE_MARKER.matcher(code).find()) {
				continue;
			}

			boolean isZipCtx = ZIP_MARKER.matcher(code).find() && ENTRY_NAME.matcher(code).find();
			boolean hasGuard = CANONICAL_GUARD.matcher(code).find();
			// UNTRUSTED source is matched at CLASS scope: a real handler reads the input on one line and
			// opens the File on another, so a same-line sink∧source AND would miss the common form.
			boolean classHasUntrusted = UNTRUSTED.matcher(code).find();
			// NO ONE/class `reportedPathTraversal` gate — path_traversal is a DATA-VALUE/INSTANCE kind
			// (54th audit dim): a class can have MULTIPLE independent `new File(untrusted)` sinks on
			// different lines (different methods / extra keys / base paths), each an independent traversal
			// sink needing its own fix. The old gate reported only the FIRST and SILENTLY DROPPED the rest
			// (verified vs real javac→d8→jadx: a class with two `new File(... + intent.getStringExtra(...))`
			// lines reported only the first). Same family as the 53rd-dim sql_injection_provider and the
			// 28th-dim cleartext_http per-line fixes. The path_traversal `continue` below is retained so a
			// sink line that already fires high does NOT also fire a low traversal_literal (same-line
			// cross-kind dedup).

			String[] lines = code.split("\n", -1);
			for (int i = 0; i < lines.length && findings.size() < limit; i++) {
				String line = lines[i];
				int ln = i + 1;
				boolean sink = FILE_SINK.matcher(line).find();

				// Zip Slip: a file sink inside an archive-extraction class with no canonical guard.
				if (sink && isZipCtx && !hasGuard) {
					findings.add(finding(fullName, ln, "zip_slip", "high",
							"Archive entry written to a File path without canonical-path validation (Zip Slip) — a crafted entry name like ../../x escapes the extraction directory"));
					highSeverityCount++;
					zipSlipCount++;
					continue;
				}

			// Untrusted path: a file sink in a class that takes attacker-controlled input, with no
			// canonical guard in the SAME METHOD as the sink. Class-scoped source covers both the same-line
			// and the cross-line (String p = intent.getStringExtra(...); new File(p)) forms. PER-LINE
			// (54th dim): every sink line reports its own path_traversal — multiple sinks in one class are
			// independent. METHOD-SCOPED GUARD (103rd audit dim, all-or-nothing class-scope guard family):
			// the old `!hasGuard` (class-scope CANONICAL_GUARD anywhere) treated a canonical guard on ONE
			// method/sink as whole-class safety, suppressing path_traversal/high on sinks in OTHER methods
			// that lacked the guard (verified vs real javac→d8→jadx on PtProbe/PtProbe2: a class with a
			// guarded `new File(...).getCanonicalPath()` in one method AND an unguarded
			// `new File(intent.getStringExtra("path"))` in another — the old whole-class `hasGuard` dropped
			// the unguarded sink's high). A per-LINE guard check was rejected: jadx does NOT inline
			// `File f = new File(intent.getStringExtra(...)); if (!f.getCanonicalPath()...)` — the sink and
			// its guard land on SEPARATE lines (verified on PtRealGuard), so per-line would FP the common
			// safe idiom. METHOD scope is the correct granularity: a canonical guard in the SAME method as
			// the sink protects it (PtRealGuard → suppressed, no FP); a guard in a DIFFERENT method does
			// NOT (PtProbe/PtProbe2 unguarded sink → high, no FN). `methodGuardsSink` walks the decompiled
			// method body enclosing the sink line. `hasGuard` (class-scope) is still computed for the
			// zip_slip class-context guard below.
			if (untrustedPathSignal(classHasUntrusted, methodGuardsPath(lines, i), line)) {
					findings.add(finding(fullName, ln, "path_traversal", "high",
							"File path derived from untrusted input (intent extra / query param / Uri) without canonicalisation — attacker can traverse with ../"));
					highSeverityCount++;
					continue;
				}

				// Literal ../ segment — weak smell, reported low.
				if (TRAVERSAL_LITERAL.matcher(line).find()) {
					findings.add(finding(fullName, ln, "traversal_literal", "low",
							"Literal ../ path segment in code — possible hand-rolled traversal or a payload constant"));
				}
			}
		}

		Map<String, Object> data = new LinkedHashMap<>();
		data.put("findings", findings);
		data.put("count", findings.size());
		data.put("highSeverityCount", highSeverityCount);
		data.put("zipSlipCount", zipSlipCount);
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

	@Override
	protected String getDaemonCommandName() {
		return "path-traversal-scan";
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
