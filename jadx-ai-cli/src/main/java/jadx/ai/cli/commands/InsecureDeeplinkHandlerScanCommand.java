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
 * Insecure deep-link handler scanner — MASVS MSTG-PLATFORM.
 * Native: reads jadx's parsed model, no external tool.
 *
 * <p>Detects data-flow security issues in deep-link handlers: URL parameters
 * used for file access, SQL queries, WebView loading, class loading, or
 * authentication decisions. Distinct from {@code deeplink-scan} (deep-link
 * attack surface inventory — scheme/host/path extraction from manifest) —
 * this scanner focuses on <b>how deep-link data is used inside handlers</b>.
 *
 * <p>Categories (PER-LINE for the 5 sink kinds — ONE/class only for {@code deeplink_handler}):
 * <ul>
 *   <li>{@code deeplink_path_traversal} — URI/URL path used in file operations
 *       (openFile, FileInputStream, File constructor) — path traversal. Per-line: a handler can have
 *       multiple independent file sinks (55th audit dim).</li>
 *   <li>{@code deeplink_sql_injection} — URI query parameter used in raw SQL —
 *       SQL injection via deep-link parameters. Per-line: multiple query points.</li>
 *   <li>{@code deeplink_webview_load} — URI/URL from deep-link loaded in WebView
 *       — XSS or phishing via crafted URL. Per-line: multiple loadUrl points.</li>
 *   <li>{@code deeplink_class_loading} — URI parameter used for Class.forName or
 *       Fragment.instantiate — code injection. Per-line: multiple class-load points.</li>
 *   <li>{@code deeplink_auth_decision} — URI parameter used for auth decision —
 *       privilege escalation via deep-link parameters; detected across lines
 *       (class-scope deep-link source on one line flows into an auth-decision
 *       sink on another), because jadx puts the keyword on the decision line.
 *       Per-line: multiple escalation points.</li>
 *   <li>{@code deeplink_handler} — getIntent().getData()/getAction() in Activity —
 *       inventory of deep-link handlers. ONE/class (config/inventory kind).</li>
 * </ul>
 *
 * Returns {@code {findings:[{kind,severity,className,lineNumber,detail}], count,
 * highSeverityCount, hasPathTraversal, hasSqlInjection, truncated}}.
 */
@Command(name = "insecure-deeplink-handler-scan",
		description = "Detect insecure deep-link handler data flows (MASVS MSTG-PLATFORM): path traversal, SQL injection, WebView URL loading, class loading, auth decisions from deep-link params. Distinct from deeplink-scan (attack surface inventory)")
public class InsecureDeeplinkHandlerScanCommand extends AbstractCommand {

	@Option(names = { "-p", "--package" }, description = "Only scan classes under this package prefix")
	protected String packageFilter;

	@Option(names = { "--limit" }, description = "Maximum number of findings", defaultValue = "200")
	protected int limit = 200;

	/**
	 * Gate: only scan classes with deep-link handler markers. Kept in sync with {@link #DEEPLINK_SOURCE} —
	 * includes {@code getDataString} (a DEEPLINK_SOURCE anchor): jadx emits the variable form
	 * {@code intent.getDataString()} (Intent stored in a local) which does NOT match {@code getData\s*\(}
	 * (followed by {@code S}, not {@code (}) nor {@code getIntent().getData} (it's {@code intent.}, not
	 * {@code getIntent().}), so without {@code getDataString} here a handler reading the raw URI string
	 * via a local Intent variable is skipped at the gate — a silent high-severity FN on
	 * {@code deeplink_path_traversal}/{@code deeplink_sql_injection}/{@code deeplink_webview_load}/
	 * {@code deeplink_auth_decision}. Package-private for testing.
	 */
	static final Pattern DEEPLINK_MARKER = Pattern.compile(
			"getData\\s*\\(|getIntent\\s*\\(\\s*\\)\\.getData|"
					+ "ACTION_VIEW|onNewIntent|getUri|parseUri|"
					+ "getQueryParameter|getPath|getScheme|getHost|"
					+ "deeplink|deep_link|deepLink|getDataString");

	/**
	 * Deep-link untrusted-URI source — matched at <b>class scope</b>: a real deep-link handler reads
	 * the URI ({@code getData()}/{@code getQueryParameter()}/{@code getPath()}) on one line and performs
	 * the file/SQL/WebView operation on another, so a same-line {@code source.*sink} AND would miss the
	 * common form. Package-private so a test can assert the cross-line fix.
	 */
	static final Pattern DEEPLINK_SOURCE = Pattern.compile(
			"getData\\s*\\(|getQueryParameter\\s*\\(|\\.getPath\\s*\\(|\\.getScheme\\s*\\(|"
					+ "\\.getHost\\s*\\(|getUri\\s*\\(|parseUri\\s*\\(|getDataString\\s*\\(");

	/**
	 * File-operation sink — matched <b>per line</b> for the {@code lineNumber} anchor. The
	 * {@code deeplink_path_traversal} finding fires on the first FILE_SINK line of a class that also
	 * has a {@link #DEEPLINK_SOURCE} and no {@link #DEEPLINK_CANONICAL_GUARD}. Package-private for testing.
	 */
	static final Pattern FILE_SINK = Pattern.compile(
			"new\\s+File\\s*\\(|new\\s+FileInputStream\\s*\\(|new\\s+FileOutputStream\\s*\\(|"
					+ "openFile\\s*\\(|\\.writeFile|new\\s+OutputStream\\s*\\(");

	/** A path-canonicalization guard — its presence means the class defends against traversal. */
	static final Pattern DEEPLINK_CANONICAL_GUARD = Pattern.compile(
			"getCanonicalPath|getCanonicalFile|CanonicalPath|Files\\.canonicalize|\\.normalize\\s*\\(");

	/**
	 * Method-declaration line (105th audit dim, all-or-nothing class-scope guard family — same fix as the
	 * 103rd-dim {@code PathTraversalScanCommand.METHOD_DECL} and 104th-dim
	 * {@code ExportedProviderScanCommand.METHOD_DECL}): a jadx-decompiled method signature like
	 * {@code public void load(Intent intent) throws IOException {}. Used to delimit method bodies so a
	 * canonical guard is only credited to a sink in the SAME method. Package-private for testing.
	 */
	static final Pattern METHOD_DECL = Pattern.compile(
			"^\\s*(?:public|private|protected|static|final|synchronized|abstract|default|native|strictfp)\\s+"
					+ "(?:[A-Za-z_][\\w.<>\\[\\]?]*(?:\\s*<[^>]*>)?\\s+)?[A-Za-z_]\\w*\\s*\\([^)]*\\)"
					+ "(?:\\s*throws\\s+[^{]+)?\\s*\\{\\s*$");

	/**
	 * True iff the decompiled method body enclosing {@code lines[sinkIdx]} contains a canonical guard.
	 * Walks UP from the sink line to the enclosing method-declaration line (METHOD_DECL), then walks the
	 * full method body (brace-depth from the decl's opening {@code {}) and returns true if ANY line matches
	 * DEEPLINK_CANONICAL_GUARD. If no enclosing method-decl is found, returns false (conservative — no
	 * guard credited, avoids FN). Mirrors the 103rd-dim {@code PathTraversalScanCommand.methodGuardsPath}.
	 * Package-private for testing.
	 */
	static boolean methodGuardsPath(String[] lines, int sinkIdx) {
		if (lines == null || sinkIdx < 0 || sinkIdx >= lines.length) {
			return false;
		}
		int declIdx = -1;
		for (int i = sinkIdx; i >= 0; i--) {
			if (METHOD_DECL.matcher(lines[i]).matches()) {
				declIdx = i;
				break;
			}
		}
		if (declIdx < 0) {
			return false;
		}
		int depth = 0;
		for (int i = declIdx; i < lines.length; i++) {
			String l = lines[i];
			for (int c = 0; c < l.length(); c++) {
				char ch = l.charAt(c);
				if (ch == '{') {
					depth++;
				} else if (ch == '}') {
					depth--;
				}
			}
			if (DEEPLINK_CANONICAL_GUARD.matcher(l).find()) {
				return true;
			}
			if (i > declIdx && depth <= 0) {
				break;
			}
		}
		return false;
	}

	/**
	 * True iff the line is a file sink and the class both takes a deep-link URI and does not canonicalize
	 * paths IN THE SAME METHOD as the sink (METHOD-SCOPED guard, 105th dim — replaces the old class-scope
	 * {@code classGuardsPath}) — the cross-line deeplink_path_traversal signal. Package-private for testing.
	 */
	static boolean deeplinkPathTraversalSignal(boolean classHasSource, boolean methodGuardsPath, String line) {
		return classHasSource && !methodGuardsPath
				&& line != null && FILE_SINK.matcher(line).find();
	}

	/**
	 * SQL sinks reachable from a deep-link parameter — matched <b>per line</b> when the class also has
	 * a {@link #DEEPLINK_SOURCE}. The old same-line {@code getQueryParameter.*rawQuery} AND missed the
	 * cross-line form ({@code String q = uri.getQueryParameter("q"); db.rawQuery(q, null)}).
	 * Package-private for testing.
	 */
	static final Pattern SQL_SINK = Pattern.compile(
			"\\.rawQuery\\s*\\(|\\.execSQL\\s*\\(|\\.query\\s*\\(|\\.insert\\s*\\(|\\.update\\s*\\(");

	/**
	 * WebView URL sinks reachable from a deep-link parameter — per line when the class has a
	 * {@link #DEEPLINK_SOURCE}. Covers the cross-line form
	 * ({@code Uri u = getIntent().getData(); webView.loadUrl(u.toString())}).
	 */
	static final Pattern WEBVIEW_SINK = Pattern.compile(
			"\\.loadUrl\\s*\\(|\\.loadData\\s*\\(|\\.loadDataWithBaseURL\\s*\\(");

	/**
	 * Class-loading sinks reachable from a deep-link parameter — per line when the class has a
	 * {@link #DEEPLINK_SOURCE}. Covers {@code Class.forName}/{@code Fragment.instantiate}/
	 * {@code loadClass} fed by a deep-link value on another line.
	 */
	static final Pattern CLASS_LOAD_SINK = Pattern.compile(
			"Class\\.forName\\s*\\(|Fragment\\.instantiate\\s*\\(|\\.loadClass\\s*\\(");

	/**
	 * True iff the line is a deep-link-driven sink and the class takes a deep-link URI — the cross-line
	 * deeplink_sink signal (sql / webview / class-load). The sink line stays the per-line anchor.
	 * Package-private for testing.
	 */
	static boolean deeplinkSinkSignal(boolean classHasDeepLinkSource, String line) {
		if (!classHasDeepLinkSource || line == null) {
			return false;
		}
		return SQL_SINK.matcher(line).find()
				|| WEBVIEW_SINK.matcher(line).find()
				|| CLASS_LOAD_SINK.matcher(line).find();
	}
	/**
	 * Auth-decision sink reachable from a deep-link parameter — matched <b>per line</b> when the class also
	 * has a {@link #DEEPLINK_SOURCE}. The old same-line {@code AUTH_DECISION} AND
	 * ({@code getQueryParameter.*(?:isAdmin|role|auth|token|session)}) only fired when the source
	 * extraction and the auth check shared a line; the common jadx form is cross-line
	 * ({@code String role = uri.getQueryParameter("role");} then {@code if (role.equals("admin")) { grantAdmin(); }},
	 * or {@code String t = uri.getQueryParameter("t"); verify(t);} where the keyword lives on the decision line,
	 * not the extraction line). Package-private for testing.
	 *
	 * <p>Case-insensitive (39th audit dim): the privilege-LITERAL arm ({@code "admin".equals(role)}) and the
	 * variable-name arm ({@code role.equals(...)}) match DEVELOPER-named strings/variables whose case is
	 * unpredictable — {@code "Admin".equals(role)} / {@code "ROOT".equals(role)} /
	 * {@code "Authenticated".equalsIgnoreCase(role)} are just as much deeplink auth decisions, but a
	 * case-sensitive match missed them (verified: DeeplinkCaseProbe). {@code (?i)} admits any case variant
	 * of the privilege literal / keyword; the literal arm is anchored to the FULL quoted string
	 * ({@code "Admin"} ≠ {@code "administrator"} — no substring FP), and the method/variable-name arms
	 * widen only case (API method names jadx emits lowercase, so no FP). The {@code equals}/
	 * {@code equalsIgnoreCase} call names are API names jadx preserves — {@code (?i)} is harmless there.
	 */
	static final Pattern AUTH_DECISION_SINK = Pattern.compile(
			"(?i)(?:isAdmin|isRoot|isAuthenticated|isLoggedIn|hasPermission|grantAdmin|elevate|setRole|"
					+ "verifyToken|validateToken|checkPermission|setPrivilege|setAccessLevel|"
					+ "switchUser|becomeAdmin|grantPermission|authorize)"
					+ "\\s*\\(|"
					+ "(?i)(?:role|auth|token|session|privilege|accessLevel|permission)"
					+ "\\s*\\.\\s*(?:equals|equalsIgnoreCase|compareTo|contains)\\s*\\(|"
					+ "(?i)\"(?:admin|root|superuser|authenticated|granted|allowed)\"\\s*\\.\\s*(?:equals|equalsIgnoreCase)");

	private static final Pattern HANDLER = Pattern.compile(
			"getIntent\\s*\\(\\s*\\)\\.getData|getData\\s*\\(\\)|"
					+ "onNewIntent|ACTION_VIEW|getQueryParameter");

	/**
	 * True iff the line is an auth-decision sink reached from a deep-link parameter on another line —
	 * the cross-line deeplink_auth_decision signal. Package-private for testing.
	 */
	static boolean deeplinkAuthDecisionSignal(boolean classHasDeepLinkSource, String line) {
		return classHasDeepLinkSource && line != null && AUTH_DECISION_SINK.matcher(line).find();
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
		// deeplink_path_traversal is handled separately (class-scoped DEEPLINK_SOURCE ∧ per-line
		// FILE_SINK) — see deeplinkPathTraversalSignal below — because jadx decompiles the source and
		// the file sink onto different lines, which a same-line .* AND would miss.
		// deeplink_sql_injection / deeplink_webview_load / deeplink_class_loading are likewise handled
		// separately (class-scoped DEEPLINK_SOURCE ∧ per-line SQL_SINK/WEBVIEW_SINK/CLASS_LOAD_SINK) —
		// see deeplinkSinkSignal — for the same cross-line reason.
		// deeplink_auth_decision is likewise handled separately (class-scoped DEEPLINK_SOURCE ∧ per-line
		// AUTH_DECISION_SINK) — see deeplinkAuthDecisionSignal — for the same cross-line reason.
		new Rule(HANDLER, "deeplink_handler", "info",
				"Deep-link handler — Activity receives and processes deep-link data; "
						+ "ensure all URI data is validated before use"),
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
		boolean hasPathTraversal = false;
		boolean hasSqlInjection = false;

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
			if (code == null || code.isEmpty() || !DEEPLINK_MARKER.matcher(code).find()) {
				continue;
			}

			// DEEPLINK_SOURCE is matched at CLASS scope: a real handler reads the URI on one line and
			// opens the file on another, so a same-line source.*sink AND would miss it. The FILE_SINK line
			// stays the per-line anchor for lineNumber. (The canonical-path guard is now METHOD-SCOPED —
			// see the deeplinkPathTraversalSignal call below; 105th dim.)
			boolean classHasDeepLinkSource = DEEPLINK_SOURCE.matcher(code).find();

			// Per-line rule detection. The 5 sink kinds (deeplink_path_traversal / _auth_decision /
			// _sql_injection / _webview_load / _class_loading) are DATA-VALUE/INSTANCE kinds (55th audit
			// dim): a handler class can have MULTIPLE independent sinks of the SAME kind on different lines
			// (different methods / URI parameters / WebViews), each an independent injection/escalation point
			// needing its own fix. The old ONE/class gates (`reportedPathTraversal`, `reportedAuthDecision`,
			// `reportedKinds.contains(...)`) reported only the FIRST of each kind and SILENTLY DROPPED the rest
			// (verified vs real javac→d8→jadx: DlMulti with two `loadUrl(getQueryParameter(...))` lines on
			// different methods reported only the first; the second XSS/phishing sink was dropped). Same family
			// as the 53rd/54th-dim per-line fixes. Only `deeplink_handler` (info inventory) stays ONE/class —
			// it is a class-level config kind, reported once per class via `reportedKinds`.
			TreeSet<String> reportedKinds = new TreeSet<>();
			String[] lines = code.split("\n", -1);
			for (int i = 0; i < lines.length && findings.size() < limit; i++) {
				String line = lines[i];

				// Class-scoped deeplink_path_traversal: a FILE_SINK line of a class that takes a deep-link
				// URI and does not canonicalize IN THE SAME METHOD as the sink. PER-LINE (55th dim): every
				// sink line reports its own finding — multiple file sinks in one class are independent
				// traversal points. Covers both the same-line and the cross-line (Uri data =
				// getIntent().getData(); ... new File(...)) forms.
				// METHOD-SCOPED GUARD (105th audit dim, all-or-nothing class-scope guard family — same fix
				// as the 103rd-dim PathTraversalScanCommand and 104th-dim ExportedProviderScanCommand): the
				// old class-scope `classGuardsPath = DEEPLINK_CANONICAL_GUARD.matcher(code).find()` treated a
				// canonical guard on ONE method/sink as whole-class safety, suppressing
				// deeplink_path_traversal/high on sinks in OTHER methods that lacked the guard (verified vs
				// real javac→d8→jadx on DlProbe: safeLoad guards its File with getCanonicalPath() —
				// unguarded unsafeLoad in a DIFFERENT method had its high dropped; only deeplink_handler/info
				// remained). A canonical guard is a PER-SINK validation (it guards the File it is called on),
				// NOT a whole-class property. METHOD scope is the correct granularity: a guard in the SAME
				// method as the sink suppresses it (jadx keeps `File f = new File(...); if (!f.getCanonicalPath()...)`
				// split across lines within one method — suppressed); a guard in a DIFFERENT method does NOT
				// (DlProbe unguarded sink → high). `methodGuardsPath` walks the decompiled method body
				// enclosing the sink line. `continue` so a sink line that already fired high does NOT also
				// fire the low deeplink_handler on the same line (same-line cross-kind dedup).
				if (deeplinkPathTraversalSignal(classHasDeepLinkSource, methodGuardsPath(lines, i), line)) {
					findings.add(finding("deeplink_path_traversal", "high", fullName, i + 1,
							"Deep-link URI used in file operations — path traversal via crafted "
									+ "URL path (e.g. myapp://host/../../../data); validate and "
									+ "canonicalize paths before file access"));
					reportedKinds.add("deeplink_path_traversal");
					highSeverityCount++;
					hasPathTraversal = true;
					continue;
				}

				// Class-scoped deeplink_auth_decision: an AUTH_DECISION_SINK line of a class that takes a
				// deep-link URI. Checked BEFORE the sink block (43rd audit dim): jadx keeps an inline
				// sink+auth-decision expression on ONE line (verified vs real javac→d8→jadx:
				// `new WebView(this).loadUrl(this.role.equals("admin") ? a : b)` — loadUrl + role.equals
				// co-resident). The old sink block's trailing `continue` let the sink kind preempt the
				// auth-decision on that same line — a silent HIGH FN (privilege escalation). Auth-decision
				// and the sink (sql/webview/class-load) are orthogonal axes (escalation vs
				// injection/XSS), so both must fire on a co-resident line. PER-LINE (55th dim): every
				// auth-decision sink line reports its own finding; NO `continue` so the sink block below
				// still runs on the same line and reports the sink kind (orthogonal-axis co-fire).
				if (deeplinkAuthDecisionSignal(classHasDeepLinkSource, line)) {
					findings.add(finding("deeplink_auth_decision", "high", fullName, i + 1,
							"Deep-link parameter used for auth decision — privilege escalation "
									+ "via crafted URL parameters; never trust URL data for auth, "
									+ "verify against server-side state"));
					highSeverityCount++;
				}

				// Class-scoped deeplink sinks (sql / webview / class-load): a matching sink line of a class
				// that takes a deep-link URI. PER-LINE (55th dim): every sink line reports its own finding —
				// multiple sinks of the SAME kind in one class are independent. Within a single line the
				// sql/webview/class-load arms are mutually exclusive (a line typically calls one sink), so
				// the if/else-if chain reports at most one sink kind per line. Covers both the same-line
				// (method-chain) and the cross-line (Uri u = getData(); webView.loadUrl(u.toString())) forms.
				// `continue` so a sink line does NOT also fire the low deeplink_handler.
				if (deeplinkSinkSignal(classHasDeepLinkSource, line)) {
					if (SQL_SINK.matcher(line).find()) {
						findings.add(finding("deeplink_sql_injection", "high", fullName, i + 1,
								"Deep-link parameter used in SQL — SQL injection via crafted URL "
										+ "parameters; use parameterized queries (selectionArgs)"));
						highSeverityCount++;
						hasSqlInjection = true;
					} else if (WEBVIEW_SINK.matcher(line).find()) {
						findings.add(finding("deeplink_webview_load", "high", fullName, i + 1,
								"Deep-link URL loaded in WebView — XSS/phishing via crafted URL; "
										+ "validate URL against whitelist before loading"));
						highSeverityCount++;
					} else if (CLASS_LOAD_SINK.matcher(line).find()) {
						findings.add(finding("deeplink_class_loading", "high", fullName, i + 1,
								"Deep-link parameter used for class loading — code injection via "
										+ "crafted URL parameter; validate class name against whitelist"));
						highSeverityCount++;
					}
					continue;
				}

				for (Rule r : RULES) {
					if (!reportedKinds.contains(r.kind) && r.pattern.matcher(line).find()) {
						findings.add(finding(r.kind, r.severity, fullName, i + 1, r.detail));
						reportedKinds.add(r.kind);
						if ("high".equals(r.severity)) {
							highSeverityCount++;
						}
						if ("deeplink_path_traversal".equals(r.kind)) {
							hasPathTraversal = true;
						}
						if ("deeplink_sql_injection".equals(r.kind)) {
							hasSqlInjection = true;
						}
						break;
					}
				}
			}
		}

		Map<String, Object> data = new LinkedHashMap<>();
		data.put("findings", findings);
		data.put("count", findings.size());
		data.put("highSeverityCount", highSeverityCount);
		data.put("hasPathTraversal", hasPathTraversal);
		data.put("hasSqlInjection", hasSqlInjection);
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
		return "insecure-deeplink-handler-scan";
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
