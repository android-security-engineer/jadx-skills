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
 * Trust-boundary violation scanner — MASVS MSTG-PLATFORM/AUTH.
 * Native: reads jadx's parsed model, no external tool.
 *
 * <p>Detects data from untrusted sources (Intent extras, Bundle, SharedPreferences
 * without integrity check) used directly for security decisions (authentication,
 * authorization, permission checks) without validation.
 *
 * <p>Distinct from {@code intent-redirection-scan} (intent forwarding to components),
 * {@code intent-scan} (generic intent misuse), and {@code local-auth-bypass-scan}
 * (auth method logic flaws) — this scanner focuses on <b>trust boundary
 * violations where untrusted input drives security decisions</b>.
 *
 * <p>Categories (first-match-wins per line, ONE/class per kind):
 * <ul>
 *   <li>{@code intent_auth_decision} — getIntent().getBooleanExtra("isAdmin") etc.
 *       used for authorization — attacker can set extras to elevate privileges</li>
 *   <li>{@code shared_prefs_auth} — SharedPreferences.getBoolean("isLoggedIn") etc.
 *       used for auth state — modifiable by root, not a secure auth store</li>
 *   <li>{@code bundle_role_check} — Bundle extra used for role/permission check —
 *       Bundle from Intent can be forged by any sender</li>
 *   <li>{@code unvalidated_intent_action} — Action from received Intent used for
 *       branching without validation — attacker can set any action string</li>
 *   <li>{@code external_data_sql} — Intent/Bundle data used in SQL —
 *       SQL injection via untrusted input; detected across lines (class-scope
 *       IPC source on one line flows into a SQL sink on another), because jadx
 *       decompiles source extraction and the sink separately</li>
 * </ul>
 *
 * Returns {@code {findings:[{kind,severity,className,lineNumber,detail}], count,
 * highSeverityCount, hasAuthDecisionFromIntent, truncated}}.
 */
@Command(name = "trust-boundary-scan",
		description = "Detect trust boundary violations (MASVS MSTG-PLATFORM/AUTH): Intent extras for auth/role decisions, SharedPreferences for auth state, unvalidated intent actions, Bundle role checks. Distinct from intent-redirection/intent-scan/local-auth-bypass")
public class TrustBoundaryScanCommand extends AbstractCommand {

	@Option(names = { "-p", "--package" }, description = "Only scan classes under this package prefix")
	protected String packageFilter;

	@Option(names = { "--limit" }, description = "Maximum number of findings", defaultValue = "200")
	protected int limit = 200;

	/** Gate: only scan classes with intent/auth markers. */
	private static final Pattern TRUST_MARKER = Pattern.compile(
			"getIntent|getStringExtra|getBooleanExtra|getIntExtra|getBundleExtra|"
					+ "SharedPreferences|getSharedPreferences|isLoggedIn|is_logged_in|isAuthenticated|is_authenticated|"
					+ "isAdmin|is_admin|isRoot|is_root|hasPermission|ACTION_|getAction");

	/**
	 * An Intent extra used as an auth/privilege decision — e.g. {@code getIntent().getBooleanExtra("isAdmin", false)}
	 * then branching on it (the extra is attacker-controlled via a crafted Intent). Was a FALSE-POSITIVE
	 * AMPLIFIER: {@code getIntent.*role}/{@code getBooleanExtra.*login}/etc. paired the getter with any
	 * same-line substring, so a log line ({@code Log.d("intent=" + getIntent() + " role=" + getRole())})
	 * was flagged {@code intent_auth_decision} <b>high</b>. Now the sensitive keyword must appear inside
	 * the extra-NAME string literal of a {@code getXxxExtra("...")} call (the actual attacker-controlled
	 * channel), not as an arbitrary same-line substring. Package-private for testing.
	 *
	 * <p>Case-insensitive (39th audit dim): the extra-NAME literal is a DEVELOPER-named string, so its
	 * case is unpredictable — {@code getBooleanExtra("IsAdmin", false)} / {@code "IS_ROOT"} /
	 * {@code "AUTH_LEVEL"} are just as much attacker-controlled auth decisions as the camelCase forms,
	 * but a case-sensitive match missed them all (verified: TrustBoundaryCaseProbe with only mixed-case
	 * keys reported ZERO — a silent HIGH FN on a privilege-escalation sink). {@code (?i)} admits any case
	 * variant; the match is anchored to the FULL quoted literal {@code "…keyword…"}, so {@code (?i)}
	 * matches case variants of the EXACT keyword, not substrings ({@code "isAdministrator"} ≠
	 * {@code "isAdmin"} — no FP). {@code (?i)} also makes the getter method names case-insensitive, but
	 * those are API names jadx always emits lowercase — no FP.
	 */
	static final Pattern INTENT_AUTH = Pattern.compile(
			"(?i)getBooleanExtra\\s*\\(\\s*\"(?:isAdmin|is_admin|isRoot|is_root|isAuthenticated|is_authenticated|isLoggedIn|is_logged_in|admin|root|auth|login|role|permission|privilege|access|auth_level|access_level)\"|"
					+ "(?i)getIntExtra\\s*\\(\\s*\"(?:isAdmin|is_admin|isRoot|is_root|isAuthenticated|is_authenticated|isLoggedIn|is_logged_in|admin|root|auth|role|permission|level|auth_level|access_level|privilege)\"|"
					+ "(?i)getStringExtra\\s*\\(\\s*\"(?:isAdmin|is_admin|isRoot|is_root|isAuthenticated|is_authenticated|isLoggedIn|is_logged_in|role|permission|auth_level|access_level|privilege|admin|auth)\"|"
					+ "(?i)getBundleExtra\\s*\\(\\s*\"(?:isAdmin|is_admin|isRoot|is_root|isAuthenticated|is_authenticated|isLoggedIn|is_logged_in|role|permission|auth_level|access_level|admin|auth|privilege)\"");
	/**
	 * Captures the argument passed to an Intent-extra getter when it is NOT an inline literal — i.e. a
	 * field/local reference like {@code getBooleanExtra(KEY_IS_ADMIN, false)}. jadx does NOT inline a
	 * {@code static final String KEY_IS_ADMIN = "isAdmin"} constant into the getter call site (verified
	 * vs real javac&#8594;d8&#8594;jadx: {@code getBooleanExtra(KEY_IS_ADMIN, false)} keeps the field ref on the
	 * call line, {@code "isAdmin"} stays on the field line), so the per-line {@link #INTENT_AUTH} arms
	 * (which need the sensitive keyword inside the quoted literal on the getter line) missed this form
	 * entirely — a silent HIGH FN (a privilege-escalation extra whose key is externalized to a constant).
	 * Package-private for testing (41st audit dimension). Used by the field-indirect fallback in
	 * {@code execute}, which checks whether the captured name is assigned a sensitive keyword literal.
	 */
	static final Pattern INTENT_EXTRA_ARG = Pattern.compile(
			"(?i)(?:getBooleanExtra|getIntExtra|getStringExtra|getBundleExtra)\\s*\\(\\s*([A-Za-z_]\\w*)");
	/** The sensitive extra-name keywords an Intent-extra key may hold to be an auth decision — the union
	 * of the four {@link #INTENT_AUTH} getter-arm allowlists. Case-insensitive. Used by the field-indirect
	 * fallback to check whether the captured getter argument is assigned one of these as a literal. */
	static final java.util.Set<String> AUTH_EXTRA_KEYWORDS = java.util.Collections.unmodifiableSet(
			new java.util.HashSet<>(java.util.Arrays.asList(
					"isadmin", "is_admin", "isroot", "is_root", "isauthenticated", "is_authenticated",
					"isloggedin", "is_logged_in", "admin", "root", "auth", "login", "role", "permission",
					"privilege", "access", "level", "auth_level", "access_level")));
	private static final Pattern SHARED_PREFS_AUTH = Pattern.compile(
			"SharedPreferences.*(?:isLoggedIn|is_logged_in|isAuthenticated|is_authenticated|login|auth|session)|"
					+ "getBoolean.*(?:isLoggedIn|is_logged_in|isAuthenticated|is_authenticated|loggedIn|authenticated)|"
					+ "getString.*(?:auth_token|session_token|login_state)|"
					+ "getSharedPreferences.*(?:auth|login|session|credential)");
	private static final Pattern BUNDLE_ROLE = Pattern.compile(
			"getBundleExtra.*(?:role|permission|auth|admin)|"
					+ "Bundle.*(?:isAdmin|is_admin|isRoot|is_root|role|permission|auth_level)|"
					+ "bundle\\.getBoolean.*(?:admin|root|auth|role)|"
					+ "bundle\\.getString.*(?:role|permission|auth_level)");
	/**
	 * Unvalidated Intent action branching — the app branches on {@code intent.getAction()} without a
	 * default/else rejecting unknown actions, so a crafted action can reach a privileged path. The
	 * first four arms match the same-line {@code getAction().equals(...)}/if/switch forms. The last
	 * arm matches jadx's folded+split form: {@code Intent.ACTION_VIEW} folds to
	 * {@code "android.intent.action.VIEW"} and jadx splits {@code String a = getAction(); if(a.equals(X))}
	 * across two lines, so {@code getAction().equals} (same-line) misses the if-line. Package-private
	 * for testing (19th audit dimension).
	 */
	static final Pattern UNVALIDATED_ACTION = Pattern.compile(
			"getAction\\s*\\(\\)\\s*\\.equals|getAction.*equalsIgnoreCase|"
					+ "ACTION_.*equals.*getAction|"
					+ "if\\s*\\(.*getAction\\s*\\(\\)|switch\\s*\\(.*getAction|"
					// jadx folds Intent.ACTION_VIEW (compile-time String const) to the literal
					// "android.intent.action.VIEW", and SPLITS `String a = intent.getAction(); if(a.equals(X))`
					// across two lines — so getAction().equals (same-line) misses the if-line entirely.
					// Matching the folded system-action literal in a .equals(...) call catches the branch
					// regardless of which line getAction() landed on. (19th audit dimension.)
					+ "\\.equals\\s*\\(\\s*\"android\\.intent\\.action\\.");

	/**
	 * Captures the local variable an Intent action is assigned to: {@code <var> = ...getAction();}. jadx
	 * keeps the assignment on its own line and the {@code if (... <var>.equals("..."))} branch on another,
	 * so per-line {@code getAction().equals} misses the branch. The captured variable name ties the two
	 * lines together — only a branch on <em>that</em> variable (not an unrelated {@code tag.equals("X")})
	 * is treated as action dispatch. Package-private.
	 */
	static final Pattern ACTION_LOCAL = Pattern.compile("\\b([A-Za-z_]\\w*)\\s*=\\s*[^;]*getAction\\s*\\(\\s*\\)");
	/**
	 * IPC-source markers (Intent/Bundle extras) matched at CLASS scope. jadx decompiles the source
	 * extraction and the SQL sink on separate lines ({@code String n = getIntent().getStringExtra("n");}
	 * then {@code db.rawQuery("..." + n, null);}), so the same-line {@code EXTERNAL_DATA_SQL} AND
	 * missed it. Paired with {@link #EXTERNAL_DATA_SQL_SINK} (line-scope) this is the cross-line form.
	 * Package-private for testing.
	 */
	static final Pattern IPC_SOURCE = Pattern.compile(
			"getIntent\\s*\\(\\s*\\)|getStringExtra|getBundleExtra|getBooleanExtra|getIntExtra|"
					+ "Bundle\\s+\\w+\\s*=|getExtras\\s*\\(");

	/**
	 * SQL injection sink reached from an IPC source on another line. Was a FALSE-POSITIVE AMPLIFIER: the
	 * old sink matched {@code .query/.insert/.update/.delete} too — but those are the parameterized
	 * (ContentValues + selectionArgs) APIs that are SAFE by construction; every normal database class
	 * that reads an Intent extra and writes it via {@code db.insert(...)} was flagged
	 * {@code external_data_sql} <b>high</b>. Now restricted to the genuine injection sinks
	 * ({@code rawQuery}/{@code execSQL}/{@code compileStatement}) AND requires a string-literal SQL
	 * concatenated with {@code +} on the same line (the actual injection shape
	 * {@code rawQuery("...'" + extra + "'")}); a parameterized {@code rawQuery("...=?", args)} does not
	 * fire. Verified against real javac&#8594;d8&#8594;jadx output. Package-private for testing.
	 */
	static final Pattern EXTERNAL_DATA_SQL_SINK = Pattern.compile(
			"\\.rawQuery\\s*\\([^)]*\"[^)]*\\+|"
					+ "\\.execSQL\\s*\\([^)]*\"[^)]*\\+|"
					+ "compileStatement\\s*\\([^)]*\"[^)]*\\+");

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
		new Rule(INTENT_AUTH, "intent_auth_decision", "high",
				"Intent extra used for auth/role decision — attacker controls Intent extras; "
						+ "never trust Intent data for authorization; verify against server-side "
						+ "state or signed data"),
		new Rule(SHARED_PREFS_AUTH, "shared_prefs_auth", "medium",
				"SharedPreferences used for auth state — modifiable by root/users; "
						+ "not a secure auth store; use server-side session validation or "
						+ "EncryptedSharedPreferences with server-verified tokens"),
		new Rule(BUNDLE_ROLE, "bundle_role_check", "medium",
				"Bundle extra used for role/permission check — Bundle from Intent can be "
						+ "forged by any sender; validate against server-side state"),
		new Rule(UNVALIDATED_ACTION, "unvalidated_intent_action", "info",
				"Intent action used for branching — ensure all action strings are validated "
						+ "against a whitelist; an attacker can set any action string"),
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
		boolean hasAuthDecisionFromIntent = false;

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
			if (code == null || code.isEmpty() || !TRUST_MARKER.matcher(code).find()) {
				continue;
			}

			// Per-line rule detection. Each line reports AT MOST one finding per kind (first-match-wins
			// within a line via `break`), but the SAME kind on DIFFERENT lines is reported per-occurrence —
			// every IPC auth-decision sink is an independent privilege-escalation point. The old per-CLASS-
			// per-kind `TreeSet<String> reportedKinds` reported only the first intent_auth_decision in a
			// class, so an Activity checking `getBooleanExtra("isAdmin")` AND `getBooleanExtra("isRoot")` AND
			// `getStringExtra("role")` reported only the first (the 2nd/3rd auth-decision sinks were silently
			// dropped) — a silent high FN hiding additional privilege-escalation bypass points (94th audit
			// dim, same family as the 28th-dim SubprocessScan + 93rd-dim AdFraudScan per-class→per-line fix).
			// `reportedKinds` (class-scope) is still tracked so the field-indirect/cross-line supplement
			// gates below (`!reportedKinds.contains("intent_auth_decision")` etc.) know whether the per-line
			// loop already covered a kind — those supplements only fire when per-line MISSED the form.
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
						if ("intent_auth_decision".equals(r.kind) || "bundle_role_check".equals(r.kind)) {
							hasAuthDecisionFromIntent = true;
						}
						break;
					}
				}
			}

			// Field-indirect intent_auth_decision (41st audit dim): jadx does NOT inline a
			// `static final String KEY_IS_ADMIN = "isAdmin"` constant into the getXxxExtra(...) call site
			// (verified vs real javac&#8594;d8&#8594;jadx: getBooleanExtra(KEY_IS_ADMIN, false) keeps the field ref on
			// the call line, "isAdmin" stays on the field line), so the per-line INTENT_AUTH arms (which need
			// the sensitive keyword inside the quoted literal on the getter line) missed this form — a silent
			// HIGH FN (a privilege-escalation extra whose key is externalized to a constant, a production-code
			// norm). Recovered by capturing the getter argument and checking whether that SAME name is
			// assigned a sensitive keyword literal. The name-binding preserves the FP guard (the literal must
			// be the very key passed to the getter), so a log line or a non-auth extra does not fire.
			if (findings.size() < limit
					&& !reportedKinds.contains("intent_auth_decision")) {
				java.util.regex.Matcher em = INTENT_EXTRA_ARG.matcher(code);
				while (em.find() && findings.size() < limit) {
					String argName = em.group(1);
					java.util.regex.Pattern argKeyLiteral = java.util.regex.Pattern.compile(
							"\\b" + java.util.regex.Pattern.quote(argName) + "\\s*=\\s*\"([^\"]+)\"");
					java.util.regex.Matcher km = argKeyLiteral.matcher(code);
					if (km.find() && AUTH_EXTRA_KEYWORDS.contains(km.group(1).toLowerCase())) {
						findings.add(finding("intent_auth_decision", "high", fullName, 0,
								"Intent extra used for auth/role decision (field-indirect form — the extra "
										+ "key passed to getXxxExtra() is a constant holding \"" + km.group(1)
										+ "\") — attacker controls Intent extras; never trust Intent data for "
										+ "authorization; verify against server-side state or signed data"));
						reportedKinds.add("intent_auth_decision");
						highSeverityCount++;
						hasAuthDecisionFromIntent = true;
						break;
					}
				}
			}

			// Cross-line IPC→SQL: jadx decompiles the source extraction and the SQL sink on separate
			// lines (String n = getIntent().getStringExtra("n"); db.rawQuery("..." + n, null);), so the
			// same-line EXTERNAL_DATA_SQL AND missed the common form. Class-scope IPC_SOURCE ∧ line-scope
			// SQL sink (lineNumber = first sink line). ONE/class. Mirrors ExportedProviderScan/PathTraversal.
			if (findings.size() < limit
					&& !reportedKinds.contains("external_data_sql")
					&& IPC_SOURCE.matcher(code).find()) {
				for (int i = 0; i < lines.length; i++) {
					if (EXTERNAL_DATA_SQL_SINK.matcher(lines[i]).find()) {
						findings.add(finding("external_data_sql", "high", fullName, i + 1,
								"Intent/Bundle data used in SQL — SQL injection via untrusted IPC input; "
										+ "use parameterized queries (selectionArgs) instead of string "
										+ "concatenation; never feed Intent extras into a SQL sink"));
						highSeverityCount++;
						break;
					}
				}
			}

			// Cross-line getAction→equals (custom action): jadx merges a null guard with the equals check
			// into `if (action != null && action.equals("com.example.X"))` while keeping `getAction()` on
			// the assignment line (`String action = ...getAction();`) — so the same-line UNVALIDATED_ACTION
			// arms miss the if-line, and the folded-system-action arm only matches android.intent.action.*
			// (not a custom action). A custom action dispatched this way was a silent FN (info). Recover it
			// by capturing the local that getAction() was assigned to, then looking for a branch on
			// <that local>.equals("...") — tying the two lines together so a class that merely logs
			// getAction() and does an unrelated tag.equals is NOT flagged. ONE/class. (20th audit dimension.)
			if (findings.size() < limit && !reportedKinds.contains("unvalidated_intent_action")) {
				java.util.regex.Matcher am = ACTION_LOCAL.matcher(code);
				while (am.find()) {
					String varName = am.group(1);
					java.util.regex.Pattern branchOnVar = java.util.regex.Pattern.compile(
							"if\\s*\\([^)]*\\b" + java.util.regex.Pattern.quote(varName)
									+ "\\.equals\\s*\\(\\s*\"[^\"]+\"\\s*\\)");
					for (int i = 0; i < lines.length; i++) {
						if (branchOnVar.matcher(lines[i]).find()) {
							findings.add(finding("unvalidated_intent_action", "info", fullName, i + 1,
									"Intent action used for branching — ensure all action strings are validated "
											+ "against a whitelist; an attacker can set any action string"));
							break;
						}
					}
					if (reportedKinds.contains("unvalidated_intent_action")) {
						break;
					}
				}
			}
		}

		Map<String, Object> data = new LinkedHashMap<>();
		data.put("findings", findings);
		data.put("count", findings.size());
		data.put("highSeverityCount", highSeverityCount);
		data.put("hasAuthDecisionFromIntent", hasAuthDecisionFromIntent);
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
		return "trust-boundary-scan";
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
