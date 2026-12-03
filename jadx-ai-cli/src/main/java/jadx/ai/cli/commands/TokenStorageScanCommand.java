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
 * Insecure token/session storage scanner — MASVS MSTG-STORAGE-1.
 * Native: reads jadx's parsed model, no external tool.
 *
 * <p>Distinct from {@code storage-scan} (generic insecure storage API usage —
 * world-readable files, cleartext SharedPreferences) and {@code secrets-scan}
 * (hardcoded API keys/credentials via regex/entropy). This scanner focuses on
 * <b>authentication token and session storage</b>: where tokens (JWT, OAuth,
 * session cookies, refresh tokens, auth tokens) are stored and whether the
 * storage mechanism is secure.
 *
 * <p>Categories (first-match-wins per line):
 * <ul>
 *   <li>{@code jwt_insecure} — JWT stored in SharedPreferences or plaintext file
 *       (should be in EncryptedSharedPreferences or KeyStore)</li>
 *   <li>{@code oauth_token_insecure} — OAuth access/refresh token stored in
 *       SharedPreferences or file</li>
 *   <li>{@code session_cookie_insecure} — Session cookie/ID stored in
 *       SharedPreferences or file</li>
 *   <li>{@code auth_token_insecure} — Generic auth/token/credential stored in
 *       SharedPreferences or file without encryption</li>
 *   <li>{@code token_in_keystore} — Token stored in KeyStore or
 *       EncryptedSharedPreferences (defence inventory, not a vulnerability)</li>
 * </ul>
 *
 * Returns {@code {findings:[{kind,severity,className,lineNumber,detail}], count,
 * highSeverityCount, tokenStorageLocations, truncated}}.
 */
@Command(name = "token-storage-scan",
		description = "Detect insecure token/session storage (MASVS MSTG-STORAGE-1): JWT/OAuth/session cookies in SharedPreferences/files without encryption. Distinct from storage-scan (generic insecure storage) and secrets-scan (hardcoded credentials)")
public class TokenStorageScanCommand extends AbstractCommand {

	@Option(names = { "-p", "--package" }, description = "Only scan classes under this package prefix")
	protected String packageFilter;

	@Option(names = { "--limit" }, description = "Maximum number of findings", defaultValue = "200")
	protected int limit = 200;

	/** Gate: only scan classes that touch auth token concepts. */
	private static final Pattern TOKEN_MARKER = Pattern.compile(
			"jwt|token|auth_token|access_token|refresh_token|session|cookie|credential|"
					+ "SharedPreferences|EncryptedSharedPreferences|KeyStore|KeyPairGeneratorSpec|"
					+ "KeyGenParameterSpec");

	// Token type indicators in code. Package-private so the cross-line FN test (86th audit dim) can mirror
	// the class-scope token-concept conjunction.
	static final Pattern JWT = Pattern.compile("(?i)jwt|jws|jwe|json\\.?web");
	// Package-private for the per-kind-dedup unit test (28th audit dim) to mirror the per-line loop.
	static final Pattern OAUTH = Pattern.compile(
			"(?i)access.?token|refresh.?token|oauth|bearer|id_token");
	static final Pattern SESSION = Pattern.compile(
			"(?i)session.?id|session.?token|cookie|phpsessid|jsessionid|csrf|xsrf");
	static final Pattern AUTH_TOKEN = Pattern.compile(
			"(?i)auth.?token|auth.?code|credential|login.?token|sign.?in.?token|api.?key");

	// Insecure storage indicators
	private static final Pattern SHARED_PREFS = Pattern.compile(
			"getSharedPreferences|SharedPreferences|putString|getString|edit\\s*\\(\\s*\\)|commit\\s*\\(");
	private static final Pattern PLAIN_FILE = Pattern.compile(
			"openFileOutput|FileOutputStream|writeText|writeBytes|FileWriter|BufferedWriter");
	private static final Pattern DATABASE = Pattern.compile(
			"SQLiteDatabase|execSQL|insert|rawQuery|openOrCreateDatabase");

	// Secure storage indicators
	private static final Pattern ENCRYPTED_PREFS = Pattern.compile(
			"EncryptedSharedPreferences|MasterKey|MasterKeys");
	private static final Pattern KEYSTORE = Pattern.compile(
			"KeyStore\\.getInstance|KeyStore\\.setEntry|KeyStore\\.getEntry|AndroidKeyStore");

	private static final class Rule {
		final Pattern tokenPattern;
		final String kind;
		final String severity;
		final String detail;
		Rule(Pattern tokenPattern, String kind, String severity, String detail) {
			this.tokenPattern = tokenPattern;
			this.kind = kind;
			this.severity = severity;
			this.detail = detail;
		}
	}

	private static final Rule[] RULES = {
		new Rule(JWT, "jwt_insecure", "high",
				"JWT stored in insecure storage (SharedPreferences/file) — JWTs should be stored in "
						+ "EncryptedSharedPreferences or Android KeyStore; otherwise any app with root or "
						+ "backup access can steal the token"),
		new Rule(OAUTH, "oauth_token_insecure", "high",
				"OAuth token stored in insecure storage (SharedPreferences/file) — access/refresh tokens "
						+ "should be stored in EncryptedSharedPreferences or Android KeyStore to prevent "
						+ "credential theft"),
		new Rule(SESSION, "session_cookie_insecure", "high",
				"Session cookie/ID stored in insecure storage (SharedPreferences/file) — session tokens "
						+ "should be stored in EncryptedSharedPreferences to prevent session hijacking"),
		new Rule(AUTH_TOKEN, "auth_token_insecure", "medium",
				"Authentication token/credential stored in insecure storage (SharedPreferences/file) — "
						+ "consider using EncryptedSharedPreferences or Android KeyStore"),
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
		TreeSet<String> tokenStorageLocations = new TreeSet<>();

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
			if (code == null || code.isEmpty() || !TOKEN_MARKER.matcher(code).find()) {
				continue;
			}

			// Determine storage mechanism for this class
			boolean usesSharedPrefs = SHARED_PREFS.matcher(code).find();
			boolean usesPlainFile = PLAIN_FILE.matcher(code).find();
			boolean usesDatabase = DATABASE.matcher(code).find();
			boolean usesEncryptedPrefs = ENCRYPTED_PREFS.matcher(code).find();
			boolean usesKeyStore = KEYSTORE.matcher(code).find();

			// If secure storage is used, report defence inventory
			if (usesEncryptedPrefs || usesKeyStore) {
				boolean reportedSecure = false;
				String[] lines = code.split("\n", -1);
				for (int i = 0; i < lines.length && findings.size() < limit; i++) {
					if (!reportedSecure && (ENCRYPTED_PREFS.matcher(lines[i]).find()
							|| KEYSTORE.matcher(lines[i]).find())) {
						String loc = usesEncryptedPrefs ? "EncryptedSharedPreferences" : "AndroidKeyStore";
						tokenStorageLocations.add(fullName + ":" + loc);
						findings.add(finding("token_in_keystore", "info", fullName, i + 1,
								"Token stored in " + loc + " — secure storage defence present"));
						reportedSecure = true;
					}
				}
				continue; // Secure storage — skip insecure checks for this class
			}

			// Check for insecure token storage
			if (!usesSharedPrefs && !usesPlainFile && !usesDatabase) {
				continue; // No storage mechanism found in this class
			}

			// Per-line detection. Each line reports AT MOST one finding per kind, but the SAME kind on
			// DIFFERENT lines is reported per-occurrence — every insecurely-stored token is an independent
			// exposure. The old per-CLASS-per-kind `TreeSet<String> reportedKinds` reported only the first
			// token of each kind, so a class storing BOTH access_token and refresh_token (both
			// oauth_token_insecure) reported only the first — a silent FN. Data-value kinds are
			// per-occurrence. (28th audit dimension.)
			String[] lines = code.split("\n", -1);
			// Per-class set of token kinds already reported by the same-line per-line loop below. The
			// cross-line fallback (86th audit dim) consults this so it ONLY fires for a kind the per-line
			// loop missed (no double-report: a class with a same-line `putString("access_token", v)` is
			// already reported by the per-line loop; the fallback must not re-report oauth_token_insecure
			// at a different line). SEPARATE from reportedOnLine (per-line, keeps dim-28 per-occurrence: the
			// SAME kind on DIFFERENT lines is still reported per-occurrence).
			java.util.Set<String> reportedKinds = new java.util.HashSet<>();
			for (int i = 0; i < lines.length && findings.size() < limit; i++) {
				String line = lines[i];

				// Check if this line involves both token AND storage
				boolean lineHasStorage = SHARED_PREFS.matcher(line).find()
						|| PLAIN_FILE.matcher(line).find()
						|| DATABASE.matcher(line).find();
				if (!lineHasStorage) {
					continue;
				}

				java.util.Set<String> reportedOnLine = new java.util.HashSet<>();
				for (Rule r : RULES) {
					if (reportedOnLine.contains(r.kind)) {
						continue;
					}
					if (r.tokenPattern.matcher(line).find()) {
						String storageType = SHARED_PREFS.matcher(line).find() ? "SharedPreferences"
								: (PLAIN_FILE.matcher(line).find() ? "file" : "database");
						tokenStorageLocations.add(fullName + ":" + storageType);
						findings.add(finding(r.kind, r.severity, fullName, i + 1,
								r.detail + " (found in " + storageType + " operation)"));
						reportedOnLine.add(r.kind);
						reportedKinds.add(r.kind);
						if ("high".equals(r.severity)) {
							highSeverityCount++;
						}
					}
				}
			}

			// Cross-line token-concept ∧ insecure-storage FN (86th audit dim). jadx decompiles the canonical
			// build-then-store idiom across two lines:
			//   String strOptString = jSONObject.optString("access_token");   // extract line: token-concept
			//                                                                  //   name ONLY (optString is NOT a
			//                                                                  //   storage sink → lineHasStorage=false)
			//   editorEdit.putString("state", strOptString);                  // store line: sink ONLY (jadx
			//                                                                  //   renamed the local to a generic
			//                                                                  //   name + the key is generic "state"
			//                                                                  //   → no token-phrase arm matches)
			// The per-line `lineHasStorage && tokenPattern` AND missed BOTH lines — a silent high FN (a real
			// OAuth token written to plaintext SharedPreferences dropped). Recover it with a class-scope
			// token-phrase ∧ first storage-sink line fallback, ONE/class, only for a kind the per-line loop
			// above did NOT already report (reportedKinds check — no double-report). The token-phrase regexes
			// require the FULL phrase (access.?token / refresh.?token / oauth / bearer / id_token / jwt /
			// session.?id / auth.?token / credential / api.?key …), NOT a bare `token` substring — so a
			// `TOKEN_FEATURE` identifier or a token-in-comment (javac drops source comments anyway) does NOT
			// match and does NOT FP a UI-prefs class that happens to mention "token" (verified vs paired
			// controls: UiPrefsCtrl with a token comment → 0; UiPrefsCtrl2 with a TOKEN_FEATURE="tokens" const
			// → 0; neither has a token phrase). Mirrors TrustBoundaryScanCommand's external_data_sql arm
			// (class-scope IPC_SOURCE ∧ per-line SQL sink, ONE/class).
			if (findings.size() < limit) {
				boolean anyTokenAtClassScope = JWT.matcher(code).find() || OAUTH.matcher(code).find()
						|| SESSION.matcher(code).find() || AUTH_TOKEN.matcher(code).find();
				if (anyTokenAtClassScope) {
					for (int i = 0; i < lines.length; i++) {
						String sl = lines[i];
						if (SHARED_PREFS.matcher(sl).find() || PLAIN_FILE.matcher(sl).find()
								|| DATABASE.matcher(sl).find()) {
							// Pick the first token kind present at class scope that the per-line loop did NOT
							// already report (RULES order: JWT, OAUTH, SESSION, AUTH_TOKEN) — ONE/class.
							for (Rule r : RULES) {
								if (reportedKinds.contains(r.kind)) {
									continue;
								}
								if (r.tokenPattern.matcher(code).find()) {
									String storageType = SHARED_PREFS.matcher(sl).find() ? "SharedPreferences"
											: (PLAIN_FILE.matcher(sl).find() ? "file" : "database");
									tokenStorageLocations.add(fullName + ":" + storageType);
									findings.add(finding(r.kind, r.severity, fullName, i + 1,
											r.detail + " (found in " + storageType
													+ " operation — token concept referenced elsewhere in class)"));
									if ("high".equals(r.severity)) {
										highSeverityCount++;
									}
									break; // ONE/class
								}
							}
							break; // ONE/class — first storage-sink line
						}
					}
				}
			}
		}

		Map<String, Object> data = new LinkedHashMap<>();
		data.put("findings", findings);
		data.put("count", findings.size());
		data.put("highSeverityCount", highSeverityCount);
		data.put("tokenStorageLocations", new ArrayList<>(tokenStorageLocations));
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
		return "token-storage-scan";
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
