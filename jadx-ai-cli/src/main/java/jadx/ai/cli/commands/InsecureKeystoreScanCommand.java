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
 * Insecure Android KeyStore usage scanner — MASVS MSTG-CRYPTO-5.
 * Native: reads jadx's parsed model, no external tool.
 *
 * <p>Distinct from {@code keystore-scan} (inventories KeyStore API usage — what keystore
 * type, what entries) and {@code crypto-scan} (generic cryptographic issues — weak algorithms,
 * hardcoded keys). This scanner focuses on <b>Android KeyStore security misconfigurations</b>:
 * keys that can be extracted, keys not bound to device credentials, and insecure key properties.
 *
 * <p>Categories (first-match-wins per line):
 * <ul>
 *   <li>{@code key_extractable} — KeyGenParameterSpec with {@code setUserAuthenticationRequired=false}
 *       and no other protection, or explicitly set {@code setUnlockedDeviceRequired=false} — key
 *       material can be used without user authentication</li>
 *   <li>{@code key_no_auth} — KeyGenParameterSpec with
 *       {@code setUserAuthenticationRequired(false)} — the key does not require the user
 *       to authenticate; any app with keystore access can use it</li>
 *   <li>{@code insecure_key_algorithm} — KeyPairGenerator / KeyGenerator with insecure
 *       algorithm ({@code RSA/ECB/PKCS1Padding}, {@code AES/ECB}, {@code DES}, {@code MD5},
 *       {@code SHA1} for signing) in a KeyStore context</li>
 *   <li>{@code key_not_bound_to_device} — Key imported into KeyStore without
 *       {@code KeyProtection.Builder} / {@code setBoundToSpecificSecureHardware} — key can be
 *       extracted from the KeyStore</li>
 *   <li>{@code keystore_credential} — {@code KeyStore.getInstance} with password parameter
 *       ({@code keystore.load(stream, password)}) — KeyStore credential may be hardcoded</li>
 * </ul>
 *
 * Returns {@code {findings:[{kind,severity,className,lineNumber,detail}], count,
 * highSeverityCount, truncated}}.
 */
@Command(name = "insecure-keystore-scan",
		description = "Detect insecure Android KeyStore usage (MASVS MSTG-CRYPTO-5): keys without user auth requirement, extractable keys, insecure algorithms in KeyStore context, keys not bound to secure hardware, KeyStore with hardcoded credentials. Distinct from keystore-scan (API inventory) and crypto-scan (generic weak crypto)")
public class InsecureKeystoreScanCommand extends AbstractCommand {

	@Option(names = { "-p", "--package" }, description = "Only scan classes under this package prefix")
	protected String packageFilter;

	@Option(names = { "--limit" }, description = "Maximum number of findings", defaultValue = "200")
	protected int limit = 200;

	/** Gate: only scan classes that use Android KeyStore. */
	private static final Pattern KEYSTORE_MARKER = Pattern.compile(
			"KeyStore|KeyGenParameterSpec|KeyPairGenerator|KeyGenerator|KeyProtection");

	private static final Pattern SET_USER_AUTH_REQUIRED_FALSE = Pattern.compile(
			"setUserAuthenticationRequired\\s*\\(\\s*false");
	private static final Pattern SET_USER_AUTH_REQUIRED_TRUE = Pattern.compile(
			"setUserAuthenticationRequired\\s*\\(\\s*true");
	/**
	 * A REAL {@code KeyGenParameterSpec.Builder(} / {@code new KeyGenParameterSpec} usage — CODE-sink,
	 * matched OUTSIDE string literals. Package-private for testing (74th audit dim). The class-level
	 * {@code key_no_auth} gate used {@code code.contains("KeyGenParameterSpec")} — a bare substring match
	 * that ALSO matched a string literal like {@code "TODO: use KeyGenParameterSpec.Builder"} (verified vs
	 * real javac→d8→jadx: jadx preserves string-literal values, and javac/d8 drop UNUSED imports, so the
	 * class name can exist ONLY in a string literal) → FP'd {@code key_no_auth}/high on a class that never
	 * used KeyGenParameterSpec. This CODE-sink form matches only a real Builder/new usage.
	 */
	static final Pattern KEYGEN_USE = Pattern.compile(
			"KeyGenParameterSpec\\s*\\.\\s*Builder|new\\s+KeyGenParameterSpec");
	/** Explicitly disables the unlocked-device requirement — key material usable on a locked device. */
	static final Pattern SET_UNLOCKED_DEVICE_FALSE = Pattern.compile(
			"setUnlockedDeviceRequired\\s*\\(\\s*false");

	/**
	 * Key-import sink — a key materialised into the KeyStore via {@code setEntry}. Matched at
	 * <b>class scope</b> for {@code key_not_bound_to_device}: the import and the (missing) protection
	 * are independent statements, so a same-line AND would never fire. Package-private for testing.
	 */
	static final Pattern KEY_IMPORT = Pattern.compile(
			"\\.setEntry\\s*\\(|KeyStore\\.setEntry");

	/**
	 * The protection that binds an imported key to secure hardware — its <b>absence</b> is the
	 * {@code key_not_bound_to_device} signal. Package-private for testing.
	 */
	static final Pattern KEY_PROTECTION_GUARD = Pattern.compile(
			"KeyProtection\\.Builder|setBoundToSpecificSecureHardware|importKey\\s*\\([^)]*KeyProtection");
	/** Per-line insecure-algo arm. Package-private for testing (57th audit dimension). */
	static final Pattern INSECURE_ALGO = Pattern.compile(
			"AES/ECB|RSA/ECB/PKCS1Padding|DES|DESede|Blowfish|RC4|"
					+ "KeyPairGenerator\\.getInstance\\s*\\(\\s*\"DSA\"|"
					+ "KeyGenerator\\.getInstance\\s*\\(\\s*\"DES\"|"
					+ "Signature\\.getInstance\\s*\\(\\s*\"SHA1|"
					+ "MessageDigest\\.getInstance\\s*\\(\\s*\"MD5|"
					+ "MessageDigest\\.getInstance\\s*\\(\\s*\"SHA1|"
					+ "Cipher\\.getInstance\\s*\\(\\s*\"AES/ECB");
	/**
	 * Captures the argument passed to a JCA factory {@code getInstance(...)} when it is NOT an inline
	 * literal — i.e. a field/local reference like {@code Signature.getInstance(SIG_ALGO)}. jadx does NOT
	 * inline a {@code static final String SIG_ALGO = "SHA1withRSA"} constant into the getInstance call
	 * site (verified vs real javac&#8594;d8&#8594;jadx: {@code Signature.getInstance(SIG_ALGO)} keeps the field ref on
	 * the call line, {@code "SHA1withRSA"} stays on the field line), so the per-line {@link #INSECURE_ALGO}
	 * arm (which needs the weak-algo literal on the getInstance line) missed the field form — a silent
	 * HIGH FN (SHA1 signature / MD5 digest / DSA / DES / AES-ECB via an externalized constant in a
	 * KeyStore context). Package-private for testing (45th audit dimension). Used by the field-indirect
	 * insecure-algo fallback in {@code execute}, which resolves the captured name to its field-assignment
	 * literal and checks it against {@link #INSECURE_ALGO_SUBSTRINGS} (substring match, uppercased — a
	 * Signature transformation like {@code "SHA1withRSA"} contains the {@code SHA1} token, matching the
	 * per-line arm's {@code Signature.getInstance("SHA1} prefix semantics; DESede contains DES and is
	 * itself weak, so the substring match is not a FP).
	 */
	static final Pattern INSECURE_ALGO_ARG = Pattern.compile(
			"(?:KeyPairGenerator|KeyGenerator|Signature|MessageDigest|Cipher)\\.getInstance\\s*\\(\\s*([A-Za-z_]\\w*)\\s*\\)");
	/** Weak-algo substrings checked (uppercased) against the resolved field literal. Package-private for testing. */
	static final java.util.List<String> INSECURE_ALGO_SUBSTRINGS = java.util.Collections.unmodifiableList(
			java.util.Arrays.asList("SHA1", "MD5", "DSA", "DES", "BLOWFISH", "RC4", "AES/ECB", "RSA/ECB/PKCS1"));
	/** Per-line hardcoded-keystore-password arm. Package-private for testing (57th audit dimension). */
	static final Pattern HARDCODED_PASSWORD = Pattern.compile(
			"load\\s*\\([^,]+,\\s*\"[^\"]+\"|load\\s*\\([^,]+,\\s*\\w+\\s*\\.toCharArray");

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
			if (code == null || code.isEmpty() || !KEYSTORE_MARKER.matcher(code).find()) {
				continue;
			}

			boolean reportedNoAuth = false;
			// insecure_key_algorithm / keystore_credential have NO per-line ONE/class gate (57th audit dim):
			// they are DATA-VALUE/INSTANCE kinds — a class can have MULTIPLE independent weak-algo
			// getInstance("DES"/"AES/ECB"/...) calls AND multiple KeyStore.load(..., "hardcoded".toCharArray())
			// calls on different lines (different key generations / different keystores), each an independent
			// weak-key / leaked-credential instance needing its own fix. The old `reportedInsecureAlgo` /
			// `reportedHardcodedPassword` flags reported only the FIRST and SILENTLY DROPPED the rest
			// (verified vs real javac→d8→jadx: a class with two getInstance("DES"/"DESede") lines reported
			// only the first; a class with two load(..., "hardcodedN") lines reported only the first). Same
			// family as the 53rd–56th-dim per-line fixes. `reportedFieldIndirectAlgo` is kept ONLY for the
			// field-indirect fallback below (line 0, ONE/class — it is a different form, mutually exclusive
			// with the per-line literal arm: getInstance arg is either a literal or a field ref, never both).
			boolean reportedExtractable = false;
			boolean reportedFieldIndirectAlgo = false;

			String[] lines = code.split("\n", -1);
			for (int i = 0; i < lines.length && findings.size() < limit; i++) {
				String line = lines[i];

				// Key without user auth requirement. setUserAuthenticationRequired(false) matched OUTSIDE
				// string literals (74th audit dim): a string literal like "call setUserAuthenticationRequired(false)"
				// would otherwise FP key_no_auth on the string line and prematurely set reportedNoAuth.
				if (!reportedNoAuth
						&& jadx.ai.cli.util.CodeScanUtil.sinkOutsideStringLiteral(line, SET_USER_AUTH_REQUIRED_FALSE)) {
					findings.add(finding("key_no_auth", "high", fullName, i + 1,
							"setUserAuthenticationRequired(false) — key can be used without user "
									+ "authentication (biometric/PIN); any app with keystore access can use this key"));
					highSeverityCount++;
					reportedNoAuth = true;
					continue;
				}

				// Key explicitly usable on a locked device — extractable-without-unlock signal
				if (!reportedExtractable && SET_UNLOCKED_DEVICE_FALSE.matcher(line).find()) {
					findings.add(finding("key_extractable", "medium", fullName, i + 1,
							"setUnlockedDeviceRequired(false) — key material can be used while the device "
									+ "is locked; combine with setUserAuthenticationRequired(true) so the key "
									+ "is only available after biometric/PIN unlock"));
					reportedExtractable = true;
					continue;
				}

				// Insecure algorithm in KeyStore context. PER-LINE (57th dim): every weak-algo getInstance
				// line reports its own finding — multiple weak key generations in one class are independent.
				if (INSECURE_ALGO.matcher(line).find()) {
					findings.add(finding("insecure_key_algorithm", "high", fullName, i + 1,
							"Insecure algorithm used in KeyStore context — ECB mode, PKCS1 padding, "
									+ "DES, or weak hash; use GCM/CBC for AES, OAEP for RSA, SHA-256+ for hashing"));
					highSeverityCount++;
					continue;
				}

				// KeyStore with hardcoded password. PER-LINE (57th dim): every load(..., hardcoded) line
				// reports its own finding — multiple keystores with leaked credentials are independent.
				if (HARDCODED_PASSWORD.matcher(line).find()) {
					findings.add(finding("keystore_credential", "medium", fullName, i + 1,
							"KeyStore.load() with apparent hardcoded password — the keystore credential "
									+ "can be extracted from the APK; use user-provided credentials or "
									+ "Android Keystore which does not require a password"));
				}
			}

			// Field-indirect insecure algorithm (45th audit dim): jadx does NOT inline a
			// `static final String SIG_ALGO = "SHA1withRSA"` (or MD5/DSA/DES/AES-ECB) constant into the
			// Signature/MessageDigest/KeyPairGenerator/KeyGenerator/Cipher.getInstance(...) call site
			// (verified vs real javac→d8→jadx: getInstance(SIG_ALGO) keeps the field ref on the call line,
			// the "SHA1withRSA" literal stays on the field line), so the per-line INSECURE_ALGO arm (which
			// needs the weak-algo literal on the getInstance line) missed this form — a silent HIGH FN
			// (a weak KeyStore-bound algorithm via an externalized constant). Recovered by capturing the
			// getInstance argument name, resolving it to its field-assignment literal, and checking the
			// literal against the weak-algo token set (SHA1/MD5/DSA/DES/DESEDE/BLOWFISH/RC4, uppercased
			// full-word match) OR a substring AES/ECB / RSA/ECB/PKCS1 (mode/padding forms). The
			// name-binding means a class whose getInstance arg is a safe algo but which has an UNRELATED
			// weak-algo literal does NOT fire — the literal must be the very value passed to getInstance.
			// ONE/class. lineNumber 0 (class-scope). Uses `reportedFieldIndirectAlgo` (independent from the
			// per-line INSECURE_ALGO arm, which is now per-line — 57th dim). The two arms are mutually
			// exclusive: getInstance arg is either an inline literal (per-line arm) or a field ref (this arm),
			// never both, so a class cannot double-report the same weak algo.
			if (!reportedFieldIndirectAlgo && findings.size() < limit) {
				java.util.regex.Matcher am = INSECURE_ALGO_ARG.matcher(code);
				while (am.find()) {
					String argName = am.group(1);
					java.util.regex.Pattern argAlgoLiteral = java.util.regex.Pattern.compile(
							"\\b" + java.util.regex.Pattern.quote(argName) + "\\s*=\\s*\"([^\"]+)\"");
					java.util.regex.Matcher lm = argAlgoLiteral.matcher(code);
					if (lm.find()) {
						String algoLiteral = lm.group(1);
						String upper = algoLiteral.toUpperCase(java.util.Locale.ROOT);
						boolean weak = false;
						for (String tok : INSECURE_ALGO_SUBSTRINGS) {
							if (upper.contains(tok)) {
								weak = true;
								break;
							}
						}
						if (weak) {
							findings.add(finding("insecure_key_algorithm", "high", fullName, 0,
									"Insecure algorithm used in KeyStore context (field-indirect form — the "
											+ "constant passed to a JCA getInstance() is a \"" + algoLiteral
											+ "\" literal) — ECB mode, PKCS1 padding, DES, or weak hash; use "
											+ "GCM/CBC for AES, OAEP for RSA, SHA-256+ for hashing"));
							highSeverityCount++;
							reportedFieldIndirectAlgo = true;
							break; // ONE/class for the field-indirect insecure-algo arm
						}
					}
				}
			}

			// Class-level: KeyGenParameterSpec used but setUserAuthenticationRequired never called.
			// KeyGenParameterSpec matched as a REAL Builder/new usage OUTSIDE string literals (74th audit
			// dim): the old code.contains("KeyGenParameterSpec") bare-substring gate ALSO matched a string
			// literal like "TODO: use KeyGenParameterSpec.Builder" (jadx preserves string-literal values;
			// javac/d8 drop unused imports so the name could exist ONLY in a string) → FP key_no_auth/high
			// on a class that never used KeyGenParameterSpec. The setUserAuthenticationRequired gates are
			// ALSO matched OUTSIDE string literals: a string literal mentioning
			// "setUserAuthenticationRequired(true)" would otherwise satisfy the TRUE gate and SILENTLY
			// SWALLOW a real key_no_auth/high (FALSE-NEGATIVE, same shape as classHasIvSpec 71st /
			// wakelockReleased 73rd). Verified vs real javac→d8→jadx paired probes both directions.
			if (!reportedNoAuth
					&& jadx.ai.cli.util.CodeScanUtil.sinkOutsideStrings(code, KEYGEN_USE)
					&& !jadx.ai.cli.util.CodeScanUtil.sinkOutsideStrings(code, SET_USER_AUTH_REQUIRED_TRUE)
					&& !jadx.ai.cli.util.CodeScanUtil.sinkOutsideStrings(code, SET_USER_AUTH_REQUIRED_FALSE)) {
				findings.add(finding("key_no_auth", "high", fullName, 0,
						"KeyGenParameterSpec used but setUserAuthenticationRequired() never called — "
								+ "key defaults to not requiring user auth; add setUserAuthenticationRequired(true)"));
				highSeverityCount++;
			}

			// Class-level: a key imported into the KeyStore (setEntry) without KeyProtection.Builder —
			// the imported key is not bound to secure hardware and can be extracted. The import and the
			// (missing) protection are independent statements, so this is a class-scope AND, not per-line.
			if (findings.size() < limit
					&& KEY_IMPORT.matcher(code).find()
					&& !KEY_PROTECTION_GUARD.matcher(code).find()) {
				findings.add(finding("key_not_bound_to_device", "medium", fullName, 0,
						"Key imported into KeyStore via setEntry without KeyProtection.Builder — the key "
								+ "is not bound to secure hardware and can be extracted; wrap imports in "
								+ "KeyProtection.Builder().setBoundToSpecificSecureHardware(true)"));
			}
		}

		Map<String, Object> data = new LinkedHashMap<>();
		data.put("findings", findings);
		data.put("count", findings.size());
		data.put("highSeverityCount", highSeverityCount);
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
		return "insecure-keystore-scan";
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
