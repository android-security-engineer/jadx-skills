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
 * Cryptographic API misuse scanner — MASVS MSTG-CRYPTO-3/4.
 * Native: reads jadx's parsed model, no external tool.
 *
 * <p>Detects misuse of cryptographic APIs: ECB mode usage, predictable nonce
 * reuse, MD5/SHA1 for security purposes, weak key sizes, and improper
 * certificate validation. Distinct from {@code crypto-scan} (weak algorithm
 * inventory) and {@code hardcoded-crypto-scan} (hardcoded keys/IVs/nonce) —
 * this scanner focuses on <b>API-level misuse patterns</b> where the API
 * is called incorrectly or in a security-degrading way.
 *
 * <p>Categories (first-match-wins per line, ONE/class per kind):
 * <ul>
 *   <li>{@code ecb_mode} — AES/DES/Blowfish with "/ECB/" in transformation
 *       string — identical plaintext blocks produce identical ciphertext</li>
 *   <li>{@code implicit_ecb_mode} — bare algorithm name (e.g. "AES") — the JCA
 *       provider silently defaults block ciphers to ECB; the most common flaw</li>
 *   <li>{@code rsa_without_oaep} — bare "RSA", RSA/None/NoPadding (textbook RSA)
 *       or RSA/ECB/PKCS1Padding — Bleichenbacher/textbook-RSA prone; use OAEP</li>
 *   <li>{@code static_iv} — hardcoded/literal IV in IvParameterSpec — a fixed IV
 *       defeats CBC/GCM semantic security (nonce reuse)</li>
 *   <li>{@code no_iv_specified} — Cipher.getInstance without IvParameterSpec
 *       or GCMParameterSpec — defaults to ECB for block ciphers</li>
 *   <li>{@code md5_for_security} — MD5 used for password hashing or
 *       integrity verification — collision-vulnerable, use SHA-256+</li>
 *   <li>{@code sha1_for_security} — SHA-1 used for security (MessageDigest, or as the
 *       PBKDF2 PRF via {@code SecretKeyFactory.getInstance("PBKDF2WithHmacSHA1")}) — collision-
 *       vulnerable since SHAttered, use SHA-256+</li>
 *   <li>{@code weak_key_size} — Key sizes below recommended minimums
 *       (AES-128 borderline, RSA-1024, DES 56-bit) — vulnerable to
 *       brute force</li>
 *   <li>{@code predictably_seeded} — SecureRandom created and immediately
 *       seeded with known value — deterministic output</li>
 *   <li>{@code custom_cipher} — Custom Cipher.getInstance transformation
 *       string with unknown mode/padding — may be insecure</li>
 * </ul>
 *
 * Returns {@code {findings:[{kind,severity,className,lineNumber,detail}], count,
 * highSeverityCount, hasEcbMode, hasWeakHash, truncated}}.
 */
@Command(name = "cryptographic-misuse-scan",
		description = "Detect cryptographic API misuse (MASVS MSTG-CRYPTO-3/4): ECB mode, missing IV, MD5/SHA1 for security, weak key sizes, predictable seeding. Distinct from crypto-scan (algorithm inventory) and hardcoded-crypto-scan (hardcoded keys)")
public class CryptographicMisuseScanCommand extends AbstractCommand {

	@Option(names = { "-p", "--package" }, description = "Only scan classes under this package prefix")
	protected String packageFilter;

	@Option(names = { "--limit" }, description = "Maximum number of findings", defaultValue = "200")
	protected int limit = 200;

	/** Gate: only scan classes with crypto markers. */
	private static final Pattern CRYPTO_MARKER = Pattern.compile(
			"Cipher|MessageDigest|KeyGenerator|KeyPairGenerator|SecureRandom|"
					+ "SecretKeySpec|IvParameterSpec|GCMParameterSpec|"
					+ "AES|DES|RSA|Blowfish|MD5|SHA-1|SHA1|"
					+ "ECB|CBC|GCM|CTR|CFB|OFB");

	private static final Pattern ECB_MODE = Pattern.compile(
			"\"AES/ECB/|\"DES/ECB/|\"Blowfish/ECB/|/ECB/PKCS|ECB\\s+mode|"
					+ "Cipher\\.getInstance\\s*\\(\\s*\"[A-Z]+/ECB");
	/** CBC-mode cipher without an explicit IV — the per-line {@code no_iv_specified} anchor (matches the
	 *  {@code Cipher.getInstance("AES/CBC...")} line). Package-private for testing (108th audit dim). */
	static final Pattern NO_IV = Pattern.compile(
			"Cipher\\.getInstance\\s*\\(\\s*\"AES/CBC|Cipher\\.getInstance\\s*\\(\\s*\"DES/CBC|"
					+ "Cipher\\.getInstance\\s*\\(\\s*\"Blowfish/CBC");
	/**
	 * A REAL {@code new IvParameterSpec(}/ {@code new GCMParameterSpec(} call — CODE-sink, matched
	 * OUTSIDE string literals. Package-private for testing (71st audit dim). The old gate was
	 * {@code code.contains("IvParameterSpec")} — a bare substring match that ALSO matched a string
	 * literal like {@code "TODO: add IvParameterSpec with random IV"} (verified vs real javac→d8→jadx:
	 * jadx preserves string-literal values), setting {@code classHasIvSpec=true} and SILENTLY SWALLOWING
	 * a real {@code no_iv_specified} finding (FALSE-NEGATIVE — a string-literal mention of the class
	 * name hid a real CBC-without-IV defect). This CODE-sink form matches only a real construction call.
	 */
	static final Pattern IV_GCM_SPEC_CALL = Pattern.compile(
			"new\\s+IvParameterSpec\\s*\\(|new\\s+GCMParameterSpec\\s*\\(");

	/**
	 * Method-declaration line (108th audit dim, all-or-nothing class-scope guard family — same fix class
	 * as the 103rd-dim {@code PathTraversalScanCommand.METHOD_DECL}): a jadx-decompiled method signature
	 * like {@code public byte[] encrypt(byte[] data, byte[] key) throws Exception {}. Used to delimit
	 * method bodies so an IV/GCM spec guard is only credited to a CBC cipher in the SAME method.
	 * Package-private for testing.
	 */
	static final Pattern METHOD_DECL = Pattern.compile(
			"^\\s*(?:public|private|protected|static|final|synchronized|abstract|default|native|strictfp)\\s+"
					+ "(?:[A-Za-z_][\\w.<>\\[\\]?]*(?:\\s*<[^>]*>)?\\s+)?[A-Za-z_]\\w*\\s*\\([^)]*\\)"
					+ "(?:\\s*throws\\s+[^{]+)?\\s*\\{\\s*$");

	/**
	 * True iff the decompiled method body enclosing {@code lines[sinkIdx]} (a {@code Cipher.getInstance(
	 * "AES/CBC...")} line) contains an IV/GCM-parameter-spec guard. {@code new IvParameterSpec(...)}/
	 * {@code new GCMParameterSpec(...)} is a PER-CIPHER-INSTANCE call (each Cipher independently sets its
	 * IV in its {@code init()} call), NOT whole-class. Walks UP from the sink line to the enclosing
	 * method-declaration line (METHOD_DECL), then walks the full method body (brace-depth from the decl's
	 * opening {@code {}) and returns true if ANY line in that body matches IV_GCM_SPEC_CALL. If no
	 * enclosing method-decl is found, returns false (conservative — no guard credited, avoids FN). Mirrors
	 * the 103rd-dim {@code PathTraversalScanCommand.methodGuardsPath} (sink-anchored). Package-private for testing.
	 */
	static boolean methodGuardsIv(String[] lines, int sinkIdx) {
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
			if (IV_GCM_SPEC_CALL.matcher(l).find()) {
				return true;
			}
			if (i > declIdx && depth <= 0) {
				break;
			}
		}
		return false;
	}
	/**
	 * MD5 used for a security purpose. Was a FALSE-POSITIVE AMPLIFIER: the {@code MD5.*password}/
	 * {@code MD5.*hash}/{@code MD5.*verify}/{@code MD5.*check} arms paired the token {@code MD5} with
	 * arbitrary same-line substrings, so a comment ({@code // MD5 is broken - never hash passwords})
	 * or a log line ({@code Log.w(TAG, "MD5 verify failed")}) was flagged {@code md5_for_security}
	 * <b>high</b>. Now restricted to a real {@code MessageDigest.getInstance("MD5")} call context
	 * (inline, or an MD5 string literal feeding a {@code MessageDigest.getInstance} on the same line).
	 * Package-private for testing.
	 */
	static final Pattern MD5_SECURITY = Pattern.compile(
			"MessageDigest\\.getInstance\\s*\\(\\s*\"MD5\"|"
					+ "\"MD5\"\\s*[,;)]?\\s*.*MessageDigest\\.getInstance|"
					+ "MessageDigest.*\\.getInstance\\s*\\(\\s*\"MD5\"");
	/**
	 * SHA-1 used for a security purpose. Covers {@code MessageDigest.getInstance("SHA-1"/"SHA1")} and
	 * the SHA-1-as-PRF key-derivation form {@code SecretKeyFactory.getInstance("PBKDF2WithHmacSHA1")}
	 * — a KDF whose pseudorandom function is SHA-1, which neither {@code crypto-scan}'s
	 * {@code MessageDigest}/{@code Mac} detection nor the bare {@code MessageDigest.getInstance} arm
	 * here caught. Package-private so a test can assert the PBKDF2 form fires.
	 */
	/**
	 * SHA-1 used for a security purpose. Covers {@code MessageDigest.getInstance("SHA-1"/"SHA1")},
	 * the SHA-1-as-signature form {@code Signature.getInstance("SHA1withRSA")}, and the SHA-1-as-PRF
	 * key-derivation form {@code SecretKeyFactory.getInstance("PBKDF2WithHmacSHA1")}. The old
	 * {@code SHA1.*password}/{@code SHA-1.*signature}/{@code SHA1.*verify} arms paired the token with
	 * arbitrary same-line substrings — a comment ({@code // SHA-1 signature is deprecated}) was a
	 * false positive; now restricted to call context. Package-private for testing.
	 */
	static final Pattern SHA1_SECURITY = Pattern.compile(
			"MessageDigest\\.getInstance\\s*\\(\\s*\"SHA-1\"|"
					+ "MessageDigest\\.getInstance\\s*\\(\\s*\"SHA1\"|"
					+ "\"SHA-1\"\\s*[,;)]?\\s*.*MessageDigest\\.getInstance|"
					+ "\"SHA1\"\\s*[,;)]?\\s*.*MessageDigest\\.getInstance|"
					+ "Signature\\.getInstance\\s*\\(\\s*\"SHA1?with|"
					+ "SecretKeyFactory\\.getInstance\\s*\\(\\s*\"PBKDF2WithHmacSHA1\"|"
					+ "\"PBKDF2WithHmacSHA1\"");
	/**
	 * Captures the argument passed to {@code MessageDigest.getInstance(...)} when it is NOT an inline
	 * algorithm literal — i.e. a field/local reference like {@code MessageDigest.getInstance(ALGO)}.
	 * jadx does NOT inline a {@code static final String ALGO = "MD5"} constant into the
	 * {@code getInstance(...)} call site (verified vs real javac&#8594;d8&#8594;jadx:
	 * {@code MessageDigest.getInstance(ALGO)} keeps the field reference on the call line, and the
	 * {@code "MD5"} literal stays on the field declaration line), so the per-line {@link #MD5_SECURITY}/
	 * {@link #SHA1_SECURITY} arms (which need the algorithm literal on the getInstance line) missed this
	 * form entirely — a silent HIGH FN (MD5/SHA-1 used for security via a constant). Package-private for
	 * testing (40th audit dimension). The captured name is a Java identifier (covers SCREAMING_SNAKE
	 * fields and camelCase locals). Used by the field-indirect fallback in {@code execute}.
	 */
	static final Pattern MSGDIGEST_INSTANCE_ARG = Pattern.compile(
			"MessageDigest\\.getInstance\\s*\\(\\s*([A-Za-z_]\\w*)\\s*\\)");
	/**
	 * Captures the argument passed to {@code Cipher.getInstance(...)} when it is NOT an inline literal —
	 * i.e. a field/local reference like {@code Cipher.getInstance(CBC_ALGO)}. jadx does NOT inline a
	 * {@code static final String CBC_ALGO = "AES/CBC/PKCS5Padding"} constant into the getInstance call
	 * site (verified vs real javac&#8594;d8&#8594;jadx: {@code Cipher.getInstance(CBC_ALGO)} keeps the field ref on
	 * the call line, {@code "AES/CBC/PKCS5Padding"} stays on the field line), so the per-line {@link #NO_IV}
	 * arm (which needs the {@code "AES/CBC} literal on the getInstance line) missed the CBC-no-IV field
	 * form — a silent FN ({@code no_iv_specified} via an externalized constant). Package-private for
	 * testing (44th audit dimension). Used by the field-indirect no_iv fallback in {@code execute}.
	 */
	static final Pattern NO_IV_INSTANCE_ARG = Pattern.compile(
			"Cipher\\.getInstance\\s*\\(\\s*([A-Za-z_]\\w*)\\s*\\)");
	/**
	 * Weak key sizes — below recommended minimums. Covers the legacy {@code keySize=} assignment AND
	 * the API 23+ AndroidKeyStore standard {@code KeyGenParameterSpec.Builder.setKeySize(int)} setter:
	 * modern Android crypto code sets the key size via {@code spec.setKeySize(64)}, which the bare
	 * {@code keySize=} regex does not match. Only weak values are listed so a legitimate
	 * {@code setKeySize(256)} / {@code setKeySize(2048)} is not flagged. Package-private for testing.
	 */
	static final Pattern WEAK_KEY_SIZE = Pattern.compile(
			"KeyGenerator.*AES.*128|AES.*128.*key|"
					+ "KeyPairGenerator.*RSA.*1024|RSA.*1024|"
					+ "KeyGenerator.*DES|DES.*key|DESede.*112|"
					+ "keySize\\s*=\\s*(56|80|96|112)|"
					+ "RSA.*keySize.*1024|"
					+ "setKeySize\\s*\\(\\s*(56|64|80|96|112|1024)\\s*\\)");
	private static final Pattern PREDICTABLE_SEED = Pattern.compile(
			"new\\s+SecureRandom\\s*\\([^)]+\\)|"
					+ "SecureRandom\\s*\\(\\s*\"|"
					+ "secureRandom\\.setSeed\\s*\\(");
	private static final Pattern CUSTOM_CIPHER = Pattern.compile(
			"Cipher\\.getInstance\\s*\\(\\s*\"[A-Z]+/[A-Z]+/[A-Z]+\"");
	// Bare algorithm name (no mode/padding) — JCA defaults block ciphers to ECB. The single most
	// common real-world crypto flaw and invisible to the explicit-"/ECB" pattern above.
	static final Pattern IMPLICIT_ECB = Pattern.compile(
			"Cipher\\.getInstance\\s*\\(\\s*\"(AES|DES|DESede|Blowfish|RC2|Camellia|SEED)\"\\s*[,)]");
	// RSA without OAEP: bare "RSA" (defaults to RSA/ECB/PKCS1Padding), textbook RSA/None/NoPadding,
	// or explicit PKCS1v1.5 — all Bleichenbacher/textbook-RSA prone; OAEP is the safe padding.
	static final Pattern RSA_NO_OAEP = Pattern.compile(
			"Cipher\\.getInstance\\s*\\(\\s*\"RSA\"\\s*[,)]|"
					+ "Cipher\\.getInstance\\s*\\(\\s*\"RSA/(ECB|None|NONE)/"
					+ "(PKCS1Padding|NoPadding|NOPADDING)\"");
	// Hardcoded/static IV: a literal byte-array or string-literal IV defeats CBC/GCM nonce semantics.
	static final Pattern STATIC_IV = Pattern.compile(
			"new\\s+IvParameterSpec\\s*\\(\\s*(new\\s+byte\\s*\\[\\s*\\]\\s*\\{"
					+ "|\"[^\"]*\"\\s*\\.getBytes)");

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
		new Rule(ECB_MODE, "ecb_mode", "high",
				"ECB mode — identical plaintext blocks produce identical ciphertext; "
						+ "use CBC/GCM/CTR with random IV for confidentiality"),
		new Rule(IMPLICIT_ECB, "implicit_ecb_mode", "high",
				"Block cipher requested by bare algorithm name (e.g. \"AES\") — the JCA provider "
						+ "silently defaults to ECB mode; specify AES/GCM/NoPadding (preferred) or "
						+ "AES/CBC/PKCS5Padding with a fresh random IV"),
		new Rule(RSA_NO_OAEP, "rsa_without_oaep", "high",
				"RSA without OAEP padding — bare \"RSA\"/RSA/None/NoPadding (textbook RSA) or "
						+ "RSA/ECB/PKCS1Padding (Bleichenbacher padding-oracle prone); use "
						+ "RSA/ECB/OAEPwithSHA-256andMGF1Padding"),
		new Rule(STATIC_IV, "static_iv", "high",
				"Hardcoded/static IV passed to IvParameterSpec — a fixed IV defeats CBC/GCM "
						+ "semantic security (nonce reuse); generate a fresh random IV per encryption"),
		new Rule(MD5_SECURITY, "md5_for_security", "high",
				"MD5 used for security — collision-vulnerable since 2004; use SHA-256 "
						+ "or SHA-3 for integrity verification and bcrypt/PBKDF2 for passwords"),
		new Rule(SHA1_SECURITY, "sha1_for_security", "medium",
				"SHA-1 used for security — collision-vulnerable since SHAttered (2017); "
						+ "use SHA-256 or SHA-3 for integrity verification"),
		new Rule(WEAK_KEY_SIZE, "weak_key_size", "medium",
				"Weak key size — key is below recommended minimum; vulnerable to "
						+ "brute force with modern hardware; use AES-256, RSA-2048+"),
		new Rule(PREDICTABLE_SEED, "predictably_seeded", "medium",
				"SecureRandom with predictable seed — deterministic output; "
						+ "use parameterless constructor for OS-provided entropy"),
		new Rule(NO_IV, "no_iv_specified", "medium",
				"CBC mode without explicit IV — defaults to all-zero IV; "
						+ "use IvParameterSpec with random IV"),
		new Rule(CUSTOM_CIPHER, "custom_cipher", "info",
				"Custom Cipher.getInstance transformation — verify the mode and "
						+ "padding are secure (avoid ECB, use authenticated encryption)"),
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
		boolean hasEcbMode = false;
		boolean hasWeakHash = false;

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
			if (code == null || code.isEmpty() || !CRYPTO_MARKER.matcher(code).find()) {
				continue;
			}

			// IV/GCM guard is METHOD-SCOPED (108th audit dim, all-or-nothing class-scope guard family):
			// new IvParameterSpec(...)/new GCMParameterSpec(...) is a PER-CIPHER-INSTANCE call (each Cipher
			// sets its IV in its own init()), NOT whole-class. The old class-scope classHasIvSpec gate
			// (71st-dim CODE-sink form, matched OUTSIDE string literals — replaced the even-older
			// code.contains("IvParameterSpec") bare-substring gate that matched a string literal like
			// "TODO: add IvParameterSpec with random IV" and SILENTLY SWALLOWED a real no_iv_specified finding)
			// treated one guarded cipher as whole-class safety, suppressing no_iv_specified/medium on OTHER
			// cipher lines lacking the IV. Now each CBC-cipher line (the getInstance anchor) is checked via
			// methodGuardsIv(lines, i) — walks the method body enclosing the getInstance line for an
			// IV_GCM_SPEC_CALL. classHasCbcCipher/classHasIvSpec class-scope locals removed (no consumer).

			// Per-line rule detection. Each line reports AT MOST one finding per kind (first-match-wins
			// within a line via `break`), but the SAME kind on DIFFERENT lines is reported per-occurrence —
			// every crypto-misuse sink is an independent point. The old per-CLASS-per-kind
			// `TreeSet<String> reportedKinds` reported only the first static_iv in a class, so a class with
			// TWO static-IV Cipher inits (enc1 + enc2, each `new IvParameterSpec(new byte[]{...})` /
			// `new IvParameterSpec("...".getBytes())`) reported only the first (the 2nd was silently dropped)
			// — a silent high FN hiding an additional static-IV defect (97th audit dim, same family as the
			// 28th-dim SubprocessScan + 93rd-96th-dim per-class→per-line fixes). `reportedKinds` (class-scope)
			// is still tracked so the field-indirect / cross-line supplement gates below
			// (`!reportedKinds.contains("ecb_mode")` etc.) know whether the per-line pass already covered a
			// kind — those supplements fire only when per-line MISSED a form.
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
						// Skip no_iv_specified if the CBC cipher's OWN method has an IvParameterSpec/
						// GCMParameterSpec guard (METHOD-SCOPED, 108th audit dim, all-or-nothing class-scope
						// guard family — same fix class as the 103rd-dim PathTraversalScanCommand.methodGuardsPath):
						// new IvParameterSpec(...)/new GCMParameterSpec(...) is a PER-CIPHER-INSTANCE call (each
						// Cipher sets its IV in its own init()), NOT whole-class. The old class-scope
						// `classHasIvSpec = sinkOutsideStrings(code, IV_GCM_SPEC_CALL)` gate treated one guarded
						// cipher as whole-class safety, suppressing no_iv_specified/medium on OTHER cipher lines
						// that lacked the IV (verified vs real javac→d8→jadx on CmProbe: safeEncrypt L11
						// getInstance(CBC) + L12 init(...,new IvParameterSpec(...)) same method; unsafeEncrypt L16
						// getInstance(CBC) + L17 init(...) no IV different method — the old whole-class gate
						// dropped unsafeEncrypt's no_iv_specified/medium, count=0). jadx keeps the IV guard on the
						// cipher.init(...) line (NOT the getInstance line), so a PER-LINE guard would FP the
						// guarded cipher; METHOD scope walks the body enclosing the getInstance line. The
						// field-indirect supplement below reuses the same methodGuardsIv(lines, i) gate.
						if ("no_iv_specified".equals(r.kind) && methodGuardsIv(lines, i)) {
							reportedOnLine.add(r.kind); // mark as reported so we skip it on this line
							reportedKinds.add(r.kind);
							continue;
						}
						findings.add(finding(r.kind, r.severity, fullName, i + 1, r.detail));
						reportedOnLine.add(r.kind);
						reportedKinds.add(r.kind);
						if ("high".equals(r.severity)) {
							highSeverityCount++;
						}
						if ("ecb_mode".equals(r.kind) || "implicit_ecb_mode".equals(r.kind)) {
							hasEcbMode = true;
						}
						if ("md5_for_security".equals(r.kind) || "sha1_for_security".equals(r.kind)) {
							hasWeakHash = true;
						}
						break;
					}
				}

				// Field-indirect MD5/SHA-1 (40th audit dim): jadx does NOT inline a
				// `static final String ALGO = "MD5"` constant into the MessageDigest.getInstance(...) call
				// site (verified vs real javac&#8594;d8&#8594;jadx: getInstance(ALGO) keeps the field reference on
				// the call line, "MD5" stays on the field declaration line), so the per-line MD5_SECURITY/
				// SHA1_SECURITY arms (which need the algorithm literal on the getInstance line) missed this
				// form — a silent HIGH FN. Recovered by capturing the getInstance(...) argument and checking
				// whether that SAME name is assigned a weak-algorithm literal ("MD5"/"SHA-1"/"SHA1") in the
				// class. The name-binding means a class with an UNRELATED "MD5" string (e.g. a log message
				// "MD5 verify failed") does NOT fire — the binding requires the literal to be the very value
				// passed to getInstance. ONE/class per kind. lineNumber 0 (class-scope).
				if (findings.size() < limit) {
					java.util.regex.Matcher im = MSGDIGEST_INSTANCE_ARG.matcher(code);
					while (im.find() && findings.size() < limit) {
						String argName = im.group(1);
						java.util.regex.Pattern argAlgoLiteral = java.util.regex.Pattern.compile(
								"\\b" + java.util.regex.Pattern.quote(argName) + "\\s*=\\s*\"(?:MD5|SHA-1|SHA1)\"");
						if (argAlgoLiteral.matcher(code).find()) {
							// Determine which kind: MD5 → md5_for_security (high); SHA-1/SHA1 → sha1_for_security (medium).
							java.util.regex.Pattern md5Field = java.util.regex.Pattern.compile(
									"\\b" + java.util.regex.Pattern.quote(argName) + "\\s*=\\s*\"MD5\"");
							boolean isMd5 = md5Field.matcher(code).find();
							String kind = isMd5 ? "md5_for_security" : "sha1_for_security";
							if (!reportedKinds.contains(kind)) {
								String severity = isMd5 ? "high" : "medium";
								findings.add(finding(kind, severity, fullName, 0,
										isMd5
												? "MD5 used for security (field-indirect form — the constant "
														+ "passed to MessageDigest.getInstance() is an \"MD5\" "
														+ "literal) — MD5 is cryptographically broken; use SHA-256+"
												: "SHA-1 used for security (field-indirect form — the constant "
														+ "passed to MessageDigest.getInstance() is a \"SHA-1\"/\"SHA1\" "
														+ "literal) — SHA-1 is deprecated for security; use SHA-256+"));
								reportedKinds.add(kind);
								if ("high".equals(severity)) {
									highSeverityCount++;
								}
								hasWeakHash = true;
							}
							break;
						}
					}
				}
				// Field-indirect CBC-no-IV (44th audit dim): jadx does NOT inline a
				// `static final String CBC_ALGO = "AES/CBC/PKCS5Padding"` constant into the
				// Cipher.getInstance(...) call site (verified vs real javac→d8→jadx: getInstance(CBC_ALGO)
				// keeps the field ref on the call line, the "AES/CBC..." literal stays on the field line), so
				// the per-line NO_IV arm (which needs the "AES/CBC literal on the getInstance line) missed this
				// form — a silent FN (no_iv_specified via an externalized CBC constant). Recovered by capturing
				// the getInstance argument name, resolving it to its field-assignment literal, and checking
				// that the literal is a CBC transformation. Reuses the class-scope classHasIvSpec suppression
				// (same FP guard as the per-line NO_IV arm: a class that uses IvParameterSpec is treated as
				// IV-aware). The name-binding means a class whose getInstance arg is a non-CBC algo but which
				// has an UNRELATED CBC literal does NOT fire — the literal must be the very value passed to
				// getInstance. ONE/class. lineNumber 0 (class-scope).
				if (findings.size() < limit
						&& !reportedKinds.contains("no_iv_specified")
						&& !methodGuardsIv(lines, i)) {
					// Field-indirect CBC-no-IV (44th audit dim): jadx does NOT inline a
					// `static final String CBC_ALGO = "AES/CBC/PKCS5Padding"` constant into the
					// Cipher.getInstance(...) call site (verified vs real javac→d8→jadx: getInstance(CBC_ALGO)
					// keeps the field ref on the call line, the "AES/CBC..." literal stays on the field line), so
					// the per-line NO_IV arm (which needs the "AES/CBC literal on the getInstance line) missed this
					// form — a silent FN (no_iv_specified via an externalized CBC constant). Recovered by capturing
					// the getInstance argument name (PER-LINE anchor on the getInstance(CBC_CONST) line), resolving
					// it to its field-assignment literal (class-scope — the field decl can be on any line), and
					// checking that the literal is a CBC transformation. METHOD-SCOPED IV guard (108th audit dim,
					// same family as the per-line NO_IV arm above): a CBC cipher whose OWN method has an
					// IvParameterSpec/GCMParameterSpec is suppressed; a guard in a DIFFERENT method does NOT. The
					// name-binding means a class whose getInstance arg is a non-CBC algo but which has an UNRELATED
					// CBC literal does NOT fire — the literal must be the very value passed to getInstance.
					// ONE/class for the field-indirect no_iv arm. lineNumber is the getInstance line (i+1).
					java.util.regex.Matcher nm = NO_IV_INSTANCE_ARG.matcher(line);
					while (nm.find()) {
						String argName = nm.group(1);
						java.util.regex.Pattern argCbcLiteral = java.util.regex.Pattern.compile(
								"\\b" + java.util.regex.Pattern.quote(argName) + "\\s*=\\s*\"([^\"]*CBC[^\"]*)\"");
						java.util.regex.Matcher lm = argCbcLiteral.matcher(code);
						if (lm.find()) {
							findings.add(finding("no_iv_specified", "medium", fullName, i + 1,
									"CBC mode without explicit IV (field-indirect form — the constant passed "
											+ "to Cipher.getInstance() is a \"" + lm.group(1)
											+ "\" literal) — defaults to all-zero IV; use IvParameterSpec with "
											+ "random IV"));
							reportedKinds.add("no_iv_specified");
							break; // ONE/class for the field-indirect no_iv arm
						}
					}
				}
				// Field-indirect transformation classifier (46th audit dim): the sibling of the CBC
				// no_iv fallback above — same jadx field-ref form (Cipher.getInstance(NAME) where NAME is a
				// `static final String` constant; jadx keeps the ref on the call line, the transformation
				// literal stays on the field line), but for the ECB_MODE / RSA_NO_OAEP / IMPLICIT_ECB /
				// CUSTOM_CIPHER per-line arms (which each need the transformation literal on the getInstance
				// line). Verified vs real javac→d8→jadx: Cipher.getInstance(RSA_ALGO) where
				// RSA_ALGO="RSA/ECB/PKCS1Padding" reported ecb_mode on the FIELD line (bare-substring /ECB/
				// arm) but SILENTLY DROPPED rsa_without_oaep (RSA_NO_OAEP arm needs the literal on the call
				// line) — a silent HIGH FN (textbook RSA / PKCS1 v1.5 Bleichenbacher-prone via an
				// externalized constant). Recovered by reusing the NO_IV_INSTANCE_ARG capture (same
				// `Cipher.getInstance(arg)`), resolving arg to its field literal, and classifying: RSA without
				// OAEP → rsa_without_oaep; /ECB/ → ecb_mode; bare block-cipher algo (no /) → implicit_ecb_mode;
				// other X/Y/Z → custom_cipher. Modes are mutually exclusive (a transformation has ONE mode),
				// so at most one kind fires per resolved literal. CBC is left to the no_iv fallback above
				// (reportedKinds gate). OAEP in the literal suppresses RSA. Name-binding means an UNRELATED
				// weak transformation literal does NOT fire — the literal must be the very value passed to
				// getInstance. ONE/class per kind. lineNumber 0 (class-scope).
				if (findings.size() < limit) {
					java.util.regex.Matcher tm = NO_IV_INSTANCE_ARG.matcher(code);
					while (tm.find()) {
						String argName = tm.group(1);
						java.util.regex.Pattern argAlgoLiteral = java.util.regex.Pattern.compile(
								"\\b" + java.util.regex.Pattern.quote(argName) + "\\s*=\\s*\"([^\"]+)\"");
						java.util.regex.Matcher lm = argAlgoLiteral.matcher(code);
						if (lm.find()) {
							String algo = lm.group(1);
							String upper = algo.toUpperCase(java.util.Locale.ROOT);
							// RSA without OAEP (textbook / PKCS1 v1.5) — Bleichenbacher-prone.
							if (upper.startsWith("RSA") && !upper.contains("OAEP")
									&& !reportedKinds.contains("rsa_without_oaep")) {
								findings.add(finding("rsa_without_oaep", "high", fullName, 0,
										"RSA without OAEP (field-indirect form — the constant passed to "
												+ "Cipher.getInstance() is a \"" + algo + "\" literal) — PKCS#1 v1.5 "
												+ "padding is vulnerable to Bleichenbacher/padding-oracle; use OAEP"));
								reportedKinds.add("rsa_without_oaep");
								highSeverityCount++;
							} else if (upper.contains("/ECB/") && !upper.startsWith("RSA")
									&& !reportedKinds.contains("ecb_mode")) {
								findings.add(finding("ecb_mode", "high", fullName, 0,
										"ECB mode is not semantically secure (field-indirect form — the constant "
												+ "passed to Cipher.getInstance() is a \"" + algo + "\" literal): " + algo));
								reportedKinds.add("ecb_mode");
								highSeverityCount++;
								hasEcbMode = true;
							} else if (!upper.contains("/") && (upper.equals("AES") || upper.equals("DES")
									|| upper.equals("DESEDE") || upper.equals("BLOWFISH")
									|| upper.equals("RC2") || upper.equals("CAMELLIA") || upper.equals("SEED"))
									&& !reportedKinds.contains("implicit_ecb_mode")) {
								findings.add(finding("implicit_ecb_mode", "high", fullName, 0,
										"Transformation with no mode defaults to ECB (field-indirect form — the "
												+ "constant passed to Cipher.getInstance() is a \"" + algo + "\" "
												+ "literal): " + algo));
								reportedKinds.add("implicit_ecb_mode");
								highSeverityCount++;
								hasEcbMode = true;
							} else if (upper.contains("/") && !upper.contains("CBC")
									&& !upper.contains("ECB") && !upper.startsWith("RSA")
									&& !upper.contains("GCM") && !upper.contains("OAEP")
									&& !reportedKinds.contains("custom_cipher")) {
								findings.add(finding("custom_cipher", "info", fullName, 0,
										"Custom Cipher.getInstance transformation (field-indirect form — the "
												+ "constant passed to Cipher.getInstance() is a \"" + algo + "\" "
												+ "literal) — verify the mode and padding are secure"));
								reportedKinds.add("custom_cipher");
							}
							break; // ONE resolved literal per class for the field-indirect classifier
						}
					}
				}
			}
		}

		Map<String, Object> data = new LinkedHashMap<>();
		data.put("findings", findings);
		data.put("count", findings.size());
		data.put("highSeverityCount", highSeverityCount);
		data.put("hasEcbMode", hasEcbMode);
		data.put("hasWeakHash", hasWeakHash);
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
		return "cryptographic-misuse-scan";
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
