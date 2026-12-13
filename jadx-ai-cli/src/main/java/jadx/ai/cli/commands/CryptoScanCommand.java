package jadx.ai.cli.commands;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import picocli.CommandLine.Command;
import picocli.CommandLine.Option;

import jadx.ai.cli.output.JsonOutput;
import jadx.api.JadxDecompiler;
import jadx.api.JavaClass;

/**
 * Scans decompiled code for cryptographic API usage and flags common misuse — the static half of
 * the {@code crypto-analysis} workflow, absorbed into one pass instead of a dozen manual searches.
 * Native capability: reads jadx's parsed model, no external tool. Detects:
 * <ul>
 *   <li>weak ciphers (DES/3DES/RC4/RC2/Blowfish) and ECB mode (incl. the implicit-ECB default of a
 *       bare {@code "AES"} transformation)</li>
 *   <li>weak hashes (MD5, SHA-1) and weak MACs</li>
 *   <li>hardcoded keys / static IVs ({@code SecretKeySpec}/{@code IvParameterSpec} over literals)</li>
 *   <li>insecure RNG ({@code new Random()} / {@code Math.random()}) in crypto-bearing classes</li>
 *   <li>{@code SecureRandom.setSeed(<literal>)} — seeding a CSPRNG with a constant makes its output
 *       predictable (high)</li>
 * </ul>
 */
@Command(name = "crypto-scan", description = "Scan code for cryptographic API usage and flag misuse (weak ciphers, ECB, weak hashes, hardcoded keys, static SecureRandom seed)")
public class CryptoScanCommand extends AbstractCommand {

	@Option(names = { "-p", "--package" }, description = "Only scan classes under this package prefix")
	protected String packageFilter;

	@Option(names = { "--limit" }, description = "Maximum number of findings", defaultValue = "300")
	protected int limit = 300;

	/** Algorithms considered broken for confidentiality. */
	private static final Set<String> WEAK_CIPHERS = Set.of("DES", "DESEDE", "RC4", "ARCFOUR", "RC2", "BLOWFISH");
	/** Hashes too weak for security use (collision / preimage concerns). */
	private static final Set<String> WEAK_HASHES = Set.of("MD2", "MD4", "MD5", "SHA-1", "SHA1", "SHA");

	private static final Pattern CIPHER_GET = Pattern.compile("Cipher\\.getInstance\\(\\s*\"([^\"]+)\"");
	private static final Pattern DIGEST_GET = Pattern.compile("MessageDigest\\.getInstance\\(\\s*\"([^\"]+)\"");
	private static final Pattern MAC_GET = Pattern.compile("Mac\\.getInstance\\(\\s*\"([^\"]+)\"");
	/**
	 * Captures the argument passed to {@code Cipher.getInstance(...)} when it is NOT an inline literal —
	 * i.e. a field/local reference like {@code Cipher.getInstance(CIPHER_ALGO)}. jadx does NOT inline a
	 * {@code static final String CIPHER_ALGO = "AES/ECB/PKCS5Padding"} constant into the getInstance call
	 * site (verified vs real javac&#8594;d8&#8594;jadx: {@code Cipher.getInstance(CIPHER_ALGO)} keeps the field ref on
	 * the call line, {@code "AES/ECB/PKCS5Padding"} stays on the field line), so the per-line {@link #CIPHER_GET}
	 * arm (which needs the transformation literal on the getInstance line) missed this form — a silent HIGH
	 * FN (e.g. ECB mode via an externalized constant). Package-private for testing (41st audit dimension).
	 * Used by the field-indirect fallback in {@code scanText}, which resolves the captured name to its
	 * field-assignment literal and feeds it to {@link #classifyCipher}.
	 */
	static final Pattern CIPHER_INSTANCE_ARG = Pattern.compile("Cipher\\.getInstance\\(\\s*([A-Za-z_]\\w*)\\s*\\)");
	/**
	 * Captures the argument passed to {@code Mac.getInstance(...)} when it is NOT an inline literal — the
	 * MAC twin of {@link #CIPHER_INSTANCE_ARG}. jadx keeps a {@code static final String HMAC_ALGO = "HmacMD5"}
	 * as a field reference at the {@code Mac.getInstance(HMAC_ALGO)} call site (verified), so the per-line
	 * {@link #MAC_GET} arm missed it — a silent FN (HmacMD5/HmacSHA1 via an externalized constant).
	 * Package-private for testing (41st audit dimension).
	 */
	static final Pattern MAC_INSTANCE_ARG = Pattern.compile("Mac\\.getInstance\\(\\s*([A-Za-z_]\\w*)\\s*\\)");
	// `(?:[\w.]*\.)?` lets the short class name carry an optional fully-qualified prefix, so the rule
	// still fires when jadx emits `new javax.crypto.spec.SecretKeySpec(` (imports-off, or a type jadx
	// could not import). Verified against real imports-on AND imports-off jadx output.
	static final Pattern SECRET_KEY = Pattern.compile("new\\s+(?:[\\w.]*\\.)?SecretKeySpec\\s*\\(");
	// An IV/nonce built from an inline `new byte[...]` — both the initializer form `new byte[]{...}`
	// and, critically, the zero-filled sized form `new byte[16]` (a fixed all-zero IV). If the array
	// were randomized it would be filled via a separate variable, so an inline construction here is a
	// static IV by construction.
	static final Pattern IV_LITERAL = Pattern.compile("new\\s+(?:[\\w.]*\\.)?IvParameterSpec\\s*\\(\\s*new\\s+byte\\[");
	// A GCM nonce built inline the same way. GCM is far less forgiving than CBC: reusing a nonce under
	// the same key breaks BOTH confidentiality and authenticity (allows forgery / key-stream recovery).
	static final Pattern GCM_IV_LITERAL = Pattern.compile(
			"new\\s+(?:[\\w.]*\\.)?GCMParameterSpec\\s*\\(\\s*[^,]*,\\s*new\\s+byte\\[");
	static final Pattern INSECURE_RANDOM = Pattern.compile("new\\s+(?:[\\w.]*\\.)?Random\\s*\\(\\s*\\)|Math\\.random\\s*\\(");
	/**
	 * {@code SecureRandom.setSeed(<literal>)} — seeding a CSPRNG with a hardcoded constant collapses its
	 * output to a predictable stream (the whole point of SecureRandom is OS-entropy seeding). Matches a
	 * numeric literal ({@code setSeed(0L)}, {@code setSeed(123)}) or an inline {@code new byte[]{...}} /
	 * {@code new byte[N]} ({@code setSeed(new byte[]{1,2,3})}). Variable seeds
	 * ({@code setSeed(someVar)}, {@code setSeed(System.currentTimeMillis())}) are intentionally NOT matched
	 * — they are the correct usage. Gate is class-scope {@code SecureRandom} presence (see
	 * {@link #hasSecureRandom}) so a plain {@code Random.setSeed} for non-crypto use does not fire.
	 * Package-private for testing.
	 */
	static final Pattern SR_STATIC_SEED = Pattern.compile(
			"\\bsetSeed\\s*\\(\\s*(?:-?\\d+L?|new\\s+(?:[\\w.]*\\.)?byte\\s*\\[\\s*\\]\\s*\\{[^}]*\\}|new\\s+(?:[\\w.]*\\.)?byte\\s*\\[\\s*\\d+\\s*\\])");
	/** Class uses a {@code SecureRandom} (constructor or type) — gates {@link #SR_STATIC_SEED}. Package-private for testing. */
	static final Pattern SECURE_RANDOM_USAGE = Pattern.compile("\\bSecureRandom\\b");
	// Markers that a class actually does crypto, so insecure-RNG noise is scoped to crypto code.
	private static final Pattern CRYPTO_MARKER =
			Pattern.compile("javax\\.crypto|Cipher|SecretKeySpec|KeyGenerator|MessageDigest|\\bMac\\b|KeyPairGenerator");

	@Override
	protected void applyArgs(Map<String, Object> args) {
		this.packageFilter = (String) args.get("package");
		if (args.containsKey("limit")) {
			this.limit = ((Number) args.get("limit")).intValue();
		}
	}

	@Override
	protected Object execute(JadxDecompiler decompiler) throws Exception {
		List<Map<String, Object>> findings = new ArrayList<>();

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
			if (code == null || code.isEmpty()) {
				continue;
			}
			boolean cryptoClass = CRYPTO_MARKER.matcher(code).find();
			boolean secureRandomClass = SECURE_RANDOM_USAGE.matcher(code).find();
			scanText(code, fullName, cryptoClass, secureRandomClass, findings);
		}

		Map<String, Object> data = new LinkedHashMap<>();
		data.put("findings", findings);
		data.put("count", findings.size());
		data.put("truncated", findings.size() >= limit);
		return JsonOutput.ok(data);
	}

	private void scanText(String code, String cls, boolean cryptoClass, boolean secureRandomClass, List<Map<String, Object>> findings) {
		String[] lines = code.split("\n", -1);
		for (int i = 0; i < lines.length && findings.size() < limit; i++) {
			String line = lines[i];
			int ln = i + 1;

			Matcher cm = CIPHER_GET.matcher(line);
			while (cm.find() && findings.size() < limit) {
				classifyCipher(cm.group(1), cls, ln, findings);
			}
			Matcher dm = DIGEST_GET.matcher(line);
			while (dm.find() && findings.size() < limit) {
				String algo = dm.group(1);
				boolean weak = WEAK_HASHES.contains(algo.toUpperCase(Locale.ROOT));
				findings.add(finding(cls, ln, "hash", weak ? "high" : "info",
						algo, weak ? "Weak hash algorithm: " + algo : "Hash algorithm: " + algo));
			}
			Matcher mm = MAC_GET.matcher(line);
			while (mm.find() && findings.size() < limit) {
				String algo = mm.group(1);
				boolean weak = algo.toUpperCase(Locale.ROOT).contains("MD5") || algo.toUpperCase(Locale.ROOT).contains("SHA1");
				findings.add(finding(cls, ln, "mac", weak ? "medium" : "info",
						algo, "MAC algorithm: " + algo));
			}
			if (SECRET_KEY.matcher(line).find() && findings.size() < limit) {
				findings.add(finding(cls, ln, "key_handling", "medium", "SecretKeySpec",
						"SecretKeySpec construction — verify the key is not hardcoded"));
			}
			if (GCM_IV_LITERAL.matcher(line).find() && findings.size() < limit) {
				findings.add(finding(cls, ln, "static_gcm_nonce", "high", "GCMParameterSpec",
						"GCM nonce built from an inline byte[] — a static/repeated GCM nonce under one key "
								+ "is catastrophic: it breaks confidentiality AND authenticity (enables forgery). "
								+ "Use a fresh random 12-byte nonce per encryption."));
			}
			if (IV_LITERAL.matcher(line).find() && findings.size() < limit) {
				findings.add(finding(cls, ln, "static_iv", "medium", "IvParameterSpec",
						"IV built from an inline byte[] literal — likely a static/hardcoded IV"));
			}
			if (cryptoClass && INSECURE_RANDOM.matcher(line).find() && findings.size() < limit) {
				findings.add(finding(cls, ln, "insecure_random", "medium", "Random",
						"Non-cryptographic RNG in a crypto class — use SecureRandom"));
			}
			if (secureRandomClass && SR_STATIC_SEED.matcher(line).find() && findings.size() < limit) {
				findings.add(finding(cls, ln, "static_secure_random_seed", "high", "SecureRandom.setSeed",
						"SecureRandom seeded with a hardcoded literal — this makes the CSPRNG output fully "
								+ "predictable. Never call setSeed() with a constant; let the OS seed it, or "
								+ "use setSeed(SecureRandom.getInstanceStrong().generateSeed(n))"));
			}
		}

		// Field-indirect Cipher/Mac getInstance (41st audit dim): jadx does NOT inline a
		// `static final String CIPHER_ALGO = "AES/ECB/PKCS5Padding"` (or HMAC_ALGO = "HmacMD5") constant
		// into the getInstance(...) call site (verified vs real javac&#8594;d8&#8594;jadx: getInstance(CIPHER_ALGO)
		// keeps the field ref on the call line, the transformation literal stays on the field line), so the
		// per-line CIPHER_GET/MAC_GET arms (which need the literal on the getInstance line) missed this form
		// — a silent HIGH FN (ECB mode / HmacMD5 via an externalized constant). Recovered by capturing the
		// getInstance argument name, resolving it to its field-assignment literal, and feeding that literal
		// to the same classifyCipher / MAC logic. The name-binding means a class whose getInstance arg is a
		// safe algo but which has an UNRELATED weak-algo literal does NOT fire — the literal must be the very
		// value passed to getInstance. lineNumber 0 (class-scope).
		if (findings.size() < limit) {
			Matcher cim = CIPHER_INSTANCE_ARG.matcher(code);
			while (cim.find() && findings.size() < limit) {
				String argName = cim.group(1);
				Pattern argLiteral = Pattern.compile(
						"\\b" + Pattern.quote(argName) + "\\s*=\\s*\"([^\"]+)\"");
				Matcher lm = argLiteral.matcher(code);
				if (lm.find()) {
					classifyCipher(lm.group(1), cls, 0, findings);
					break; // ONE/class for the field-indirect cipher arm
				}
			}
		}
		if (findings.size() < limit) {
			Matcher mim = MAC_INSTANCE_ARG.matcher(code);
			while (mim.find() && findings.size() < limit) {
				String argName = mim.group(1);
				Pattern argLiteral = Pattern.compile(
						"\\b" + Pattern.quote(argName) + "\\s*=\\s*\"([^\"]+)\"");
				Matcher lm = argLiteral.matcher(code);
				if (lm.find()) {
					String algo = lm.group(1);
					boolean weak = algo.toUpperCase(Locale.ROOT).contains("MD5")
							|| algo.toUpperCase(Locale.ROOT).contains("SHA1");
					findings.add(finding(cls, 0, "mac", weak ? "medium" : "info",
							algo, "MAC algorithm (field-indirect form — constant passed to Mac.getInstance()): " + algo));
					break; // ONE/class for the field-indirect mac arm
				}
			}
		}
	}

	/** Parse an {@code algorithm/mode/padding} transformation and flag weak algorithm or mode. Package-private for testing. */
	void classifyCipher(String transformation, String cls, int ln, List<Map<String, Object>> findings) {
		String[] parts = transformation.split("/");
		String algo = parts[0].trim().toUpperCase(Locale.ROOT);
		String mode = parts.length > 1 ? parts[1].trim().toUpperCase(Locale.ROOT) : null;
		String padding = parts.length > 2 ? parts[2].trim().toUpperCase(Locale.ROOT) : null;

		if (WEAK_CIPHERS.contains(algo)) {
			findings.add(finding(cls, ln, "weak_cipher", "high", transformation,
					"Broken/weak cipher algorithm: " + algo));
			return;
		}
		// RSA (asymmetric): "ECB" here is a JCA naming artifact meaning single-block, NOT the
		// block-chaining ECB weakness — "RSA/ECB/OAEP..." is the recommended spelling, so it must NOT
		// be flagged as ecb_mode. The real RSA risk is the padding: PKCS#1 v1.5 ("PKCS1Padding", also
		// the default for a bare "RSA") is padding-oracle/Bleichenbacher-prone; OAEP is the fix.
		if ("RSA".equals(algo)) {
			boolean oaep = padding != null && padding.contains("OAEP");
			if (!oaep) {
				String pad = padding == null ? "PKCS1Padding (default)" : parts[2].trim();
				findings.add(finding(cls, ln, "rsa_weak_padding", "medium", transformation,
						"RSA with " + pad + " — PKCS#1 v1.5 padding is vulnerable to Bleichenbacher/"
								+ "padding-oracle attacks; use OAEP (RSA/ECB/OAEPWithSHA-256AndMGF1Padding)"));
			} else {
				findings.add(finding(cls, ln, "cipher", "info", transformation,
						"Cipher transformation: " + transformation));
			}
			return;
		}
		if ("ECB".equals(mode)) {
			findings.add(finding(cls, ln, "ecb_mode", "high", transformation,
					"ECB mode is not semantically secure: " + transformation));
			return;
		}
		// A bare "AES" (or any block cipher) with no mode defaults to ECB on most providers.
		if (mode == null && ("AES".equals(algo) || "DESEDE".equals(algo) || "DES".equals(algo))) {
			findings.add(finding(cls, ln, "implicit_ecb", "high", transformation,
					"Transformation with no mode defaults to ECB: " + transformation));
			return;
		}
		findings.add(finding(cls, ln, "cipher", "info", transformation,
				"Cipher transformation: " + transformation));
	}

	private static Map<String, Object> finding(String cls, int line, String kind, String severity,
			String algorithm, String detail) {
		Map<String, Object> f = new LinkedHashMap<>();
		f.put("kind", kind);
		f.put("severity", severity);
		f.put("algorithm", algorithm);
		f.put("className", cls);
		f.put("lineNumber", line);
		f.put("detail", detail);
		return f;
	}

	@Override
	protected String getDaemonCommandName() {
		return "crypto-scan";
	}

	@Override
	protected Map<String, Object> buildDaemonArgs() {
		Map<String, Object> args = new java.util.HashMap<>();
		if (packageFilter != null) {
			args.put("package", packageFilter);
		}
		args.put("limit", limit);
		return args;
	}
}
