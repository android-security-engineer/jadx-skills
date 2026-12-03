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
 * Unsafe-encryption scanner — MASVS MSTG-CRYPTO.
 * Native: reads jadx's parsed model, no external tool.
 *
 * <p>Detects custom/unsafe encryption implementations: homemade cipher
 * algorithms, insecure TLS versions, RC4/DES usage, custom padding
 * schemes, and XOR-based "encryption". Distinct from
 * {@code crypto-scan} (algorithm inventory), {@code hardcoded-crypto-scan}
 * (hardcoded keys/IVs), and {@code cryptographic-misuse-scan} (API-level
 * misuse like ECB mode) — this scanner focuses on <b>fundamentally broken
 * or custom encryption approaches</b>.
 *
 * <p>Categories (first-match-wins per line, ONE/class per kind):
 * <ul>
 *   <li>{@code custom_encryption} — Custom encrypt/decrypt methods that don't
 *       use standard Cipher API — likely insecure, use platform crypto</li>
 *   <li>{@code xor_encryption} — XOR-based "encryption" — trivially reversible;
 *       not real encryption</li>
 *   <li>{@code rc4_usage} — RC4 stream cipher — vulnerable to multiple attacks
 *       (Fluhrer/Mantin/Shamir, bias attacks); deprecated</li>
 *   <li>{@code des_usage} — DES/3DES/DESede — 56-bit key brute-forceable;
 *       use AES-256</li>
 *   <li>{@code insecure_tls_version} — SSLv3/TLS1.0/TLS1.1 enabled —
 *       vulnerable to POODLE/BEAST and other protocol attacks</li>
 *   <li>{@code custom_padding} — Custom padding implementation instead of
 *       PKCS5/PKCS7/OAEP — may be vulnerable to padding oracle attacks</li>
 * </ul>
 *
 * Returns {@code {findings:[{kind,severity,className,lineNumber,detail}], count,
 * highSeverityCount, hasCustomCrypto, hasWeakCipher, truncated}}.
 */
@Command(name = "unsafe-encryption-scan",
		description = "Detect custom/unsafe encryption (MASVS MSTG-CRYPTO): homemade ciphers, XOR encryption, RC4/DES, insecure TLS (SSLv3/TLS1.0), custom padding. Distinct from crypto-scan/hardcoded-crypto-scan/cryptographic-misuse-scan")
public class UnsafeEncryptionScanCommand extends AbstractCommand {

	@Option(names = { "-p", "--package" }, description = "Only scan classes under this package prefix")
	protected String packageFilter;

	@Option(names = { "--limit" }, description = "Maximum number of findings", defaultValue = "200")
	protected int limit = 200;

	/**
	 * Gate: only scan classes with encryption markers. Package-private for testing (the array-XOR
	 * arm is the 19th-dimension fix the test pins).
	 */
	static final Pattern ENCRYPT_MARKER = Pattern.compile(
			"encrypt|decrypt|cipher|Cipher|crypto|Crypto|XOR|xor|"
					+ "RC4|rc4|DES|DESede|SSL|TLS|padding|Padding|"
					+ "0x[0-9a-fA-F]|\\^\\s*0x|\\^\\s*key|"
					// Array-element XOR is itself a crypto signal: an XOR stream-cipher loop
					// (arr[i] ^= key[j]) decompiles as `arr[i] = (byte)(arr[i] ^ key[...])`, where the
					// method name often carries no encrypt/xor/rc4 token (e.g. `decryptData`/`process`).
					// Without this arm the gate rejects the whole class, so XOR_ENCRYPTION never runs.
					// (19th audit dimension: gate must admit folded/renamed forms.)
					+ "\\]\\s*\\^\\s*\\w");

	// Package-private for testing (80th audit dim): all arms are CODE-form (method defs / identifiers /
	// calls) → codeSink=true, matched OUTSIDE string literals.
	static final Pattern CUSTOM_ENCRYPTION = Pattern.compile(
			"private.*encrypt\\s*\\(|public.*encrypt\\s*\\(|"
					+ "private.*decrypt\\s*\\(|public.*decrypt\\s*\\(|"
					+ "customEncrypt|customDecrypt|myEncrypt|simpleEncrypt|"
					+ "doEncrypt\\s*\\(|doDecrypt\\s*\\(");
	/**
	 * XOR-based "encryption". Covers literal-key ({@code ^ 0x..}), named-key ({@code ^ key}), named-
	 * routine ({@code xorEncrypt}/{@code XORCipher}) and byte-cast ({@code (byte)(a ^ b)}) forms.
	 * Also matches the array-index self-XOR {@code arr[i] ^= key[j]} — the most common decompiled
	 * shape of an XOR stream-cipher loop, which the {@code byte.*\^.*byte} term missed. Package-private.
	 *
	 * <p>The {@code \]\s*\^\s*\w} arm matches jadx's REWRITTEN form of {@code arr[i] ^= key[j]}.
	 * Verified against real javac&#8594;d8&#8594;jadx output: jadx eliminates the compound-assignment
	 * {@code ^=} and rewrites it as a normal assignment with an explicit cast —
	 * {@code bArr3[i] = (byte) (bArr3[i] ^ bArr2[i % bArr2.length]);} (byte loop) and
	 * {@code iArr[i] = this.state[i2] ^ iArr[i];} (int RC4-style swap). The existing {@code ^=} arm
	 * is therefore dead on real decompiled code; {@code \]\s*\^\s*\w} anchors on
	 * "] ^ &lt;word&gt;" — an array element participating in an XOR, the form-stable signal of an XOR
	 * stream-cipher loop once the {@code ^=} and variable names are gone. The {@code ^=} arm is kept
	 * for non-d8/un-optimized decompilers that preserve compound assignment. (19th audit dimension.)
	 */
	static final Pattern XOR_ENCRYPTION = Pattern.compile(
			"\\^\\s*0x[0-9a-fA-F]|\\^\\s*key\\b|\\^\\s*secretKey|"
					+ "XOR.*encrypt|xorEncrypt|XORCipher|"
					+ "simpleXor|\\^\\s*\\(\\s*byte|byte.*\\^.*byte|"
					+ "\\b\\w+\\s*\\[[^]]*\\]\\s*\\^=|"
					+ "\\]\\s*\\^\\s*\\w");
	// Package-private for testing (80th audit dim): RC4_USAGE keys partly on the "RC4" string-literal value
	// (Cipher.getInstance("RC4")), so it MUST stay codeSink=false — stripping strings would FN a real RC4.
	static final Pattern RC4_USAGE = Pattern.compile(
			"RC4|ARCFOUR|Arcfour|rc4|RC4Cipher|"
					+ "\"RC4\"|ARC4");
	// Package-private for testing (80th audit dim): DES_USAGE keys on the "DES"/"DES/CBC/..." string-literal
	// value (Cipher.getInstance("DES/CBC/PKCS5Padding")), so it MUST stay codeSink=false.
	static final Pattern DES_USAGE = Pattern.compile(
			"\"DES\"|\"DESede\"|DES/CBC|DES/ECB|DES/OFB|DES/CFB|"
					+ "DESede/CBC|DESede/ECB|KeyGenerator.*DES|"
					+ "DESEDE|DESede|Blowfish");
	/**
	 * Insecure TLS protocol version. {@code TLSv1\b} was a FALSE-POSITIVE AMPLIFIER: the {@code \b}
	 * word boundary sits between {@code 1} and {@code .}, so {@code "TLSv1.2"} (the modern secure
	 * protocol) matched the insecure-TLS-1.0 arm — every app that pinned TLS 1.2 was flagged
	 * {@code insecure_tls_version} high. Verified against real javac&#8594;d8&#8594;jadx output:
	 * jadx preserves the string literal {@code "TLSv1.2"} / {@code "TLSv1"}, so the fix is the
	 * negative-lookahead {@code (?![.\d])} — matches {@code TLSv1} not followed by {@code .} or a
	 * digit (i.e. bare TLS 1.0), but NOT {@code TLSv1.2}/{@code TLSv1.1}. {@code TLSv1.1} stays
	 * explicit. {@code PROTOCOL_TLSV1\b} has the same {@code .}-boundary bug and gets the same fix.
	 * Package-private for testing.
	 */
	static final Pattern INSECURE_TLS = Pattern.compile(
			"SSLv3|TLSv1(?![.\\d])|TLSv1\\.1|SSLContext.*SSL|"
					+ "\"SSL\"|\"TLSv1\"|\"TLSv1\\.1\"|"
					+ "setEnabledProtocols.*SSL|SSLv3|"
					+ "setProtocol.*SSL|PROTOCOL_SSL|PROTOCOL_TLSV1(?![.\\d])");
	/**
	 * Custom (home-rolled) padding — named heuristics only. Previously also matched the standard JCA
	 * padding names NoPadding/PKCS1Padding/ISO10126Padding/X923Padding, flagging every legitimate
	 * AES/GCM/NoPadding (the recommended AEAD form) and RSA/ECB/PKCS1Padding as "custom padding" —
	 * an FP on correct crypto. Standard padding misuse is cryptographic-misuse-scan's job
	 * (rsa_without_oaep / ecb_mode). Package-private for testing.
	 */
	static final Pattern CUSTOM_PADDING = Pattern.compile(
			"customPadding|CustomPadding|myPadding|"
					+ "implementPadding|paddingScheme\\s*=");

	private static final class Rule {
		final Pattern pattern;
		final String kind;
		final String severity;
		final String detail;
		/** True if this rule's arms are CODE-form tokens (operators, calls, method defs) that must be matched
		 * OUTSIDE string literals (80th audit dim). False for rules that key on a string-literal VALUE (an
		 * algorithm/protocol name like "DES"/"RC4"/"SSL" inside Cipher.getInstance(...)) — those must keep a
		 * plain find() because stripping strings would swallow the real algorithm-name match (FN). */
		final boolean codeSink;
		Rule(Pattern pattern, String kind, String severity, String detail) {
			this(pattern, kind, severity, detail, false);
		}
		Rule(Pattern pattern, String kind, String severity, String detail, boolean codeSink) {
			this.pattern = pattern;
			this.kind = kind;
			this.severity = severity;
			this.detail = detail;
			this.codeSink = codeSink;
		}
		/** True if this rule fires on {@code line}. codeSink rules match CODE spans only (string literals
		 * excluded); string-VALUE rules match the whole line (a doc string mentioning "DES" stays a
		 * tolerated over-match — preferred over FN'ing a real Cipher.getInstance("DES")). */
		boolean matches(String line) {
			return codeSink
					? jadx.ai.cli.util.CodeScanUtil.sinkOutsideStringLiteral(line, pattern)
					: pattern.matcher(line).find();
		}
	}

	private static final Rule[] RULES = {
		new Rule(XOR_ENCRYPTION, "xor_encryption", "high",
				"XOR-based 'encryption' — trivially reversible by XOR with same key; "
						+ "not real encryption; use AES-GCM or ChaCha20-Poly1305", true),
		new Rule(CUSTOM_ENCRYPTION, "custom_encryption", "high",
				"Custom encrypt/decrypt method — likely insecure; use platform "
						+ "javax.crypto.Cipher with standard algorithms (AES-GCM)", true),
		new Rule(RC4_USAGE, "rc4_usage", "high",
				"RC4 stream cipher — vulnerable to Fluhrer/Mantin/Shamir attack "
						+ "and statistical bias; use AES-GCM or ChaCha20-Poly1305"),
		new Rule(DES_USAGE, "des_usage", "high",
				"DES/3DES/Blowfish cipher — DES has 56-bit key (brute-forceable); "
						+ "3DES is deprecated; use AES-256"),
		new Rule(INSECURE_TLS, "insecure_tls_version", "high",
				"Insecure TLS version enabled (SSLv3/TLS1.0/TLS1.1) — vulnerable to "
						+ "POODLE/BEAST and other protocol attacks; enforce TLS 1.2+"),
		new Rule(CUSTOM_PADDING, "custom_padding", "medium",
				"Custom or unusual padding scheme — may be vulnerable to padding oracle "
						+ "attacks; use PKCS7Padding with authenticated encryption (GCM)", true),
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
		boolean hasCustomCrypto = false;
		boolean hasWeakCipher = false;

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
			if (code == null || code.isEmpty() || !ENCRYPT_MARKER.matcher(code).find()) {
				continue;
			}

			// Per-line rule detection. Each line reports AT MOST one finding per kind (first-match-wins
			// within a line via `break`), but the SAME kind on DIFFERENT lines is reported per-occurrence —
			// every unsafe-encryption sink is an independent point. The old per-CLASS-per-kind
			// `TreeSet<String> reportedKinds` reported only the first xor_encryption in a class, so a class
			// with TWO XOR-cipher methods (xorEncrypt1 + xorEncrypt2) reported only the first (the second was
			// silently dropped) — a silent high FN hiding an additional custom-crypto sink (95th audit dim,
			// same family as the 28th-dim SubprocessScan + 93rd-dim AdFraudScan + 94th-dim TrustBoundaryScan
			// per-class→per-line fixes). `hasCustomCrypto`/`hasWeakCipher` booleans are still tracked
			// class-scope (idempotent — set once stays true).
			String[] lines = code.split("\n", -1);
			for (int i = 0; i < lines.length && findings.size() < limit; i++) {
				String line = lines[i];
				java.util.Set<String> reportedOnLine = new java.util.HashSet<>();
				for (Rule r : RULES) {
					if (reportedOnLine.contains(r.kind)) {
						continue;
					}
					if (r.matches(line)) {
						findings.add(finding(r.kind, r.severity, fullName, i + 1, r.detail));
						reportedOnLine.add(r.kind);
						if ("high".equals(r.severity)) {
							highSeverityCount++;
						}
						if ("custom_encryption".equals(r.kind) || "xor_encryption".equals(r.kind)) {
							hasCustomCrypto = true;
						}
						if ("rc4_usage".equals(r.kind) || "des_usage".equals(r.kind)) {
							hasWeakCipher = true;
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
		data.put("hasCustomCrypto", hasCustomCrypto);
		data.put("hasWeakCipher", hasWeakCipher);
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
		return "unsafe-encryption-scan";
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
