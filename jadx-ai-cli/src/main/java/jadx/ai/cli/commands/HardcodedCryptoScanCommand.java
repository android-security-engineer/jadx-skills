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
 * Hardcoded-crypto-parameter scanner — MASVS MSTG-CRYPTO-2.
 * Native: reads jadx's parsed model, no external tool.
 *
 * <p>Detects hardcoded cryptographic parameters: fixed IVs, static salts,
 * embedded symmetric keys, hardcoded padding parameters. Distinct from
 * {@code crypto-scan} (weak algorithms/modes) and {@code secrets-scan}
 * (generic credential/API-key leakage) — this scanner focuses on
 * <b>crypto-operation parameters that should be dynamic but are hardcoded</b>.
 *
 * <p>Categories (first-match-wins per line, ONE/class per kind):
 * <ul>
 *   <li>{@code hardcoded_iv} — Fixed initialization vector in cipher operations
 *       (IvParameterSpec with literal byte array, "0123456789abcdef" as IV string, or the
 *       variable-indirect {@code byte[] iv = "...".getBytes()} source line jadx emits before
 *       {@code new IvParameterSpec(iv)})
 *       — identical ciphertext for same plaintext, enables pattern analysis</li>
 *   <li>{@code hardcoded_salt} — Static salt in PBE/KeyDerivation
 *       (PBEParameterSpec with fixed salt, hardcoded salt byte array in PBKDF2)
 *       — weakens key derivation against rainbow-table attacks</li>
 *   <li>{@code hardcoded_symmetric_key} — Symmetric key as string literal or byte
 *       array in code (AES key = "1234567890abcdef", SecretKeySpec with literal, or the
 *       variable-indirect name-gated {@code byte[] keyBytes = "...".getBytes()} source line)
 *       — key extractable from APK, no real security</li>
 *   <li>{@code hardcoded_key_bytes} — Key material as hex/base64 literal
 *       (byte[]{0x12,0x34,...}, byte[]{(byte)0x12,...} jadx cast form, byte[]{65,66,...}
 *       pure-decimal jadx form for values &lt;128, "AQIDBA==" base64 key)
 *       — key extractable from decompiled code</li>
 *   <li>{@code hardcoded_nonce} — Fixed nonce/counter in AES-GCM/CTR
 *       (GCMParameterSpec with fixed nonce, replayed counter)
 *       — breaks authenticated encryption uniqueness requirement</li>
 *   <li>{@code hardcoded_seed} — Fixed seed for SecureRandom
 *       (SecureRandom(seed), setSeed with constant)
 *       — deterministic RNG, predictable output</li>
 * </ul>
 *
 * Returns {@code {findings:[{kind,severity,className,lineNumber,detail}], count,
 * highSeverityCount, hasHardcodedIv, hasHardcodedKey, truncated}}.
 */
@Command(name = "hardcoded-crypto-scan",
		description = "Detect hardcoded crypto parameters (MASVS MSTG-CRYPTO-2): fixed IV, static salt, embedded symmetric keys, hardcoded nonce, fixed SecureRandom seed. Distinct from crypto-scan (algorithm weakness) and secrets-scan (generic credential leakage)")
public class HardcodedCryptoScanCommand extends AbstractCommand {

	@Option(names = { "-p", "--package" }, description = "Only scan classes under this package prefix")
	protected String packageFilter;

	@Option(names = { "--limit" }, description = "Maximum number of findings", defaultValue = "200")
	protected int limit = 200;

	/** Gate: only scan classes with crypto markers. */
	/**
	 * Gate: only scan classes that touch crypto. Kept in sync with the field-name arms of
	 * {@link #HARDCODED_KEY_BYTES} ({@code KEY_BYTES}/{@code keyBytes}) and {@link #HARDCODED_SALT}
	 * ({@code SALT}/{@code salt}): a constant-holder class
	 * ({@code static final byte[] KEY_BYTES = "...".getBytes()}) with no other crypto token was skipped
	 * at the gate, so {@code hardcoded_key_bytes}/{@code hardcoded_salt} never fired. Gate looseness is
	 * safe — it only decides whether to scan; findings come from the rule Patterns. Deliberately does NOT
	 * add bare {@code KEY}/{@code IV}/{@code nonce} (too broad — matches keyEvent/roman-numeral/variable
	 * names); only the specific field-name tokens the rules look for.
	 * Package-private for testing.
	 */
	static final Pattern CRYPTO_MARKER = Pattern.compile(
			"IvParameterSpec|GCMParameterSpec|PBEParameterSpec|SecretKeySpec|"
					+ "SecureRandom|PBKDF2|setSeed|KeySpec|Cipher|"
					+ "AES|DES|RSA|Blowfish|ChaCha20|0x[0-9a-fA-F]{2}|"
					+ "KEY_BYTES|keyBytes|\\bSALT\\b|\\bsalt\\b|\\bSEED\\b|\\bseed\\b");

	/**
	 * Hardcoded IV. Covers the inline form ({@code new IvParameterSpec(new byte[]{...})}) AND the
	 * variable-indirect source line jadx emits when the IV is extracted first:
	 * {@code byte[] iv = "0102030405060708".getBytes(); ... new IvParameterSpec(iv);}. The sink line
	 * {@code new IvParameterSpec(iv)} has no literal, so the inline arm misses it — the source-line arm
	 * ({@code byte[]\s*\w*\s*=\s*"[^"]{8,}"\.getBytes}) closes that gap. The {@code {8,}} floor avoids
	 * short-string FP. Package-private for testing.
	 */
	static final Pattern HARDCODED_IV = Pattern.compile(
			// The inline `IvParameterSpec("...")` arm allows an optional `(` after `\s*`: when an IV is
			// assembled via SEQUENTIAL StringBuilder appends (`sb.append("01020304"); sb.append("05060708");`),
			// javac/d8 constant-folds them and jadx emits `IvParameterSpec(("0102030405060708").getBytes())`
			// — an EXTRA paren around the folded literal. (Note: only SEQUENTIAL `sb.append(a); sb.append(b);`
			// folds — a CHAINED `sb.append(a).append(b)` does NOT fold and the sink line keeps no literal;
			// that chain form is a known FN needing intraprocedural taint, not reachable by this regex arm.)
			// Without `\(?` the inline arm missed this folded form (a high-severity FN on a common key/IV
			// obfuscation trick). Verified via javac→d8→jadx.
			"IvParameterSpec\\s*\\(\\s*\\(?\\s*(new\\s+byte\\[|\"[^\"]{8,}\")|"
					+ "IV\\s*=\\s*\"[^\"]{8,}\"|"
					+ "initVector\\s*=\\s*\"[^\"]{8,}\"|"
					+ "ivSpec\\s*=\\s*new\\s+IvParameterSpec|"
					+ "\"[0-9a-fA-F]{16,32}\"\\s*.*IvParameter|"
					// Name-gated source-line arm (mirrors HARDCODED_SYMMETRIC_KEY): the bare
					// `byte[] \w* = "...".getBytes` arm was a FALSE-POSITIVE AMPLIFIER — a non-IV
					// buffer in a crypto class (a digest magic "SIGMAGIC9", a signature prefix, a
					// file header) jadx keeps as `byte[] bytes = "...".getBytes()` was flagged
					// hardcoded_iv high. Now requires an IV-ish variable name
					// (iv|Iv|IV|nonce|initVector|initializationVector); the inline
					// `IvParameterSpec("...")` arm still catches the un-named case.
					+ "byte\\[\\]\\s*(?:\\w*(?:iv|Iv|IV|nonce|initVector|initializationVector)\\w*|IV[A-Z_]*)\\s*=\\s*\"[^\"]{8,}\"\\.getBytes");
	private static final Pattern HARDCODED_SALT = Pattern.compile(
			"PBEParameterSpec\\s*\\(\\s*(new\\s+byte\\[|\"[^\"]+\")|"
					+ "salt\\s*=\\s*\"[^\"]{4,}\"|"
					+ "SALT\\s*=\\s*(new\\s+byte|\"[^\"]{4,}\")|"
					+ "PBKDF2WithHmac.*salt|hardcodedSalt|fixedSalt");
	/**
	 * Hardcoded symmetric key. Covers the inline form ({@code new SecretKeySpec("...".getBytes(), "AES")})
	 * AND the variable-indirect source line jadx emits when the key is extracted first:
	 * {@code byte[] keyBytes = "MySecretKey123".getBytes(); ... new SecretKeySpec(keyBytes, "AES");}. The
	 * sink line {@code new SecretKeySpec(keyBytes, ...)} has no literal, so the inline arm misses it — the
	 * source-line arm closes that gap. The source-line arm is name-gated
	 * ({@code \w*(?:key|Key|aes|Aes|secret|Secret)\w*|KEY[A-Z_]*}) so a generic
	 * {@code byte[] data = "...".getBytes()} (non-key buffer) does not fire. Package-private for testing.
	 */
	static final Pattern HARDCODED_SYMMETRIC_KEY = Pattern.compile(
			// The inline `SecretKeySpec("...")` arm allows an optional `(` after `\s*`: when a key is
			// assembled via SEQUENTIAL StringBuilder appends (`sb.append("part1"); sb.append("part2");`),
			// javac/d8 constant-folds them and jadx emits `SecretKeySpec(("MySuperSecretKey123456").getBytes(), "AES")`
			// — an EXTRA paren around the folded literal. (Note: only SEQUENTIAL `sb.append(a); sb.append(b);`
			// folds — a CHAINED `sb.append(a).append(b)` does NOT fold and the sink line keeps no literal;
			// that chain form is a known FN needing intraprocedural taint, not reachable by this regex arm.)
			// Without `\(?` this high-severity rule missed this folded key-obfuscation form.
			// Verified via javac→d8→jadx.
			// The literal must be SELF-CONTAINED in the sink arg: anchored by a trailing `\.getBytes` / `,` /
			// `)` so a RUNTIME key `SecretKeySpec("prefix" + variable, ...)` (literal then `+ identifier`) does
			// NOT match — without this anchor the arm matched the leading `"prefix"` literal and false-positived
			// a runtime key as hardcoded. The literal-concat obfuscation form `SecretKeySpec(("a" + "b")...)` is
			// NOT a single literal and is handled by the LITERAL_CONCAT_CHAIN cross-line block, not this arm.
			// (30th audit dimension — FP guard on the inline arm.)
			"SecretKeySpec\\s*\\(\\s*\\(?\\s*\"[^\"]+\"\\s*(?:\\.getBytes|,|\\))|"
					+ "AES_KEY\\d*\\s*=\\s*\"[^\"]+\"|"
					+ "SECRET_KEY\\d*\\s*=\\s*\"[^\"]+\"|"
					+ "ENCRYPTION_KEY\\d*\\s*=\\s*\"[^\"]+\"|"
					+ "aesKey\\d*\\s*=\\s*\"[^\"]+\"|"
					+ "byte\\[\\]\\s*(?:\\w*(?:key|Key|aes|Aes|secret|Secret)\\w*|KEY[A-Z_]*)\\s*=\\s*\"[^\"]{8,}\"\\.getBytes|"
						// Field-indirect form: a `static final String KEY = "..."` field whose value flows to
						// SecretKeySpec on another line (the sink line has no literal). jadx does NOT inline a
						// `static final String` field into its use sites (unlike `static final int`), so the
						// declaration survives and is the only place the literal appears. The field name must be
						// an EXACT key-ish token (not a substring) to avoid flagging `KEYWORDS`/`keyDesc` — the
						// recurring .*-substring FP pattern. An optional `\d*` suffix admits key-rotation naming
						// (`AES_KEY1`/`AES_KEY2`/`KEY_V1`) — `\b` alone fails at the `Y`→`1` boundary (both word
						// chars, no boundary), silently dropping every numbered key field (28th audit dim). The
						// `\d*` does NOT re-open the substring FP: `KEYWORDS` has `w` after `KEY` (not a digit),
						// so it still does not match. The CRYPTO_MARKER class gate further scopes this. Verified
						// via javac→d8→jadx (HcMultiKeyProbe2: AES_KEY1/AES_KEY2 both now fire).
						//
						// Field-name coverage (36th audit dim): the list is the set of field names that, by
						// naming CONVENTION, denote a symmetric/crypto key. jadx does NOT inline a `static final
						// String` field, so a key stored in `static String MASTER_KEY = "..."` (and flowing to a
						// wrapper `enc(MASTER_KEY)`→`SecretKeySpec`) survives as a field declaration — but the arm
						// only fires if the field name is on this list. The original list (KEY/SECRET_KEY/
						// AES_KEY/ENCRYPTION_KEY/API_KEY/PRIVATE_KEY + camelCase) missed the equally key-ish
						// `MASTER_KEY`/`DEVICE_KEY`/`HMAC_KEY`/`SIGN_KEY`/`SIGNING_KEY`/`CIPHER_KEY`/`CRYPTO_KEY`/
						// `MAC_KEY` (+ camelCase), so a class holding 8 hardcoded keys under those names reported
						// ZERO (verified: KeyNameProbe → count=0). Adding them is a SAME-PRECISION extension:
						// these names carry the same "this is a key" convention as `AES_KEY`/`PRIVATE_KEY`, which
						// the arm already accepts (the arm does NOT verify flow-to-sink — it relies on the field
						// name, and so does the existing list). Deliberately NOT added: bare `TOKEN`/`SECRET`/
						// `AES`/`ENCRYPTION`/`SESSION_KEY`/`authToken`/`ENCRYPT_TOKEN` — verified FP: in a crypto
						// class these are commonly NON-key (CSRF/session/pagination TOKEN, algorithm-name string
						// `AES="AES/CBC/PKCS5Padding"`, header-name `SESSION_KEY="Set-Cookie"`, mode tag), so
						// adding them would false-positive non-key fields. TokenProbe's `TOKEN` flowing to
						// SecretKeySpec is a real FN but needs cross-METHOD dataflow (field→wrapper→sink) to
						// resolve cleanly — out of reach of a per-line regex, so left as a known limitation.
						+ "(?:static\\s+)?(?:final\\s+)?String\\s+(?:KEY|SECRET_KEY|AES_KEY|ENCRYPTION_KEY|API_KEY|PRIVATE_KEY|MASTER_KEY|DEVICE_KEY|HMAC_KEY|SIGN_KEY|SIGNING_KEY|CIPHER_KEY|CRYPTO_KEY|MAC_KEY|aesKey|secretKey|encryptionKey|apiKey|privateKey|masterKey|deviceKey|hmacKey|signKey|signingKey|cipherKey|cryptoKey|macKey)\\d*\\s*=\\s*\"[^\"]{8,}\"|"
						// Enum-constructor form (27th audit dim): a hardcoded key stored as an enum constant's
						// constructor argument `AES_KEY("MyEnumSecretKey12345678")`. The literal is in the enum
						// constant declaration (NOT a field `String KEY = "..."`, NOT a `SecretKeySpec("...")`
						// sink), so the field-indirect arm (needs `String NAME =`) and the inline arm (needs the
						// literal inside SecretKeySpec(...)) BOTH miss it — the value flows indirectly via the
						// enum's `val` field to `SecretKeySpec(this.val.getBytes(), ...)`. jadx emits the enum
						// constant as `NAME("literal")` on its own line. Matched per-line; the constant NAME must
						// be a composite key-ish token (not bare `KEY` — `KEY("primary")` is a DB key name, not a
						// crypto key) to avoid FP, and the CRYPTO_MARKER class gate scopes this to crypto classes.
						// Verified via javac→d8→jadx (CryptoEnum probe).
						+ "(?:AES_KEY|SECRET_KEY|ENCRYPTION_KEY|API_KEY|PRIVATE_KEY|MASTER_KEY|DEVICE_KEY|HMAC_KEY|SIGN_KEY|SIGNING_KEY|CIPHER_KEY|CRYPTO_KEY|MAC_KEY|aesKey|secretKey|encryptionKey|apiKey|privateKey|masterKey|deviceKey|hmacKey|signKey|signingKey|cipherKey|cryptoKey|macKey)\\d*\\s*\\(\\s*\"[^\"]{8,}\"\\s*\\)");
	/**
	 * Hardcoded key material as a byte-array literal or base64 string. Covers the {@code new byte[]{0x..}}
	 * hex-literal form, the jadx-specific {@code new byte[]{(byte)0x12, (byte)0x34}} cast form (jadx casts
	 * byte literals because signed-byte overflow), AND the {@code new byte[]{65, 66, 67}} pure-decimal form
	 * — jadx emits byte values &lt;128 as bare decimals (no {@code 0x} prefix, no {@code (byte)} cast), so
	 * the hex/cast arms alone missed the most common dex2c/packed-layout key-array shape. The decimal arm
	 * requires the digit to be followed by {@code ,} or {@code }} so a method signature
	 * {@code void f(byte[] p)} or a sized {@code new byte[16]} (no {@code \{} body) does not fire.
	 * Package-private for testing.
	 */
	static final Pattern HARDCODED_KEY_BYTES = Pattern.compile(
			"byte\\[\\]\\s*\\{\\s*(?:0x[0-9a-fA-F]|\\(byte\\)\\s*0x[0-9a-fA-F]|\\d{1,3}\\s*[,}])|"
					+ "\"[A-Za-z0-9+/]{20,}={0,2}\"\\s*.*SecretKeySpec|"
					+ "keyBytes\\s*=\\s*\"[^\"]+\"|"
					+ "KEY_BYTES\\s*=\\s*(new\\s+byte|\"[^\"]+\")");

	/**
	 * Sized-array + element-wise literal fill — jadx's decompiled form of a hardcoded byte key written as
	 * {@code byte[] key = new byte[16]; key[0]=0x41; key[1]=0x42; ...}. jadx renames the local to
	 * {@code bArr} (so the name-gated source-line arm of {@link #HARDCODED_SYMMETRIC_KEY} misses), the
	 * array has no {@code \{} body (so {@link #HARDCODED_KEY_BYTES}'s {@code byte\\[\\]\\s*\\{} arm misses),
	 * and the sink {@code new SecretKeySpec(bArr, "AES")} has no literal (so the inline arm misses) — a
	 * silent FN on a high-severity hardcoded key. The form-stable signal is the SIZED allocation
	 * ({@code new byte[16/24/32]} — the AES key lengths) paired with MULTIPLE element-wise literal stores
	 * ({@code bArr[0] = 65; bArr[1] = 66; ...}). Used at class scope alongside a {@code SecretKeySpec}/
	 * {@code Cipher.init} sink precondition (the {@link #CRYPTO_MARKER} gate already ensures a crypto
	 * class). The ≥2 element-store floor distinguishes a hardcoded key from a runtime-filled read buffer
	 * ({@code new byte[16]; in.read(bArr);} has zero literal stores). Package-private (21st audit dim).
	 */
	static final Pattern SIZED_KEY_ARRAY_DECL = Pattern.compile(
			"new\\s+byte\\s*\\[\\s*(?:16|24|32)\\s*\\]");
	static final Pattern ELEMENT_LITERAL_STORE = Pattern.compile(
			"\\b\\w+\\s*\\[\\s*\\d+\\s*\\]\\s*=\\s*(?:0x[0-9a-fA-F]+|\\d+\\s*;)");
	/**
	 * Crypto sink that consumes a byte[] key — the use site that makes a sized+filled array a KEY (not a
	 * generic buffer). {@code SecretKeySpec(...)} / {@code Cipher.init(..., key)} / {@code Mac.init(...)}.
	 * Class-scope precondition for {@link #SIZED_KEY_ARRAY_DECL}+{@link #ELEMENT_LITERAL_STORE}. Package-private.
	 */
	static final Pattern CRYPTO_KEY_SINK = Pattern.compile(
			"SecretKeySpec\\s*\\(|Cipher\\.getInstance|\\.init\\s*\\(|Mac\\.getInstance|KeyGenerator");
	/**
	 * A {@code static final byte[]} field initialized with an array literal of ≥9 byte constants — jadx's
	 * decompiled form of a hardcoded key written as a field initializer
	 * ({@code static final byte[] KEY_BYTES = {65, 66, ..., 80};}). jadx does NOT inline a
	 * {@code static final byte[]} field into its use sites (it keeps the field declaration with the
	 * {@code {}} body), so the local-variable forms {@link #HARDCODED_KEY_BYTES}
	 * ({@code byte[]\s*\{}) and {@link #SIZED_KEY_ARRAY_DECL} ({@code new byte[16]}) BOTH miss it — a
	 * silent FN on a high-severity hardcoded key. Captures the field name (group 1) so the cross-line
	 * block can verify the field actually FLOWS to a {@link #CRYPTO_KEY_SINK} (SecretKeySpec/init/Mac),
	 * not an unrelated large byte-array constant like an AES S-box lookup table ({@code SBOX = {0x63,...}})
	 * that happens to live in the same crypto class — the variable-name binding is what prevents that
	 * FP-amplifier. The ≥9-element floor ({@code {8,}} = 8 comma repeats) excludes small lookup tables
	 * ({@code {1,2,3}}). Package-private for testing (26th audit dimension).
	 */
	static final Pattern FIELD_BYTE_ARRAY_LITERAL = Pattern.compile(
			"byte\\[\\]\\s*(\\w+)\\s*=\\s*\\{\\s*(?:0x[0-9a-fA-F]+|\\(byte\\)\\s*0x[0-9a-fA-F]+|\\d{1,3})"
					+ "\\s*(?:,\\s*(?:0x[0-9a-fA-F]+|\\(byte\\)\\s*0x[0-9a-fA-F]+|\\d{1,3})\\s*){8,}");
	/**
	 * A local {@code byte[]} initialized from a hardcoded string literal's {@code .getBytes()} — jadx's
	 * decompiled form of a hardcoded key written as {@code byte[] key = "MySecretKey123456".getBytes();}.
	 * jadx renames the local to a NON-key-ish name ({@code bytes}/{@code bArr} — the 21st-dim name-gating
	 * arm of {@link #HARDCODED_SYMMETRIC_KEY} misses), the assignment line has NO {@code SecretKeySpec(}
	 * (the inline arm misses — jadx keeps the literal on the ASSIGNMENT line, NOT the sink line), and the
	 * array has no {@code \{} body ({@link #HARDCODED_KEY_BYTES} misses) — a silent FN on a high-severity
	 * hardcoded key. Captures the local name (group 1) so the cross-line block can BIND it to a crypto-key
	 * sink call ({@code SecretKeySpec(NAME,} / {@code .init(..., NAME)}), not an unrelated byte[] local
	 * (e.g. a serialised-then-read buffer {@code byte[] data = response.getBytes()}) — the variable-name
	 * binding is the FP guard. The ≥8-char literal floor excludes short non-key strings. Package-private
	 * for testing (28th audit dimension — surfaced via HcMultiKeyProbe where jadx renamed key1/key2→bytes).
	 */
	static final Pattern LOCAL_BYTE_FROM_STRING = Pattern.compile(
			"byte\\[\\]\\s*(\\w+)\\s*=\\s*\"[^\"]{8,}\"\\.getBytes\\s*\\(");
	/**
	 * A string-literal concatenation chain — jadx's PARTIAL-fold form of a hardcoded key built by
	 * re-assignment: {@code key = "My"; key = key + "Secret"; key = key + "Key123456";
	 * new SecretKeySpec(key.getBytes(), "AES")} decompiles as
	 * {@code new SecretKeySpec((("MySecret") + "Key123456").getBytes(), "AES")} — TWO literals joined by
	 * {@code +} (jadx folds the first two re-assignments but NOT the final concat into one literal). The
	 * inline {@code SecretKeySpec("...")} arm expects a SINGLE literal and misses this — a silent FN on a
	 * high-severity hardcoded key. This pattern matches a quoted literal, optional {@code )}/whitespace,
	 * {@code +}, optional {@code (}/whitespace, then another quoted literal — the pure-literal-concat
	 * signature. Used at class scope alongside a {@link #CRYPTO_KEY_SINK} precondition: the class-level AND
	 * (sink present ∧ literal-concat present) is the FP guard — a runtime key {@code SecretKeySpec("a" +
	 * variable, ...)} has a BARE IDENTIFIER between the {@code +}s (not two literals) and does NOT match.
	 * Package-private for testing (30th audit dimension — HcConcatProbe).
	 */
	static final Pattern LITERAL_CONCAT_CHAIN = Pattern.compile(
			"\"[^\"]+\"\\s*\\)?\\s*\\+\\s*\\(?\\s*\"[^\"]+\"");
	/**
	 * Hardcoded GCM nonce. The inline {@code GCMParameterSpec(bits, "...")} arm allows an optional
	 * {@code (} after the comma: when the nonce is assembled via SEQUENTIAL StringBuilder appends
	 * ({@code sb.append("01020304"); sb.append("050607");}), javac/d8 constant-folds them and jadx emits
	 * {@code GCMParameterSpec(128, ("01020304050607").getBytes())} — an EXTRA paren around the folded
	 * literal. (Only SEQUENTIAL appends fold; a CHAINED {@code sb.append(a).append(b)} does NOT fold and is
	 * a known FN needing intraprocedural taint.) Without {@code \(?} this high-severity rule missed the
	 * obfuscated form. Verified via javac&#8594;d8&#8594;jadx. Package-private for testing.
	 */
	static final Pattern HARDCODED_NONCE = Pattern.compile(
			"GCMParameterSpec\\s*\\(\\s*[0-9]+\\s*,\\s*\\(?\\s*(new\\s+byte\\[|\"[^\"]+\")|"
					+ "nonce\\s*=\\s*\"[^\"]{6,}\"|"
					+ "GCM_NONCE\\s*=\\s*\"[^\"]+\"|"
					+ "fixedNonce|constantNonce");
	/**
	 * Hardcoded SecureRandom seed. Covers {@code setSeed("...")}/{@code setSeed(new byte[...])}/
	 * {@code setSeed(123L)} AND the no-suffix {@code setSeed(123)} form — jadx frequently emits the
	 * long literal without the {@code L} suffix, so the {@code [0-9]+L} arm alone missed it. The bare
	 * numeric arm requires the digit to be followed by {@code ;} or {@code )} so a variable-backed
	 * {@code setSeed(seed.length)} does not fire. Package-private for testing.
	 */
	static final Pattern HARDCODED_SEED = Pattern.compile(
			"SecureRandom\\s*\\(\\s*\"[^\"]+\"|"
					+ "setSeed\\s*\\(\\s*(new\\s+byte\\[|\"[^\"]+\"|[0-9]+L|[0-9]+\\s*[;)])|"
					+ "SEED\\s*=\\s*(new\\s+byte|\"[^\"]+\"|[0-9]+L)");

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
		new Rule(HARDCODED_IV, "hardcoded_iv", "high",
				"Hardcoded IV — identical ciphertext for same plaintext, enables pattern "
						+ "analysis and known-plaintext attacks; IV must be random/unique per encryption"),
		new Rule(HARDCODED_NONCE, "hardcoded_nonce", "high",
				"Hardcoded nonce/counter in AEAD — breaks uniqueness requirement of "
						+ "AES-GCM/CTR; nonce reuse reveals XOR of plaintexts and forges tags"),
		new Rule(HARDCODED_SYMMETRIC_KEY, "hardcoded_symmetric_key", "high",
				"Hardcoded symmetric key — extractable from APK/package; no real secrecy; "
						+ "use Android Keystore for key storage"),
		new Rule(HARDCODED_KEY_BYTES, "hardcoded_key_bytes", "high",
				"Hardcoded key material as byte array or base64 — extractable from "
						+ "decompiled code; use Android Keystore or secure key derivation"),
		new Rule(HARDCODED_SALT, "hardcoded_salt", "medium",
				"Hardcoded salt in key derivation — weakens PBKDF2/PBE against "
						+ "rainbow-table attacks; salt should be random per derivation"),
		new Rule(HARDCODED_SEED, "hardcoded_seed", "medium",
				"Hardcoded SecureRandom seed — produces deterministic random output; "
						+ "anyone decompiling the APK can reproduce the sequence"),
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
		boolean hasHardcodedIv = false;
		boolean hasHardcodedKey = false;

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

			// Per-line rule detection. Each line reports AT MOST one finding per kind (a single line rarely
			// holds two distinct keys of the same kind, and reporting both would be noise), but the SAME kind
			// on DIFFERENT lines is reported per-occurrence — every hardcoded key/IV/nonce/salt is an
			// independent extractable secret. The old `TreeSet<String> reportedKinds` deduped per-CLASS-per-
			// kind (first match wins, then `break` + `reportedKinds.add(kind)` suppressed all later lines of
			// that kind), so a class with TWO different hardcoded AES keys reported only the first — a silent
			// FN on a high-severity extractable secret. `reportedKinds` is still tracked (per-class) so the
			// cross-line blocks below can skip a kind the per-line pass already covered. (28th audit dim.)
			TreeSet<String> reportedKinds = new TreeSet<>();
			String[] lines = code.split("\n", -1);
			for (int i = 0; i < lines.length && findings.size() < limit; i++) {
				String line = lines[i];
				java.util.Set<String> reportedOnLine = new java.util.HashSet<>();
				for (Rule r : RULES) {
					if (reportedOnLine.contains(r.kind)) {
						continue;
					}
					java.util.regex.Matcher m = r.pattern.matcher(line);
					if (m.find()) {
						findings.add(finding(r.kind, r.severity, fullName, i + 1, r.detail));
						reportedOnLine.add(r.kind);
						reportedKinds.add(r.kind);
						if ("high".equals(r.severity)) {
							highSeverityCount++;
						}
						if ("hardcoded_iv".equals(r.kind) || "hardcoded_nonce".equals(r.kind)) {
							hasHardcodedIv = true;
						}
						if ("hardcoded_symmetric_key".equals(r.kind) || "hardcoded_key_bytes".equals(r.kind)) {
							hasHardcodedKey = true;
						}
						// Report ALL distinct kinds that match this line (a line may hold both a key and an
						// IV), but at most one finding per kind per line.
					}
				}
			}

			// Cross-line sized-array+element-fill hardcoded key (21st audit dimension): a key written as
			// `byte[] key = new byte[16]; key[0]=0x41; key[1]=0x42; ...; new SecretKeySpec(key, "AES")`
			// decompiles as `byte[] bArr = new byte[16]; bArr[0]=65; bArr[1]=66; ...; new SecretKeySpec(bArr, "AES")`.
			// jadx renames the local (bArr — name-gated arm misses), the array has no `{` body
			// (HARDCODED_KEY_BYTES arm misses), and the sink line has no literal (inline arm misses) — a
			// silent FN on a high-severity hardcoded key. Recover via class-scope AND: a crypto key sink
			// (SecretKeySpec/Cipher.init/Mac.init) ∧ a sized new byte[16|24|32] allocation (AES key lengths)
			// ∧ ≥2 element-wise literal stores (the fill that makes it hardcoded, distinguishing a runtime
			// read buffer `in.read(buf)` which has zero literal stores). ONE/class. (21st audit dimension.)
			if (findings.size() < limit
					&& !reportedKinds.contains("hardcoded_key_bytes")
					&& CRYPTO_KEY_SINK.matcher(code).find()
					&& SIZED_KEY_ARRAY_DECL.matcher(code).find()) {
				int storeCount = 0;
				int firstStoreLine = 0;
				for (int i = 0; i < lines.length; i++) {
					if (ELEMENT_LITERAL_STORE.matcher(lines[i]).find()) {
						if (storeCount == 0) {
							firstStoreLine = i + 1;
						}
						storeCount++;
					}
				}
				if (storeCount >= 2) {
					findings.add(finding("hardcoded_key_bytes", "high", fullName, firstStoreLine,
							"Hardcoded key material assembled via sized byte[] + element-wise literal "
									+ "stores — extractable from decompiled code; use Android Keystore or "
									+ "secure key derivation"));
					highSeverityCount++;
					hasHardcodedKey = true;
				}
			}
			// Cross-kind gate note (38th audit dim): this block previously ALSO required
			// `!reportedKinds.contains("hardcoded_symmetric_key")` — a cross-kind SUPPRESSION that dropped
			// the byte[] key when the SAME class already had a String key (e.g. `static String KEY="...";`
			// + `static byte[] KEYARR; static{ KEYARR=new byte[16]; try{KEYARR[0]=65;...}catch...}` — both
			// flowing to SecretKeySpec). The two are INDEPENDENT extractable keys (different material,
			// different variables), not two forms of one key, so suppressing the byte[] one was a silent
			// HIGH FN. The try-catch-around-fill form is the one jadx does NOT fold back to a `{}`
			// literal (it keeps `new byte[16]` + element-wise stores), so this block was the ONLY arm that
			// catches it — the suppression made it unreported. Verified: SizedKeepProbe (String+SIZED)
			// reported only hardcoded_symmetric_key (count=1); after fix both fire (count=2). The
			// `hardcoded_key_bytes` self-dedup gate stays (avoids double-reporting if the per-line
			// HARDCODED_KEY_BYTES arm already caught a `byte[]{}` form). The sibling
			// FIELD_BYTE_ARRAY_LITERAL block has NO cross-kind gate — this brings SIZED in line with it.

			// Field-initializer byte-array literal (26th audit dimension): a key written as
			// `static final byte[] KEY_BYTES = {65, 66, ..., 80}; ... new SecretKeySpec(KEY_BYTES, "AES")`.
			// jadx does NOT inline a static final byte[] field (it keeps the declaration with the {} body),
			// so HARDCODED_KEY_BYTES (byte[]\s*{ — requires byte[] adjacent to {, but here NAME = is between)
			// and SIZED_KEY_ARRAY_DECL (new byte[16] — but here it's a {} literal, not a sized alloc) BOTH
			// miss it — a silent FN. Recover by matching the field initializer and BINDING the captured
			// field name to a crypto-key sink call (SecretKeySpec(NAME, / .init(..., NAME) / Mac): the
			// binding is what distinguishes a key from an unrelated large byte[] constant in the same
			// crypto class (an AES S-box lookup table SBOX = {0x63,...} does NOT flow to SecretKeySpec).
			// Per-occurrence (28th audit dim): each byte[] field flowing to a sink is an INDEPENDENT
			// extractable key — the old `break; // ONE/class` reported only the first, silently dropping a
			// second hardcoded key field. (26th audit dimension.)
			if (findings.size() < limit
					&& CRYPTO_KEY_SINK.matcher(code).find()) {
				java.util.regex.Matcher fam = FIELD_BYTE_ARRAY_LITERAL.matcher(code);
				while (fam.find() && findings.size() < limit) {
					String fieldName = fam.group(1);
					// Does this field FLOW to a crypto-key sink? Bind by the captured field name so an
					// unrelated large byte[] (S-box) in the same class does not fire.
					java.util.regex.Pattern fieldToSink = java.util.regex.Pattern.compile(
							"(?:SecretKeySpec\\s*\\([^)]*\\b|\\.init\\s*\\([^)]*\\b|Mac\\s*\\([^)]*\\b)"
									+ java.util.regex.Pattern.quote(fieldName) + "\\b");
					if (fieldToSink.matcher(code).find()) {
						findings.add(finding("hardcoded_key_bytes", "high", fullName, 0,
								"Hardcoded key material in a byte[] field initializer (≥9 byte constants) "
										+ "flowing to a crypto sink — extractable from decompiled code; use "
										+ "Android Keystore or secure key derivation"));
						highSeverityCount++;
						hasHardcodedKey = true;
					}
				}
			}

			// Local byte[] from a hardcoded string literal's getBytes (28th audit dim): a key written as
			// `byte[] key = "MySecretKey123456".getBytes(); ... new SecretKeySpec(key, "AES")` decompiles as
			// `byte[] bytes = "MySecretKey123456".getBytes(); ... new SecretKeySpec(bytes, "AES")`. jadx
			// RENAMES the local to a non-key-ish name (bytes/bArr — the name-gated arm of
			// HARDCODED_SYMMETRIC_KEY misses), keeps the literal on the ASSIGNMENT line (not the sink line —
			// the inline arm misses), and the array has no `{` body (HARDCODED_KEY_BYTES misses) — a silent
			// FN. Recover by matching the assignment and BINDING the captured local name to a crypto-key
			// sink (SecretKeySpec(NAME, / .init(..., NAME) / Mac(NAME)): the binding distinguishes a key from
			// an unrelated byte[] local (a response buffer `byte[] data = resp.getBytes()` does NOT flow to
			// SecretKeySpec). Per-occurrence: each local flowing to a sink is an independent key.
			if (findings.size() < limit
					&& CRYPTO_KEY_SINK.matcher(code).find()) {
				java.util.regex.Matcher lam = LOCAL_BYTE_FROM_STRING.matcher(code);
				while (lam.find() && findings.size() < limit) {
					String localName = lam.group(1);
					java.util.regex.Pattern localToSink = java.util.regex.Pattern.compile(
							"(?:SecretKeySpec\\s*\\([^)]*\\b|\\.init\\s*\\([^)]*\\b|Mac\\s*\\([^)]*\\b)"
									+ java.util.regex.Pattern.quote(localName) + "\\b");
					if (localToSink.matcher(code).find()) {
						findings.add(finding("hardcoded_key_bytes", "high", fullName, 0,
								"Hardcoded key material as a string literal converted to byte[] via "
										+ "getBytes() and flowing to a crypto sink — extractable from "
										+ "decompiled code; use Android Keystore or secure key derivation"));
						highSeverityCount++;
						hasHardcodedKey = true;
					}
				}
			}

			// Literal-concatenation chain (30th audit dimension): a key built by RE-ASSIGNMENT
			// (`key = "My"; key = key + "Secret"; key = key + "Key123456"; new SecretKeySpec(key.getBytes(),...)`)
			// decompiles as `new SecretKeySpec((("MySecret") + "Key123456").getBytes(), "AES")` — jadx PARTIALLY
			// folds (first two re-assignments merge) but leaves the final concat as two literals joined by `+`.
			// The inline `SecretKeySpec("...")` arm expects a SINGLE literal and misses this — a silent FN on a
			// high-severity hardcoded key. Recover via class-scope AND: a crypto-key sink (SecretKeySpec/init/Mac)
			// ∧ a pure-literal-concat chain ("lit") + "lit" / "lit" + "lit" — the concat signature. The
			// pure-literal requirement is the FP guard: a runtime key `SecretKeySpec("a" + variable, ...)` has
			// a BARE IDENTIFIER between the `+`s (not two literals) and does NOT match LITERAL_CONCAT_CHAIN.
			if (findings.size() < limit
					&& CRYPTO_KEY_SINK.matcher(code).find()
					&& LITERAL_CONCAT_CHAIN.matcher(code).find()) {
				findings.add(finding("hardcoded_symmetric_key", "high", fullName, 0,
						"Hardcoded key material assembled from concatenated string literals and flowing to "
								+ "a crypto sink — extractable from decompiled code; use Android Keystore or "
								+ "secure key derivation"));
				highSeverityCount++;
				hasHardcodedKey = true;
			}
		}

		Map<String, Object> data = new LinkedHashMap<>();
		data.put("findings", findings);
		data.put("count", findings.size());
		data.put("highSeverityCount", highSeverityCount);
		data.put("hasHardcodedIv", hasHardcodedIv);
		data.put("hasHardcodedKey", hasHardcodedKey);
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
		return "hardcoded-crypto-scan";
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
