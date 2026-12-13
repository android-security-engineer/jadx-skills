package jadx.ai.cli.commands;

import java.util.regex.Matcher;
import java.util.regex.Pattern;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Guards the 45th audit dimension in {@link InsecureKeystoreScanCommand}: the field-indirect
 * insecure-algorithm ({@code insecure_key_algorithm}) fallback. jadx does NOT inline a
 * {@code static final String} constant into a JCA factory {@code getInstance(...)} call site — it keeps
 * the field reference {@code Signature.getInstance(SIG_ALGO)} on the call line and the {@code "SHA1withRSA"}
 * literal on the field declaration line (verified vs real javac&#8594;d8&#8594;jadx). The per-line
 * {@link InsecureKeystoreScanCommand#INSECURE_ALGO} arm (which needs the weak-algo literal on the
 * getInstance line) missed this form entirely — a silent HIGH FN (a weak KeyStore-bound algorithm via
 * an externalized constant: SHA1 signature / MD5 digest / DSA / DES / AES-ECB).
 *
 * <p>Recovered by {@link InsecureKeystoreScanCommand#INSECURE_ALGO_ARG} (captures the getInstance
 * argument name across Signature/MessageDigest/KeyPairGenerator/KeyGenerator/Cipher factories) paired
 * with resolving that name to its field-assignment literal and checking it against
 * {@link InsecureKeystoreScanCommand#INSECURE_ALGO_SUBSTRINGS} (substring match, uppercased — a
 * Signature transformation like {@code "SHA1withRSA"} contains the {@code SHA1} token, matching the
 * per-line arm's {@code Signature.getInstance("SHA1} prefix semantics). The name-binding means a class
 * whose getInstance arg is a safe algo but which has an UNRELATED weak-algo literal does NOT fire —
 * the literal must be the very value passed to getInstance.
 */
class InsecureKeystoreAlgoFieldIndirectTest {

	private static final Pattern ALGO_ARG = InsecureKeystoreScanCommand.INSECURE_ALGO_ARG;
	private static final java.util.List<String> TOKENS = InsecureKeystoreScanCommand.INSECURE_ALGO_SUBSTRINGS;

	/**
	 * Mirrors the field-indirect insecure-algo fallback in {@code execute}: capture the getInstance
	 * argument, resolve it to its field-assignment literal, and check the literal against the weak-algo
	 * substring set. Returns true iff a getInstance argument resolves to a weak-algo literal.
	 */
	private static boolean fieldIndirectInsecureAlgo(String code) {
		Matcher am = ALGO_ARG.matcher(code);
		while (am.find()) {
			String argName = am.group(1);
			Pattern argAlgoLiteral = Pattern.compile(
					"\\b" + Pattern.quote(argName) + "\\s*=\\s*\"([^\"]+)\"");
			Matcher lm = argAlgoLiteral.matcher(code);
			if (lm.find()) {
				String upper = lm.group(1).toUpperCase(java.util.Locale.ROOT);
				for (String tok : TOKENS) {
					if (upper.contains(tok)) {
						return true;
					}
				}
			}
		}
		return false;
	}

	// --- field-indirect weak algo MUST fire (45th dim) ---

	@Test
	void sha1SignatureFieldIndirectFires() {
		assertTrue(fieldIndirectInsecureAlgo(
				"private static final String SIG_ALGO = \"SHA1withRSA\";\n"
						+ "Signature sig = Signature.getInstance(SIG_ALGO);"),
				"Signature.getInstance(SIG_ALGO) where SIG_ALGO is \"SHA1withRSA\" — field-indirect SHA1 "
						+ "must fire (was a silent HIGH FN: the getInstance line had no \"SHA1 literal)");
	}

	@Test
	void md5DigestFieldIndirectFires() {
		assertTrue(fieldIndirectInsecureAlgo(
				"static final String DIGEST_ALGO = \"MD5\";\n"
						+ "MessageDigest md = MessageDigest.getInstance(DIGEST_ALGO);"),
				"MessageDigest.getInstance(DIGEST_ALGO) where DIGEST_ALGO is \"MD5\" must fire");
	}

	@Test
	void aesEcbFieldIndirectFires() {
		assertTrue(fieldIndirectInsecureAlgo(
				"static final String A = \"AES/ECB/PKCS5Padding\";\n"
						+ "Cipher.getInstance(A);"),
				"getInstance(A) where A is \"AES/ECB/PKCS5Padding\" must fire (AES/ECB substring)");
	}

	@Test
	void dsaKeyPairGeneratorFieldIndirectFires() {
		assertTrue(fieldIndirectInsecureAlgo(
				"static final String K = \"DSA\";\n"
						+ "KeyPairGenerator.getInstance(K);"),
				"KeyPairGenerator.getInstance(K) where K is \"DSA\" must fire");
	}

	// --- FP guard: safe algo + unrelated weak literal MUST NOT fire ---

	@Test
	void sha256SignatureFieldIndirectDoesNotFire() {
		assertFalse(fieldIndirectInsecureAlgo(
				"private static final String SIG_ALGO = \"SHA-256withRSA\";\n"
						+ "Signature sig = Signature.getInstance(SIG_ALGO);"),
				"a safe \"SHA-256withRSA\" algo must NOT fire — SHA-256 is not SHA1");
	}

	@Test
	void sha1SubstringInUnrelatedFieldDoesNotFire() {
		assertFalse(fieldIndirectInsecureAlgo(
				"private static final String SIG_ALGO = \"SHA-256withRSA\";\n"
						+ "private static final String NOTE = \"old SHA1 deprecated\";\n"
						+ "Signature sig = Signature.getInstance(SIG_ALGO);"),
				"an UNRELATED \"old SHA1 deprecated\" literal (not the getInstance arg's value) must NOT "
						+ "fire — the name-binding requires the weak literal to be the very value passed "
						+ "to getInstance");
	}

	// --- inline form is NOT field-indirect (per-line arm handles it) ---

	@Test
	void inlineSha1LiteralIsNotFieldIndirect() {
		assertFalse(fieldIndirectInsecureAlgo(
				"Signature.getInstance(\"SHA1withRSA\");"),
				"the inline-literal form is matched by the per-line INSECURE_ALGO arm, not the "
						+ "field-indirect fallback (no identifier argument to capture)");
	}

	@Test
	void noGetInstanceCallDoesNotFire() {
		assertFalse(fieldIndirectInsecureAlgo(
				"private static final String SIG_ALGO = \"SHA1withRSA\";\n"
						+ "System.out.println(SIG_ALGO);"),
				"a \"SHA1withRSA\" literal with no getInstance(...) call must NOT fire");
	}
}
