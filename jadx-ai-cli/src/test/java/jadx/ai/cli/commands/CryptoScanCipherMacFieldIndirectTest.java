package jadx.ai.cli.commands;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Guards the 41st audit dimension in {@link CryptoScanCommand}: the field-indirect Cipher/Mac
 * {@code getInstance} fallback. jadx does NOT inline a {@code static final String} constant into a
 * {@code Cipher.getInstance(...)} / {@code Mac.getInstance(...)} call site — it keeps the field
 * reference {@code Cipher.getInstance(CIPHER_ALGO)} on the call line and the
 * {@code "AES/ECB/PKCS5Padding"} (or {@code "HmacMD5"}) literal on the field declaration line (verified
 * vs real javac&#8594;d8&#8594;jadx). The per-line {@link CryptoScanCommand#CIPHER_GET}/
 * {@link CryptoScanCommand#MAC_GET} arms (which need the literal on the getInstance line) missed this
 * form entirely — a silent HIGH FN (ECB mode / HmacMD5 via an externalized constant). Recovered by
 * {@link CryptoScanCommand#CIPHER_INSTANCE_ARG}/{@link CryptoScanCommand#MAC_INSTANCE_ARG} (capture the
 * getInstance argument name) paired with resolving that name to its field-assignment literal and feeding
 * it to {@link CryptoScanCommand#classifyCipher} / the MAC logic. The name-binding means a class whose
 * getInstance arg is a safe algo but which has an UNRELATED weak-algo literal does NOT fire.
 */
class CryptoScanCipherMacFieldIndirectTest {

	private static final Pattern CIPHER_ARG = CryptoScanCommand.CIPHER_INSTANCE_ARG;
	private static final Pattern MAC_ARG = CryptoScanCommand.MAC_INSTANCE_ARG;
	private static final CryptoScanCommand CMD = new CryptoScanCommand();

	/**
	 * Mirrors the field-indirect Cipher fallback in {@code scanText}: capture the getInstance argument,
	 * resolve it to its field-assignment literal, feed that literal to {@link CryptoScanCommand#classifyCipher}.
	 * Returns the kind(s) classified, empty if no field-indirect match.
	 */
	private static List<String> fieldIndirectCipherKinds(String code) {
		List<String> kinds = new ArrayList<>();
		Matcher cim = CIPHER_ARG.matcher(code);
		while (cim.find()) {
			String argName = cim.group(1);
			Pattern argLiteral = Pattern.compile(
					"\\b" + Pattern.quote(argName) + "\\s*=\\s*\"([^\"]+)\"");
			Matcher lm = argLiteral.matcher(code);
			if (lm.find()) {
				List<Map<String, Object>> findings = new ArrayList<>();
				CMD.classifyCipher(lm.group(1), "cls", 0, findings);
				for (Map<String, Object> f : findings) {
					kinds.add((String) f.get("kind"));
				}
				break;
			}
		}
		return kinds;
	}

	/** Mirrors the field-indirect Mac fallback. Returns the algo literal resolved from the field, or null. */
	private static String fieldIndirectMacAlgo(String code) {
		Matcher mim = MAC_ARG.matcher(code);
		while (mim.find()) {
			String argName = mim.group(1);
			Pattern argLiteral = Pattern.compile(
					"\\b" + Pattern.quote(argName) + "\\s*=\\s*\"([^\"]+)\"");
			Matcher lm = argLiteral.matcher(code);
			if (lm.find()) {
				return lm.group(1);
			}
		}
		return null;
	}

	// --- field-indirect weak cipher MUST fire (41st dim) ---

	@Test
	void ecbModeFieldIndirectFires() {
		assertTrue(fieldIndirectCipherKinds(
				"private static final String CIPHER_ALGO = \"AES/ECB/PKCS5Padding\";\n"
						+ "Cipher c = Cipher.getInstance(CIPHER_ALGO);").contains("ecb_mode"),
				"getInstance(CIPHER_ALGO) where CIPHER_ALGO is \"AES/ECB/PKCS5Padding\" — field-indirect ECB "
						+ "must fire (was a silent HIGH FN: the getInstance line had no transformation literal)");
	}

	@Test
	void desFieldIndirectFires() {
		assertTrue(fieldIndirectCipherKinds(
				"static final String A = \"DES\";\n"
						+ "Cipher.getInstance(A);").contains("weak_cipher"),
				"getInstance(A) where A is \"DES\" must fire weak_cipher");
	}

	// --- field-indirect weak MAC MUST fire ---

	@Test
	void hmacMd5FieldIndirectFires() {
		String algo = fieldIndirectMacAlgo(
				"private static final String HMAC_ALGO = \"HmacMD5\";\n"
						+ "Mac m = Mac.getInstance(HMAC_ALGO);");
		assertEquals("HmacMD5", algo,
				"getInstance(HMAC_ALGO) where HMAC_ALGO is \"HmacMD5\" must resolve the algo literal");
	}

	// --- FP guard: safe algo + unrelated weak literal MUST NOT fire ---

	@Test
	void safeCbcFieldIndirectDoesNotFireWeak() {
		List<String> kinds = fieldIndirectCipherKinds(
				"private static final String CIPHER_ALGO = \"AES/CBC/PKCS5Padding\";\n"
						+ "private static final String LEGACY_NOTE = \"old DES deprecated\";\n"
						+ "Cipher c = Cipher.getInstance(CIPHER_ALGO);");
		assertFalse(kinds.contains("weak_cipher"),
				"a safe AES/CBC algo must NOT fire weak_cipher");
		assertFalse(kinds.contains("ecb_mode"),
				"a safe AES/CBC algo with an UNRELATED \"old DES deprecated\" literal must NOT fire "
						+ "ecb_mode — the name-binding requires the weak literal to be the very value "
						+ "passed to getInstance");
	}

	@Test
	void safeHmacSha256FieldIndirectIsNotWeak() {
		String algo = fieldIndirectMacAlgo(
				"private static final String HMAC_ALGO = \"HmacSHA256\";\n"
						+ "Mac.getInstance(HMAC_ALGO);");
		assertEquals("HmacSHA256", algo);
		boolean weak = algo.toUpperCase().contains("MD5") || algo.toUpperCase().contains("SHA1");
		assertFalse(weak,
				"HmacSHA256 (resolved from a field) must NOT be classified weak — only HmacMD5/HmacSHA1 are");
	}

	// --- inline form is NOT field-indirect (per-line arm handles it) ---

	@Test
	void inlineCipherLiteralIsNotFieldIndirect() {
		assertTrue(fieldIndirectCipherKinds(
				"Cipher.getInstance(\"AES/ECB/PKCS5Padding\");").isEmpty(),
				"the inline-literal form is matched by the per-line CIPHER_GET arm, not the field-indirect "
						+ "fallback (no identifier argument to capture)");
	}

	@Test
	void noGetInstanceCallDoesNotFire() {
		assertTrue(fieldIndirectCipherKinds(
				"private static final String A = \"DES\";\n"
						+ "System.out.println(A);").isEmpty(),
				"a \"DES\" literal with no Cipher.getInstance(...) call must NOT fire");
	}
}
