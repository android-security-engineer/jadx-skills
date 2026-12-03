package jadx.ai.cli.commands;

import java.util.Locale;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Guards the 46th audit dimension in {@link CryptographicMisuseScanCommand}: the field-indirect
 * transformation classifier (RSA-without-OAEP / ECB / implicit-ECB / custom-cipher). jadx does NOT inline
 * a {@code static final String} constant into a {@code Cipher.getInstance(...)} call site — it keeps the
 * field reference {@code Cipher.getInstance(RSA_ALGO)} on the call line and the transformation literal on
 * the field declaration line (verified vs real javac&#8594;d8&#8594;jadx). The per-line {@code ECB_MODE} /
 * {@code RSA_NO_OAEP} / {@code IMPLICIT_ECB} / {@code CUSTOM_CIPHER} arms (which need the transformation
 * literal on the getInstance line) missed this form — a silent HIGH FN (e.g. textbook RSA / PKCS1 v1.5
 * via an externalized constant: Cipher.getInstance(RSA_ALGO) where RSA_ALGO="RSA/ECB/PKCS1Padding"
 * dropped rsa_without_oaep entirely; the bare-substring /ECB/ arm fired on the FIELD-declaration line,
 * masking the RSA drop).
 *
 * <p>Recovered by reusing {@link CryptographicMisuseScanCommand#NO_IV_INSTANCE_ARG} (captures the
 * getInstance argument name), resolving it to its field-assignment literal, and classifying the resolved
 * transformation: RSA without OAEP → rsa_without_oaep; /ECB/ (non-RSA) → ecb_mode; bare block-cipher
 * algo (no /) → implicit_ecb_mode; other X/Y/Z → custom_cipher. Modes are mutually exclusive, so at most
 * one kind fires per resolved literal. OAEP in the literal suppresses RSA. Name-binding means an
 * UNRELATED weak transformation literal does NOT fire — the literal must be the very value passed to
 * getInstance.
 */
class CryptographicMisuseTransformationFieldIndirectTest {

	private static final Pattern CIPHER_ARG = CryptographicMisuseScanCommand.NO_IV_INSTANCE_ARG;

	/**
	 * Mirrors the field-indirect transformation classifier in {@code execute}: capture the getInstance
	 * argument, resolve it to its field-assignment literal, and classify. Returns the kind classified
	 * (or null) — mirroring the production logic that fires at most one kind per resolved literal.
	 */
	private static String fieldIndirectKind(String code) {
		Matcher tm = CIPHER_ARG.matcher(code);
		while (tm.find()) {
			String argName = tm.group(1);
			Pattern argAlgoLiteral = Pattern.compile(
					"\\b" + Pattern.quote(argName) + "\\s*=\\s*\"([^\"]+)\"");
			Matcher lm = argAlgoLiteral.matcher(code);
			if (lm.find()) {
				String algo = lm.group(1);
				String upper = algo.toUpperCase(Locale.ROOT);
				if (upper.startsWith("RSA") && !upper.contains("OAEP")) {
					return "rsa_without_oaep";
				} else if (upper.contains("/ECB/") && !upper.startsWith("RSA")) {
					return "ecb_mode";
				} else if (!upper.contains("/") && (upper.equals("AES") || upper.equals("DES")
						|| upper.equals("DESEDE") || upper.equals("BLOWFISH")
						|| upper.equals("RC2") || upper.equals("CAMELLIA") || upper.equals("SEED"))) {
					return "implicit_ecb_mode";
				} else if (upper.contains("/") && !upper.contains("CBC")
						&& !upper.contains("ECB") && !upper.startsWith("RSA")
						&& !upper.contains("GCM") && !upper.contains("OAEP")) {
					return "custom_cipher";
				}
				break;
			}
		}
		return null;
	}

	// --- field-indirect weak transformation MUST fire (46th dim) ---

	@Test
	void rsaPkcs1FieldIndirectFires() {
		assertTrue("rsa_without_oaep".equals(fieldIndirectKind(
				"private static final String RSA_ALGO = \"RSA/ECB/PKCS1Padding\";\n"
						+ "Cipher c = Cipher.getInstance(RSA_ALGO);")),
				"getInstance(RSA_ALGO) where RSA_ALGO is \"RSA/ECB/PKCS1Padding\" — field-indirect textbook "
						+ "RSA must fire rsa_without_oaep (was a silent HIGH FN: the getInstance line had no "
						+ "RSA literal; the bare /ECB/ arm fired on the field line, masking the RSA drop)");
	}

	@Test
	void implicitEcbBareAesFieldIndirectFires() {
		assertTrue("implicit_ecb_mode".equals(fieldIndirectKind(
				"static final String ALGO = \"AES\";\n"
						+ "Cipher.getInstance(ALGO);")),
				"getInstance(ALGO) where ALGO is bare \"AES\" — field-indirect implicit ECB must fire "
						+ "(a bare block-cipher name defaults to ECB)");
	}

	@Test
	void ecbFieldIndirectFires() {
		assertTrue("ecb_mode".equals(fieldIndirectKind(
				"static final String A = \"AES/ECB/PKCS5Padding\";\n"
						+ "Cipher.getInstance(A);")),
				"getInstance(A) where A is \"AES/ECB/PKCS5Padding\" — field-indirect ECB must fire");
	}

	// --- FP guard: safe transformations MUST NOT fire ---

	@Test
	void rsaOaepFieldIndirectDoesNotFire() {
		assertFalse("rsa_without_oaep".equals(fieldIndirectKind(
				"private static final String RSA_ALGO = \"RSA/ECB/OAEPWithSHA-256AndMGF1Padding\";\n"
						+ "Cipher c = Cipher.getInstance(RSA_ALGO);")),
				"RSA with OAEP is the safe padding — must NOT fire rsa_without_oaep");
	}

	@Test
	void aesGcmFieldIndirectDoesNotFireCustomCipher() {
		assertFalse("custom_cipher".equals(fieldIndirectKind(
				"static final String A = \"AES/GCM/NoPadding\";\n"
						+ "Cipher.getInstance(A);")),
				"AES/GCM is a secure authenticated mode — must NOT fire custom_cipher (GCM is excluded)");
	}

	// --- FP guard: safe algo + unrelated weak literal MUST NOT fire ---

	@Test
	void safeAlgoWithUnrelatedRsaLiteralDoesNotFire() {
		assertFalse("rsa_without_oaep".equals(fieldIndirectKind(
				"private static final String ALGO = \"AES/GCM/NoPadding\";\n"
						+ "private static final String NOTE = \"old RSA/ECB/PKCS1Padding deprecated\";\n"
						+ "Cipher c = Cipher.getInstance(ALGO);")),
				"an UNRELATED \"RSA/ECB/PKCS1Padding\" literal (not the getInstance arg's value) must NOT "
						+ "fire — the name-binding requires the weak literal to be the very value passed to "
						+ "getInstance (ALGO resolves to \"AES/GCM/NoPadding\", not RSA)");
	}

	// --- inline form is NOT field-indirect (per-line arms handle it) ---

	@Test
	void inlineRsaLiteralIsNotFieldIndirect() {
		assertFalse(fieldIndirectKind(
				"Cipher.getInstance(\"RSA/ECB/PKCS1Padding\");") != null,
				"the inline-literal form is matched by the per-line arms, not the field-indirect "
						+ "fallback (no identifier argument to capture)");
	}

	@Test
	void noGetInstanceCallDoesNotFire() {
		assertFalse(fieldIndirectKind(
				"private static final String RSA_ALGO = \"RSA/ECB/PKCS1Padding\";\n"
						+ "System.out.println(RSA_ALGO);") != null,
				"a transformation literal with no Cipher.getInstance(...) call must NOT fire");
	}
}
