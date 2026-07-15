package jadx.ai.cli.commands;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Guards the 44th audit dimension in {@link CryptographicMisuseScanCommand}: the field-indirect
 * CBC-no-IV ({@code no_iv_specified}) fallback. jadx does NOT inline a {@code static final String}
 * constant into a {@code Cipher.getInstance(...)} call site — it keeps the field reference
 * {@code Cipher.getInstance(CBC_ALGO)} on the call line and the {@code "AES/CBC/PKCS5Padding"} literal
 * on the field declaration line (verified vs real javac&#8594;d8&#8594;jadx). The per-line {@link CryptographicMisuseScanCommand#NO_IV}
 * arm (which needs the {@code "AES/CBC} literal on the getInstance line) missed this form entirely —
 * a silent FN (CBC mode with no IV via an externalized constant, defaulting to an all-zero IV).
 *
 * <p>Recovered by {@link CryptographicMisuseScanCommand#NO_IV_INSTANCE_ARG} (captures the getInstance
 * argument name) paired with resolving that name to its field-assignment literal and checking that the
 * literal is a CBC transformation. The class-scope {@code classHasIvSpec} suppression is reused (a
 * class that uses {@code IvParameterSpec}/{@code GCMParameterSpec} is treated as IV-aware — same FP
 * guard as the per-line NO_IV arm). The name-binding means a class whose getInstance arg is a non-CBC
 * algo but which has an UNRELATED CBC literal does NOT fire — the literal must be the very value passed
 * to getInstance.
 */
class CryptographicMisuseCbcFieldIndirectTest {

	private static final Pattern CIPHER_ARG = CryptographicMisuseScanCommand.NO_IV_INSTANCE_ARG;

	/**
	 * Mirrors the field-indirect CBC-no-IV fallback in {@code execute}: capture the getInstance argument,
	 * resolve it to its field-assignment literal, and check that the literal contains "CBC". Returns the
	 * resolved CBC literal (or null) — mirroring the production logic that fires iff a CBC literal is
	 * resolved. {@code classHasIvSpec} is passed in to mirror the class-scope suppression.
	 */
	private static String fieldIndirectCbcLiteral(String code, boolean classHasIvSpec) {
		if (classHasIvSpec) {
			return null; // class-scope IvParameterSpec suppresses (mirrors production)
		}
		Matcher cm = CIPHER_ARG.matcher(code);
		while (cm.find()) {
			String argName = cm.group(1);
			Pattern argCbcLiteral = Pattern.compile(
					"\\b" + Pattern.quote(argName) + "\\s*=\\s*\"([^\"]*CBC[^\"]*)\"");
			Matcher lm = argCbcLiteral.matcher(code);
			if (lm.find()) {
				return lm.group(1);
			}
		}
		return null;
	}

	// --- field-indirect CBC-no-IV MUST fire (44th dim) ---

	@Test
	void cbcFieldIndirectFires() {
		assertTrue(fieldIndirectCbcLiteral(
				"private static final String CBC_ALGO = \"AES/CBC/PKCS5Padding\";\n"
						+ "Cipher c = Cipher.getInstance(CBC_ALGO);", false) != null,
				"getInstance(CBC_ALGO) where CBC_ALGO is \"AES/CBC/PKCS5Padding\" — field-indirect CBC-no-IV "
						+ "must fire (was a silent FN: the getInstance line had no \"AES/CBC literal)");
	}

	@Test
	void desCbcFieldIndirectFires() {
		assertTrue(fieldIndirectCbcLiteral(
				"static final String A = \"DES/CBC/PKCS5Padding\";\n"
						+ "Cipher.getInstance(A);", false) != null,
				"getInstance(A) where A is a DES/CBC transformation must fire");
	}

	// --- FP guard: classHasIvSpec suppresses ---

	@Test
	void cbcFieldIndirectSuppressedWhenClassHasIvSpec() {
		assertTrue(fieldIndirectCbcLiteral(
				"private static final String CBC_ALGO = \"AES/CBC/PKCS5Padding\";\n"
						+ "Cipher c = Cipher.getInstance(CBC_ALGO);\n"
						+ "c.init(1, key, new IvParameterSpec(new byte[16]));", true) == null,
				"a class that uses IvParameterSpec is IV-aware — field-indirect no_iv must be suppressed "
						+ "(same FP guard as the per-line NO_IV arm)");
	}

	// --- FP guard: non-CBC algo + unrelated CBC literal MUST NOT fire ---

	@Test
	void gcmFieldIndirectDoesNotFire() {
		assertTrue(fieldIndirectCbcLiteral(
				"private static final String GCM_ALGO = \"AES/GCM/NoPadding\";\n"
						+ "Cipher c = Cipher.getInstance(GCM_ALGO);", false) == null,
				"getInstance(GCM_ALGO) where GCM_ALGO is \"AES/GCM/NoPadding\" (NOT CBC) must NOT fire — "
						+ "GCM does not use a separate IV the same way");
	}

	@Test
	void cbcSubstringInUnrelatedFieldDoesNotFire() {
		assertFalse(fieldIndirectCbcLiteral(
				"private static final String GCM_ALGO = \"AES/GCM/NoPadding\";\n"
						+ "private static final String NOTE = \"old CBC mode deprecated\";\n"
						+ "Cipher c = Cipher.getInstance(GCM_ALGO);", false) != null,
				"an UNRELATED \"old CBC mode deprecated\" literal (not the getInstance arg's value) must NOT "
						+ "fire — the name-binding requires the CBC literal to be the very value passed to "
						+ "getInstance (GCM_ALGO resolves to \"AES/GCM/NoPadding\", not CBC)");
	}

	// --- inline form is NOT field-indirect (per-line arm handles it) ---

	@Test
	void inlineCbcLiteralIsNotFieldIndirect() {
		assertTrue(fieldIndirectCbcLiteral(
				"Cipher.getInstance(\"AES/CBC/PKCS5Padding\");", false) == null,
				"the inline-literal form is matched by the per-line NO_IV arm, not the field-indirect "
						+ "fallback (no identifier argument to capture)");
	}

	@Test
	void noGetInstanceCallDoesNotFire() {
		assertTrue(fieldIndirectCbcLiteral(
				"private static final String CBC_ALGO = \"AES/CBC/PKCS5Padding\";\n"
						+ "System.out.println(CBC_ALGO);", false) == null,
				"a \"AES/CBC/PKCS5Padding\" literal with no Cipher.getInstance(...) call must NOT fire");
	}
}
