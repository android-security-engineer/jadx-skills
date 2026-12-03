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
 * literal is a CBC transformation. The IV guard is METHOD-SCOPED (108th audit dim — same fix class as the
 * per-line NO_IV arm): a CBC cipher whose OWN method has an {@code IvParameterSpec}/{@code GCMParameterSpec}
 * call is suppressed; a guard in a DIFFERENT method does NOT. The name-binding means a class whose
 * getInstance arg is a non-CBC algo but which has an UNRELATED CBC literal does NOT fire — the literal
 * must be the very value passed to getInstance.
 */
class CryptographicMisuseCbcFieldIndirectTest {

	private static final Pattern CIPHER_ARG = CryptographicMisuseScanCommand.NO_IV_INSTANCE_ARG;

	/**
	 * Mirrors the field-indirect CBC-no-IV fallback in {@code execute} (108th-dim method-scoped form):
	 * capture the getInstance argument on the per-line {@code getInstanceLine}, resolve it to its
	 * field-assignment literal, and check that the literal contains "CBC". Returns the resolved CBC
	 * literal (or null) — mirroring the production logic that fires iff a CBC literal is resolved AND the
	 * getInstance line's method has no IV guard. The IV guard is METHOD-SCOPED via
	 * {@link CryptographicMisuseScanCommand#methodGuardsIv} (was class-scope {@code classHasIvSpec}).
	 */
	private static String fieldIndirectCbcLiteral(String code, String getInstanceLine) {
		String[] lines = code.split("\n", -1);
		int sinkIdx = -1;
		for (int i = 0; i < lines.length; i++) {
			if (lines[i].equals(getInstanceLine)) {
				sinkIdx = i;
				break;
			}
		}
		if (sinkIdx < 0) {
			return null;
		}
		if (CryptographicMisuseScanCommand.methodGuardsIv(lines, sinkIdx)) {
			return null; // method-scoped IV guard suppresses (mirrors production)
		}
		Matcher cm = CIPHER_ARG.matcher(lines[sinkIdx]);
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
				"public class X {\n"
						+ "    private static final String CBC_ALGO = \"AES/CBC/PKCS5Padding\";\n"
						+ "    public void m() {\n"
						+ "        Cipher c = Cipher.getInstance(CBC_ALGO);\n"
						+ "    }\n"
						+ "}",
				"        Cipher c = Cipher.getInstance(CBC_ALGO);") != null,
				"getInstance(CBC_ALGO) where CBC_ALGO is \"AES/CBC/PKCS5Padding\" — field-indirect CBC-no-IV "
						+ "must fire (was a silent FN: the getInstance line had no \"AES/CBC literal)");
	}

	@Test
	void desCbcFieldIndirectFires() {
		assertTrue(fieldIndirectCbcLiteral(
				"public class X {\n"
						+ "    static final String A = \"DES/CBC/PKCS5Padding\";\n"
						+ "    public void m() {\n"
						+ "        Cipher.getInstance(A);\n"
						+ "    }\n"
						+ "}",
				"        Cipher.getInstance(A);") != null,
				"getInstance(A) where A is a DES/CBC transformation must fire");
	}

	// --- FP guard: IV guard in the SAME method suppresses (108th-dim method-scoped) ---

	@Test
	void cbcFieldIndirectSuppressedWhenMethodHasIvGuard() {
		assertTrue(fieldIndirectCbcLiteral(
				"public class X {\n"
						+ "    private static final String CBC_ALGO = \"AES/CBC/PKCS5Padding\";\n"
						+ "    public void m() {\n"
						+ "        Cipher c = Cipher.getInstance(CBC_ALGO);\n"
						+ "        c.init(1, key, new IvParameterSpec(new byte[16]));\n"
						+ "    }\n"
						+ "}",
				"        Cipher c = Cipher.getInstance(CBC_ALGO);") == null,
				"a getInstance line whose OWN method uses IvParameterSpec is IV-aware — field-indirect "
						+ "no_iv must be suppressed (same method-scoped FP guard as the per-line NO_IV arm)");
	}

	// --- the 108th-dim FN fix: IV guard in a DIFFERENT method does NOT suppress ---

	@Test
	void cbcFieldIndirectFiresWhenIvGuardInDifferentMethod() {
		assertTrue(fieldIndirectCbcLiteral(
				"public class X {\n"
						+ "    private static final String CBC_ALGO = \"AES/CBC/PKCS5Padding\";\n"
						+ "    public void guarded() {\n"
						+ "        Cipher g = Cipher.getInstance(CBC_ALGO);\n"
						+ "        g.init(1, key, new IvParameterSpec(new byte[16]));\n"
						+ "    }\n"
						+ "    public void unguarded() {\n"
						+ "        Cipher u = Cipher.getInstance(CBC_ALGO);\n"
						+ "        u.init(1, key);\n"
						+ "    }\n"
						+ "}",
				"        Cipher u = Cipher.getInstance(CBC_ALGO);") != null,
				"a getInstance line in a method with NO IV guard fires — an IvParameterSpec in a DIFFERENT "
						+ "method does not protect it (the 108th-dim FN fix for the field-indirect arm)");
	}

	// --- FP guard: non-CBC algo + unrelated CBC literal MUST NOT fire ---

	@Test
	void gcmFieldIndirectDoesNotFire() {
		assertTrue(fieldIndirectCbcLiteral(
				"public class X {\n"
						+ "    private static final String GCM_ALGO = \"AES/GCM/NoPadding\";\n"
						+ "    public void m() {\n"
						+ "        Cipher c = Cipher.getInstance(GCM_ALGO);\n"
						+ "    }\n"
						+ "}",
				"        Cipher c = Cipher.getInstance(GCM_ALGO);") == null,
				"getInstance(GCM_ALGO) where GCM_ALGO is \"AES/GCM/NoPadding\" (NOT CBC) must NOT fire — "
						+ "GCM does not use a separate IV the same way");
	}

	@Test
	void cbcSubstringInUnrelatedFieldDoesNotFire() {
		assertFalse(fieldIndirectCbcLiteral(
				"public class X {\n"
						+ "    private static final String GCM_ALGO = \"AES/GCM/NoPadding\";\n"
						+ "    private static final String NOTE = \"old CBC mode deprecated\";\n"
						+ "    public void m() {\n"
						+ "        Cipher c = Cipher.getInstance(GCM_ALGO);\n"
						+ "    }\n"
						+ "}",
				"        Cipher c = Cipher.getInstance(GCM_ALGO);") != null,
				"an UNRELATED \"old CBC mode deprecated\" literal (not the getInstance arg's value) must NOT "
						+ "fire — the name-binding requires the CBC literal to be the very value passed to "
						+ "getInstance (GCM_ALGO resolves to \"AES/GCM/NoPadding\", not CBC)");
	}

	// --- inline form is NOT field-indirect (per-line arm handles it) ---

	@Test
	void inlineCbcLiteralIsNotFieldIndirect() {
		assertTrue(fieldIndirectCbcLiteral(
				"public class X {\n"
						+ "    public void m() {\n"
						+ "        Cipher.getInstance(\"AES/CBC/PKCS5Padding\");\n"
						+ "    }\n"
						+ "}",
				"        Cipher.getInstance(\"AES/CBC/PKCS5Padding\");") == null,
				"the inline-literal form is matched by the per-line NO_IV arm, not the field-indirect "
						+ "fallback (no identifier argument to capture)");
	}

	@Test
	void noGetInstanceCallDoesNotFire() {
		assertTrue(fieldIndirectCbcLiteral(
				"public class X {\n"
						+ "    private static final String CBC_ALGO = \"AES/CBC/PKCS5Padding\";\n"
						+ "    public void m() {\n"
						+ "        System.out.println(CBC_ALGO);\n"
						+ "    }\n"
						+ "}",
				"        System.out.println(CBC_ALGO);") == null,
				"a \"AES/CBC/PKCS5Padding\" literal with no Cipher.getInstance(...) call must NOT fire");
	}
}
