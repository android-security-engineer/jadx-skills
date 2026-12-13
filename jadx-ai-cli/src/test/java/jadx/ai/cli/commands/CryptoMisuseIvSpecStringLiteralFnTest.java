package jadx.ai.cli.commands;

import java.util.regex.Pattern;

import org.junit.jupiter.api.Test;

import jadx.ai.cli.util.CodeScanUtil;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Guards the 71st audit dimension (string-literal-FP family, 4th candidate, FALSE-NEGATIVE subtype):
 * {@link CryptographicMisuseScanCommand}'s {@code classHasIvSpec} gate used
 * {@code code.contains("IvParameterSpec") || code.contains("GCMParameterSpec")} — a bare substring match
 * that ALSO matched a STRING LITERAL mentioning the class name, setting {@code classHasIvSpec=true} and
 * SILENTLY SWALLOWING a real {@code no_iv_specified}/medium finding.
 *
 * <p><b>Root cause.</b> jadx preserves string-literal values (verified vs real javac→d8→jadx). A class that
 * does a real {@code Cipher.getInstance("AES/CBC/PKCS5Padding")} with NO {@code IvParameterSpec} (a genuine
 * CBC-without-IV defect) but carries a note string {@code "TODO: add IvParameterSpec with random IV"} had
 * {@code classHasIvSpec=true} → the {@code no_iv_specified} finding was suppressed (FALSE-NEGATIVE). Verified
 * vs a paired probe/ctrl: the probe (literal mentions IvParameterSpec) reported 0 findings; the ctrl (literal
 * renamed to "IV") reported {@code no_iv_specified}/medium — identical crypto logic, only the literal differed.
 * This is the FN subtype of the string-literal family (68th–70th dims were FPs).
 *
 * <p><b>Fix.</b> {@code classHasIvSpec} now uses {@link CodeScanUtil#sinkOutsideStrings} against
 * {@link CryptographicMisuseScanCommand#IV_GCM_SPEC_CALL} ({@code new IvParameterSpec(} /
 * {@code new GCMParameterSpec(}) — a real construction call matched on CODE spans only. A string-literal
 * mention of the class name no longer sets the gate; a real {@code new IvParameterSpec(...)} call still does.
 */
class CryptoMisuseIvSpecStringLiteralFnTest {

	private static final Pattern IV_GCM_SPEC_CALL = CryptographicMisuseScanCommand.IV_GCM_SPEC_CALL;

	// --- String-literal mention must NOT set classHasIvSpec (71st-dim FN fix) ---

	@Test
	void ivParameterSpecInStringLiteralDoesNotFire() {
		// Real jadx form (verified vs IvFn probe): a note string mentioning IvParameterSpec, no real call.
		assertFalse(CodeScanUtil.sinkOutsideStrings(
				"private static final String NOTE = \"TODO: add IvParameterSpec with random IV\";",
				IV_GCM_SPEC_CALL),
				"a string-literal mention of IvParameterSpec must NOT set classHasIvSpec (was a no_iv_specified FN)");
	}

	@Test
	void gcmParameterSpecInStringLiteralDoesNotFire() {
		assertFalse(CodeScanUtil.sinkOutsideStrings(
				"String note = \"use GCMParameterSpec(12 bytes) for AES/GCM\";", IV_GCM_SPEC_CALL),
				"a string-literal mention of GCMParameterSpec must NOT set classHasIvSpec");
	}

	@Test
	void ivParameterSpecInErrorStringDoesNotFire() {
		assertFalse(CodeScanUtil.sinkOutsideStrings(
				"throw new IllegalStateException(\"never forget new IvParameterSpec() for CBC\");",
				IV_GCM_SPEC_CALL),
				"a string-literal mention in an error message must NOT set classHasIvSpec");
	}

	// --- Real construction call still sets classHasIvSpec (no regression) ---

	@Test
	void realNewIvParameterSpecFires() {
		assertTrue(CodeScanUtil.sinkOutsideStrings(
				"AlgorithmParameterSpec iv = new IvParameterSpec(ivBytes);", IV_GCM_SPEC_CALL),
				"a real new IvParameterSpec(ivBytes) call must set classHasIvSpec (the call is in code)");
	}

	@Test
	void realNewGcmParameterSpecFires() {
		assertTrue(CodeScanUtil.sinkOutsideStrings(
				"GCMParameterSpec spec = new GCMParameterSpec(128, ivBytes);", IV_GCM_SPEC_CALL),
				"a real new GCMParameterSpec(128, ivBytes) call must set classHasIvSpec");
	}

	@Test
	void realIvSpecWithNewByteArrayArgFires() {
		// The canonical hardcoded-IV form: new IvParameterSpec(new byte[]{...}).
		assertTrue(CodeScanUtil.sinkOutsideStrings(
				"new IvParameterSpec(new byte[]{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16})",
				IV_GCM_SPEC_CALL),
				"a real new IvParameterSpec(new byte[]{...}) call must set classHasIvSpec");
	}

	// --- Whole-class scope (multi-line, the real classHasIvSpec input) ---

	@Test
	void classWithStringOnlyDoesNotSetGate() {
		// A whole class body: CBC-without-IV defect + a note string mentioning IvParameterSpec.
		// classHasIvSpec must be FALSE so no_iv_specified is NOT suppressed (the defect surfaces).
		String code = "public class C {\n"
				+ "  String note = \"TODO: add IvParameterSpec with random IV\";\n"
				+ "  public byte[] enc(byte[] d, SecretKey k) throws Exception {\n"
				+ "    Cipher c = Cipher.getInstance(\"AES/CBC/PKCS5Padding\");\n"
				+ "    c.init(1, k);\n"
				+ "    return c.doFinal(d);\n"
				+ "  }\n"
				+ "}";
		assertFalse(CodeScanUtil.sinkOutsideStrings(code, IV_GCM_SPEC_CALL),
				"a class with IvParameterSpec only in a string literal must NOT suppress no_iv_specified");
	}

	@Test
	void classWithRealCallSetsGate() {
		// A class that really constructs an IvParameterSpec — classHasIvSpec=true (correctly suppresses
		// no_iv_specified, because the IV is explicit).
		String code = "public class C {\n"
				+ "  public byte[] enc(byte[] d, SecretKey k, byte[] iv) throws Exception {\n"
				+ "    Cipher c = Cipher.getInstance(\"AES/CBC/PKCS5Padding\");\n"
				+ "    c.init(1, k, new IvParameterSpec(iv));\n"
				+ "    return c.doFinal(d);\n"
				+ "  }\n"
				+ "}";
		assertTrue(CodeScanUtil.sinkOutsideStrings(code, IV_GCM_SPEC_CALL),
				"a class with a real new IvParameterSpec(iv) call must set classHasIvSpec (suppresses FN correctly)");
	}

	@Test
	void classWithMixedStringAndRealCallSetsGate() {
		// A class with BOTH a string-literal mention AND a real call — the real call line fires.
		String code = "public class C {\n"
				+ "  String note = \"remember new IvParameterSpec(iv)\";\n"
				+ "  public void go(byte[] iv) { AlgorithmParameterSpec s = new IvParameterSpec(iv); }\n"
				+ "}";
		assertTrue(CodeScanUtil.sinkOutsideStrings(code, IV_GCM_SPEC_CALL),
				"a class with both a string-literal mention AND a real call must set classHasIvSpec (real-call line fires)");
	}

	// --- Null / edge robustness ---

	@Test
	void nullOrEmptyDoesNotFire() {
		assertFalse(CodeScanUtil.sinkOutsideStrings(null, IV_GCM_SPEC_CALL),
				"null code must not fire (robustness)");
		assertFalse(CodeScanUtil.sinkOutsideStrings("", IV_GCM_SPEC_CALL),
				"empty code must not fire");
		assertFalse(CodeScanUtil.sinkOutsideStrings("int x = 1;", IV_GCM_SPEC_CALL),
				"a class with no IV/GCM construction must not fire");
	}
}
