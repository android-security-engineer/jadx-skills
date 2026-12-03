package jadx.ai.cli.commands;

import java.util.regex.Pattern;

import org.junit.jupiter.api.Test;

import jadx.ai.cli.util.CodeScanUtil;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Guards the 74th audit dimension (string-literal-FP family, 7th candidate, BOTH FP and FN subtypes):
 * {@link InsecureKeystoreScanCommand}'s class-level {@code key_no_auth}/high gate used
 * {@code code.contains("KeyGenParameterSpec")} (FP) AND its {@code setUserAuthenticationRequired} gates
 * used bare {@code Pattern.find()} (FN). Both matched STRING LITERAL content.
 *
 * <p><b>Root cause (FP direction).</b> jadx preserves string-literal values, and javac/d8 DROP unused
 * imports — so {@code KeyGenParameterSpec} can exist ONLY in a string literal. A class that NEVER uses
 * {@code KeyGenParameterSpec.Builder(...)} but carries a note string
 * {@code "TODO: use KeyGenParameterSpec.Builder for key generation"} had {@code contains=true} →
 * {@code key_no_auth}/high FP'd on a class that never used KeyGenParameterSpec (verified vs paired probe/ctrl).
 *
 * <p><b>Root cause (FN direction).</b> A class that REALLY uses {@code new KeyGenParameterSpec.Builder(...)}
 * but NEVER calls {@code setUserAuthenticationRequired} (a genuine key-no-auth defect) but carries a note
 * string {@code "remember: call setUserAuthenticationRequired(true) on the spec"} had the TRUE gate's
 * {@code .find()} match the string-literal {@code setUserAuthenticationRequired(true)} → {@code key_no_auth}
 * was SILENTLY SWALLOWED (verified vs paired probe/ctrl). Same FN shape as classHasIvSpec (71st) /
 * hasAlwaysOn (72nd) / wakelockReleased (73rd).
 *
 * <p><b>Fix.</b> The {@code KeyGenParameterSpec} gate is replaced by
 * {@link CodeScanUtil#sinkOutsideStrings} against {@link InsecureKeystoreScanCommand#KEYGEN_USE}
 * ({@code KeyGenParameterSpec.Builder} / {@code new KeyGenParameterSpec}). The {@code setUserAuthenticationRequired}
 * gates (per-line FALSE arm + class-level TRUE/FALSE arms) route through
 * {@link CodeScanUtil#sinkOutsideStringLiteral} / {@link CodeScanUtil#sinkOutsideStrings} — real calls on
 * CODE spans only.
 */
class InsecureKeystoreKeygenStringLiteralFpFnTest {

	private static final Pattern KEYGEN_USE = InsecureKeystoreScanCommand.KEYGEN_USE;

	// --- FP direction: KeyGenParameterSpec in a string literal must NOT satisfy the KEYGEN_USE gate ---

	@Test
	void keygenParameterSpecInStringLiteralDoesNotFire() {
		// Real jadx form (verified vs KsFp probe): a note string mentioning KeyGenParameterSpec.Builder,
		// no real usage (the import is dropped by javac/d8 — unused imports don't reach the dex).
		assertFalse(CodeScanUtil.sinkOutsideStrings(
				"private static final String NOTE = \"TODO: use KeyGenParameterSpec.Builder for key generation\";",
				KEYGEN_USE),
				"a string-literal mention of KeyGenParameterSpec.Builder must NOT satisfy the KEYGEN_USE gate (was a key_no_auth FP)");
	}

	@Test
	void keygenParameterSpecInErrorStringDoesNotFire() {
		assertFalse(CodeScanUtil.sinkOutsideStrings(
				"throw new IllegalStateException(\"KeyGenParameterSpec required for this key\");",
				KEYGEN_USE),
				"a string-literal mention in an error message must NOT satisfy the KEYGEN_USE gate");
	}

	// --- Real KeyGenParameterSpec usage still satisfies the gate (no regression) ---

	@Test
	void realKeygenBuilderUsageFires() {
		assertTrue(CodeScanUtil.sinkOutsideStrings(
				"KeyGenParameterSpec.Builder builder = new KeyGenParameterSpec.Builder(\"myKey\", 3);",
				KEYGEN_USE),
				"a real new KeyGenParameterSpec.Builder(\"myKey\", 3) must satisfy the KEYGEN_USE gate (in code)");
	}

	@Test
	void realKeygenBuilderChainedFires() {
		assertTrue(CodeScanUtil.sinkOutsideStrings(
				"KeyGenParameterSpec spec = new KeyGenParameterSpec.Builder(\"k\", 4).setBlockModes(\"GCM\").build();",
				KEYGEN_USE),
				"a real KeyGenParameterSpec.Builder(...).build() chain must satisfy the KEYGEN_USE gate");
	}

	@Test
	void realKeygenBuilderNoNewFires() {
		// KeyGenParameterSpec.Builder(...) without `new` — the static-factory-ish form. The sink covers
		// `KeyGenParameterSpec.Builder` (no `new` required).
		assertTrue(CodeScanUtil.sinkOutsideStrings(
				"KeyGenParameterSpec.Builder b = KeyGenParameterSpec.Builder(\"k\", 4);", KEYGEN_USE),
				"a real KeyGenParameterSpec.Builder(\"k\", 4) (no new) must satisfy the KEYGEN_USE gate");
	}

	// --- Class scope (the real KEYGEN_USE class-level input) ---

	@Test
	void classWithStringOnlyKeygenDoesNotSatisfyGate() {
		// A class where KeyGenParameterSpec appears ONLY in a string literal — must NOT satisfy KEYGEN_USE.
		String code = "public class C {\n"
				+ "  String note = \"TODO: use KeyGenParameterSpec.Builder for key generation\";\n"
				+ "  int compute() { return 1; }\n"
				+ "}";
		assertFalse(CodeScanUtil.sinkOutsideStrings(code, KEYGEN_USE),
				"a class with KeyGenParameterSpec only in a string literal must NOT fire key_no_auth");
	}

	@Test
	void classWithRealKeygenUsageSatisfiesGate() {
		String code = "public class C {\n"
				+ "  public void gen() throws Exception {\n"
				+ "    KeyGenParameterSpec spec = new KeyGenParameterSpec.Builder(\"k\", 4).build();\n"
				+ "  }\n"
				+ "}";
		assertTrue(CodeScanUtil.sinkOutsideStrings(code, KEYGEN_USE),
				"a class with a real KeyGenParameterSpec.Builder usage must satisfy the gate");
	}

	// --- FN direction: setUserAuthenticationRequired in a string literal must NOT satisfy the gates ---

	@Test
	void setUserAuthTrueInStringLiteralDoesNotSatisfyTrueGate() {
		// The TRUE gate's old .find() matched a string literal "setUserAuthenticationRequired(true)",
		// suppressing key_no_auth (FN). The CODE-sink form must NOT match the string.
		Pattern trueGate = Pattern.compile("setUserAuthenticationRequired\\s*\\(\\s*true");
		assertFalse(CodeScanUtil.sinkOutsideStrings(
				"String note = \"remember: call setUserAuthenticationRequired(true) on the spec\";",
				trueGate),
				"a string-literal mention of setUserAuthenticationRequired(true) must NOT satisfy the TRUE gate (was a key_no_auth FN)");
	}

	@Test
	void realSetUserAuthTrueSatisfiesTrueGate() {
		Pattern trueGate = Pattern.compile("setUserAuthenticationRequired\\s*\\(\\s*true");
		assertTrue(CodeScanUtil.sinkOutsideStrings(
				"builder.setUserAuthenticationRequired(true);", trueGate),
				"a real builder.setUserAuthenticationRequired(true) must satisfy the TRUE gate (in code)");
	}

	@Test
	void setUserAuthFalseInStringLiteralDoesNotSatisfyFalseGate() {
		Pattern falseGate = Pattern.compile("setUserAuthenticationRequired\\s*\\(\\s*false");
		assertFalse(CodeScanUtil.sinkOutsideStringLiteral(
				"String note = \"avoid setUserAuthenticationRequired(false)\";", falseGate),
				"a string-literal mention of setUserAuthenticationRequired(false) must NOT satisfy the FALSE gate");
	}

	@Test
	void realSetUserAuthFalseSatisfiesFalseGate() {
		Pattern falseGate = Pattern.compile("setUserAuthenticationRequired\\s*\\(\\s*false");
		assertTrue(CodeScanUtil.sinkOutsideStringLiteral(
				"builder.setUserAuthenticationRequired(false);", falseGate),
				"a real builder.setUserAuthenticationRequired(false) must satisfy the FALSE gate (in code)");
	}

	// --- Null / edge robustness ---

	@Test
	void nullOrEmptyDoesNotFire() {
		assertFalse(CodeScanUtil.sinkOutsideStrings(null, KEYGEN_USE),
				"null code must not fire (robustness)");
		assertFalse(CodeScanUtil.sinkOutsideStrings("", KEYGEN_USE),
				"empty code must not fire");
		assertFalse(CodeScanUtil.sinkOutsideStrings("int x = 1;", KEYGEN_USE),
				"a class with no KeyGenParameterSpec usage must not fire");
	}
}
