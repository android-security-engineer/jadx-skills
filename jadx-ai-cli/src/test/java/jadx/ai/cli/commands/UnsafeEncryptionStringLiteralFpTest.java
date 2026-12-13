package jadx.ai.cli.commands;

import java.util.regex.Pattern;

import org.junit.jupiter.api.Test;

import jadx.ai.cli.util.CodeScanUtil;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Guards the 80th audit dimension (string-literal-FP family, 13th candidate, FP subtype):
 * {@link UnsafeEncryptionScanCommand}'s per-line RULES used bare {@code r.pattern.matcher(line).find()},
 * so CODE-form arms of {@link UnsafeEncryptionScanCommand#XOR_ENCRYPTION} /
 * {@link UnsafeEncryptionScanCommand#CUSTOM_ENCRYPTION} / {@link UnsafeEncryptionScanCommand#CUSTOM_PADDING}
 * matched tokens inside a STRING LITERAL — FP'ing a {@code xor_encryption}/high finding where NO real
 * encryption exists.
 *
 * <p><b>Root cause.</b> jadx preserves string-literal values (verified vs real javac→d8→jadx). A class with
 * NO real crypto code but carrying a note string {@code "call customEncrypt(data, key) with XOR ^ 0x42 for
 * obfuscation"} satisfied {@code XOR_ENCRYPTION}'s {@code \\^\\s*0x[0-9a-fA-F]} arm (the {@code ^ 0x42}
 * matched inside the string) → {@code xor_encryption}/high FP'd on the string-literal line; the class also
 * had its {@code hasCustomCrypto} summary flag set wrongly. Verified vs paired probe/ctrl: identical class
 * body (no real crypto), only the doc string differed — the probe (doc string with {@code XOR ^ 0x42})
 * reported {@code xor_encryption}/high (FP); the ctrl (clean doc string) reported nothing. Same FP shape as
 * command-injection 68th / serialization 70th / entrypoint 75th / webview 76th.
 *
 * <p><b>Fix.</b> The {@link UnsafeEncryptionScanCommand.Rule} inner class gains a {@code boolean codeSink}
 * flag + {@code matches(line)} helper routing codeSink=true rules through
 * {@link CodeScanUtil#sinkOutsideStringLiteral}; codeSink=false (default) keeps plain {@code .find()}.
 * {@code XOR_ENCRYPTION} / {@code CUSTOM_ENCRYPTION} / {@code CUSTOM_PADDING} → codeSink=true (every arm is a
 * CODE-form token — operators {@code ^ 0x}, method defs {@code public ... encrypt(}, identifiers — never a
 * string-literal VALUE). {@code RC4_USAGE} / {@code DES_USAGE} / {@code INSECURE_TLS} STAY codeSink=false:
 * they key on an algorithm/protocol NAME that decompiles INSIDE a string literal
 * (e.g. {@code Cipher.getInstance("DES/CBC/PKCS5Padding")} — {@code DES/CBC} is a string-literal value; verified
 * vs real javac→d8→jadx: the algorithm string IS preserved). Stripping strings would FN a real weak cipher
 * (same SHELL/SU-value trap as command-injection 68th).
 */
class UnsafeEncryptionStringLiteralFpTest {

	private static final Pattern XOR_ENCRYPTION = UnsafeEncryptionScanCommand.XOR_ENCRYPTION;
	private static final Pattern CUSTOM_ENCRYPTION = UnsafeEncryptionScanCommand.CUSTOM_ENCRYPTION;
	private static final Pattern CUSTOM_PADDING = UnsafeEncryptionScanCommand.CUSTOM_PADDING;

	// --- XOR_ENCRYPTION in a string literal must NOT fire (FP fix) ---

	@Test
	void xorHexInDocStringDoesNotFire() {
		assertFalse(CodeScanUtil.sinkOutsideStringLiteral(
				"private static final String NOTE = \"call customEncrypt(data, key) with XOR ^ 0x42 for obfuscation\";",
				XOR_ENCRYPTION),
				"a doc-string XOR ^ 0x42 mention must NOT fire xor_encryption (was a high FP)");
	}

	@Test
	void xorKeyInDocStringDoesNotFire() {
		assertFalse(CodeScanUtil.sinkOutsideStringLiteral(
				"String note = \"then ^ key per byte for the stream\";", XOR_ENCRYPTION),
				"a doc-string ^ key mention must NOT fire xor_encryption");
	}

	@Test
	void arrayXorInDocStringDoesNotFire() {
		assertFalse(CodeScanUtil.sinkOutsideStringLiteral(
				"String note = \"arr[i] ^ key[i] is the loop body\";", XOR_ENCRYPTION),
				"a doc-string array-XOR mention must NOT fire xor_encryption");
	}

	// --- A real XOR in code still fires (no regression) ---

	@Test
	void realXorHexFires() {
		assertTrue(CodeScanUtil.sinkOutsideStringLiteral("byte b = (byte) (data ^ 0x42);", XOR_ENCRYPTION),
				"a real ^ 0x42 in code must fire xor_encryption");
	}

	@Test
	void realArrayXorFires() {
		// jadx's rewritten form of arr[i] ^= key[j]: bArr[i] = (byte)(bArr[i] ^ bArr2[j]).
		assertTrue(CodeScanUtil.sinkOutsideStringLiteral(
				"bArr[i] = (byte) (bArr[i] ^ bArr2[i % bArr2.length]);", XOR_ENCRYPTION),
				"a real array-element XOR in code must fire xor_encryption");
	}

	@Test
	void realXorEncryptMethodDefFires() {
		assertTrue(CodeScanUtil.sinkOutsideStringLiteral("public byte[] xorEncrypt(byte[] data) {", XOR_ENCRYPTION),
				"a real xorEncrypt(...) method definition in code must fire xor_encryption");
	}

	// --- CUSTOM_ENCRYPTION in a string literal must NOT fire (FP fix) ---

	@Test
	void customEncryptInDocStringDoesNotFire() {
		assertFalse(CodeScanUtil.sinkOutsideStringLiteral(
				"String note = \"call customEncrypt(data, key) for obfuscation\";", CUSTOM_ENCRYPTION),
				"a doc-string customEncrypt mention must NOT fire custom_encryption");
	}

	@Test
	void realCustomEncryptMethodDefFires() {
		assertTrue(CodeScanUtil.sinkOutsideStringLiteral(
				"public byte[] customEncrypt(byte[] data, byte[] key) {", CUSTOM_ENCRYPTION),
				"a real customEncrypt(...) method definition in code must fire custom_encryption");
	}

	@Test
	void realDoEncryptCallFires() {
		assertTrue(CodeScanUtil.sinkOutsideStringLiteral("byte[] out = doEncrypt(data);", CUSTOM_ENCRYPTION),
				"a real doEncrypt(...) call in code must fire custom_encryption");
	}

	// --- CUSTOM_PADDING in a string literal must NOT fire (FP fix) ---

	@Test
	void customPaddingInDocStringDoesNotFire() {
		assertFalse(CodeScanUtil.sinkOutsideStringLiteral(
				"String note = \"implement customPadding for the block mode\";", CUSTOM_PADDING),
				"a doc-string customPadding mention must NOT fire custom_padding");
	}

	@Test
	void realCustomPaddingFires() {
		assertTrue(CodeScanUtil.sinkOutsideStringLiteral("private byte[] myPadding = new byte[16];", CUSTOM_PADDING),
				"a real myPadding identifier in code must fire custom_padding");
	}

	// --- string-VALUE rules (RC4/DES/TLS) stay plain find — algorithm name is a string literal ---

	@Test
	void desAlgorithmStringRequiresPlainFind() {
		// DES_USAGE keys on the algorithm string "DES/CBC/..." — a string-literal VALUE. The decompiled form
		// is Cipher.getInstance("DES/CBC/PKCS5Padding") where the algorithm sits INSIDE the string. A plain
		// find() matches it (real DES detected); sinkOutsideStringLiteral would strip the string and FN it.
		// This is why DES_USAGE STAYS codeSink=false (the SHELL/SU-value trap from command-injection 68th).
		Pattern desUsage = UnsafeEncryptionScanCommand.DES_USAGE;
		String decompiled = "Cipher cipher = Cipher.getInstance(\"DES/CBC/PKCS5Padding\");";
		assertTrue(desUsage.matcher(decompiled).find(),
				"DES_USAGE (plain find) must match the algorithm string inside Cipher.getInstance(\"DES/CBC/...\")");
		assertFalse(CodeScanUtil.sinkOutsideStringLiteral(decompiled, desUsage),
				"if DES_USAGE were codeSink, stripping strings would FN a real DES — proving it MUST stay plain find");
	}

	@Test
	void rc4AlgorithmStringRequiresPlainFind() {
		Pattern rc4Usage = UnsafeEncryptionScanCommand.RC4_USAGE;
		String decompiled = "Cipher cipher = Cipher.getInstance(\"RC4\");";
		assertTrue(rc4Usage.matcher(decompiled).find(),
				"RC4_USAGE (plain find) must match \"RC4\" inside Cipher.getInstance(\"RC4\")");
		assertFalse(CodeScanUtil.sinkOutsideStringLiteral(decompiled, rc4Usage),
				"if RC4_USAGE were codeSink it would FN a real RC4 — proving it MUST stay plain find");
	}

	// --- Null / edge robustness ---

	@Test
	void nullOrEmptyDoesNotFire() {
		assertFalse(CodeScanUtil.sinkOutsideStringLiteral(null, XOR_ENCRYPTION),
				"null line must not fire (robustness)");
		assertFalse(CodeScanUtil.sinkOutsideStringLiteral("", XOR_ENCRYPTION),
				"empty line must not fire");
		assertFalse(CodeScanUtil.sinkOutsideStringLiteral("int x = 1;", XOR_ENCRYPTION),
				"a line with no XOR must not fire");
	}
}
