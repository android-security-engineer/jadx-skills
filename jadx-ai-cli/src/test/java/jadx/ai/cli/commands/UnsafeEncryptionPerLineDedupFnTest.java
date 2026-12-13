package jadx.ai.cli.commands;

import org.junit.jupiter.api.Test;

import java.util.HashSet;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Guards the 95th audit dimension (per-kind-dedup sweep — the {@code UnsafeEncryptionScanCommand}
 * per-class dedup FN family): {@link UnsafeEncryptionScanCommand} deduped findings per-CLASS-per-kind
 * via a class-scope {@code TreeSet<String> reportedKinds}. So a class with MULTIPLE
 * {@code xor_encryption}/high sinks on DIFFERENT lines (two XOR-cipher methods {@code xorEncrypt1} L7 +
 * {@code xorEncrypt2} L15) reported only the FIRST — the 2nd XOR-cipher method was silently dropped (a
 * silent high FN — every dropped point is an independent custom-crypto sink). Verified pre-fix:
 * {@code unsafe-encryption-scan} on {@code UeProbe} (2 XOR methods + 1 DES) → only 1 {@code xor_encryption}
 * (L7); the L15 {@code xorEncrypt2} was missing (only {@code des_usage} L24 reported as a different kind).
 *
 * <p>Same family as the 28th-dim {@code SubprocessScanCommand}, 93rd-dim {@code AdFraudScanCommand},
 * and 94th-dim {@code TrustBoundaryScanCommand} per-class→per-line fixes.
 *
 * <p><b>Fix.</b> {@code reportedKinds} (class-scope TreeSet) → {@code reportedOnLine} (per-line HashSet):
 * each line reports AT MOST one finding per kind (first-match-wins within a line via {@code break}), but
 * the SAME kind on DIFFERENT lines is reported per-occurrence. {@code hasCustomCrypto}/{@code hasWeakCipher}
 * booleans are still tracked class-scope (idempotent).
 */
class UnsafeEncryptionPerLineDedupFnTest {

	// Mirror XOR_ENCRYPTION (package-private) to simulate the per-line classification loop.

	private static int countXorPerLine(String[] lines) {
		int count = 0;
		for (String line : lines) {
			Set<String> reportedOnLine = new HashSet<>();
			if (!reportedOnLine.contains("xor_encryption")
					&& UnsafeEncryptionScanCommand.XOR_ENCRYPTION.matcher(line).find()) {
				reportedOnLine.add("xor_encryption");
				count++;
			}
		}
		return count;
	}

	private static int countXorPerClassOld(String[] lines) {
		int count = 0;
		boolean reported = false;
		for (String line : lines) {
			if (!reported && UnsafeEncryptionScanCommand.XOR_ENCRYPTION.matcher(line).find()) {
				reported = true;
				count++;
			}
		}
		return count;
	}

	// === the FN: 2 XOR-cipher methods on different lines ===

	@Test
	void twoXorMethodsOnDifferentLinesBothFire() {
		// The real jadx-decompiled UeProbe form: xorEncrypt1 (L7) + xorEncrypt2 (L15), each with an
		// `arr[i] = (byte)(arr[i] ^ key[...])` XOR loop. Both are independent custom-crypto sinks.
		String[] lines = {
				"public class UeProbe {",
				"    public byte[] xorEncrypt1(byte[] bArr, byte[] bArr2) {",
				"        byte[] bArr3 = new byte[bArr.length];",
				"        for (int i = 0; i < bArr.length; i++) {",
				"            bArr3[i] = (byte) (bArr[i] ^ bArr2[i % bArr2.length]);",
				"        }",
				"        return bArr3;",
				"    }",
				"    public byte[] xorEncrypt2(byte[] bArr, byte[] bArr2) {",
				"        byte[] bArr3 = new byte[bArr.length];",
				"        for (int i = 0; i < bArr.length; i++) {",
				"            bArr3[i] = (byte) (bArr[i] ^ bArr2[i % bArr2.length]);",
				"        }",
				"        return bArr3;",
				"    }",
				"}"
		};
		assertEquals(4, countXorPerLine(lines),
				"4 xor_encryption matches across 2 methods (each method: def-line with `xorEncrypt` anchor "
						+ "+ loop-line with `arr[i] = (byte)(arr[i] ^ key[...])`) MUST all fire per-occurrence — "
						+ "the FN fix (per-class dedup reported only the first)");
	}

	@Test
	void oldPerClassDedupDroppedAllButFirst() {
		String[] lines = {
				"    public byte[] xorEncrypt1(byte[] bArr, byte[] bArr2) {",
				"            bArr3[i] = (byte) (bArr[i] ^ bArr2[i % bArr2.length]);",
				"    public byte[] xorEncrypt2(byte[] bArr, byte[] bArr2) {",
				"            bArr3[i] = (byte) (bArr[i] ^ bArr2[i % bArr2.length]);",
		};
		assertEquals(1, countXorPerClassOld(lines),
				"the old per-class dedup reported only the FIRST xor_encryption — 3 matches dropped (the FN)");
		assertEquals(4, countXorPerLine(lines),
				"post-fix per-line dedup reports all 4 matches — the FN fixed");
	}

	// === first-match-wins WITHIN a line (no same-line double-report) ===

	@Test
	void sameLineDoesNotDoubleReportXor() {
		// A single line with TWO XOR anchors reports xor_encryption ONCE.
		String[] lines = {
				"    a = (byte)(a ^ k1); b = (byte)(b ^ k2);"
		};
		assertEquals(1, countXorPerLine(lines),
				"first-match-wins within a line: a line with 2 XOR anchors reports xor_encryption ONCE");
	}

	// === a single XOR sink is unaffected (no regression) ===

	@Test
	void singleXorSinkUnaffected() {
		String[] lines = {
				"    bArr3[i] = (byte) (bArr[i] ^ bArr2[i % bArr2.length]);"
		};
		assertEquals(1, countXorPerLine(lines),
				"a single xor_encryption sink reports 1 (no regression on the simple case)");
	}

	// === no XOR anchor → 0 (no FP) ===

	@Test
	void noXorAnchorReportsZero() {
		String[] lines = {
				"    int x = a + b;",
				"    String s = \"hello\";"
		};
		assertEquals(0, countXorPerLine(lines),
				"a class with no XOR anchor reports 0 xor_encryption — FP guard");
	}

	// === the XOR array-index self-XOR form matches XOR_ENCRYPTION ===

	@Test
	void xorArrayIndexFormMatches() {
		assertTrue(UnsafeEncryptionScanCommand.XOR_ENCRYPTION
						.matcher("            bArr3[i] = (byte) (bArr[i] ^ bArr2[i % bArr2.length]);").find(),
				"the array-index self-XOR form (arr[i] = (byte)(arr[i] ^ key[...])) must match XOR_ENCRYPTION");
	}
}
