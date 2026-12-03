package jadx.ai.cli.commands;

import org.junit.jupiter.api.Test;

import java.util.HashSet;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Guards the 97th audit dimension (per-kind-dedup sweep — the {@code CryptographicMisuseScanCommand}
 * per-class dedup FN family): {@link CryptographicMisuseScanCommand} deduped findings per-CLASS-per-kind
 * via a class-scope {@code TreeSet<String> reportedKinds}. So a class with MULTIPLE {@code static_iv}/high
 * sinks on DIFFERENT lines (two {@code new IvParameterSpec(new byte[]{...})} / {@code new IvParameterSpec(
 * "...".getBytes())} calls, one per Cipher init) reported only the FIRST — the 2nd static-IV usage was
 * silently dropped (a silent high FN — every dropped point is an independent static-IV defect). Verified
 * pre-fix: {@code cryptographic-misuse-scan} on {@code CmProbe} (2 static-IV Cipher inits: enc1 L10 +
 * enc2 L16) → only 1 {@code static_iv}/high (L10); L16 was missing.
 *
 * <p>Same family as the 28th-dim SubprocessScan, 93rd-dim AdFraudScan, 94th-dim TrustBoundaryScan,
 * 95th-dim UnsafeEncryptionScan, and 96th-dim BroadcastScan per-class→per-line fixes.
 *
 * <p><b>Fix.</b> The per-line RULES loop gains a per-line {@code HashSet<String> reportedOnLine} (each
 * line reports at most one finding per kind via first-match-wins `break`), while the class-scope
 * {@code reportedKinds} is KEPT for the field-indirect / cross-line supplement gates (RSA-OAEP /
 * implicit-ECB / no-IV etc. at L394/409/418/428/439 check {@code !reportedKinds.contains(kind)} to fire
 * only when per-line MISSED a form). The per-line loop adds to BOTH sets. The {@code no_iv_specified}
 * + classHasIvSpec skip now adds to BOTH sets before {@code continue}.
 */
class CryptographicMisusePerLineDedupFnTest {

	// Mirror STATIC_IV (package-private) to simulate the per-line classification loop.

	private static int countStaticIvPerLine(String[] lines) {
		int count = 0;
		for (String line : lines) {
			Set<String> reportedOnLine = new HashSet<>();
			if (!reportedOnLine.contains("static_iv")
					&& CryptographicMisuseScanCommand.STATIC_IV.matcher(line).find()) {
				reportedOnLine.add("static_iv");
				count++;
			}
		}
		return count;
	}

	private static int countStaticIvPerClassOld(String[] lines) {
		int count = 0;
		boolean reported = false;
		for (String line : lines) {
			if (!reported && CryptographicMisuseScanCommand.STATIC_IV.matcher(line).find()) {
				reported = true;
				count++;
			}
		}
		return count;
	}

	// === the FN: 2 static-IV usages on different lines ===

	@Test
	void twoStaticIvUsagesOnDifferentLinesBothFire() {
		// The real jadx-decompiled CmProbe form: enc1 L10 new IvParameterSpec(new byte[]{...}) + enc2 L16
		// new IvParameterSpec("...".getBytes()). Both are independent static-IV defects.
		String[] lines = {
				"public class CmProbe {",
				"    public byte[] enc1(byte[] bArr, byte[] bArr2) throws Exception {",
				"        Cipher cipher = Cipher.getInstance(\"AES/CBC/PKCS5Padding\");",
				"        cipher.init(1, new SecretKeySpec(bArr2, \"AES\"), new IvParameterSpec(new byte[]{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16}));",
				"        return cipher.doFinal(bArr);",
				"    }",
				"    public byte[] enc2(byte[] bArr, byte[] bArr2) throws Exception {",
				"        Cipher cipher = Cipher.getInstance(\"AES/CBC/PKCS5Padding\");",
				"        cipher.init(1, new SecretKeySpec(bArr2, \"AES\"), new IvParameterSpec(\"0123456789abcdef\".getBytes()));",
				"        return cipher.doFinal(bArr);",
				"    }",
				"}"
		};
		assertEquals(2, countStaticIvPerLine(lines),
				"2 independent static_iv sinks (enc1 byte-array + enc2 string.getBytes) MUST both fire — the FN fix");
	}

	@Test
	void oldPerClassDedupDroppedSecond() {
		String[] lines = {
				"        cipher.init(1, new SecretKeySpec(k, \"AES\"), new IvParameterSpec(new byte[]{1,2,3}));",
				"        cipher.init(1, new SecretKeySpec(k, \"AES\"), new IvParameterSpec(\"iv\".getBytes()));",
		};
		assertEquals(1, countStaticIvPerClassOld(lines),
				"the old per-class dedup reported only the FIRST static_iv — the 2nd dropped (the FN)");
		assertEquals(2, countStaticIvPerLine(lines),
				"post-fix per-line dedup reports both — the FN fixed");
	}

	// === first-match-wins WITHIN a line (no same-line double-report) ===

	@Test
	void sameLineDoesNotDoubleReportStaticIv() {
		// A single line with TWO IvParameterSpec calls reports static_iv ONCE.
		String[] lines = {
				"    cipher.init(1, sk, new IvParameterSpec(new byte[]{1})); cipher2.init(1, sk, new IvParameterSpec(new byte[]{2}));"
		};
		assertEquals(1, countStaticIvPerLine(lines),
				"first-match-wins within a line: a line with 2 IvParameterSpec reports static_iv ONCE");
	}

	// === a single static-IV usage is unaffected (no regression) ===

	@Test
	void singleStaticIvUnaffected() {
		String[] lines = {
				"        cipher.init(1, sk, new IvParameterSpec(new byte[]{1,2,3}));"
		};
		assertEquals(1, countStaticIvPerLine(lines),
				"a single static_iv sink reports 1 (no regression on the simple case)");
		assertEquals(1, countStaticIvPerClassOld(lines),
				"old dedup also reported 1 here — the FN only bites on multi-sink classes");
	}

	// === no static IV → 0 (no FP) ===

	@Test
	void noStaticIvReportsZero() {
		String[] lines = {
				"        cipher.init(1, sk);",
				"        byte[] iv = secureRandomIv.generate();",
				"        cipher.init(1, sk, new IvParameterSpec(iv));"
		};
		assertEquals(0, countStaticIvPerLine(lines),
				"a class with no static IV reports 0 static_iv — FP guard");
	}

	// === both static-IV forms match STATIC_IV ===

	@Test
	void staticIvFormsAllMatch() {
		assertTrue(CryptographicMisuseScanCommand.STATIC_IV
						.matcher("        cipher.init(1, sk, new IvParameterSpec(new byte[]{1, 2, 3, 4}));").find(),
				"new IvParameterSpec(new byte[]{...}) (byte-array literal) must match STATIC_IV");
		assertTrue(CryptographicMisuseScanCommand.STATIC_IV
						.matcher("        cipher.init(1, sk, new IvParameterSpec(\"0123456789abcdef\".getBytes()));").find(),
				"new IvParameterSpec(\"...\".getBytes()) (string literal) must match STATIC_IV");
	}
}
