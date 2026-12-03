package jadx.ai.cli.commands;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Guards the 108th audit dimension (all-or-nothing class-scope guard FN — the
 * {@code CryptographicMisuseScanCommand} {@code classHasIvSpec} whole-class suppress family):
 * {@link CryptographicMisuseScanCommand} computed {@code classHasIvSpec = sinkOutsideStrings(code,
 * IV_GCM_SPEC_CALL)} (class-scope) and skipped {@code no_iv_specified}/medium whenever
 * {@code "no_iv_specified".equals(r.kind) && classHasIvSpec} — so a class with one CBC cipher that sets
 * an IV via {@code new IvParameterSpec(...)} (safe, in ONE method) AND another CBC cipher that does NOT
 * (defect, in a DIFFERENT method) had the unguarded cipher's {@code no_iv_specified}/medium dropped.
 * {@code new IvParameterSpec(...)}/{@code new GCMParameterSpec(...)} is a PER-CIPHER-INSTANCE call (each
 * Cipher sets its IV in its own {@code init()} call), NOT a whole-class property — the whole-class
 * suppress was a silent medium FN. Verified pre-fix: {@code cryptographic-misuse-scan} on CmProbe
 * (guarded {@code safeEncrypt} + unguarded {@code unsafeEncrypt}) → count=0; the unguarded cipher's
 * {@code no_iv_specified}/medium was silently dropped.
 *
 * <p><b>Fix.</b> Demote the IV guard from class-scope to METHOD-scope (same fix class as the 103rd-dim
 * {@code PathTraversalScanCommand.methodGuardsPath}, sink-anchored on the {@code Cipher.getInstance("...CBC...")}
 * line): a CBC-cipher line whose enclosing method body has an {@code IvParameterSpec}/{@code GCMParameterSpec}
 * call is suppressed; a CBC-cipher line whose method has none fires. jadx keeps the IV guard on the
 * {@code cipher.init(..., new IvParameterSpec(...))} line (NOT the getInstance line — verified vs real
 * javac→d8→jadx on CmProbe), so a PER-LINE guard would FP the guarded cipher (the getInstance line has no
 * IV); METHOD scope walks the body enclosing the getInstance line. Verified: CmProbe (safeEncrypt guarded →
 * suppressed; unsafeEncrypt unguarded → fires medium). The field-indirect CBC-no-IV supplement (44th dim)
 * was also demoted from class-scope {@code !classHasIvSpec} to per-line + {@code methodGuardsIv(lines, i)}
 * for the same per-cipher-instance semantics.
 */
class CryptographicMisuseMethodScopedIvGuardFnTest {

	// Mirror execute()'s method-scoped decision: a CBC-cipher getInstance line fires iff its enclosing
	// method has NO IvParameterSpec/GCMParameterSpec call.
	private static boolean fires(String code, String getInstanceLine) {
		String[] lines = code.split("\n", -1);
		int sinkIdx = -1;
		for (int i = 0; i < lines.length; i++) {
			if (lines[i].equals(getInstanceLine)) {
				sinkIdx = i;
				break;
			}
		}
		boolean methodGuardsIv = sinkIdx >= 0
				&& CryptographicMisuseScanCommand.methodGuardsIv(lines, sinkIdx);
		// NO_IV matches the getInstance("AES/CBC...") line; the guard is method-scoped.
		return sinkIdx >= 0
				&& CryptographicMisuseScanCommand.NO_IV.matcher(lines[sinkIdx]).find()
				&& !methodGuardsIv;
	}

	// === the FN: an IV guard in a DIFFERENT method does NOT suppress this unguarded CBC cipher (108th-dim fix) ===

	@Test
	void ivGuardInDifferentMethodDoesNotSuppressUnguardedCipher() {
		// Mirrors the real jadx-decompiled CmProbe form: safeEncrypt's Cipher.getInstance("AES/CBC...") +
		// init(...,new IvParameterSpec(...)) same method (guarded); unsafeEncrypt's getInstance(CBC) + init(...)
		// no IV different method (unguarded). The two getInstance lines use distinct local var names so the
		// test can target each independently.
		String code = "public class CmProbe {\n"
				+ "    public byte[] safeEncrypt(byte[] bArr, byte[] bArr2) throws Exception {\n"
				+ "        Cipher safe = Cipher.getInstance(\"AES/CBC/PKCS5Padding\");\n"
				+ "        safe.init(1, new SecretKeySpec(bArr2, \"AES\"), new IvParameterSpec(bArr3));\n"
				+ "        return safe.doFinal(bArr);\n"
				+ "    }\n"
				+ "    public byte[] unsafeEncrypt(byte[] bArr, byte[] bArr2) throws Exception {\n"
				+ "        Cipher unsafe = Cipher.getInstance(\"AES/CBC/PKCS5Padding\");\n"
				+ "        unsafe.init(1, new SecretKeySpec(bArr2, \"AES\"));\n"
				+ "        return unsafe.doFinal(bArr);\n"
				+ "    }\n"
				+ "}";
		assertFalse(fires(code, "        Cipher safe = Cipher.getInstance(\"AES/CBC/PKCS5Padding\");"),
				"the safeEncrypt getInstance line (IV guard in its OWN method) is suppressed — no FP");
		assertTrue(fires(code, "        Cipher unsafe = Cipher.getInstance(\"AES/CBC/PKCS5Padding\");"),
				"an unguarded CBC getInstance line fires medium — an IV guard in a DIFFERENT method does "
						+ "not protect it (the 108th-dim FN fix)");
	}

	// === IV guard in the SAME method suppresses (no FP on the common guarded idiom) ===

	@Test
	void ivGuardSameMethodSuppresses() {
		// Mirrors a real guarded CBC cipher: getInstance(CBC) + init(...,new IvParameterSpec(...)) same method.
		String code = "public class CmGuard {\n"
				+ "    public byte[] encrypt(byte[] bArr, byte[] bArr2) throws Exception {\n"
				+ "        Cipher cipher = Cipher.getInstance(\"AES/CBC/PKCS5Padding\");\n"
				+ "        cipher.init(1, new SecretKeySpec(bArr2, \"AES\"), new IvParameterSpec(new byte[16]));\n"
				+ "        return cipher.doFinal(bArr);\n"
				+ "    }\n"
				+ "}";
		assertFalse(fires(code, "        Cipher cipher = Cipher.getInstance(\"AES/CBC/PKCS5Padding\");"),
				"a CBC getInstance line whose method has an IvParameterSpec guard (even on the separate init "
						+ "line) is suppressed — no FP on the common guarded idiom (per-line would FP this; "
						+ "method-scope does not)");
	}

	// === no IV guard anywhere → fires (baseline, no regression) ===

	@Test
	void noIvGuardFires() {
		String code = "public class CmUnguarded {\n"
				+ "    public byte[] encrypt(byte[] bArr, byte[] bArr2) throws Exception {\n"
				+ "        Cipher cipher = Cipher.getInstance(\"AES/CBC/PKCS5Padding\");\n"
				+ "        cipher.init(1, new SecretKeySpec(bArr2, \"AES\"));\n"
				+ "        return cipher.doFinal(bArr);\n"
				+ "    }\n"
				+ "}";
		assertTrue(fires(code, "        Cipher cipher = Cipher.getInstance(\"AES/CBC/PKCS5Padding\");"),
				"a CBC getInstance line in a method/class with NO IV guard fires medium (no regression)");
	}

	// === methodGuardsIv returns false when no enclosing method decl ===

	@Test
	void methodGuardsIvNoMethodDeclReturnsFalse() {
		// A getInstance line with no enclosing method declaration (synthetic init / field init). Falls back
		// to false (no method-scoped guard credited) — conservative toward reporting (avoids FN).
		String[] lines = {
				"public class X {",
				"    Cipher c = Cipher.getInstance(\"AES/CBC/PKCS5Padding\");",
				"}"
		};
		assertFalse(CryptographicMisuseScanCommand.methodGuardsIv(lines, 1),
				"a getInstance line with no enclosing method decl → methodGuardsIv=false (no guard credited)");
	}
}
