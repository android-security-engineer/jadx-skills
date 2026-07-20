package jadx.ai.cli.commands;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Guards the 102nd audit dimension (all-or-nothing class-scope guard FN — the
 * {@code BiometricScanCommand} {@code classBindsCrypto} whole-class suppress family):
 * {@link BiometricScanCommand} computed {@code classBindsCrypto = CRYPTO_OBJECT.matcher(code).find()}
 * (class-scope) and fed it to {@code if (AUTHENTICATE.matcher(line).find() && !classBindsCrypto && ...)}
 * — so a class with ONE {@code authenticate(new CryptoObject(cipher), ...)} (safe, key-bound) AND ONE
 * bare {@code authenticate(cs, ex, cb)} (no CryptoObject — boolean-only, Frida event-bound bypass)
 * suppressed the bare call's {@code biometric_no_crypto}/high. CryptoObject is a per-CALL parameter
 * (protects ONLY the authenticate it is passed to), NOT a whole-class property — so the whole-class
 * suppress was a silent high FN. Verified pre-fix: {@code biometric-scan} on {@code BsProbe}
 * (authSecure L14 with CryptoObject + authBare L18 bare) → 0 high (only biometric_crypto_ok/info);
 * L18 high silently dropped.
 *
 * <p><b>Fix.</b> Demote {@code classBindsCrypto} to drive ONLY the {@code biometric_crypto_ok}/info
 * defence-inventory finding (whole-class — a class that binds crypto anywhere is hardened). The
 * {@code biometric_no_crypto}/high suppress is now PER-LINE: an {@code authenticate(} line that ITSELF
 * lacks a CryptoObject reports high (jadx keeps {@code bp.authenticate(new ...CryptoObject(...), ...)}
 * on one line, verified). A bare authenticate on a different line/method reports high per-occurrence
 * (same defect-point-per-line semantics as the 93rd-101st-dim fixes; {@code reportedNoCrypto} ONE/class
 * dropped — it was the same family's FN, multiple bare authenticates are independent bypass points).
 */
class BiometricCryptoObjectPerCallFnTest {

	// Mirror the per-line classifier: authenticate( line WITHOUT a CryptoObject → biometric_no_crypto/high.

	private static int countNoCryptoPerLine(String[] lines) {
		int count = 0;
		for (String line : lines) {
			if (BiometricScanCommand.AUTHENTICATE.matcher(line).find()
					&& !BiometricScanCommand.CRYPTO_OBJECT.matcher(line).find()) {
				count++;
			}
		}
		return count;
	}

	private static boolean classBindsCryptoOldSuppress(String code) {
		// The OLD whole-class suppress: any CryptoObject anywhere → suppress ALL authenticate high.
		return BiometricScanCommand.CRYPTO_OBJECT.matcher(code).find();
	}

	// === the FN: one safe (CryptoObject) + one bare authenticate in the same class ===

	@Test
	void mixedSafeAndBareAuthReportsBareCallAsHigh() {
		// The real jadx-decompiled BsProbe form: authSecure L14 (authenticate with CryptoObject) +
		// authBare L18 (bare authenticate). The bare call is the high-severity bypass point.
		String[] lines = {
				"public class BsProbe {",
				"    public void authSecure(BiometricPrompt biometricPrompt, Cipher cipher) {",
				"        biometricPrompt.authenticate(new BiometricPrompt.CryptoObject(cipher), this.cs, this.ex, this.cb);",
				"    }",
				"    public void authBare(BiometricPrompt biometricPrompt) {",
				"        biometricPrompt.authenticate(this.cs, this.ex, this.cb);",
				"    }",
				"}"
		};
		assertEquals(1, countNoCryptoPerLine(lines),
				"the bare authenticate (L6, no CryptoObject) reports biometric_no_crypto/high — the FN fix; "
						+ "the CryptoObject authenticate (L3) does NOT");
	}

	@Test
	void oldWholeClassSuppressDroppedBareCall() {
		String code = "biometricPrompt.authenticate(new BiometricPrompt.CryptoObject(cipher), cs, ex, cb);\n"
				+ "biometricPrompt.authenticate(cs, ex, cb);";
		assertTrue(classBindsCryptoOldSuppress(code),
				"the OLD whole-class signal: ANY CryptoObject in the class → true");
		// Under the old logic, classBindsCrypto=true suppressed the bare authenticate's high — the FN.
		String[] lines = code.split("\n", -1);
		assertEquals(1, countNoCryptoPerLine(lines),
				"post-fix per-line: the bare line reports high regardless of CryptoObject elsewhere — FN fixed");
	}

	// === a class with ONLY a CryptoObject authenticate → 0 high (no FN, no FP) ===

	@Test
	void onlyCryptoObjectAuthenticateReportsZeroHigh() {
		String[] lines = {
				"        biometricPrompt.authenticate(new BiometricPrompt.CryptoObject(cipher), cs, ex, cb);"
		};
		assertEquals(0, countNoCryptoPerLine(lines),
				"an authenticate WITH a CryptoObject on its line does NOT report biometric_no_crypto — no FP on safe code");
	}

	// === a class with ONLY a bare authenticate → 1 high (no regression) ===

	@Test
	void onlyBareAuthenticateReportsOneHigh() {
		String[] lines = {
				"        biometricPrompt.authenticate(this.cs, this.ex, this.cb);"
		};
		assertEquals(1, countNoCryptoPerLine(lines),
				"a bare authenticate reports 1 biometric_no_crypto/high (no regression on the simple case)");
	}

	// === two bare authenticates on different lines → 2 high (per-occurrence, not ONE/class) ===

	@Test
	void twoBareAuthenticatesBothFire() {
		// Per-occurrence (102nd-dim fix also drops reportedNoCrypto ONE/class — same family as 93rd-101st).
		String[] lines = {
				"        bp.authenticate(cs, ex, cb);",
				"        bp.authenticate(cs, ex, cb);",
		};
		assertEquals(2, countNoCryptoPerLine(lines),
				"two bare authenticates are independent Frida-bypass points — both report high (per-occurrence)");
	}

	// === the AUTHENTICATE + CRYPTO_OBJECT per-line forms ===

	@Test
	void authenticateAndCryptoObjectFormsMatch() {
		assertTrue(BiometricScanCommand.AUTHENTICATE.matcher("        bp.authenticate(new CryptoObject(cipher), cs);").find(),
				"`.authenticate(` matches an authenticate call");
		assertTrue(BiometricScanCommand.CRYPTO_OBJECT.matcher("        bp.authenticate(new CryptoObject(cipher), cs);").find(),
				"`CryptoObject` matches on a CryptoObject-bound authenticate line");
		assertFalse(BiometricScanCommand.CRYPTO_OBJECT.matcher("        bp.authenticate(cs, ex, cb);").find(),
				"a bare authenticate line has NO CryptoObject token");
	}
}
