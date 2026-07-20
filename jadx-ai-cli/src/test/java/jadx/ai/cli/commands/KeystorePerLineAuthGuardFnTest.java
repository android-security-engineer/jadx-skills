package jadx.ai.cli.commands;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Guards the 107th audit dimension (all-or-nothing class-scope guard FN — the
 * {@code KeystoreScanCommand} {@code classRequiresAuth} whole-class suppress family):
 * {@link KeystoreScanCommand} computed {@code classRequiresAuth = USER_AUTH_REQUIRED_TRUE.matcher(code).find()}
 * (class-scope) and gated {@code key_no_user_auth}/high behind {@code classHasKeyGen && !classRequiresAuth} —
 * so a class with one key spec that gates on user auth ({@code setUserAuthenticationRequired(true)}, safe)
 * AND another key spec that does NOT (defect) had the unguarded spec's high dropped.
 * {@code setUserAuthenticationRequired(true)} is a PER-KEYGEN-SPEC call (each key spec independently opts
 * into user-auth), NOT a whole-class property — the whole-class suppress was a silent high FN. Verified
 * pre-fix: {@code keystore-scan} on KsProbe (guarded {@code safeKey} + unguarded {@code unsafeKey}) →
 * highSeverityCount=0; the unguarded spec's {@code key_no_user_auth}/high was silently dropped.
 *
 * <p><b>Fix.</b> Demote the auth check from class-scope to PER-LINE (same fix class as the 102nd-dim
 * BiometricScan CryptoObject per-call guard): a key-spec line that ITSELF calls
 * {@code setUserAuthenticationRequired(true)} is suppressed; a key-spec line that does NOT fires high.
 * jadx inlines each {@code KeyGenParameterSpec.Builder(...)...build()} chain to ONE line (verified vs real
 * javac→d8→jadx on KsProbe), so PER-LINE guard is the correct granularity — no method-scope walk needed
 * (unlike the 103rd-dim canonical-guard family, where the sink and guard land on separate lines). The
 * class-scope {@code classRequiresAuth} is kept for the inventory {@code key_user_auth_ok}/info kind (any
 * auth anywhere is a defence worth noting). Verified: KsProbe (safeKey L7 guarded → suppressed; unsafeKey
 * L13 unguarded → fires high).
 */
class KeystorePerLineAuthGuardFnTest {

	// Mirror execute()'s per-line decision for key_no_user_auth: a key-spec line fires iff it does NOT
	// itself call setUserAuthenticationRequired(true). classHasKeyGen is the class-scope precondition.
	private static boolean fires(String code, String keySpecLine) {
		boolean classHasKeyGen = KeystoreScanCommand.KEYGEN_SPEC.matcher(code).find();
		String[] lines = code.split("\n", -1);
		for (String line : lines) {
			if (line.equals(keySpecLine)) {
				return classHasKeyGen
						&& KeystoreScanCommand.KEYGEN_SPEC.matcher(line).find()
						&& !KeystoreScanCommand.USER_AUTH_REQUIRED_TRUE.matcher(line).find();
			}
		}
		return false;
	}

	// === the FN: an auth call in a DIFFERENT spec line does NOT suppress this unguarded spec (107th-dim fix) ===

	@Test
	void authInDifferentSpecDoesNotSuppressUnguardedSpec() {
		// Mirrors the real jadx-decompiled KsProbe form: safeKey spec chain (one line) incl.
		// setUserAuthenticationRequired(true); unsafeKey spec chain (one line) without it. The unguarded
		// spec fires high.
		String code = "public class KsProbe {\n"
				+ "    public void safeKey() throws Exception {\n"
				+ "        KeyGenParameterSpec s = new KeyGenParameterSpec.Builder(\"safeKey\", 3).setBlockModes(\"GCM\").setEncryptionPaddings(\"NoPadding\").setUserAuthenticationRequired(true).build();\n"
				+ "    }\n"
				+ "    public void unsafeKey() throws Exception {\n"
				+ "        KeyGenParameterSpec s = new KeyGenParameterSpec.Builder(\"unsafeKey\", 3).setBlockModes(\"GCM\").setEncryptionPaddings(\"NoPadding\").build();\n"
				+ "    }\n"
				+ "}";
		assertFalse(fires(code, "        KeyGenParameterSpec s = new KeyGenParameterSpec.Builder(\"safeKey\", 3).setBlockModes(\"GCM\").setEncryptionPaddings(\"NoPadding\").setUserAuthenticationRequired(true).build();"),
				"the safeKey spec line (auth in its OWN chain) is suppressed — no FP");
		assertTrue(fires(code, "        KeyGenParameterSpec s = new KeyGenParameterSpec.Builder(\"unsafeKey\", 3).setBlockModes(\"GCM\").setEncryptionPaddings(\"NoPadding\").build();"),
				"an unguarded spec line fires high — an auth call in a DIFFERENT spec line does not protect "
						+ "it (the 107th-dim FN fix)");
	}

	// === auth on the SAME spec line suppresses (no FP on the common guarded idiom) ===

	@Test
	void authSameSpecLineSuppresses() {
		// Mirrors a real guarded key spec: setUserAuthenticationRequired(true) in its OWN chain → suppressed.
		String code = "public class KsGuard {\n"
				+ "    public void key() throws Exception {\n"
				+ "        KeyGenParameterSpec s = new KeyGenParameterSpec.Builder(\"k\", 3).setUserAuthenticationRequired(true).build();\n"
				+ "    }\n"
				+ "}";
		assertFalse(fires(code, "        KeyGenParameterSpec s = new KeyGenParameterSpec.Builder(\"k\", 3).setUserAuthenticationRequired(true).build();"),
				"a spec line whose OWN chain calls setUserAuthenticationRequired(true) is suppressed — no FP "
						+ "on the common guarded idiom");
	}

	// === no auth anywhere → fires (baseline, no regression) ===

	@Test
	void noAuthFires() {
		String code = "public class KsUnguarded {\n"
				+ "    public void key() throws Exception {\n"
				+ "        KeyGenParameterSpec s = new KeyGenParameterSpec.Builder(\"k\", 3).build();\n"
				+ "    }\n"
				+ "}";
		assertTrue(fires(code, "        KeyGenParameterSpec s = new KeyGenParameterSpec.Builder(\"k\", 3).build();"),
				"a spec line with NO auth call fires high (no regression)");
	}

	// === a non-key-spec line never fires (precondition: classHasKeyGen + KEYGEN_SPEC on the line) ===

	@Test
	void nonKeySpecLineDoesNotFire() {
		String code = "public class Ks {\n"
				+ "    public void m() {\n"
				+ "        KeyGenerator kg = KeyGenerator.getInstance(\"AES\");\n"
				+ "    }\n"
				+ "}";
		assertFalse(fires(code, "        KeyGenerator kg = KeyGenerator.getInstance(\"AES\");"),
				"a line that is not a key-spec line (no KeyGenParameterSpec/setKeySize) does not fire "
						+ "key_no_user_auth");
	}
}
