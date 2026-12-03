package jadx.ai.cli.commands;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Guards the 91st audit dimension (anonymous-class/lambda-form sweep — the {@code setDefaultHostnameVerifier}
 * installer-call FN family): {@link NetworkTrafficScanCommand}'s {@code no_hostname_verify} detection gates
 * the lambda-form trust-all verifier ({@code lambdaVerifierBypass}) on {@link NetworkTrafficScanCommand#HOSTNAME_VERIFIER_CALL}
 * = {@code hostnameVerifier\(|setHostnameVerifier\(}. But {@code HttpsURLConnection.setDefaultHostnameVerifier((h,s) -> true)}
 * — a trust-all bypass installed via the platform default — was NOT matched by that gate:
 * {@code hostnameVerifier\(} is lowercase-h (the decompiled call is {@code setDefaultHostnameVerifier(…)}, the
 * {@code HostnameVerifier} token is capital-H and is the {@code new HostnameVerifier()} inside the arg, not
 * the call name); {@code setHostnameVerifier\(} is {@code setHostname…}, not {@code setDefault…}. So the gate
 * was false, {@code lambdaVerifierBypass} was never reached, and a trust-all LAMBDA verifier installed via
 * {@code setDefaultHostnameVerifier} was a silent high FN (the {@code ANON_HOSTNAME_VERIFIER_TRUE} arm also
 * missed it — the lambda's verify() body is a {@code return X.lambda$…;} bridge, not an inline
 * {@code return true;}). Verified pre-fix: {@code network-traffic-scan} on {@code SslProbeLambda}
 * (lambda-only {@code setDefaultHostnameVerifier((h,s)->true)}) → 0 findings; {@code ssl-scan} correctly
 * reported it via {@code VERIFY_BRIDGE_LAMBDA} (which is NOT gate-gated).
 *
 * <p><b>Fix.</b> {@link NetworkTrafficScanCommand#HOSTNAME_VERIFIER_CALL} gains a
 * {@code setDefaultHostnameVerifier\s*\(} arm. {@code setDefaultHostnameVerifier(} is unambiguous (only a
 * hostname-verifier installer) so the arm is FP-safe — and the existing {@code lambdaVerifierBypass} binding
 * (verify-bridge ∧ synthetic-lambda-return-true) already rejects a real verifier (its lambda returns an
 * {@code equals(...)} expression, not {@code return true;}). Verified post-fix: SslProbeLambda →
 * {@code no_hostname_verify}/high (0→1, FN fixed); SslProbe (both forms) → still fires (no regression);
 * SslFpProbe ({@code setDefaultHostnameVerifier} with a REAL verifier returning
 * {@code "expected".equals(hostname)}) → 0 findings (FP guard).
 */
class NetworkTrafficSetDefaultHostnameVerifierFnTest {

	// === the FN: setDefaultHostnameVerifier( was not matched by the gate ===

	@Test
	void setDefaultHostnameVerifierCallMatchesGate() {
		// The real jadx-decompiled SslProbeLambda form: setDefaultHostnameVerifier(new HostnameVerifier(){...}).
		// The new arm MUST match — was the FN root cause (the gate was false, lambdaVerifierBypass never ran).
		String line = "        HttpsURLConnection.setDefaultHostnameVerifier(new HostnameVerifier() {";
		assertTrue(NetworkTrafficScanCommand.HOSTNAME_VERIFIER_CALL.matcher(line).find(),
				"setDefaultHostnameVerifier( MUST match the HOSTNAME_VERIFIER_CALL gate — was the silent FN root cause");
	}

	@Test
	void oldGateArmsDidNotMatchSetDefaultHostnameVerifier() {
		// Confirms WHY the old gate FP'd-as-FN: hostnameVerifier\( is lowercase-h (the call name is
		// setDefaultHostnameVerifier, capital-H HostnameVerifier is the inner `new HostnameVerifier()`); and
		// setHostnameVerifier\( is setHostname…, not setDefault…. Both miss.
		java.util.regex.Pattern oldGate = java.util.regex.Pattern.compile(
				"hostnameVerifier\\s*\\(|setHostnameVerifier\\s*\\(");
		assertFalse(oldGate.matcher("setDefaultHostnameVerifier(new HostnameVerifier() {").find(),
				"the old gate must NOT match setDefaultHostnameVerifier — case + setDefault vs setHostname mismatch");
	}

	// === the other installer forms still match (no regression on the existing arms) ===

	@Test
	void okhttpHostnameVerifierBuilderCallStillMatches() {
		// OkHttp builder form: .hostnameVerifier(...). The lowercase hostnameVerifier\( arm must still fire.
		String line = "        builder.hostnameVerifier((h, s) -> true);";
		assertTrue(NetworkTrafficScanCommand.HOSTNAME_VERIFIER_CALL.matcher(line).find(),
				"the OkHttp .hostnameVerifier( builder call must still match (no regression)");
	}

	@Test
	void setHostnameVerifierCallStillMatches() {
		// The setHostnameVerifier( form (e.g. OkHttp3 deprecations or custom) must still match.
		String line = "        client.setHostnameVerifier(verifier);";
		assertTrue(NetworkTrafficScanCommand.HOSTNAME_VERIFIER_CALL.matcher(line).find(),
				"setHostnameVerifier( must still match (no regression)");
	}

	// === the lambdaVerifierBypass binding still rejects a REAL verifier (FP guard) ===

	@Test
	void realVerifierViaSetDefaultHostnameVerifierDoesNotBypass() {
		// FP guard (verified vs SslFpProbe): a REAL verifier installed via setDefaultHostnameVerifier whose
		// lambda returns `"expected".equals(hostname)` (NOT always-true). The gate now matches
		// (setDefaultHostnameVerifier arm), but lambdaVerifierBypass must STILL return false — the synthetic
		// lambda method returns an equals(...) expression, not `return true;`. So no no_hostname_verify fires.
		String decompiled = String.join("\n",
				"public class SslFpProbe {",
				"    static boolean lambda$realVerifier$0(String str, SSLSession sSLSession) {",
				"        return \"expected.example.com\".equals(str);",
				"    }",
				"    public void realVerifier() {",
				"        HttpsURLConnection.setDefaultHostnameVerifier(new HostnameVerifier() {",
				"            @Override",
				"            public final boolean verify(String str, SSLSession sSLSession) {",
				"                return SslFpProbe.lambda$realVerifier$0(str, sSLSession);",
				"            }",
				"        });",
				"    }",
				"}");
		assertTrue(NetworkTrafficScanCommand.HOSTNAME_VERIFIER_CALL.matcher(decompiled).find(),
				"the gate now matches setDefaultHostnameVerifier (the fix)");
		assertFalse(NetworkTrafficScanCommand.lambdaVerifierBypass(decompiled),
				"a REAL verifier (lambda returns equals(), not always-true) must NOT bypass — lambdaVerifierBypass "
						+ "requires the synthetic lambda to `return true;` (the FP guard)");
	}

	@Test
	void trustAllLambdaViaSetDefaultHostnameVerifierDoesBypass() {
		// The FN-fixed case (verified vs SslProbeLambda): a trust-all lambda `(h,s)->true` installed via
		// setDefaultHostnameVerifier. The synthetic lambda$m$N(){ return true; } + the verify() bridge →
		// lambdaVerifierBypass returns true.
		String decompiled = String.join("\n",
				"public class SslProbeLambda {",
				"    static boolean lambda$f1$0(String str, SSLSession sSLSession) {",
				"        return true;",
				"    }",
				"    public void f1() {",
				"        HttpsURLConnection.setDefaultHostnameVerifier(new HostnameVerifier() {",
				"            @Override",
				"            public final boolean verify(String str, SSLSession sSLSession) {",
				"                return SslProbeLambda.lambda$f1$0(str, sSLSession);",
				"            }",
				"        });",
				"    }",
				"}");
		assertTrue(NetworkTrafficScanCommand.HOSTNAME_VERIFIER_CALL.matcher(decompiled).find(),
				"the gate matches setDefaultHostnameVerifier (the fix)");
		assertTrue(NetworkTrafficScanCommand.lambdaVerifierBypass(decompiled),
				"a trust-all lambda (synthetic lambda$m$N `return true;` + verify bridge) MUST bypass — the FN fix");
	}

	// === null / edge robustness ===

	@Test
	void nullOrEmptyDoesNotMatch() {
		assertFalse(NetworkTrafficScanCommand.HOSTNAME_VERIFIER_CALL.matcher("").find(),
				"empty code must not match the gate");
		assertFalse(NetworkTrafficScanCommand.HOSTNAME_VERIFIER_CALL
						.matcher("public class X { int x = 1; }").find(),
				"a class with no verifier installer must not match the gate");
	}
}
