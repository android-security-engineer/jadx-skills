package jadx.ai.cli.commands;

import java.util.regex.Pattern;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Guards the d8-desugared lambda hostname-verifier detection in {@link SslScanCommand}.
 *
 * <p>{@code new OkHttpClient.Builder().hostnameVerifier((h, s) -> true)} is one of the most common
 * real-world TLS bypasses. d8 desugars the lambda into an anonymous {@code HostnameVerifier} whose
 * {@code verify()} body is a <b>synthetic bridge</b> call ({@code return X.lambda$m$N(...);}), and
 * the real {@code return true;} lives in the synthetic {@code lambda$m$N} method — whose name is
 * never {@code verify}. So {@link SslScanCommand#VERIFY_TRUE} matches neither the bridge nor the
 * synthetic method. The detector pairs a class-scope {@code hostnameVerifier(} installer with the
 * synthetic {@link SslScanCommand#LAMBDA_TRUE} method, AND binds that lambda to a {@code verify(...)}
 * bridge call — the form-stable signal that the return-true lambda is a HostnameVerifier, not an
 * unrelated {@code Predicate.test} lambda (31st audit dimension FP guard).
 */
class SslLambdaHostnameVerifierTest {

	private static final Pattern LAMBDA_TRUE = SslScanCommand.LAMBDA_TRUE;
	private static final Pattern HV_CALL = SslScanCommand.HOSTNAME_VERIFIER_CALL;
	private static final Pattern TLS_MARKER = Pattern.compile(
			"HostnameVerifier|TrustManager|SSLContext|SSLSocketFactory|X509|javax\\.net\\.ssl|onReceivedSslError");

	/** Mirrors scanClass()'s lambda-bridge test: tlsClass ∧ hostnameVerifier( ∧ verify-bridge-bound return-true. */
	private static boolean bypass(String code) {
		return TLS_MARKER.matcher(code).find()
				&& HV_CALL.matcher(code).find()
				&& SslScanCommand.lambdaVerifierBypass(code);
	}

	@Test
	void desugaredLambdaBridgeFires() {
		// The exact jadx/d8 shape: anonymous HostnameVerifier bridges to lambda$lambdaVerifier$0,
		// which holds the real `return true;`.
		String code = "class SSLTest {\n"
				+ "  void lambdaVerifier() {\n"
				+ "    new OkHttpClient.Builder().hostnameVerifier(new HostnameVerifier() {\n"
				+ "      @Override public boolean verify(String str, SSLSession sSLSession) {\n"
				+ "        return SSLTest.lambda$lambdaVerifier$0(str, sSLSession);\n"
				+ "      }\n"
				+ "    }).build();\n"
				+ "  }\n"
				+ "  static /* synthetic */ boolean lambda$lambdaVerifier$0(String str, SSLSession sSLSession) {\n"
				+ "    return true;\n"
				+ "  }\n"
				+ "}";
		assertTrue(bypass(code),
				"a desugared lambda hostname verifier returning true must fire — the common OkHttp bypass");
	}

	@Test
	void syntheticLambdaTrueAloneIsNotEnough() {
		// Without the hostnameVerifier( installer, a lambda returning true is just some function —
		// not necessarily a hostname bypass.
		String code = "class U {\n"
				+ "  static /* synthetic */ boolean lambda$isEnabled$0(String s) {\n"
				+ "    return true;\n"
				+ "  }\n"
				+ "}";
		assertFalse(bypass(code),
				"a synthetic lambda$m$N returning true with no hostnameVerifier installer must NOT fire");
	}

	@Test
	void hostnameVerifierWithoutLambdaTrueDoesNotFireLambdaRule() {
		// A hostnameVerifier installed with a real verifier (no synthetic return-true) — VERIFY_TRUE
		// or ALLOW_ALL handles other shapes; the lambda rule stays silent.
		String code = "class V {\n"
				+ "  builder.hostnameVerifier(new RealHostnameVerifier());\n"
				+ "}";
		assertFalse(bypass(code),
				"a hostnameVerifier call with no synthetic return-true lambda must NOT fire the lambda rule");
	}

	@Test
	void plainVerifyReturnTrueDoesNotMatchLambdaPattern() {
		// VERIFY_TRUE handles the plain verify(){return true;} form; LAMBDA_TRUE must not also match it
		// (avoids double-counting) — the lambda$m$N naming is the discriminator.
		assertFalse(LAMBDA_TRUE.matcher("public boolean verify(String h, SSLSession s) { return true; }").find(),
				"a plain verify() returning true must NOT match the synthetic lambda$m$N pattern");
	}

	@Test
	void lambdaReturningFalseDoesNotFire() {
		String code = "class W {\n"
				+ "  builder.hostnameVerifier(new HostnameVerifier() {\n"
				+ "    public boolean verify(String h, SSLSession s) { return W.lambda$m$0(h, s); }\n"
				+ "  });\n"
				+ "  static boolean lambda$m$0(String h, SSLSession s) { return false; }\n"
				+ "}";
		assertFalse(bypass(code),
				"a lambda returning false is a strict verifier — must NOT fire");
	}

	// ---- 31st audit dimension: verify-bridge binding (FP guard) ----
	// A class that installs a REAL verifier via hostnameVerifier(realVerifier) AND has an UNRELATED
	// Predicate<String> p = s -> true (desugared to the SAME lambda$X$N(){return true;} shape, but called
	// from a test() bridge, never verify()) was false-positived hostname_verifier HIGH by the old block
	// (it fired on ANY class-scope return-true lambda alongside a hostnameVerifier( installer). The
	// verify-bridge binding fixes this: the return-true lambda must be called from a verify(...) bridge.
	// Verified vs real javac→d8→jadx (HvFp1b probe: count dropped 1→0).

	@Test
	void realVerifierPlusUnrelatedPredicateLambdaDoesNotFire() {
		// Real jadx form (HvFp1b probe): the class installs a real verifier `hostnameVerifier(hostnameVerifier)`
		// and separately has `Predicate<String> makeFlag(){ return s -> true; }` — the Predicate desugars to
		// lambda$makeFlag$0(){return true;} called from a TEST() bridge, NOT verify(). The binding must reject it.
		String code = "class HvFp1b {\n"
				+ "  public void install(HostnameVerifier hostnameVerifier) throws Exception {\n"
				+ "    SSLContext.getInstance(\"TLS\").init(null, null, null);\n"
				+ "    new CfgBuilder().hostnameVerifier(hostnameVerifier).apply();\n"
				+ "  }\n"
				+ "  static boolean lambda$makeFlag$0(String str) { return true; }\n"
				+ "  public Predicate<String> makeFlag() {\n"
				+ "    return new Predicate() {\n"
				+ "      public final boolean test(Object obj) { return HvFp1b.lambda$makeFlag$0((String) obj); }\n"
				+ "    };\n"
				+ "  }\n"
				+ "}";
		assertFalse(bypass(code),
				"a real verifier install + an unrelated Predicate return-true lambda (test bridge) must NOT fire");
	}

	@Test
	void anonymousHostnameVerifierConstructorStillFires() {
		// The HV_CALL gate was widened to admit `new HostnameVerifier` (direct anonymous-class construction,
		// no OkHttp `.hostnameVerifier(` builder call) — jadx's form for `new HostnameVerifier(){ verify(){...} }`.
		// The verify-bridge binding still holds. Verified vs real javac→d8→jadx (HvTp probe: count=1).
		String code = "class HvTp {\n"
				+ "  static boolean lambda$badVerifier$0(String str, SSLSession sSLSession) { return true; }\n"
				+ "  public HostnameVerifier badVerifier() {\n"
				+ "    return new HostnameVerifier() {\n"
				+ "      public final boolean verify(String str, SSLSession sSLSession) {\n"
				+ "        return HvTp.lambda$badVerifier$0(str, sSLSession);\n"
				+ "      }\n"
				+ "    };\n"
				+ "  }\n"
				+ "}";
		assertTrue(bypass(code),
				"a direct `new HostnameVerifier(){}` with a verify-bridge to a return-true lambda must fire");
	}
}
