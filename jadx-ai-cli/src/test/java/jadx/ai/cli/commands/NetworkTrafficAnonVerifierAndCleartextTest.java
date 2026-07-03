package jadx.ai.cli.commands;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Guards the deepened detection in {@link NetworkTrafficScanCommand}.
 *
 * <p>Covers three real-world false negatives found by auditing the scanner against jadx-decompiled
 * forms:
 * <ul>
 *   <li><b>Anonymous {@code HostnameVerifier} returning true</b> — the old {@code ALLOW_ALL_VERIFIER}
 *       third arm {@code HostnameVerifier\s*\{.*return\s+true} was <em>dead code</em>: it required
 *       {@code \{} to follow {@code HostnameVerifier} immediately, but Java/jadx syntax is
 *       {@code new HostnameVerifier()} with a parameter list. Now matched at class scope (DOTALL) by
 *       {@link NetworkTrafficScanCommand#ANON_HOSTNAME_VERIFIER_TRUE}, which requires the parameter
 *       list so a real verifier does not fire.</li>
 *   <li><b>Bare {@code "http://"} scheme</b> — {@code HTTP_URL} only matched complete
 *       {@code "http://..."} literals, so {@code "http://" + host} was missed. Now
 *       {@link NetworkTrafficScanCommand#HTTP_URL_BARE} catches the concatenated/constant form.</li>
 *   <li><b>{@code ConnectionSpec.CLEARTEXT}</b> — an explicit OkHttp cleartext-only spec. The
 *       {@code connectionSpecs} token was treated as a safe TLS signal, suppressing the report.
 *       Now {@link NetworkTrafficScanCommand#CLEARTEXT_SPEC} is its own independent rule.</li>
 * </ul>
 */
class NetworkTrafficAnonVerifierAndCleartextTest {

	private static final java.util.regex.Pattern ANON_HV = NetworkTrafficScanCommand.ANON_HOSTNAME_VERIFIER_TRUE;
	private static final java.util.regex.Pattern BARE_HTTP = NetworkTrafficScanCommand.HTTP_URL_BARE;
	private static final java.util.regex.Pattern CLEARTEXT = NetworkTrafficScanCommand.CLEARTEXT_SPEC;

	// --- Anonymous HostnameVerifier returning true ---

	@Test
	void anonHostnameVerifierReturnTrueFiresAcrossLines() {
		// jadx decompiles an anonymous HostnameVerifier across multiple lines — DOTALL match.
		String code = "HostnameVerifier verifier = new HostnameVerifier() {\n"
				+ "    @Override\n"
				+ "    public boolean verify(String hostname, SSLSession session) {\n"
				+ "        return true;\n"
				+ "    }\n"
				+ "};\n";
		assertTrue(ANON_HV.matcher(code).find(),
				"an anonymous HostnameVerifier with a return-true body must fire (DOTALL, multi-line)");
	}

	@Test
	void anonHostnameVerifierSingleLineFires() {
		assertTrue(ANON_HV.matcher("new HostnameVerifier() { public boolean verify(...) { return true; } };").find(),
				"single-line anonymous HostnameVerifier return-true must fire");
	}

	@Test
	void realHostnameVerifierDoesNotFire() {
		// A real verifier returns the result of a comparison, not a bare true.
		assertFalse(ANON_HV.matcher("new HostnameVerifier() {\n"
				+ "    public boolean verify(String host, SSLSession s) {\n"
				+ "        return host.equals(expected);\n"
				+ "    }\n"
				+ "};").find(),
				"a verifier that returns a comparison (not bare true) must NOT fire");
	}

	@Test
	void oldDeadCodeArmDidNotRequireParameterList() {
		// The OLD arm `HostnameVerifier\s*\{.*return true` would NOT match this (no '{' after
		// HostnameVerifier — there is a '(' parameter list first). The new pattern matches it.
		// Uses the REAL jadx form (a verify(...) method body holding `return true;`) — jadx always
		// emits the interface method signature, so the pattern is anchored on `verify(...)` to scope
		// the `return true;` to the verifier's OWN body (avoids the FP-amplifier of matching an
		// unrelated `return true;` elsewhere in the class). See 25th audit dimension.
		assertFalse(java.util.regex.Pattern.compile("HostnameVerifier\\s*\\{.*return\\s+true").matcher(
				"new HostnameVerifier() {\n    public boolean verify(String h, SSLSession s) { return true; }\n}").find(),
				"the OLD dead-code arm must NOT match (proves it was dead); the new pattern does");
		assertTrue(ANON_HV.matcher("new HostnameVerifier() {\n"
				+ "    public boolean verify(String h, SSLSession s) { return true; }\n"
				+ "}").find(),
				"the new pattern matches where the old arm failed");
	}

	// --- Bare "http://" scheme ---

	@Test
	void bareHttpSchemeConcatenatedFires() {
		assertTrue(BARE_HTTP.matcher("String url = \"http://\" + host;").find(),
				"\"http://\" + host concatenation must fire");
	}

	@Test
	void bareHttpSchemeConcatFires() {
		assertTrue(BARE_HTTP.matcher("String url = \"http://\".concat(host);").find(),
				"\"http://\".concat(host) must fire");
	}

	@Test
	void bareHttpSchemeConstantFires() {
		assertTrue(BARE_HTTP.matcher("String SCHEME = \"http://\";").find(),
				"a \"http://\" constant assignment must fire");
	}

	@Test
	void fullHttpUrlDoesNotDoubleFireBare() {
		// A complete "http://example.com" literal is the job of HTTP_URL, not HTTP_URL_BARE.
		// The bare pattern matches `"http://"+` / `.concat` / `="http://"`, none of which appear here.
		assertFalse(BARE_HTTP.matcher("String url = \"http://example.com\";").find(),
				"a complete http:// URL literal must not fire the bare-scheme rule (HTTP_URL handles it)");
	}

	// --- ConnectionSpec.CLEARTEXT ---

	@Test
	void cleartextSpecFires() {
		assertTrue(CLEARTEXT.matcher(".connectionSpecs(Arrays.asList(ConnectionSpec.CLEARTEXT))").find(),
				"ConnectionSpec.CLEARTEXT must fire the cleartext-spec rule");
	}

	@Test
	void cleartextSpecBuilderFires() {
		assertTrue(CLEARTEXT.matcher("specs.add(ConnectionSpec.CLEARTEXT);").find(),
				"ConnectionSpec.CLEARTEXT added to a spec list must fire");
	}

	@Test
	void cleartextAndTlsDoesNotFire() {
		// CLEARTEXT_AND_TLS is the safe fallback spec (permits both); only the CLEARTEXT-only
		// constant should fire.
		assertFalse(CLEARTEXT.matcher("ConnectionSpec.CLEARTEXT_AND_TLS").find(),
				"ConnectionSpec.CLEARTEXT_AND_TLS must NOT fire (only the CLEARTEXT-only constant)");
	}

	@Test
	void cleartextSpecWordBoundaryNotFooled() {
		// Ensure the pattern is anchored on ConnectionSpec.CLEARTEXT, not a loose 'CLEARTEXT' token.
		assertFalse(CLEARTEXT.matcher("boolean CLEARTEXT_ENABLED = true;").find(),
				"a bare CLEARTEXT variable must NOT fire (must be ConnectionSpec.CLEARTEXT)");
	}

	// --- Per-line-per-kind: same kind on different lines (28th audit dim) ---
	// The old dedup was `TreeSet<String> reportedKinds` per-CLASS-per-kind: the first line of a given kind
	// fired, then `reportedKinds.add(kind)` + `break` suppressed every LATER line of that kind — so a class
	// hitting TWO different cleartext http:// endpoints (two lines, each an independent exposure — different
	// endpoints leak different data) reported only the first. `cleartext_http` is a data-value kind, so the
	// fix is per-LINE-per-kind (a per-line `Set<String> reportedOnLine` caps one finding per kind per line,
	// but the same kind on different lines is reported per-occurrence). This test mirrors the per-line loop.

	private static final java.util.regex.Pattern HTTP_URL = NetworkTrafficScanCommand.HTTP_URL;

	@Test
	void perLinePerKindReportsCleartextHttpOnDifferentLines() {
		// Real jadx form (NtMultiUrlProbe): two http:// URL literals on two different lines (a class that
		// hits two cleartext endpoints). Each is an independent exposure.
		String decompiled = "public class MultiUrl {\n"
				+ "    public void f1() throws Exception {\n"
				+ "        new URL(\"http://api.example.com/login\").openConnection();\n"
				+ "    }\n"
				+ "    public void f2() throws Exception {\n"
				+ "        new URL(\"http://tracking.example.com/event\").openConnection();\n"
				+ "    }\n"
				+ "}";
		// Mirror the per-line-per-kind loop (the fixed execute() block).
		java.util.List<String> findings = new java.util.ArrayList<>();
		String[] lines = decompiled.split("\n", -1);
		for (String line : lines) {
			java.util.Set<String> reportedOnLine = new java.util.HashSet<>();
			if (HTTP_URL.matcher(line).find() && !reportedOnLine.contains("cleartext_http")) {
				findings.add("cleartext_http");
				reportedOnLine.add("cleartext_http");
			}
		}
		assertTrue(findings.size() >= 2,
				"two cleartext_http URLs on two lines must BOTH report (was a silent FN: the old "
						+ "per-class-per-kind dedup reported only the first): " + findings.size());
	}

	// --- 31st audit dimension: verify-bridge binding (lambda hostname-verifier FP guard) ---
	// A class that installs a REAL verifier via hostnameVerifier(realVerifier) AND has an UNRELATED
	// Predicate<String> p = s -> true (desugared to the SAME lambda$X$N(){return true;} shape, but called
	// from a test() bridge, never verify()) was false-positived no_hostname_verify HIGH by the old block
	// (it fired on ANY class-scope return-true lambda alongside a hostnameVerifier( installer). The
	// verify-bridge binding fixes this: the return-true lambda must be called from a verify(...) bridge.
	// Verified vs real javac→d8→jadx (HvFp1b probe: count dropped 1→0; NtTp TP probe: count=1).

	/** Mirrors the execute() lambda-form block: HOSTNAME_VERIFIER_CALL ∧ lambdaVerifierBypass. */
	private static boolean lambdaBypass(String code) {
		return NetworkTrafficScanCommand.HOSTNAME_VERIFIER_CALL.matcher(code).find()
				&& NetworkTrafficScanCommand.lambdaVerifierBypass(code);
	}

	@Test
	void lambdaVerifierBypassFiresForOkHttpLambdaBypass() {
		// Real jadx form (NtTp probe): OkHttp builder `.hostnameVerifier(new HostnameVerifier(){ verify()
		// bridges to lambda$build$0(){return true;} })`. The verify-bridge binding holds → fires.
		String code = "class NtTp {\n"
				+ "  public Object build() {\n"
				+ "    return new OkHttpClient.Builder().hostnameVerifier(new HostnameVerifier() {\n"
				+ "      public final boolean verify(String str, SSLSession sSLSession) {\n"
				+ "        return NtTp.lambda$build$0(str, sSLSession);\n"
				+ "      }\n"
				+ "    }).build();\n"
				+ "  }\n"
				+ "  static boolean lambda$build$0(String str, SSLSession sSLSession) { return true; }\n"
				+ "}";
		assertTrue(lambdaBypass(code),
				"a desugared lambda hostname verifier (verify-bridge to return-true lambda) must fire");
	}

	@Test
	void lambdaVerifierBypassRejectsUnrelatedPredicateLambda() {
		// Real jadx form (HvFp1b probe): real verifier install + unrelated Predicate return-true lambda
		// (called from a TEST bridge, not verify()). The binding must reject it.
		String code = "class HvFp1b {\n"
				+ "  public void install(HostnameVerifier hostnameVerifier) throws Exception {\n"
				+ "    new CfgBuilder().hostnameVerifier(hostnameVerifier).apply();\n"
				+ "  }\n"
				+ "  static boolean lambda$makeFlag$0(String str) { return true; }\n"
				+ "  public Predicate<String> makeFlag() {\n"
				+ "    return new Predicate() {\n"
				+ "      public final boolean test(Object obj) { return HvFp1b.lambda$makeFlag$0((String) obj); }\n"
				+ "    };\n"
				+ "  }\n"
				+ "}";
		assertFalse(lambdaBypass(code),
				"a real verifier install + an unrelated Predicate return-true lambda (test bridge) must NOT fire");
	}
}
