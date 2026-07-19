package jadx.ai.cli.commands;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.TreeSet;
import java.util.regex.Pattern;

import picocli.CommandLine.Command;
import picocli.CommandLine.Option;

import jadx.ai.cli.output.JsonOutput;
import jadx.api.JadxDecompiler;
import jadx.api.JavaClass;
import jadx.api.ResourceFile;
import jadx.api.ResourceType;

/**
 * Network-traffic security scanner — MASVS MSTG-NETWORK-1/2.
 * Native: reads jadx's parsed model, no external tool.
 *
 * <p>Distinct from {@code ssl-scan} (SSL/TLS implementation defects — trust-all TrustManagers,
 * ALLOW_ALL hostname verifiers) and {@code network-security-config} (NSC policy inventory).
 * This scanner focuses on <b>application-layer network request security</b>: cleartext HTTP
 * traffic, insecure URL connections, hostname verification disabled at the connection level,
 * and OkHttp/Retrofit misconfigurations.
 *
 * <p>Categories (first-match-wins per line):
 * <ul>
 *   <li>{@code cleartext_http} — {@code http://} URL in code (not https) — data sent in the
 *       clear, vulnerable to MITM. Also catches the bare {@code "http://"} scheme assembled
 *       at runtime ({@code "http://" + host}), not just complete URL literals</li>
 *   <li>{@code no_hostname_verify} — {@code setHostnameVerifier(ALLOW_ALL)}, the deprecated
 *       {@code ALLOW_ALL_HOSTNAME_VERIFIER} constant, or an anonymous {@code HostnameVerifier}
 *       that unconditionally returns true — does not verify the server certificate matches the
 *       expected hostname</li>
 *   <li>{@code insecure_okhttp} — OkHttp client built without TLS configuration
 *       ({@code OkHttpClient.Builder()} without {@code .sslSocketFactory()} or
 *       {@code .hostnameVerifier()})</li>
 *   <li>{@code insecure_okhttp_cleartext} — OkHttp {@code ConnectionSpec.CLEARTEXT} — an
 *       explicit cleartext-only connection spec (the modern OkHttp opt-in to unencrypted HTTP)</li>
 *   <li>{@code insecure_retrofit} — Retrofit builder with {@code http://} base URL —
 *       all API calls go over cleartext</li>
 *   <li>{@code trust_all_x509} — {@code TrustAllManager} / custom X509TrustManager that
 *       does nothing in checkServerTrusted — trusts any certificate</li>
 *   <li>{@code connection_timeout_low} — Very low connection/read timeouts that may
 *       enable timing attacks or DoS amplification</li>
 * </ul>
 *
 * Returns {@code {findings:[{kind,severity,className,lineNumber,detail}], count,
 * highSeverityCount, hasCleartextTraffic, truncated}}.
 */
@Command(name = "network-traffic-scan",
		description = "Detect network-traffic security issues (MASVS MSTG-NETWORK-1/2): cleartext HTTP URLs (incl. bare \"http://\" scheme), anonymous HostnameVerifier returning true, ALLOW_ALL verifier, OkHttp CLEARTEXT spec / no-TLS builder, Retrofit http base URL, trust-all X509TrustManager. Distinct from ssl-scan (TLS implementation) and network-security-config (NSC policy)")
public class NetworkTrafficScanCommand extends AbstractCommand {

	@Option(names = { "-p", "--package" }, description = "Only scan classes under this package prefix")
	protected String packageFilter;

	@Option(names = { "--limit" }, description = "Maximum number of findings", defaultValue = "200")
	protected int limit = 200;

	@Option(names = { "--no-resources" }, description = "Skip strings.xml/ARSC resources (scan code only)")
	protected boolean noResources;

	/** Gate: only scan classes that make network requests. */
	private static final Pattern NETWORK_MARKER = Pattern.compile(
			"http://|https://|HttpURLConnection|OkHttpClient|Retrofit|URLConnection|"
					+ "HostnameVerifier|setHostnameVerifier|TrustManager|X509TrustManager|"
					+ "sslSocketFactory|connectTimeout|readTimeout");

	// Package-private for the per-kind-dedup unit test (28th audit dim) to mirror the per-line loop.
	static final Pattern HTTP_URL = Pattern.compile("\"http://[^\"]+\"");
	/**
	 * A bare {@code "http://"} scheme — not a full URL string (e.g. {@code "http://" + host},
	 * {@code "http://".concat(host)}, or a {@code "http://"} constant). {@link #HTTP_URL} requires a
	 * complete {@code "http://..."} literal, so dynamically-assembled cleartext schemes were missed.
	 * Catches the concatenated/constant form. Package-private for testing.
	 */
	static final Pattern HTTP_URL_BARE = Pattern.compile("\"http://\"\\s*\\+|\"http://\"\\.concat|=\\s*\"http://\"");
	/**
	 * A cleartext URL in a decoded XML resource (e.g. {@code <string name="base">http://api.x/v1</string>}).
	 * The code-scan {@link #HTTP_URL} requires the URL to be wrapped in Java string quotes
	 * ({@code "http://..."}), but in a decoded {@code strings.xml} the URL sits in the element TEXT
	 * (between {@code >} and {@code <}, no quotes), so HTTP_URL missed every resource URL even after the
	 * ARSC-subFile traversal fix — a silent FN. This arm matches {@code http://} up to the closing
	 * {@code <} or quote. Used only in the resource-scan path. Package-private for testing (24th dim).
	 */
	static final Pattern HTTP_URL_XML = Pattern.compile(">\\s*(http://[^\"<]+)|\"(http://[^\"]+)\"");
	/**
	 * OkHttp {@code ConnectionSpec.CLEARTEXT} — an explicit cleartext-only connection spec, the modern
	 * OkHttp way to opt a host into unencrypted HTTP. Was previously suppressed: the
	 * {@code connectionSpecs} token is listed in {@link #OKHTTP_SSL} as a *safe* signal, so a builder
	 * that calls {@code .connectionSpecs(ConnectionSpec.CLEARTEXT)} was treated as TLS-configured and
	 * the cleartext spec went unreported. Now reported as its own finding independent of the
	 * OkHttp-Builder-without-TLS check. Package-private for testing.
	 */
	static final Pattern CLEARTEXT_SPEC = Pattern.compile("ConnectionSpec\\.CLEARTEXT(?!_AND_TLS)");
	/**
	 * Application-layer signals that hostname verification is disabled: the deprecated
	 * {@code ALLOW_ALL_HOSTNAME_VERIFIER} constant, and a {@code setHostnameVerifier(ALLOW_ALL...)}
	 * install call. Both are per-line. The anonymous-{@code HostnameVerifier}-returning-true form
	 * ({@code new HostnameVerifier() { ... return true; }}) is matched separately at CLASS scope by
	 * {@link #ANON_HOSTNAME_VERIFIER_TRUE} (DOTALL) because jadx decompiles it across multiple lines
	 * and the old per-line {@code HostnameVerifier\s*\{.*return true} arm was dead code — it required
	 * {@code \{} to follow {@code HostnameVerifier} immediately, but Java syntax is
	 * {@code HostnameVerifier()} (with a parameter list). Package-private for testing.
	 */
	static final Pattern ALLOW_ALL_VERIFIER = Pattern.compile(
			"ALLOW_ALL_HOSTNAME_VERIFIER|setHostnameVerifier\\s*\\(.*ALLOW_ALL");

	/**
	 * An anonymous {@code HostnameVerifier} subclass whose {@code verify()} body unconditionally
	 * returns true — the classic custom-verifier bypass. Matched at CLASS scope (DOTALL) because jadx
	 * emits the anonymous class across multiple lines; the parameter list after {@code HostnameVerifier}
	 * is required so a real verifier ({@code return host.equals(h);}) does not fire.
	 *
	 * <p>The match is scoped to a single {@code verify(...)} method body via {@code [^{}]*?} (no brace
	 * crossing) so the {@code return true;} must live INSIDE that verifier's own body. The previous
	 * greedy {@code .*} (DOTALL) would hop past a legitimate verifier's closing brace and match any
	 * unrelated {@code return true;} elsewhere in the class — a FALSE-POSITIVE AMPLIFIER that flagged a
	 * valid verifier as a high-severity bypass whenever some unrelated method returned true. Verified
	 * (25th audit dimension): a class with a real {@code return "a".equals(h);} verifier plus an
	 * unrelated {@code boolean isEnabled(){return true;}} no longer fires. Package-private for testing.
	 */
	static final Pattern ANON_HOSTNAME_VERIFIER_TRUE = Pattern.compile(
			"HostnameVerifier\\s*\\([^)]*\\)\\s*\\{[^{}]*?verify\\s*\\([^)]*\\)\\s*\\{[^{}]*?return\\s+true\\s*;\\s*\\}",
			Pattern.DOTALL);
	/**
	 * A {@code hostnameVerifier(} installer call (OkHttp builder, or {@code setHostnameVerifier}). Class-
	 * scope gate for {@link #LAMBDA_HOSTNAME_VERIFIER_TRUE} — without it the lambda pattern alone could
	 * match an unrelated synthetic {@code lambda$..$N(){ return true; }} that has nothing to do with
	 * hostname verification. Package-private for testing.
	 *
	 * <p>91st audit dim: the {@code setDefaultHostnameVerifier(} arm. {@code HttpsURLConnection
	 * .setDefaultHostnameVerifier((h,s) -> true)} is a trust-all hostname bypass installed via the
	 * platform default (NOT an OkHttp builder call, NOT {@code setHostnameVerifier}); jadx preserves the
	 * {@code setDefaultHostnameVerifier(} call name verbatim (verified vs real javac→d8→jadx on
	 * SslProbeLambda). The old gate ({@code hostnameVerifier\(|setHostnameVerifier\(}) did NOT match
	 * {@code setDefaultHostnameVerifier(} — {@code hostnameVerifier\(} is lowercase-h (the call is
	 * {@code ...HostnameVerifier(}, capital H, after {@code setDefault}); {@code setHostnameVerifier\(} is
	 * {@code setHostname…}, not {@code setDefault…}. So the gate was false, {@code lambdaVerifierBypass}
	 * was never reached, and a trust-all LAMBDA verifier installed via {@code setDefaultHostnameVerifier}
	 * was a silent high FN (the ANON arm also missed it — the lambda's verify() body is a
	 * {@code return X.lambda$…;} bridge, not an inline {@code return true;}). {@code setDefaultHostnameVerifier(}
	 * is unambiguous (only a hostname-verifier installer) so adding it is FP-safe.
	 */
	static final Pattern HOSTNAME_VERIFIER_CALL = Pattern.compile(
			"hostnameVerifier\\s*\\(|setHostnameVerifier\\s*\\(|setDefaultHostnameVerifier\\s*\\(");
	/**
	 * A desugared-lambda hostname verifier that always returns true. d8 lowers
	 * {@code hostnameVerifier((h, s) -> true)} into an anonymous {@code HostnameVerifier} whose
	 * {@code verify()} body is {@code return X.lambda$m$N(...);} — a synthetic bridge — and the real
	 * {@code return true;} lives in the synthetic {@code lambda$m$N} method. So
	 * {@link #ANON_HOSTNAME_VERIFIER_TRUE} (which matches an inline {@code return true;} inside the
	 * anonymous body) misses the lambda form entirely — a silent FN. This pattern catches the synthetic
	 * {@code lambda$name$index(...)\{ return true; }} method; paired with a class-scope
	 * {@link #HOSTNAME_VERIFIER_CALL} it is the lambda-form hostname bypass. Mirrors {@code SslScan}'s
	 * {@code LAMBDA_TRUE}. Package-private for testing (25th audit dimension).
	 */
	static final Pattern LAMBDA_HOSTNAME_VERIFIER_TRUE = Pattern.compile(
			"(lambda\\$\\w+\\$\\d+)\\s*\\([^)]*\\)\\s*\\{\\s*return\\s+true\\s*;");
	/**
	 * A {@code verify(...)} bridge body that delegates to a synthetic {@code lambda$X$N(...)} — jadx's form
	 * for a desugared {@code HostnameVerifier} lambda. The bridge body is {@code return X.lambda$m$N(...);}
	 * (NOT {@code return true;} — that is {@link #ANON_HOSTNAME_VERIFIER_TRUE}), so the only form-stable way
	 * to tie a return-true synthetic lambda to a hostname verifier is to confirm that very lambda method
	 * name is called from a {@code verify(...)} bridge. Captures the lambda method name (group 1) for the
	 * binding. Mirrors {@code SslScan}'s {@code VERIFY_BRIDGE_LAMBDA}. Package-private for testing.
	 */
	static final Pattern VERIFY_BRIDGE_LAMBDA = Pattern.compile(
			"verify\\s*\\([^)]*\\)\\s*\\{[^}]*?(lambda\\$\\w+\\$\\d+)\\s*\\(");
	private static final Pattern OKHTTP_BUILDER = Pattern.compile("OkHttpClient\\.Builder");
	private static final Pattern OKHTTP_SSL = Pattern.compile(
			"sslSocketFactory|hostnameVerifier|connectionSpecs|certificatePinner");
	private static final Pattern RETROFIT_HTTP = Pattern.compile(
			"Retrofit\\.Builder|new\\s+Retrofit\\.Builder|retrofit2\\.Retrofit");
	/**
	 * A Retrofit builder {@code baseUrl("http://...")} with an INLINE cleartext literal — the per-line
	 * {@code insecure_retrofit} signal. Package-private for testing.
	 *
	 * <p>Field-indirect arm (40th audit dim): jadx does NOT inline a {@code static final String BASE_URL}
	 * constant into the {@code baseUrl(...)} call site (it keeps the field reference
	 * {@code baseUrl(BASE_URL)} on the builder line and the {@code "http://..."} literal on the field
	 * declaration line — verified vs real javac&#8594;d8&#8594;jadx:
	 * {@code new Retrofit.Builder().baseUrl(BASE_URL).build()} stays one line with NO {@code "http://}
	 * literal on it). So this per-line pattern misses the field-reference form entirely — a silent
	 * HIGH FN (Retrofit base URL over cleartext). Recovered by {@link #BASEURL_ARG} (captures the
	 * {@code baseUrl(...)} argument name) paired with a check that the SAME name is assigned an
	 * {@code "http://} literal — see the class-scope fallback in {@code execute}. The name-binding means
	 * a Retrofit class whose base URL is https:// but which has an UNRELATED {@code "http://} literal
	 * does NOT fire {@code insecure_retrofit}.
	 */
	private static final Pattern RETROFIT_BASE_HTTP = Pattern.compile(
			"baseUrl\\s*\\(\\s*\"http://");
	/**
	 * Captures the argument passed to a Retrofit {@code baseUrl(...)} call when it is NOT an inline
	 * literal — i.e. a field/local reference like {@code baseUrl(BASE_URL)}. jadx keeps the field
	 * reference at the call site (it does not inline {@code static final String} constants — verified),
	 * so this captures the referenced name; the field-indirect {@code insecure_retrofit} fallback then
	 * checks whether that SAME name is assigned an {@code "http://} literal in the class. The captured
	 * name is a Java identifier (covers SCREAMING_SNAKE fields and camelCase locals). Package-private
	 * for testing (40th audit dimension).
	 */
	static final Pattern BASEURL_ARG = Pattern.compile("baseUrl\\s*\\(\\s*([A-Za-z_]\\w*)\\s*\\)");
	private static final Pattern TRUST_ALL = Pattern.compile(
			"TrustAllManager|TrustAllTrustManager|checkServerTrusted\\s*\\(\\s*[^)]*\\)\\s*\\{\\s*\\}|"
					+ "checkServerTrusted\\s*\\(\\s*[^)]*\\)\\s*\\{\\s*//\\s*trust\\s+all");
	/**
	 * A suspiciously low connect/read timeout — often a sign of fragile retry/timeout logic that
	 * aborts before a slow MITM proxy can intercept, or of a hardcoded value no one tuned. jadx
	 * promotes an {@code int} literal passed to a {@code long} parameter (OkHttp's
	 * {@code connectTimeout(long, TimeUnit)}) to {@code 5L} — the {@code L} suffix breaks a bare
	 * {@code [0-9]+} before the comma, so the pattern allows an optional {@code L}. The single-arg
	 * {@code setConnectTimeout(int)} form stays {@code 5000} (no suffix). Package-private for
	 * testing (19th audit dimension: jadx form mismatch).
	 */
	static final Pattern LOW_TIMEOUT = Pattern.compile(
			"connectTimeout\\s*\\(\\s*[0-9]+L?\\s*,|readTimeout\\s*\\(\\s*[0-9]+L?\\s*,|"
					+ "setConnectTimeout\\s*\\(\\s*[0-9]+\\)|setReadTimeout\\s*\\(\\s*[0-9]+\\)");

	private static final class Rule {
		final Pattern pattern;
		final String kind;
		final String severity;
		final String detail;
		Rule(Pattern pattern, String kind, String severity, String detail) {
			this.pattern = pattern;
			this.kind = kind;
			this.severity = severity;
			this.detail = detail;
		}
	}

	private static final Rule[] RULES = {
		new Rule(ALLOW_ALL_VERIFIER, "no_hostname_verify", "high",
				"ALLOW_ALL hostname verifier / custom verifier returning true — does not verify "
						+ "the server certificate matches the expected hostname; enables MITM attacks"),
		new Rule(TRUST_ALL, "trust_all_x509", "high",
				"Trust-all X509TrustManager — checkServerTrusted does nothing; accepts any "
						+ "server certificate including self-signed and forged; enables MITM attacks"),
		new Rule(RETROFIT_BASE_HTTP, "insecure_retrofit", "high",
				"Retrofit base URL uses http:// — all API calls go over cleartext; change to "
						+ "https:// to encrypt traffic"),
		new Rule(CLEARTEXT_SPEC, "insecure_okhttp_cleartext", "medium",
				"OkHttp ConnectionSpec.CLEARTEXT — explicit cleartext-only connection spec; all "
						+ "requests for this host go over unencrypted HTTP; remove the CLEARTEXT spec or "
						+ "use CLEARTEXT_AND_TLS only as a fallback"),
		new Rule(HTTP_URL, "cleartext_http", "medium",
				"Hardcoded http:// URL — data sent in the clear without encryption; vulnerable "
						+ "to MITM interception; use https:// instead"),
		new Rule(HTTP_URL_BARE, "cleartext_http", "medium",
				"Hardcoded \"http://\" scheme concatenated/constant — cleartext URL assembled at "
						+ "runtime; data sent without encryption; vulnerable to MITM; use https://"),
		new Rule(LOW_TIMEOUT, "connection_timeout_low", "info",
				"Very low connection/read timeout configured — may cause reliability issues or "
						+ "enable timing-based attacks; verify the timeout values are appropriate"),
	};

	@Override
	protected void applyArgs(Map<String, Object> args) {
		this.packageFilter = (String) args.get("package");
		if (args.containsKey("limit") && args.get("limit") != null) {
			this.limit = ((Number) args.get("limit")).intValue();
		}
		Object nr = args.get("noResources");
		if (nr != null) {
			this.noResources = Boolean.TRUE.equals(nr) || "true".equals(nr.toString());
		}
	}

	@Override
	protected Object execute(JadxDecompiler decompiler) throws Exception {
		List<Map<String, Object>> findings = new ArrayList<>();
		int highSeverityCount = 0;
		// Cleartext-traffic flag is set from both the per-class loop AND the resource-scan lambda (which
		// needs a final-captured reference), so it is held in a single-cell array. Read into a plain
		// boolean for the result map at the end.
		boolean[] cleartextFlag = { false };
		boolean hasCleartextTraffic; // assigned from cleartextFlag[0] before building the result

		for (JavaClass cls : decompiler.getClasses()) {
			if (findings.size() >= limit) {
				break;
			}
			String fullName = cls.getFullName();
			if (packageFilter != null && !fullName.startsWith(packageFilter)) {
				continue;
			}
			String code;
			try {
				code = cls.getCode();
			} catch (Exception e) {
				continue;
			}
			if (code == null || code.isEmpty() || !NETWORK_MARKER.matcher(code).find()) {
				continue;
			}

			// Class-level checks
			boolean classHasOkHttpBuilder = OKHTTP_BUILDER.matcher(code).find();
			boolean classHasOkHttpSsl = OKHTTP_SSL.matcher(code).find();
			boolean classHasRetrofit = RETROFIT_HTTP.matcher(code).find();
			boolean classHasHttpUrl = HTTP_URL.matcher(code).find();

			if (classHasHttpUrl) {
				cleartextFlag[0] = true;
			}

			// HostnameVerifier that unconditionally returns true — class-level (DOTALL) because jadx
			// emits the anonymous class across multiple lines. Two forms:
			//  (a) ANON_HOSTNAME_VERIFIER_TRUE — a hand-written anonymous class whose verify() body is an
			//      inline `return true;` (jadx keeps the body verbatim, no bridge).
			//  (b) LAMBDA_HOSTNAME_VERIFIER_TRUE — a desugared lambda `(h,s)->true`, which d8 lowers to an
			//      anonymous verifier whose verify() bridges to a synthetic `lambda$m$N(){ return true; }`
			//      method; the inline body has no `return true;`, so (a) misses it — was a silent FN.
			//      Gated by HOSTNAME_VERIFIER_CALL so an unrelated synthetic lambda$m$N does not fire, AND
			//      bound to a verify(...) bridge call so an unrelated Predicate.test() lambda (same lambda
			//      shape, called from test() not verify()) does not false-positive (31st audit dim).
			// Report before the insecure_okhttp early-out so a TLS-configured builder that also installs a
			// bypass verifier still fires. (25th audit dimension: jadx lambda-desugar form mismatch.)
			if (findings.size() < limit
					&& (ANON_HOSTNAME_VERIFIER_TRUE.matcher(code).find()
							|| (HOSTNAME_VERIFIER_CALL.matcher(code).find()
									&& lambdaVerifierBypass(code)))) {
				findings.add(finding("no_hostname_verify", "high", fullName, 0,
						"HostnameVerifier that unconditionally returns true (anonymous class or desugared "
								+ "lambda) — does not verify the server certificate matches the expected "
								+ "hostname; enables MITM attacks"));
				highSeverityCount++;
			}

			// OkHttp without TLS config. Reported as a class-scope medium and then the per-line RULES loop
			// BELOW still runs — the old code had a `continue` here that skipped the entire per-line loop
			// (incl. trust_all_x509/high, insecure_retrofit/high, cleartext_http) AND the field-indirect
			// retrofit fallback whenever an OkHttp builder lacked an sslSocketFactory/hostnameVerifier/
			// certificatePinner token (verified vs real javac→d8→jadx: a class with OkHttpClient.Builder +
			// Retrofit.Builder().baseUrl("http://...") + no SSL token hit this early-out, so insecure_okhttp
			// /medium was reported but insecure_retrofit/high was SILENTLY DROPPED — a silent HIGH FN). The
			// OkHttp-misconfig and the Retrofit cleartext / trust-all / cleartext-URL signals are ORTHOGONAL
			// (incomplete-TLS-config vs cleartext/trust-all), so they must all collect. insecure_okhttp is a
			// ONE/class class-scope if (not in the loop), so dropping the `continue` does NOT re-report it.
			if (classHasOkHttpBuilder && !classHasOkHttpSsl) {
				findings.add(finding("insecure_okhttp", "medium", fullName, 0,
						"OkHttpClient.Builder without sslSocketFactory/hostnameVerifier/"
								+ "certificatePinner — uses platform defaults which may be "
								+ "insufficient; explicitly configure TLS and certificate pinning"));
			}

			// Per-line rule detection. Each line reports AT MOST one finding per kind (a single line rarely
			// holds two distinct cleartext URLs of the same kind, and reporting both would be noise), but the
			// SAME kind on DIFFERENT lines is reported per-occurrence — every cleartext http:// URL is an
			// independent exposure (different endpoints leak different data). The old per-CLASS-per-kind
			// `TreeSet<String> reportedKinds` reported the first line of each kind then suppressed all later
			// lines of that kind, so a class hitting TWO different http:// endpoints reported only the first
			// — a silent FN. `cleartext_http` is a data-value kind (per-occurrence); the config kinds
			// (insecure_retrofit/insecure_okhttp_cleartext) are typically single-line and unaffected.
			// (28th audit dimension.)
			String[] lines = code.split("\n", -1);
			boolean classReportedRetrofit = false;
			for (int i = 0; i < lines.length && findings.size() < limit; i++) {
				String line = lines[i];
				java.util.Set<String> reportedOnLine = new java.util.HashSet<>();
				for (Rule r : RULES) {
					if (reportedOnLine.contains(r.kind)) {
						continue;
					}
					if (r.pattern.matcher(line).find()) {
						findings.add(finding(r.kind, r.severity, fullName, i + 1, r.detail));
						reportedOnLine.add(r.kind);
						if ("high".equals(r.severity)) {
							highSeverityCount++;
						}
						if ("cleartext_http".equals(r.kind)) {
							cleartextFlag[0] = true;
						}
						if ("insecure_retrofit".equals(r.kind)) {
							classReportedRetrofit = true;
						}
					}
				}
			}

			// Field-indirect insecure_retrofit (40th audit dim): jadx keeps a `static final String BASE_URL`
			// as a field reference at the `baseUrl(...)` call site (NOT inlined — verified vs real
			// javac&#8594;d8&#8594;jadx: `new Retrofit.Builder().baseUrl(BASE_URL).build()` stays one line with NO
			// "http:// literal on it), so the per-line RETROFIT_BASE_HTTP arm (which needs the "http://
			// literal on the baseUrl line) misses the field-reference form — a silent HIGH FN. Recovered by
			// capturing the argument passed to baseUrl(...) and checking whether that SAME name is assigned
			// a "http:// literal in the class. Tying the two together (mirrors TrustBoundary ACTION_LOCAL)
			// means a Retrofit class whose base URL is https:// but which has an UNRELATED "http:// literal
			// (e.g. a docs URL) does NOT fire insecure_retrofit — the binding requires the http:// literal to
			// be the very value passed to baseUrl. ONE/class. lineNumber 0 (class-scope).
			if (!classReportedRetrofit
					&& classHasRetrofit
					&& findings.size() < limit) {
				java.util.regex.Matcher bm = BASEURL_ARG.matcher(code);
				while (bm.find()) {
					String argName = bm.group(1);
					java.util.regex.Pattern argHttpLiteral = java.util.regex.Pattern.compile(
							"\\b" + java.util.regex.Pattern.quote(argName) + "\\s*=\\s*\"http://");
					if (argHttpLiteral.matcher(code).find()) {
						findings.add(finding("insecure_retrofit", "high", fullName, 0,
								"Retrofit base URL uses http:// (field-indirect form — the constant passed to "
										+ "baseUrl() is an http:// literal) — all API calls go over cleartext; "
										+ "change to https:// to encrypt traffic"));
						highSeverityCount++;
						break;
					}
				}
			}
		}

		// Resource scan: a cleartext http:// URL stored in strings.xml/ARSC and loaded via
		// getString(R.string.x) NEVER appears in code as a literal, so the class-loop above (gated by
		// NETWORK_MARKER requiring an in-code http:// token) skips the whole class — a silent FN that
		// also masked the cleartext traffic from hasCleartextTraffic. Scan resources directly. ONE/url.
		TreeSet<String> reportedResUrls = new TreeSet<>();
		if (!noResources) {
			// Walk every resource's decoded text INCLUDING the res/values/strings.xml sub-files inside a
			// resources.arsc table — jadx puts string VALUES there, not in the table's own getText()
			// (public.xml index, no values). A cleartext base URL externalized to strings.xml was a silent
			// FN. Also filter out the AndroidManifest XML namespace URI (xmlns:android="http://schemas.
			// android.com/...") which HTTP_URL matched as a false cleartext endpoint — a FP-amplifier that
			// set hasCleartextTraffic=true on every app. (24th audit dimension.)
			jadx.ai.cli.util.ResourceTextScanner.walk(decompiler, (name, text) -> {
				if (findings.size() >= limit) {
					return;
				}
				var m = HTTP_URL_XML.matcher(text);
				while (m.find() && findings.size() < limit) {
					// group(1) = URL in XML element text (>http://...); group(2) = URL in an attribute
					// value ("http://..."). Either may be null depending on which arm matched.
					String url = m.group(1) != null ? m.group(1) : m.group(2);
					if (url == null || url.contains("schemas.android.com")) {
						continue; // XML namespace URI, not a cleartext endpoint
					}
					if (reportedResUrls.add(url)) {
						findings.add(finding("cleartext_http", "medium", name, 0,
								"Cleartext http:// URL stored in a string resource (loaded via "
										+ "getString(R.string.*)) — sent over HTTP; move to https:// and "
										+ "enforce NSC cleartext-off"));
						cleartextFlag[0] = true;
					}
				}
			});
		}

		Map<String, Object> data = new LinkedHashMap<>();
		hasCleartextTraffic = cleartextFlag[0];
		data.put("findings", findings);
		data.put("count", findings.size());
		data.put("highSeverityCount", highSeverityCount);
		data.put("hasCleartextTraffic", hasCleartextTraffic);
		data.put("truncated", findings.size() >= limit);
		return JsonOutput.ok(data);
	}

	/**
	 * True iff a return-true synthetic {@code lambda$X$N} is the body of a {@code verify(...)} bridge — i.e.
	 * the return-true lambda is actually a HostnameVerifier (called from {@code verify}), not an unrelated
	 * {@code Predicate.test} lambda (desugared to the same {@code lambda$X$N(){return true;}} shape but
	 * called from {@code test()}, never {@code verify()}). Mirrors the execute() cross-line binding and
	 * {@code SslScan}'s {@code lambdaVerifierBypass}. Package-private for testing.
	 */
	static boolean lambdaVerifierBypass(String code) {
		if (code == null || code.isEmpty()) {
			return false;
		}
		java.util.regex.Matcher bridge = VERIFY_BRIDGE_LAMBDA.matcher(code);
		while (bridge.find()) {
			String lambdaName = bridge.group(1);
			java.util.regex.Pattern retTrue = java.util.regex.Pattern.compile(
					java.util.regex.Pattern.quote(lambdaName) + "\\s*\\([^)]*\\)\\s*\\{\\s*return\\s+true\\s*;");
			if (retTrue.matcher(code).find()) {
				return true;
			}
		}
		return false;
	}

	private static Map<String, Object> finding(String kind, String severity, String className, int line, String detail) {
		Map<String, Object> f = new LinkedHashMap<>();
		f.put("kind", kind);
		f.put("severity", severity);
		f.put("className", className);
		f.put("lineNumber", line);
		f.put("detail", detail);
		return f;
	}

	@Override
	protected String getDaemonCommandName() {
		return "network-traffic-scan";
	}

	@Override
	protected Map<String, Object> buildDaemonArgs() {
		Map<String, Object> args = new HashMap<>();
		if (packageFilter != null) {
			args.put("package", packageFilter);
		}
		args.put("limit", limit);
		if (noResources) {
			args.put("noResources", true);
		}
		return args;
	}
}
