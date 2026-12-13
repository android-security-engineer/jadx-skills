package jadx.ai.cli.commands;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import picocli.CommandLine.Command;
import picocli.CommandLine.Option;

import jadx.ai.cli.output.JsonOutput;
import jadx.api.JadxDecompiler;
import jadx.api.JavaClass;

/**
 * Scans decompiled code for insecure TLS/SSL trust configurations — the disabled-certificate-
 * validation class of MITM vulnerability that neither {@link CryptoScanCommand} (cipher misuse)
 * nor {@link NetworkSecurityConfigCommand} (the NSC XML) covers. This is the static backing for
 * the {@code network-analysis} workflow's "is transport security actually enforced?" question.
 * Native: reads jadx's parsed model, no external tool. Detects the canonical bypasses:
 * <ul>
 *   <li>all-trusting {@code X509TrustManager}: empty {@code checkServerTrusted}/{@code checkClientTrusted}
 *       bodies, {@code getAcceptedIssuers} returning {@code null}/empty, AND non-empty bodies that
 *       never throw/delegate, including the {@code try { cert.checkValidity() } catch (e) {}}
 *       swallow-and-trust-all form</li>
 *   <li>permissive hostname verification: {@code verify(...) { return true; }},
 *       {@code ALLOW_ALL_HOSTNAME_VERIFIER}, {@code AllowAllHostnameVerifier}, AND the d8-desugared
 *       lambda form {@code hostnameVerifier((h,s) -> true)} whose real {@code return true;} lives in
 *       a synthetic {@code lambda$m$N} bridge method</li>
 *   <li>WebView TLS errors swallowed: {@code onReceivedSslError} that calls {@code handler.proceed()}</li>
 *   <li>setters that install the above ({@code setHostnameVerifier}/{@code setDefaultHostnameVerifier}
 *       in a class that also references an all-trusting verifier)</li>
 * </ul>
 */
@Command(name = "ssl-scan",
		description = "Scan code for insecure TLS/SSL trust (all-trusting TrustManager, ALLOW_ALL hostname verifier, onReceivedSslError proceed)")
public class SslScanCommand extends AbstractCommand {

	@Option(names = { "-p", "--package" }, description = "Only scan classes under this package prefix")
	protected String packageFilter;

	@Option(names = { "--limit" }, description = "Maximum number of findings", defaultValue = "300")
	protected int limit = 300;

	// Empty trust-manager method bodies — the textbook "trust everything" stub. DOTALL so the
	// (whitespace-only) body can span the decompiler's pretty-printed newlines.
	private static final Pattern EMPTY_CHECK_SERVER = Pattern.compile(
			"checkServerTrusted\\s*\\([^)]*\\)\\s*(?:throws[\\w\\s,.]*?)?\\{\\s*\\}", Pattern.DOTALL);
	private static final Pattern EMPTY_CHECK_CLIENT = Pattern.compile(
			"checkClientTrusted\\s*\\([^)]*\\)\\s*(?:throws[\\w\\s,.]*?)?\\{\\s*\\}", Pattern.DOTALL);
	// getAcceptedIssuers() returning null or an empty array — the companion of a trust-all
	// TrustManager. Covers the `return null` form, the `new X509Certificate[0]` sized form, and the
	// `new X509Certificate[]{}` empty-array-initializer form (a common trust-all idiom the sized form
	// alone missed). Package-private so a test can assert all three forms fire.
	static final Pattern ACCEPTED_ISSUERS_NULL = Pattern.compile(
			"getAcceptedIssuers\\s*\\(\\s*\\)\\s*\\{\\s*return\\s+(?:null"
					+ "|new\\s+X509Certificate\\s*\\[\\s*0\\s*\\]"
					+ "|new\\s+X509Certificate\\s*\\[\\s*\\]\\s*\\{\\s*\\})", Pattern.DOTALL);

	// The declaration head of a trust-manager callback, up to the ')' of its parameter list. Used to
	// locate the body via balanced-brace matching so we can inspect a NON-empty body that the
	// whitespace-only EMPTY_CHECK_* regexes miss (e.g. "{ return; }", "{ Log.d(...); }").
	private static final Pattern CHECK_SERVER_DECL = Pattern.compile("checkServerTrusted\\s*\\([^)]*\\)");
	private static final Pattern CHECK_CLIENT_DECL = Pattern.compile("checkClientTrusted\\s*\\([^)]*\\)");
	// A body that contains ANY of these is doing (or delegating) real validation, so it is NOT a
	// blanket trust-all: `throw` rejects bad certs; a delegated checkServer/ClientTrusted or a
	// checkValidity/verify call propagates the platform's rejection. Absence of all of them means the
	// callback silently returns for every certificate — the classic non-empty trust-all stub.
	private static final Pattern VALIDATION_SIGNAL = Pattern.compile(
			"\\bthrow\\b|checkServerTrusted|checkClientTrusted|checkValidity|checkTrusted|isTrusted|\\bverify\\s*\\(");

	// Hostname verification that always passes.
	private static final Pattern VERIFY_TRUE = Pattern.compile(
			"\\bverify\\s*\\([^)]*\\)\\s*\\{\\s*return\\s+true\\s*;\\s*\\}", Pattern.DOTALL);
	/**
	 * A desugared lambda hostname verifier that always returns true. d8 lowers
	 * {@code new OkHttpClient.Builder().hostnameVerifier((h, s) -> true)} into an anonymous
	 * {@code HostnameVerifier} whose {@code verify()} body is {@code return X.lambda$m$N(...);} — a
	 * <b>synthetic bridge</b> — and the real {@code return true;} lives in the synthetic
	 * {@code lambda$m$N} method, whose name is never {@code verify}. So {@link #VERIFY_TRUE} matches
	 * neither the bridge nor the synthetic method. This pattern catches the synthetic
	 * {@code lambda$name$index(...)\{ return true; }} method (group 1 = the lambda method name) so the
	 * cross-line block can BIND it to a {@code verify(...)} bridge call — the form-stable signal that the
	 * return-true lambda is actually a HOSTNAME VERIFIER (not an unrelated {@code Predicate.test} lambda
	 * that also desugars to {@code lambda$X$N(){ return true; }}). Without this binding the old block fired
	 * on ANY class-scope {@code return true;} lambda alongside a {@code hostnameVerifier(} installer call,
	 * false-positiving a class that installs a REAL verifier and separately has an unrelated
	 * {@code Predicate<String> p = s -> true} (desugared to the same lambda shape). Package-private for testing.
	 */
	static final Pattern LAMBDA_TRUE = Pattern.compile(
			"(lambda\\$\\w+\\$\\d+)\\s*\\([^)]*\\)\\s*\\{\\s*return\\s+true\\s*;");
	/** A hostname-verifier installer/constructor — class-scope gate for LAMBDA_TRUE. Matches the OkHttp
	 * builder call {@code .hostnameVerifier(} AND a direct {@code new HostnameVerifier} anonymous-class
	 * construction (jadx's form for {@code new HostnameVerifier(){ public boolean verify(...){...} }}) —
	 * both are entry points that wire a lambda verifier in. The gate is a coarse prefilter; the real FP
	 * guard is the {@link #lambdaVerifierBypass} binding (the return-true lambda must be called from a
	 * {@code verify(...)} bridge), so widening the gate to the constructor form does not add FPs.
	 * Package-private for testing. */
	static final Pattern HOSTNAME_VERIFIER_CALL = Pattern.compile("hostnameVerifier\\s*\\(|new\\s+HostnameVerifier\\b");
	/**
	 * A {@code verify(...)} bridge body that delegates to a synthetic {@code lambda$X$N(...)} — jadx's form
	 * for a desugared {@code HostnameVerifier} lambda. The bridge's body is {@code return X.lambda$m$N(...);}
	 * (NOT {@code return true;} — that is {@link #VERIFY_TRUE}), so the only form-stable way to tie a
	 * return-true synthetic lambda to a hostname verifier is to confirm that very lambda method name is
	 * called from a {@code verify(...)} bridge. Captures the lambda method name (group 1) for the binding.
	 * Package-private for the binding test.
	 */
	static final Pattern VERIFY_BRIDGE_LAMBDA = Pattern.compile(
			"verify\\s*\\([^)]*\\)\\s*\\{[^}]*?(lambda\\$\\w+\\$\\d+)\\s*\\(");
	private static final Pattern ALLOW_ALL_VERIFIER = Pattern.compile(
			"ALLOW_ALL_HOSTNAME_VERIFIER|AllowAllHostnameVerifier|NullHostnameVerifier|NoopHostnameVerifier");

	// WebView TLS error suppression: onReceivedSslError handler that proceeds anyway.
	private static final Pattern SSL_ERROR = Pattern.compile("onReceivedSslError");
	/**
	 * Captures the {@code SslErrorHandler} parameter name from an {@code onReceivedSslError(...)} signature
	 * (group 1) so the cross-line block can BIND {@code <handlerName>.proceed(} to it. jadx renames the
	 * param to a type-derived name ({@code sslErrorHandler}/{@code sSLHandler}/{@code handler}) so the name
	 * is not predictable — it must be captured, not hard-coded. Without this binding the old block fired on
	 * ANY class-scope {@code .proceed(} alongside {@code onReceivedSslError} — a class whose handler
	 * correctly calls {@code cancel()} but has an UNRELATED {@code stepper.proceed()} (a step-runner, a
	 * ViewPager, a MediaPlayer) was false-positived {@code webview_ssl_error} high. The binding ensures only
	 * the SAME handler variable proceeding past the TLS error fires. Package-private for the binding test.
	 */
	static final Pattern SSL_ERROR_HANDLER = Pattern.compile(
			"onReceivedSslError\\s*\\([^)]*SslErrorHandler\\s+(\\w+)\\s*[,)]");

	// Setters that wire a custom verifier/socket factory in.
	private static final Pattern SET_VERIFIER = Pattern.compile(
			"setHostnameVerifier\\s*\\(|setDefaultHostnameVerifier\\s*\\(");

	// Context marker so we only treat a bare verify()->true as TLS-related when the class is.
	private static final Pattern TLS_MARKER = Pattern.compile(
			"HostnameVerifier|TrustManager|SSLContext|SSLSocketFactory|X509|javax\\.net\\.ssl|onReceivedSslError");

	@Override
	protected void applyArgs(Map<String, Object> args) {
		this.packageFilter = (String) args.get("package");
		if (args.containsKey("limit") && args.get("limit") != null) {
			this.limit = ((Number) args.get("limit")).intValue();
		}
	}

	@Override
	protected Object execute(JadxDecompiler decompiler) throws Exception {
		List<Map<String, Object>> findings = new ArrayList<>();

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
			if (code == null || code.isEmpty()) {
				continue;
			}
			boolean tlsClass = TLS_MARKER.matcher(code).find();
			scanClass(code, fullName, tlsClass, findings);
		}

		Map<String, Object> data = new LinkedHashMap<>();
		data.put("findings", findings);
		data.put("count", findings.size());
		data.put("truncated", findings.size() >= limit);
		return JsonOutput.ok(data);
	}

	private void scanClass(String code, String cls, boolean tlsClass, List<Map<String, Object>> findings) {
		addMatch(code, EMPTY_CHECK_SERVER, cls, "trust_all_manager", "high",
				"Empty checkServerTrusted() — TrustManager accepts ALL server certificates (MITM)", findings);
		addMatch(code, EMPTY_CHECK_CLIENT, cls, "trust_all_manager", "medium",
				"Empty checkClientTrusted() — client-auth validation disabled", findings);
		addMatch(code, ACCEPTED_ISSUERS_NULL, cls, "trust_all_manager", "high",
				"getAcceptedIssuers() returns null/empty — companion of a trust-all TrustManager", findings);

		// Non-empty but still-trust-all bodies: the callback returns for every cert without throwing
		// or delegating. EMPTY_CHECK_* only catch the whitespace-only "{ }" form; these catch the
		// "{ return; }" / "{ Log.d(...); }" variants that are just as insecure.
		for (int off : nonThrowingTrustBody(code, CHECK_SERVER_DECL)) {
			if (findings.size() >= limit) {
				break;
			}
			findings.add(finding(cls, lineNumberAt(code, off), "trust_all_manager", "high",
					"checkServerTrusted() never throws and does not delegate — TrustManager accepts ALL server certificates (MITM)"));
		}
		for (int off : nonThrowingTrustBody(code, CHECK_CLIENT_DECL)) {
			if (findings.size() >= limit) {
				break;
			}
			findings.add(finding(cls, lineNumberAt(code, off), "trust_all_manager", "medium",
					"checkClientTrusted() never throws and does not delegate — client-auth validation disabled"));
		}

		addMatch(code, ALLOW_ALL_VERIFIER, cls, "hostname_verifier", "high",
				"ALLOW_ALL / AllowAll / Noop hostname verifier — hostname check disabled (MITM)", findings);

		if (tlsClass) {
			addMatch(code, VERIFY_TRUE, cls, "hostname_verifier", "high",
					"HostnameVerifier.verify() unconditionally returns true — hostname check disabled (MITM)", findings);
		}

		// Lambda-form hostname bypass: d8 desugars hostnameVerifier((h,s) -> true) into an anonymous
		// HostnameVerifier whose verify() bridges to a synthetic lambda$m$N method holding the real
		// `return true;`. VERIFY_TRUE sees neither (verify body is the bridge call, synthetic method
		// isn't named verify). We catch the synthetic return-true lambda AND bind it to a verify(...) bridge
		// call — the form-stable signal that the return-true lambda is a HOSTNAME VERIFIER, not an unrelated
		// Predicate.test() lambda (which desugars to the same lambda$X$N(){return true;} shape but is called
		// from a test() bridge, never verify()). Without the binding the old block fired on ANY class-scope
		// return-true lambda alongside a hostnameVerifier( installer — a class installing a REAL verifier and
		// separately having an unrelated `Predicate<String> p = s -> true` was false-positived high. ONE/class.
		if (tlsClass
				&& HOSTNAME_VERIFIER_CALL.matcher(code).find()
				&& lambdaVerifierBypass(code)) {
			Matcher m = LAMBDA_TRUE.matcher(code);
			if (m.find() && findings.size() < limit) {
				findings.add(finding(cls, lineNumberAt(code, m.start()), "hostname_verifier", "high",
						"Lambda hostname verifier unconditionally returns true (desugared to synthetic "
								+ "lambda$m$N, called from the verify() bridge) — hostname check disabled (MITM)"));
			}
		}

		// WebView: onReceivedSslError that proceeds past the error. The handler variable name is captured
		// from the onReceivedSslError(...) signature and bound to <handlerName>.proceed( — so a class whose
		// handler correctly calls cancel() but has an UNRELATED stepper.proceed() / viewPager.proceed() does
		// NOT fire (the .proceed( must be on the SAME SslErrorHandler variable). ONE/class.
		if (findings.size() < limit && sslErrorProceeds(code)) {
			findings.add(finding(cls, lineOf(code, SSL_ERROR.matcher(code)), "webview_ssl_error", "high",
					"onReceivedSslError calls handler.proceed() — WebView ignores invalid TLS certs (MITM)"));
		}
		// Custom verifier installation, only interesting alongside an all-trusting verifier in the class.
		if (findings.size() < limit && SET_VERIFIER.matcher(code).find() && ALLOW_ALL_VERIFIER.matcher(code).find()) {
			findings.add(finding(cls, lineOf(code, SET_VERIFIER.matcher(code)), "verifier_install", "medium",
					"Installs an all-trusting hostname verifier via setHostnameVerifier/setDefaultHostnameVerifier"));
		}
	}

	private void addMatch(String code, Pattern pattern, String cls, String kind, String severity,
			String detail, List<Map<String, Object>> findings) {
		Matcher m = pattern.matcher(code);
		while (m.find() && findings.size() < limit) {
			findings.add(finding(cls, lineNumberAt(code, m.start()), kind, severity, detail));
		}
	}

	/**
	 * True iff a return-true synthetic {@code lambda$X$N} is the body of a {@code verify(...)} bridge — i.e.
	 * the return-true lambda is actually a HostnameVerifier (called from {@code verify}), not an unrelated
	 * {@code Predicate.test} lambda (desugared to the same {@code lambda$X$N(){return true;}} shape but
	 * called from {@code test()}, never {@code verify()}). Mirrors the execute() cross-line binding.
	 * Package-private for testing.
	 */
	static boolean lambdaVerifierBypass(String code) {
		if (code == null || code.isEmpty()) {
			return false;
		}
		Matcher bridge = VERIFY_BRIDGE_LAMBDA.matcher(code);
		while (bridge.find()) {
			String lambdaName = bridge.group(1);
			// The lambda method named `lambdaName` must itself be the return-true synthetic method.
			java.util.regex.Pattern retTrue = java.util.regex.Pattern.compile(
					java.util.regex.Pattern.quote(lambdaName) + "\\s*\\([^)]*\\)\\s*\\{\\s*return\\s+true\\s*;");
			if (retTrue.matcher(code).find()) {
				return true;
			}
		}
		return false;
	}

	/**
	 * True iff an {@code onReceivedSslError(...)} handler variable calls {@code .proceed(} on the SAME
	 * variable captured from the signature — not an unrelated {@code stepper.proceed()} / {@code
	 * viewPager.proceed()} elsewhere in the class. Mirrors the execute() cross-line binding.
	 * Package-private for testing.
	 */
	static boolean sslErrorProceeds(String code) {
		if (code == null || code.isEmpty() || !SSL_ERROR.matcher(code).find()) {
			return false;
		}
		Matcher h = SSL_ERROR_HANDLER.matcher(code);
		while (h.find()) {
			String handlerName = h.group(1);
			java.util.regex.Pattern handlerProceed = java.util.regex.Pattern.compile(
					java.util.regex.Pattern.quote(handlerName) + "\\.proceed\\s*\\(");
			if (handlerProceed.matcher(code).find()) {
				return true;
			}
		}
		return false;
	}

	private static int lineOf(String code, Matcher m) {
		return m.find() ? lineNumberAt(code, m.start()) : -1;
	}

	/** 1-based line number of a character offset. */
	private static int lineNumberAt(String code, int offset) {
		int line = 1;
		int end = Math.min(offset, code.length());
		for (int i = 0; i < end; i++) {
			if (code.charAt(i) == '\n') {
				line++;
			}
		}
		return line;
	}

	/**
	 * Offsets of every {@code check*Trusted} method (matched by {@code decl}) whose body neither
	 * throws nor delegates to a validator — i.e. a non-empty trust-all stub. Whitespace-only bodies
	 * are skipped here because the {@code EMPTY_CHECK_*} regexes already report them, avoiding a
	 * double finding. Package-private so a same-package test can drive it with synthetic sources.
	 *
	 * <p>Also flags a body that <em>appears</em> to validate (it calls checkValidity/verify, hitting
	 * {@link #VALIDATION_SIGNAL}) but wraps the call in a {@code try}/{@code catch} that swallows the
	 * {@code CertificateException} — {@code try { cert.checkValidity(); } catch (CertificateException e) {}}.
	 * jadx optimises a re-throwing {@code catch{throw e}} away (the call is emitted without a catch), so
	 * a body that still has a {@code catch} but no bare {@code throw} is a swallow-and-trust-all. This
	 * catches the "wrote validation, ate the exception" bypass that VALIDATION_SIGNAL alone misreads as safe.
	 */
	static List<Integer> nonThrowingTrustBody(String code, Pattern decl) {
		List<Integer> hits = new ArrayList<>();
		Matcher m = decl.matcher(code);
		while (m.find()) {
			int open = code.indexOf('{', m.end());
			if (open < 0) {
				continue;
			}
			int close = matchBrace(code, open);
			if (close < 0) {
				continue;
			}
			String body = code.substring(open + 1, close);
			if (body.trim().isEmpty()) {
				continue; // handled by EMPTY_CHECK_*; don't double-report
			}
			if (!VALIDATION_SIGNAL.matcher(body).find()) {
				hits.add(m.start());
				continue;
			}
			// Has a validation signal — but if the signal call sits inside a try whose catch swallows
			// the CertificateException (catch present, the catch block has NO throw), the "validation"
			// never rejects. The throw check is scoped to the CATCH BLOCK (not the whole body): a body
			// that has an UNRELATED throw outside the catch — e.g. a null-argument guard
			// `if (chain == null) throw new IllegalArgumentException();` before the try — must NOT mask a
			// swallow catch. Only a throw INSIDE the catch block (a re-throw) means rejection propagates.
			// (42nd audit dim: the old whole-body BARE_THROW check misread swallow+unrelated-throw as safe.)
			if (CATCH_PRESENT.matcher(body).find() && !CATCH_HAS_THROW.matcher(body).find()) {
				hits.add(m.start());
			}
		}
		return hits;
	}

	/** A {@code catch} clause in the body — signals an exception is being handled (possibly swallowed). */
	private static final Pattern CATCH_PRESENT = Pattern.compile("\\bcatch\\s*\\(");
	/**
	 * A {@code throw} statement INSIDE a catch block — its presence means the catch re-rejects (not a
	 * swallow). Scoped to the catch block (not the whole body) so an UNRELATED throw outside the catch
	 * (e.g. a null-argument guard) does not mask a swallow catch. Matches jadx's catch form
	 * {@code catch (Type e) { ... throw ... }} up to the catch block's closing brace (no nested {@code {}}
	 * in the simple trust-manager bodies this scans). Package-private for testing (42nd audit dim).
	 */
	static final Pattern CATCH_HAS_THROW = Pattern.compile(
			"\\bcatch\\s*\\([^)]*\\)\\s*\\{[^{}]*\\bthrow\\b");

	/**
	 * Index of the {@code '}'} matching the {@code '{'} at {@code openIdx}, honoring string, char,
	 * and comment context so a brace inside a literal or comment does not throw off the depth count.
	 * Returns -1 if unbalanced. Package-private for testing.
	 */
	static int matchBrace(String s, int openIdx) {
		int depth = 0;
		boolean inStr = false, inChar = false, inLine = false, inBlock = false;
		for (int i = openIdx; i < s.length(); i++) {
			char c = s.charAt(i);
			char n = i + 1 < s.length() ? s.charAt(i + 1) : '\0';
			if (inLine) {
				if (c == '\n') {
					inLine = false;
				}
			} else if (inBlock) {
				if (c == '*' && n == '/') {
					inBlock = false;
					i++;
				}
			} else if (inStr) {
				if (c == '\\') {
					i++;
				} else if (c == '"') {
					inStr = false;
				}
			} else if (inChar) {
				if (c == '\\') {
					i++;
				} else if (c == '\'') {
					inChar = false;
				}
			} else if (c == '/' && n == '/') {
				inLine = true;
				i++;
			} else if (c == '/' && n == '*') {
				inBlock = true;
				i++;
			} else if (c == '"') {
				inStr = true;
			} else if (c == '\'') {
				inChar = true;
			} else if (c == '{') {
				depth++;
			} else if (c == '}') {
				depth--;
				if (depth == 0) {
					return i;
				}
			}
		}
		return -1;
	}

	private static Map<String, Object> finding(String cls, int line, String kind, String severity, String detail) {
		Map<String, Object> f = new LinkedHashMap<>();
		f.put("kind", kind);
		f.put("severity", severity);
		f.put("className", cls);
		f.put("lineNumber", line);
		f.put("detail", detail);
		return f;
	}

	@Override
	protected String getDaemonCommandName() {
		return "ssl-scan";
	}

	@Override
	protected Map<String, Object> buildDaemonArgs() {
		Map<String, Object> args = new HashMap<>();
		if (packageFilter != null) {
			args.put("package", packageFilter);
		}
		args.put("limit", limit);
		return args;
	}
}
