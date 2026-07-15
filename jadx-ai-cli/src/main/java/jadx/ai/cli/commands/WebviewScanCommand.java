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
 * Scans decompiled code for dangerous {@code WebView} configuration — the web-attack-surface class
 * of Android vulnerability (UXSS, local-file theft, JS→Java RCE, cleartext content). Distinct from
 * {@link NativeBridgeIndexCommand}, which only <em>enumerates</em> JS bridges; this command flags
 * the <em>misconfigured settings</em> that make a bridge (or the WebView itself) exploitable.
 * Native: reads jadx's parsed model, no external tool. Per-call detections over {@code WebSettings}
 * and {@code WebView}:
 * <ul>
 *   <li>{@code setAllowUniversalAccessFromFileURLs(true)} / {@code setAllowFileAccessFromFileURLs(true)}
 *       — UXSS, cross-origin local-file reads (high)</li>
 *   <li>{@code addJavascriptInterface(...)} — JS can call into Java
 *       (RCE pre-API17, still risky)</li>
 *   <li>{@code addWebMessageListener(...)} / {@code WebMessageListener} — modern two-way JS bridge
 *       (post-API-23 replacement for addJavascriptInterface); unverified origin → native method call</li>
 *   <li>{@code setAcceptThirdPartyCookies(true)} / {@code setAcceptCookie(true)} +
 *       {@code CookieManager.getCookie} — session-cookie exfiltration to web content (CWE-1004)</li>
 *   <li>{@code setAllowFileAccess(true)} / {@code setAllowContentAccess(true)} — file:// and content://
 *       reachable from web content</li>
 *   <li>{@code setMixedContentMode(MIXED_CONTENT_ALWAYS_ALLOW)} — https page may load http resources
 *       (jadx decompiles the constant to literal {@code 0}; the rule matches {@code setMixedContentMode(0)})</li>
 *   <li>{@code onReceivedSslError → handler.proceed()} — accepts any invalid TLS cert (trivial MITM, high)</li>
 *   <li>{@code setWebContentsDebuggingEnabled(true)} — remote debugging left on in production</li>
 *   <li>{@code setSavePassword(true)} — deprecated insecure credential storage</li>
 *   <li>{@code loadUrl("javascript:...")} — script injection / UXSS (WebView runs a javascript: URL)</li>
 *   <li>{@code loadUrl("http://...")} / {@code loadData} over cleartext</li>
 * </ul>
 */
@Command(name = "webview-scan",
		description = "Scan code for dangerous WebView configuration (file-URL access, JS bridges incl. addWebMessageListener, third-party cookie theft, mixed content (setMixedContentMode(0)), javascript: URL injection, debugging, SSL bypass)")
public class WebviewScanCommand extends AbstractCommand {

	@Option(names = { "-p", "--package" }, description = "Only scan classes under this package prefix")
	protected String packageFilter;

	@Option(names = { "--limit" }, description = "Maximum number of findings", defaultValue = "300")
	protected int limit = 300;

	/**
	 * Modern two-way JS bridge — the post-API-23 replacement for {@code addJavascriptInterface}. Bypasses
	 * the js_interface rule, so a WebView that migrated to WebMessageListener looked clean. Unverified
	 * {@code allowedOriginRules}/{@code isOriginAllowed} lets any page call native methods. Package-private
	 * for testing.
	 */
	static final Pattern WEB_MESSAGE_LISTENER = Pattern.compile(
			"addWebMessageListener\\s*\\(|WebViewCompat\\.addWebMessageListener\\s*\\(|WebMessageListener|onPostMessage\\s*\\(\\s*WebMessage");

	/**
	 * WebView (third-party) cookie acceptance — combined with {@link #COOKIE_READ}, web content can
	 * exfiltrate the host app's session cookies (account takeover, CWE-1004). The {@code true} arg may
	 * follow the receiver ({@code setAcceptThirdPartyCookies(webView, true)}), so the sink is bounded by
	 * {@code [^;]*?} up to {@code true} (not the next {@code ;}) — same widening as the SQL/exec dynamic-arg
	 * rules. Package-private for testing.
	 */
	static final Pattern THIRD_PARTY_COOKIE = Pattern.compile(
			"setAcceptThirdPartyCookies\\s*\\([^;]*?true|setAcceptCookie\\s*\\(\\s*true\\s*\\)");

	/** Reads the WebView cookie jar; risky if exposed to untrusted web content. Package-private for testing. */
	static final Pattern COOKIE_READ = Pattern.compile(
			"CookieManager\\.getInstance\\s*\\(\\s*\\)\\s*\\.getCookie");

	/**
	 * {@code setMixedContentMode(MIXED_CONTENT_ALWAYS_ALLOW)} — https pages may load http resources (MITM).
	 * The old rule matched the {@code MIXED_CONTENT_ALWAYS_ALLOW} identifier, but {@code WebSettings}
	 * interface constants are compile-time-folded to integer literals in the bytecode; jadx therefore
	 * decompiles the call as {@code setMixedContentMode(0)} (value 0 == ALWAYS_ALLOW), with NO identifier,
	 * so the old pattern never matched any real input. Now matches the literal value 0. Package-private
	 * for testing.
	 */
	static final Pattern MIXED_CONTENT_ALWAYS_ALLOW = Pattern.compile(
			"setMixedContentMode\\s*\\(\\s*0\\s*\\)");

	/**
	 * {@code loadUrl("javascript:...")} — the WebView loads a {@code javascript:} URL, i.e. directly
	 * injects and runs a script string in the loaded page's origin (script injection / UXSS). The
	 * cleartext-load rules only covered the {@code http://} scheme; the {@code javascript:} scheme — the
	 * most common WebView JS-injection surface — was missed. Package-private for testing. STAYS codeSink=false:
	 * it keys on the string-literal VALUE {@code "javascript:} (verified vs real javac→d8→jadx: a real
	 * {@code webView.loadUrl("javascript:alert(1)")} decompiles with {@code "javascript:} INSIDE the string
	 * literal) — stripping strings would FN a real js-injection load (82nd audit dim).
	 */
	static final Pattern JS_LOAD_URL = Pattern.compile("loadUrl\\s*\\(\\s*\"javascript:");

	// Each rule: a single-line pattern, a kind, a severity, a human detail, and a codeSink flag.
	private static final class Rule {
		final Pattern pattern;
		final String kind;
		final String severity;
		final String detail;
		/** True if this rule's arms are CODE-form tokens (method calls w/ {@code true}/{@code 0} args,
		 *  identifiers) that must be matched OUTSIDE string literals (82nd audit dim). False for rules that
		 *  key on a string-literal VALUE (e.g. {@code "http://}, {@code "javascript:} — the URL/scheme is the
		 *  string being loaded) — those must keep a plain {@code find()} because stripping strings would
		 *  swallow the real match (FN). */
		final boolean codeSink;
		Rule(Pattern pattern, String kind, String severity, String detail) {
			this(pattern, kind, severity, detail, false);
		}
		Rule(Pattern pattern, String kind, String severity, String detail, boolean codeSink) {
			this.pattern = pattern;
			this.kind = kind;
			this.severity = severity;
			this.detail = detail;
			this.codeSink = codeSink;
		}
		Rule(String regex, String kind, String severity, String detail) {
			this(Pattern.compile(regex), kind, severity, detail, false);
		}
		Rule(String regex, String kind, String severity, String detail, boolean codeSink) {
			this(Pattern.compile(regex), kind, severity, detail, codeSink);
		}
		/** True if this rule fires on {@code line}. codeSink rules match CODE spans only (string literals
		 *  excluded); string-VALUE rules match the whole line. */
		boolean matches(String line) {
			return codeSink
					? jadx.ai.cli.util.CodeScanUtil.sinkOutsideStringLiteral(line, pattern)
					: pattern.matcher(line).find();
		}
	}

	private static final List<Rule> RULES = List.of(
			// The 9 CODE-form rules (82nd audit dim): every arm is a method call w/ a literal true/0 arg or an
			// identifier — matched OUTSIDE string literals (codeSink=true). A doc string like
			// "do not call addJavascriptInterface(obj, name)" FP'd js_interface/high on the string-literal
			// line; routing through sinkOutsideStringLiteral drops the FP while a real call (in CODE) still
			// fires. Verified vs real javac→d8→jadx probe/ctrl/TP E2E.
			new Rule("setAllowUniversalAccessFromFileURLs\\s*\\(\\s*true\\s*\\)", "universal_file_access", "high",
					"setAllowUniversalAccessFromFileURLs(true) — file:// content gets universal cross-origin access (UXSS)",
					true),
			new Rule("setAllowFileAccessFromFileURLs\\s*\\(\\s*true\\s*\\)", "file_url_access", "high",
					"setAllowFileAccessFromFileURLs(true) — file:// content can read other local files", true),
			new Rule("setAllowFileAccess\\s*\\(\\s*true\\s*\\)", "file_access", "medium",
					"setAllowFileAccess(true) — WebView can load file:// URLs", true),
			new Rule("setAllowContentAccess\\s*\\(\\s*true\\s*\\)", "content_access", "low",
					"setAllowContentAccess(true) — WebView can load content:// URLs", true),
			new Rule("addJavascriptInterface\\s*\\(", "js_interface", "high",
					"addJavascriptInterface(...) — exposes a Java object to JavaScript (RCE risk, esp. pre-API17)",
					true),
			new Rule(WEB_MESSAGE_LISTENER, "web_message_listener", "medium",
					"WebMessageListener / addWebMessageListener — modern two-way JS bridge (the post-API-23 " +
							"replacement for addJavascriptInterface); bypasses the js_interface rule. Verify " +
							"allowedOriginRules / isOriginAllowed — an unverified origin lets any page call native methods",
					true),
			new Rule(THIRD_PARTY_COOKIE, "third_party_cookie", "high",
					"setAcceptThirdPartyCookies(true) / setAcceptCookie(true) — WebView accepts (third-party) " +
							"cookies; combined with CookieManager.getCookie a malicious/injected page can exfiltrate " +
							"the host app's session cookies (incl. httpOnly http cookies) — account takeover (CWE-1004)",
					true),
			new Rule(COOKIE_READ, "cookie_read", "medium",
					"CookieManager.getInstance().getCookie(...) — reads the WebView cookie jar; if cookies are " +
							"exposed to untrusted web content (JS enabled, third-party cookies accepted) the session " +
							"can be stolen. Review where the returned cookie string is sent", true),
			new Rule("setJavaScriptEnabled\\s*\\(\\s*true\\s*\\)", "javascript_enabled", "info",
					"setJavaScriptEnabled(true) — JS execution enabled (risk multiplier for the findings above)",
					true),
			new Rule(MIXED_CONTENT_ALWAYS_ALLOW, "mixed_content", "high",
					"setMixedContentMode(MIXED_CONTENT_ALWAYS_ALLOW) — https pages may load http resources (MITM). "
							+ "Note: the MIXED_CONTENT_ALWAYS_ALLOW constant compiles to literal 0, so jadx emits "
							+ "setMixedContentMode(0)", true),
			new Rule(JS_LOAD_URL, "js_loadurl", "medium",
					"loadUrl(\"javascript:...\") — WebView loads a javascript: URL, directly injecting and running "
							+ "a script string in the loaded page's origin (script injection / UXSS)"),
			new Rule("setWebContentsDebuggingEnabled\\s*\\(\\s*true\\s*\\)", "webview_debug", "medium",
					"setWebContentsDebuggingEnabled(true) — remote WebView debugging enabled", true),
			new Rule("setSavePassword\\s*\\(\\s*true\\s*\\)", "save_password", "medium",
					"setSavePassword(true) — deprecated insecure WebView credential storage", true),
			// The 3 string-VALUE rules STAY codeSink=false: they key on the URL/scheme string-literal VALUE
			// ("http://, "javascript:) being loaded — the match lives INSIDE the string literal of a real call.
			// Stripping strings would FN a real cleartext/js load (verified vs real javac→d8→jadx: a real
			// webView.loadUrl("http://example.com") decompiles with "http:// INSIDE the string literal; TP fires
			// via plain find, would FN via sinkOutsideStrings). The doc-string FP does NOT arise for these:
			// a sink nested in an outer string has its inner " escaped to \", which breaks the regex's
			// required " (verified — FpFn2 DOC10/DOC11 did NOT fire cleartext_load/js_loadurl).
			new Rule("loadUrl\\s*\\(\\s*\"http://", "cleartext_load", "medium",
					"loadUrl(\"http://...\") — WebView loads cleartext content"),
			new Rule("loadData(WithBaseURL)?\\s*\\([^)]*http://", "cleartext_load", "low",
					"loadData over a cleartext http base URL"));

	// Only scan classes that actually touch WebView, to keep results focused. Includes CookieManager:
	// a session/cookie-manager class that reads the WebView cookie jar via
	// CookieManager.getInstance().getCookie(url) — to forward over its own network stack or log — has no
	// WebView/WebSettings/WebViewClient/WebChromeClient token, so without CookieManager here the class is
	// skipped at the gate and the cookie_read rule never fires. Package-private for testing.
	static final Pattern WEBVIEW_MARKER = Pattern.compile(
			"WebView|WebSettings|WebViewClient|WebChromeClient|CookieManager");

	// Class-level (multi-line) signal: an onReceivedSslError override that calls handler.proceed()
	// accepts ANY invalid TLS certificate — trivial MITM. The method signature and the proceed()
	// call sit on different lines, so the per-line rules above can't express it. The handler variable
	// name is captured from the onReceivedSslError(...) signature (jadx renames it to a type-derived
	// name) and bound to <handlerName>.proceed( so an UNRELATED stepper.proceed()/viewPager.proceed()
	// elsewhere in the class does not false-positive (31st audit dim). Package-private for testing.
	static final Pattern SSL_ERROR_HANDLER = Pattern.compile(
			"onReceivedSslError\\s*\\([^)]*SslErrorHandler\\s+(\\w+)\\s*[,)]");

	/**
	 * A REAL {@code onReceivedSslError} token — CODE-sink, matched OUTSIDE string literals. Package-private
	 * for testing (76th audit dim). {@code hasSslBypass} gate 1 used {@code code.contains("onReceivedSslError")}
	 * — a bare substring match that ALSO matched a string literal like a doc string
	 * {@code "override onReceivedSslError(WebView, SslErrorHandler handler, ...) and call handler.proceed()"}
	 * (verified vs real javac→d8→jadx: jadx preserves string-literal values). Combined with gate 2
	 * ({@link #SSL_ERROR_HANDLER}) and gate 3 ({@code <handlerName>.proceed(}) ALSO being bare finds, a class
	 * with NO real override but such a doc string FP'd {@code ssl_error_ignored}/high (same shape as
	 * command-injection 68th / webview-url 69th / serialization 70th / entrypoint 75th — the FP subtype).
	 */
	static final Pattern ON_RECEIVED_SSL_ERROR = Pattern.compile("onReceivedSslError");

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
		boolean sawJsEnabled = false;
		boolean sawJsInterface = false;
		boolean sawSslBypass = false;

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
			if (code == null || code.isEmpty() || !WEBVIEW_MARKER.matcher(code).find()) {
				continue;
			}

			String[] lines = code.split("\n", -1);
			for (int i = 0; i < lines.length && findings.size() < limit; i++) {
				String line = lines[i];
				for (Rule rule : RULES) {
					if (rule.matches(line)) {
						if ("javascript_enabled".equals(rule.kind)) {
							sawJsEnabled = true;
						}
						if ("js_interface".equals(rule.kind)) {
							sawJsInterface = true;
						}
						findings.add(finding(fullName, i + 1, rule.kind, rule.severity, rule.detail));
						if (findings.size() >= limit) {
							break;
						}
					}
				}
			}

			// Class-level: onReceivedSslError override that proceeds past a cert error (spans lines).
			if (findings.size() < limit && hasSslBypass(code)) {
				findings.add(finding(fullName, lineOf(lines, ".proceed("), "ssl_error_ignored", "high",
						"onReceivedSslError calls handler.proceed() — accepts ANY invalid TLS certificate "
								+ "(trivial MITM); validate the chain and call handler.cancel() on error"));
				sawSslBypass = true;
			}
		}

		Map<String, Object> data = new LinkedHashMap<>();
		data.put("findings", findings);
		data.put("count", findings.size());
		// The classic JS-bridge RCE precondition: JS enabled AND a Java object exposed to it.
		data.put("jsBridgeExposed", sawJsEnabled && sawJsInterface);
		// TLS validation defeated in a WebViewClient — MITM regardless of the app's other pinning.
		data.put("sslValidationDisabled", sawSslBypass);
		data.put("truncated", findings.size() >= limit);
		return JsonOutput.ok(data);
	}

	/**
	 * True if a class overrides {@code onReceivedSslError} and the SAME captured handler variable calls
	 * {@code .proceed(} — the blind-accept-any-cert pattern. The handler name is captured from the
	 * {@code onReceivedSslError(..., SslErrorHandler <name>, ...)} signature (jadx renames it), so an
	 * UNRELATED {@code stepper.proceed()} / {@code viewPager.proceed()} elsewhere in the class does NOT
	 * fire — only the captured handler variable proceeding past the TLS error is a real bypass. A correct
	 * handler that calls {@code cancel()} never matches (cancel != proceed). Package-private for testing.
	 */
	static boolean hasSslBypass(String code) {
		// Gate 1: onReceivedSslError matched OUTSIDE string literals (76th audit dim). The old
		// code.contains("onReceivedSslError") bare-substring gate ALSO matched a doc string mentioning the
		// method, and combined with gates 2/3 (also bare finds) a class with NO real override but such a doc
		// string FP'd ssl_error_ignored/high (same shape as command-injection 68th / serialization 70th).
		if (code == null || !jadx.ai.cli.util.CodeScanUtil.sinkOutsideStrings(code, ON_RECEIVED_SSL_ERROR)) {
			return false;
		}
		// Gate 2: a REAL onReceivedSslError(...SslErrorHandler <name>...) signature in a CODE span. The
		// bare SSL_ERROR_HANDLER.matcher(code).find() also matched the signature inside a doc string.
		if (!jadx.ai.cli.util.CodeScanUtil.sinkOutsideStrings(code, SSL_ERROR_HANDLER)) {
			return false;
		}
		java.util.regex.Matcher h = SSL_ERROR_HANDLER.matcher(code);
		while (h.find()) {
			String handlerName = h.group(1);
			java.util.regex.Pattern handlerProceed = java.util.regex.Pattern.compile(
					java.util.regex.Pattern.quote(handlerName) + "\\.proceed\\s*\\(");
			// Gate 3: <handlerName>.proceed( matched OUTSIDE string literals — a real proceed() call on the
			// captured handler, not a doc-string mention.
			if (jadx.ai.cli.util.CodeScanUtil.sinkOutsideStrings(code, handlerProceed)) {
				return true;
			}
		}
		return false;
	}

	/** 1-based line number of the first line containing {@code needle}, or 0 if none. */
	private static int lineOf(String[] lines, String needle) {
		for (int i = 0; i < lines.length; i++) {
			if (lines[i].contains(needle)) {
				return i + 1;
			}
		}
		return 0;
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
		return "webview-scan";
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
