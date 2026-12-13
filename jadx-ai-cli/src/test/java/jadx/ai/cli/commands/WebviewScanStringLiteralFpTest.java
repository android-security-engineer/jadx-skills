package jadx.ai.cli.commands;

import java.util.regex.Pattern;

import org.junit.jupiter.api.Test;

import jadx.ai.cli.util.CodeScanUtil;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Guards the 82nd audit dimension (string-literal-FP family, 15th candidate, FP subtype, mixed-rule):
 * {@link WebviewScanCommand}'s per-line RULES used bare {@code rule.pattern.matcher(line).find()}, so the 9
 * CODE-form rules — method-call sinks like {@code addJavascriptInterface(} / {@code setAllowFileAccess(true)}
 * / {@code setJavaScriptEnabled(true)} / {@code setMixedContentMode(0)} / {@code addWebMessageListener(} /
 * {@code setAcceptThirdPartyCookies(...,true)} / {@code CookieManager.getInstance().getCookie} — matched the
 * sink token INSIDE a STRING LITERAL, FP'ing findings (incl. {@code jsBridgeExposed=true}) where NO real
 * WebView API call exists. (The 76th-dim fix already routed the class-level {@code hasSslBypass} through
 * {@link CodeScanUtil}; the per-line RULES were still bare {@code .find()}.)
 *
 * <p><b>Root cause.</b> jadx preserves string-literal values (verified vs real javac→d8→jadx). A class with
 * NO real WebView call but a marker token (so the {@code WEBVIEW_MARKER} gate admits it) and doc strings like
 * {@code "do not call addJavascriptInterface(obj, name) — RCE risk"} / {@code "setAllowFileAccess(true) in
 * production"} / {@code "setMixedContentMode(0) allows mixed content"} satisfied the CODE-form arms (the
 * sink text matched inside the string) → 9 findings FP'd AND {@code jsBridgeExposed=true} (the
 * {@code sawJsEnabled && sawJsInterface} combiner fired on two string-literal FP lines). Verified vs paired
 * probe/ctrl: identical class body (marker token, no real call), only the doc strings differed — the probe
 * (doc strings with sink tokens) reported 9 FP + jsBridgeExposed=true; the ctrl (reworded doc strings) 0.
 *
 * <p><b>Fix.</b> The {@link WebviewScanCommand.Rule} inner class gains a {@code boolean codeSink} flag +
 * {@code matches(line)} helper routing codeSink=true rules through
 * {@link CodeScanUtil#sinkOutsideStringLiteral}; codeSink=false (default) keeps plain {@code .find()}.
 * The 9 CODE-form rules → codeSink=true. The 3 string-VALUE rules ({@code loadUrl("http://},
 * {@code loadUrl("javascript:}, {@code loadData(...http://}) STAY codeSink=false: they key on the URL/scheme
 * string-literal VALUE being loaded (verified vs real javac→d8→jadx: a real {@code webView.loadUrl("http://…")}
 * decompiles with {@code "http://} INSIDE the string literal) — stripping strings would FN a real cleartext/js
 * load (same algorithm-string-value trap as unsafe-encryption DES_USAGE 80th / command-injection SHELL/SU 68th).
 * The doc-string FP does NOT arise for these because a sink nested inside an outer string has its inner {@code "}
 * escaped to {@code \"}, breaking the regex's required {@code "} (verified — the probe's DOC10/DOC11 did NOT
 * fire cleartext_load/js_loadurl).
 */
class WebviewScanStringLiteralFpTest {

	// CODE-form rules (the 9 codeSink=true arms), exercised via their source Patterns.
	private static final Pattern JS_INTERFACE = Pattern.compile("addJavascriptInterface\\s*\\(");
	private static final Pattern FILE_ACCESS = Pattern.compile("setAllowFileAccess\\s*\\(\\s*true\\s*\\)");
	private static final Pattern UNIVERSAL_FILE_ACCESS =
			Pattern.compile("setAllowUniversalAccessFromFileURLs\\s*\\(\\s*true\\s*\\)");
	private static final Pattern JAVASCRIPT_ENABLED = Pattern.compile("setJavaScriptEnabled\\s*\\(\\s*true\\s*\\)");
	private static final Pattern WEBVIEW_DEBUG =
			Pattern.compile("setWebContentsDebuggingEnabled\\s*\\(\\s*true\\s*\\)");
	private static final Pattern SAVE_PASSWORD = Pattern.compile("setSavePassword\\s*\\(\\s*true\\s*\\)");
	private static final Pattern THIRD_PARTY_COOKIE = WebviewScanCommand.THIRD_PARTY_COOKIE;
	private static final Pattern WEB_MESSAGE_LISTENER = WebviewScanCommand.WEB_MESSAGE_LISTENER;
	private static final Pattern MIXED_CONTENT = WebviewScanCommand.MIXED_CONTENT_ALWAYS_ALLOW;

	// string-VALUE rules (the 3 codeSink=false arms).
	private static final Pattern CLEARTEXT_LOAD = Pattern.compile("loadUrl\\s*\\(\\s*\"http://");
	private static final Pattern JS_LOAD_URL = WebviewScanCommand.JS_LOAD_URL;

	// --- CODE-form rules: a sink token inside a doc string must NOT fire (FP fix) ---

	@Test
	void addJavascriptInterfaceInDocStringDoesNotFire() {
		assertFalse(CodeScanUtil.sinkOutsideStringLiteral(
				"private static final String NOTE = \"do not call addJavascriptInterface(obj, name) — RCE risk\";",
				JS_INTERFACE),
				"a doc-string addJavascriptInterface( mention must NOT fire js_interface (was a high FP)");
	}

	@Test
	void setAllowFileAccessTrueInDocStringDoesNotFire() {
		assertFalse(CodeScanUtil.sinkOutsideStringLiteral(
				"String note = \"avoid setAllowFileAccess(true) in production\";", FILE_ACCESS),
				"a doc-string setAllowFileAccess(true) mention must NOT fire file_access");
	}

	@Test
	void setAllowUniversalAccessInDocStringDoesNotFire() {
		assertFalse(CodeScanUtil.sinkOutsideStringLiteral(
				"String note = \"setAllowUniversalAccessFromFileURLs(true) is a UXSS vector\";",
				UNIVERSAL_FILE_ACCESS),
				"a doc-string setAllowUniversalAccessFromFileURLs(true) mention must NOT fire universal_file_access");
	}

	@Test
	void setJavaScriptEnabledInDocStringDoesNotFire() {
		assertFalse(CodeScanUtil.sinkOutsideStringLiteral(
				"String note = \"setJavaScriptEnabled(true) enables JS\";", JAVASCRIPT_ENABLED),
				"a doc-string setJavaScriptEnabled(true) mention must NOT fire javascript_enabled");
	}

	@Test
	void setWebContentsDebuggingInDocStringDoesNotFire() {
		assertFalse(CodeScanUtil.sinkOutsideStringLiteral(
				"String note = \"setWebContentsDebuggingEnabled(true) leaks\";", WEBVIEW_DEBUG),
				"a doc-string setWebContentsDebuggingEnabled(true) mention must NOT fire webview_debug");
	}

	@Test
	void setSavePasswordInDocStringDoesNotFire() {
		assertFalse(CodeScanUtil.sinkOutsideStringLiteral(
				"String note = \"setSavePassword(true) is deprecated\";", SAVE_PASSWORD),
				"a doc-string setSavePassword(true) mention must NOT fire save_password");
	}

	@Test
	void setAcceptThirdPartyCookiesInDocStringDoesNotFire() {
		assertFalse(CodeScanUtil.sinkOutsideStringLiteral(
				"String note = \"setAcceptThirdPartyCookies(webView, true) leaks cookies\";", THIRD_PARTY_COOKIE),
				"a doc-string setAcceptThirdPartyCookies(...,true) mention must NOT fire third_party_cookie");
	}

	@Test
	void addWebMessageListenerInDocStringDoesNotFire() {
		assertFalse(CodeScanUtil.sinkOutsideStringLiteral(
				"String note = \"addWebMessageListener(...) is the modern bridge\";", WEB_MESSAGE_LISTENER),
				"a doc-string addWebMessageListener( mention must NOT fire web_message_listener");
	}

	@Test
	void setMixedContentModeZeroInDocStringDoesNotFire() {
		assertFalse(CodeScanUtil.sinkOutsideStringLiteral(
				"String note = \"setMixedContentMode(0) allows mixed content\";", MIXED_CONTENT),
				"a doc-string setMixedContentMode(0) mention must NOT fire mixed_content");
	}

	// --- CODE-form rules: a real call in CODE still fires (no regression) ---

	@Test
	void realAddJavascriptInterfaceCallFires() {
		assertTrue(CodeScanUtil.sinkOutsideStringLiteral(
				"webView.addJavascriptInterface(new Object(), \"name\");", JS_INTERFACE),
				"a real addJavascriptInterface(...) call must fire js_interface (in code)");
	}

	@Test
	void realSetAllowFileAccessCallFires() {
		assertTrue(CodeScanUtil.sinkOutsideStringLiteral(
				"webView.getSettings().setAllowFileAccess(true);", FILE_ACCESS),
				"a real setAllowFileAccess(true) call must fire file_access (in code)");
	}

	@Test
	void realSetMixedContentModeZeroCallFires() {
		assertTrue(CodeScanUtil.sinkOutsideStringLiteral(
				"webView.getSettings().setMixedContentMode(0);", MIXED_CONTENT),
				"a real setMixedContentMode(0) call must fire mixed_content (in code)");
	}

	@Test
	void realSetAcceptThirdPartyCookiesCallFires() {
		assertTrue(CodeScanUtil.sinkOutsideStringLiteral(
				"CookieManager.getInstance().setAcceptThirdPartyCookies(webView, true);", THIRD_PARTY_COOKIE),
				"a real setAcceptThirdPartyCookies(webView, true) call must fire third_party_cookie (in code)");
	}

	@Test
	void realCookieReadCallFires() {
		Pattern cookieRead = WebviewScanCommand.COOKIE_READ;
		assertTrue(CodeScanUtil.sinkOutsideStringLiteral(
				"String c = CookieManager.getInstance().getCookie(url);", cookieRead),
				"a real CookieManager.getInstance().getCookie call must fire cookie_read (in code)");
	}

	@Test
	void realAddWebMessageListenerCallFires() {
		assertTrue(CodeScanUtil.sinkOutsideStringLiteral(
				"webView.addWebMessageListener(new WebMessageListener() {});", WEB_MESSAGE_LISTENER),
				"a real addWebMessageListener(...) call must fire web_message_listener (in code)");
	}

	// --- string-VALUE rules: the URL/scheme VALUE must stay plain find (FN trap) ---

	@Test
	void cleartextLoadUrlRequiresPlainFind() {
		// A real webView.loadUrl("http://example.com") decompiles with "http:// INSIDE the string literal.
		// The cleartext_load rule (plain find) MUST match it; sinkOutsideStringLiteral would strip the string
		// and FN a real cleartext load (the string-VALUE trap from command-injection 68th / unsafe-encryption 80th).
		String decompiled = "webView.loadUrl(\"http://example.com\");";
		assertTrue(CLEARTEXT_LOAD.matcher(decompiled).find(),
				"cleartext_load (plain find) must match \"http:// inside the string literal of a real load");
		assertFalse(CodeScanUtil.sinkOutsideStringLiteral(decompiled, CLEARTEXT_LOAD),
				"if cleartext_load were codeSink, stripping strings would FN a real cleartext load — proving it "
						+ "MUST stay plain find");
	}

	@Test
	void jsLoadUrlRequiresPlainFind() {
		String decompiled = "webView.loadUrl(\"javascript:alert(1)\");";
		assertTrue(JS_LOAD_URL.matcher(decompiled).find(),
				"js_loadurl (plain find) must match \"javascript: inside the string literal of a real load");
		assertFalse(CodeScanUtil.sinkOutsideStringLiteral(decompiled, JS_LOAD_URL),
				"if js_loadurl were codeSink, stripping strings would FN a real js-injection load — proving it "
						+ "MUST stay plain find");
	}

	@Test
	void nestedEscapedUrlInDocStringDoesNotFirePlainFind() {
		// A sink nested INSIDE an outer string literal has its inner " escaped to \" — the \" before http://
		// breaks the regex's required " after loadUrl(, so plain find correctly does NOT FP on the doc string.
		// (Verified vs real javac→d8→jadx: jadx escapes nested quotes as \".)
		String docString = "private static final String NOTE = \"loadUrl(\\\"http://example.com\\\") is cleartext\";";
		assertFalse(CLEARTEXT_LOAD.matcher(docString).find(),
				"a nested-escaped loadUrl(\\\"http://…) in a doc string must NOT fire cleartext_load (the \\\" "
						+ "breaks the regex — the rule is naturally FP-safe for nested strings)");
		assertFalse(JS_LOAD_URL.matcher(docString).find(),
				"a nested-escaped loadUrl(\\\"javascript:…) in a doc string must NOT fire js_loadurl");
	}

	// --- Null / edge robustness ---

	@Test
	void nullOrEmptyDoesNotFire() {
		assertFalse(CodeScanUtil.sinkOutsideStringLiteral(null, JS_INTERFACE),
				"null line must not fire (robustness)");
		assertFalse(CodeScanUtil.sinkOutsideStringLiteral("", JS_INTERFACE),
				"empty line must not fire");
		assertFalse(CodeScanUtil.sinkOutsideStringLiteral("int x = 1;", JS_INTERFACE),
				"a line with no WebView API must not fire");
	}
}
