package jadx.ai.cli.commands;

import java.util.regex.Pattern;

import org.junit.jupiter.api.Test;

import jadx.ai.cli.util.CodeScanUtil;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Guards the 76th audit dimension (string-literal-FP family, 9th candidate, FP subtype, multi-gate):
 * {@link WebviewScanCommand#hasSslBypass(String)} used three bare-substring / {@code Pattern.find()} gates
 * — {@code code.contains("onReceivedSslError")}, {@link WebviewScanCommand#SSL_ERROR_HANDLER}, and a
 * dynamic {@code <handlerName>.proceed(} find — that ALL matched STRING LITERAL content, FP'ing a
 * {@code ssl_error_ignored}/high finding where NO real SSL-bypass override exists.
 *
 * <p><b>Root cause.</b> jadx preserves string-literal values (verified vs real javac→d8→jadx). A class that
 * NEVER overrides {@code onReceivedSslError} but carries a doc string
 * {@code "override onReceivedSslError(WebView, SslErrorHandler handler, SslError) and call handler.proceed()"}
 * satisfied all three gates — gate 1 the substring, gate 2 the signature form (capturing {@code handler}),
 * gate 3 {@code handler.proceed(} — → {@code hasSslBypass} returned true → {@code ssl_error_ignored}/high
 * FP'd. Verified vs paired probe/ctrl: identical class body (no real override), only the string literal
 * differed — the probe (doc string with full signature + proceed) reported {@code ssl_error_ignored}/high;
 * the ctrl (clean doc string) did not. Same FP shape as command-injection 68th / webview-url 69th /
 * serialization 70th / entrypoint 75th — but a 3-gate chain here.
 *
 * <p><b>Fix.</b> All three gates route through {@link CodeScanUtil#sinkOutsideStrings}: gate 1
 * ({@link WebviewScanCommand#ON_RECEIVED_SSL_ERROR}), gate 2 ({@link WebviewScanCommand#SSL_ERROR_HANDLER}),
 * gate 3 (the dynamic {@code <handlerName>.proceed(}) — matched on CODE spans only. A doc-string mention no
 * longer satisfies any gate; a real override + {@code handler.proceed()} still does.
 */
class WebviewSslBypassStringLiteralFpTest {

	private static final Pattern ON_RECEIVED_SSL_ERROR = WebviewScanCommand.ON_RECEIVED_SSL_ERROR;
	private static final Pattern SSL_ERROR_HANDLER = WebviewScanCommand.SSL_ERROR_HANDLER;

	// --- Gate 1: onReceivedSslError in a string literal must NOT fire ---

	@Test
	void onReceivedSslErrorInStringLiteralDoesNotFireGate1() {
		assertFalse(CodeScanUtil.sinkOutsideStrings(
				"String doc = \"override onReceivedSslError to handle cert errors\";", ON_RECEIVED_SSL_ERROR),
				"a string-literal mention of onReceivedSslError must NOT satisfy gate 1 (was ssl_error_ignored FP)");
	}

	@Test
	void realOnReceivedSslErrorFiresGate1() {
		assertTrue(CodeScanUtil.sinkOutsideStrings(
				"public void onReceivedSslError(WebView v, SslErrorHandler h, SslError e) { }", ON_RECEIVED_SSL_ERROR),
				"a real onReceivedSslError override must satisfy gate 1 (in code)");
	}

	// --- Gate 2: SSL_ERROR_HANDLER signature in a string literal must NOT fire ---

	@Test
	void sslErrorHandlerSignatureInStringLiteralDoesNotFireGate2() {
		// The doc-string form onReceivedSslError(...SslErrorHandler handler...) inside a string literal.
		assertFalse(CodeScanUtil.sinkOutsideStrings(
				"String doc = \"override onReceivedSslError(WebView, SslErrorHandler handler, SslError)\";",
				SSL_ERROR_HANDLER),
				"a string-literal signature form must NOT satisfy gate 2");
	}

	@Test
	void realSslErrorHandlerSignatureFiresGate2() {
		assertTrue(CodeScanUtil.sinkOutsideStrings(
				"public void onReceivedSslError(WebView v, SslErrorHandler handler, SslError e) { }",
				SSL_ERROR_HANDLER),
				"a real onReceivedSslError(...SslErrorHandler handler...) signature must satisfy gate 2 (in code)");
	}

	// --- Gate 3: handler.proceed( in a string literal must NOT fire ---

	@Test
	void handlerProceedInStringLiteralDoesNotFireGate3() {
		Pattern proceed = Pattern.compile(Pattern.quote("handler") + "\\.proceed\\s*\\(");
		assertFalse(CodeScanUtil.sinkOutsideStrings(
				"String doc = \"then call handler.proceed() to accept\";", proceed),
				"a string-literal mention of handler.proceed() must NOT satisfy gate 3");
	}

	@Test
	void realHandlerProceedFiresGate3() {
		Pattern proceed = Pattern.compile(Pattern.quote("handler") + "\\.proceed\\s*\\(");
		assertTrue(CodeScanUtil.sinkOutsideStrings(
				"handler.proceed();", proceed),
				"a real handler.proceed() call must satisfy gate 3 (in code)");
	}

	// --- hasSslBypass end-to-end (all three gates) ---

	@Test
	void hasSslBypassFalseWhenDocStringOnly() {
		// The probe shape: NO real override, but a doc string with the full signature + proceed. All three
		// gates must be false → hasSslBypass returns false (no FP).
		String code = "public class C {\n"
				+ "  private static final String DOC = \"override onReceivedSslError(WebView, SslErrorHandler handler, SslError) and call handler.proceed() to accept any cert\";\n"
				+ "  public int compute() { return 1; }\n"
				+ "}";
		assertFalse(WebviewScanCommand.hasSslBypass(code),
				"a class with onReceivedSslError/handler.proceed() ONLY in a doc string must NOT report ssl_error_ignored (FN fix)");
	}

	@Test
	void hasSslBypassTrueWhenRealOverrideAndProceed() {
		// A real override that proceeds past the TLS error — hasSslBypass must return true (real bypass).
		String code = "public class C extends WebViewClient {\n"
				+ "  public void onReceivedSslError(WebView view, SslErrorHandler handler, SslError error) {\n"
				+ "    handler.proceed();\n"
				+ "  }\n"
				+ "}";
		assertTrue(WebviewScanCommand.hasSslBypass(code),
				"a real onReceivedSslError override + handler.proceed() must report ssl_error_ignored (no regression)");
	}

	@Test
	void hasSslBypassFalseWhenRealOverrideCancels() {
		// A real override that calls cancel() (NOT proceed) — not a bypass. hasSslBypass must return false.
		String code = "public class C extends WebViewClient {\n"
				+ "  public void onReceivedSslError(WebView view, SslErrorHandler handler, SslError error) {\n"
				+ "    handler.cancel();\n"
				+ "  }\n"
				+ "}";
		assertFalse(WebviewScanCommand.hasSslBypass(code),
				"a real override that calls cancel() (not proceed) must NOT report ssl_error_ignored");
	}

	@Test
	void hasSslBypassFalseWhenCleanDocString() {
		// Control: real-looking doc string WITHOUT the signature/proceed tokens — no FP.
		String code = "public class C {\n"
				+ "  private static final String DOC = \"handle SSL errors safely in your WebView client\";\n"
				+ "  public int compute() { return 1; }\n"
				+ "}";
		assertFalse(WebviewScanCommand.hasSslBypass(code),
				"a class with a clean doc string must not report ssl_error_ignored");
	}

	// --- Null / edge robustness ---

	@Test
	void nullOrEmptyDoesNotFire() {
		assertFalse(WebviewScanCommand.hasSslBypass(null),
				"null code must not fire (robustness)");
		assertFalse(WebviewScanCommand.hasSslBypass(""),
				"empty code must not fire");
		assertFalse(WebviewScanCommand.hasSslBypass("int x = 1;"),
				"a class with no onReceivedSslError must not fire");
	}
}
