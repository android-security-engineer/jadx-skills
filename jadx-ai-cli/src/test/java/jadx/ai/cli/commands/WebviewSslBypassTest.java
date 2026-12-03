package jadx.ai.cli.commands;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Guards the class-level WebView TLS-bypass detection: an {@code onReceivedSslError} override that
 * calls {@code handler.proceed()} accepts any invalid certificate (MITM), while one that calls
 * {@code handler.cancel()} is correct and must not be flagged.
 */
class WebviewSslBypassTest {

	@Test
	void flagsProceedOnSslError() {
		String code = "public void onReceivedSslError(WebView v, SslErrorHandler handler, SslError e) {\n"
				+ "    handler.proceed();\n"
				+ "}";
		assertTrue(WebviewScanCommand.hasSslBypass(code));
	}

	@Test
	void doesNotFlagCancelOnSslError() {
		String code = "public void onReceivedSslError(WebView v, SslErrorHandler handler, SslError e) {\n"
				+ "    handler.cancel();\n"
				+ "}";
		assertFalse(WebviewScanCommand.hasSslBypass(code));
	}

	@Test
	void doesNotFlagProceedWithoutSslErrorContext() {
		// A proceed() call unrelated to SSL error handling must not trip the detector.
		String code = "void resume() { animation.proceed(); }";
		assertFalse(WebviewScanCommand.hasSslBypass(code));
	}

	// ---- 31st audit dimension: handler-variable binding (FP guard) ----
	// The handler variable name is captured from the onReceivedSslError(...) signature and bound to
	// <handlerName>.proceed(, so a class whose handler CORRECTLY calls cancel() but has an UNRELATED
	// stepper.proceed() / viewPager.proceed() is NOT false-positived. Verified vs real javac→d8→jadx
	// (SslFp2 probe: count dropped 1→0).

	@Test
	void doesNotFlagUnrelatedProceedWhenHandlerCancels() {
		// Real jadx form (SslFp2 probe): onReceivedSslError calls sslErrorHandler.cancel() (correct), and
		// a separate Stepper.proceed() exists elsewhere in the class. The binding requires the CAPTURED
		// handler variable (sslErrorHandler) to call proceed — stepper.proceed does not match.
		String code = "public class SslFp2 extends WebViewClient {\n"
				+ "  private final Stepper stepper = new Stepper();\n"
				+ "  public void onReceivedSslError(WebView webView, SslErrorHandler sslErrorHandler, SslError sslError) {\n"
				+ "    sslErrorHandler.cancel();\n"
				+ "  }\n"
				+ "  public void runSteps() { this.stepper.proceed(); }\n"
				+ "  static class Stepper { void proceed() {} }\n"
				+ "}";
		assertFalse(WebviewScanCommand.hasSslBypass(code),
				"an unrelated stepper.proceed() must NOT fire when the captured handler calls cancel()");
	}

	@Test
	void flagsJadxRenamedHandlerProceed() {
		// jadx renames the handler param to a type-derived name (sslErrorHandler), not `handler`. The
		// binding captures whatever name appears after SslErrorHandler, so the renamed form still fires.
		// Verified vs real javac→d8→jadx (SslWv probe: count=1).
		String code = "public void onReceivedSslError(WebView webView, SslErrorHandler sslErrorHandler, SslError sslError) {\n"
				+ "    sslErrorHandler.proceed();\n"
				+ "}";
		assertTrue(WebviewScanCommand.hasSslBypass(code),
				"a jadx-renamed handler (sslErrorHandler) calling proceed must fire");
	}
}
