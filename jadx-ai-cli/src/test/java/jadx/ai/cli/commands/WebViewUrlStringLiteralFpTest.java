package jadx.ai.cli.commands;

import java.util.regex.Pattern;

import org.junit.jupiter.api.Test;

import jadx.ai.cli.util.CodeScanUtil;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Guards the 69th audit dimension (string-literal-FP family, 2nd candidate): {@link WebViewUrlScanCommand}'s
 * {@code LOAD_URL} ({@code .loadUrl(}) and {@code URL_FROM_INTENT} sink regexes false-matched the sink text
 * inside a STRING LITERAL, reporting {@code url_no_whitelist}/medium (and could satisfy
 * {@code classHasLoadUrl}/{@code classHasUrlFromIntent}).
 *
 * <p><b>Root cause.</b> {@code LOAD_URL = \\.loadUrl\\s*\\(} matches {@code .loadUrl(} anywhere, including
 * inside a double-quoted string literal. Verified vs real javac→d8→jadx: a probe {@code Str} that NEVER calls
 * loadUrl but mentions {@code "webView.loadUrl(intentUrl) is dangerous"} in a string literal (a note/doc
 * string) decompiled with that string literal intact, and the scan reported {@code url_no_whitelist}/medium
 * on the string-literal line (FP — no WebView is loaded). A real {@code webView.loadUrl(intentUrl)} decompiles
 * with {@code .loadUrl(} in CODE (not a string), so it still matches.
 *
 * <p><b>Fix.</b> LOAD_URL / URL_FROM_INTENT now match via {@link CodeScanUtil#sinkOutsideStringLiteral} (per-line)
 * and {@link CodeScanUtil#sinkOutsideStrings} (class-scope) — the sink token is tested only on CODE spans.
 * WHITELIST / SHOULD_OVERRIDE stay as plain {@code .find()} — they gate ABSENCE (a class HAS no whitelist / no
 * override); matching them inside a string would only over-count the defence (suppress a finding, the safer
 * direction). These tests pin {@link CodeScanUtil} against the LOAD_URL / URL_FROM_INTENT sink tokens.
 */
class WebViewUrlStringLiteralFpTest {

	private static final Pattern LOAD_URL = WebViewUrlScanCommand.LOAD_URL;
	private static final Pattern URL_FROM_INTENT = WebViewUrlScanCommand.URL_FROM_INTENT;

	// --- LOAD_URL string-literal FP suppression (69th-dim fix) ---

	@Test
	void loadUrlInStringLiteralDoesNotFire() {
		// Real jadx form (verified vs Str probe): a string literal containing "webView.loadUrl(intentUrl)" — no
		// real call. The NOTE string in the probe was exactly this.
		assertFalse(CodeScanUtil.sinkOutsideStringLiteral(
				"private static final String NOTE = \"webView.loadUrl(intentUrl) is dangerous\";", LOAD_URL),
				"\".loadUrl(\" inside a string literal must NOT fire (was url_no_whitelist FP, 69th dim)");
	}

	@Test
	void loadUrlInErrorStringDoesNotFire() {
		assertFalse(CodeScanUtil.sinkOutsideStringLiteral(
				"throw new IllegalArgumentException(\"don't webView.loadUrl(untrusted)\");", LOAD_URL),
				"a string-literal mention of loadUrl() in an error message must NOT fire");
	}

	// --- Real loadUrl call no-regression ---

	@Test
	void realLoadUrlCallStillFires() {
		// Real jadx form: webView.loadUrl(intentUrl) — .loadUrl( is in CODE.
		assertTrue(CodeScanUtil.sinkOutsideStringLiteral(
				"webView.loadUrl(intentUrl);", LOAD_URL),
				"a real webView.loadUrl(...) call must still match (.loadUrl( is in code, not a string)");
	}

	@Test
	void realLoadUrlWithIntentSourceStillFires() {
		// loadUrl(getIntent().getStringExtra("url")) — the sink .loadUrl( is in code; the "url" is a
		// string-literal ARG but does not interfere (the sink token precedes the string).
		assertTrue(CodeScanUtil.sinkOutsideStringLiteral(
				"webView.loadUrl(getIntent().getStringExtra(\"url\"));", LOAD_URL),
				"a real loadUrl(getIntent()...getStringExtra(\"url\")) must match — the sink is in code, "
						+ "the \"url\" arg is a string but the sink token precedes it");
	}

	@Test
	void urlFromIntentInStringLiteralDoesNotFire() {
		// URL_FROM_INTENT matches getIntent().getStringExtra etc. — a string literal mentioning that must
		// NOT satisfy classHasUrlFromIntent.
		assertFalse(CodeScanUtil.sinkOutsideStringLiteral(
				"String note = \"avoid getIntent().getStringExtra\\(\"url\\\")\";", URL_FROM_INTENT),
				"a string-literal mention of getIntent().getStringExtra must NOT fire");
	}

	@Test
	void realUrlFromIntentStillFires() {
		assertTrue(CodeScanUtil.sinkOutsideStringLiteral(
				"String url = getIntent().getStringExtra(\"url\");", URL_FROM_INTENT),
				"a real getIntent().getStringExtra(\"url\") must match — the source call is in code, "
						+ "the \"url\" arg is a string but the getIntent() call precedes it");
	}

	// --- Class-scope (sinkOutsideStrings, multi-line) ---

	@Test
	void classScopeLoadUrlInStringOnlyDoesNotFire() {
		// A whole class body where loadUrl( appears ONLY in a string literal — classHasLoadUrl must be false.
		String code = "public class C {\n"
				+ "  String note = \"webView.loadUrl(x) is bad\";\n"
				+ "  int compute() { return 1; }\n"
				+ "}";
		assertFalse(CodeScanUtil.sinkOutsideStrings(code, LOAD_URL),
				"a class with loadUrl( only in a string literal must not set classHasLoadUrl");
	}

	@Test
	void classScopeRealLoadUrlFires() {
		// A class with a real loadUrl(intentUrl) call — classHasLoadUrl must be true (the call line is code).
		String code = "public class C {\n"
				+ "  public void go() {\n"
				+ "    webView.loadUrl(getIntent().getDataString());\n"
				+ "  }\n"
				+ "}";
		assertTrue(CodeScanUtil.sinkOutsideStrings(code, LOAD_URL),
				"a class with a real loadUrl(...) call must set classHasLoadUrl (the call line is a code span)");
	}

	@Test
	void classScopeMixedStringAndRealCallFires() {
		// A class that mentions loadUrl( in a string AND makes a real call — the real call line fires.
		String code = "public class C {\n"
				+ "  String note = \"don't webView.loadUrl(untrusted)\";\n"
				+ "  public void go() { webView.loadUrl(url); }\n"
				+ "}";
		assertTrue(CodeScanUtil.sinkOutsideStrings(code, LOAD_URL),
				"a class with both a string-literal mention AND a real call must fire on the real-call line");
	}
}
