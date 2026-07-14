package jadx.ai.cli.commands;

import java.util.regex.Matcher;
import java.util.regex.Pattern;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Guards the 40th audit dimension in {@link NetworkTrafficScanCommand}: the field-indirect
 * {@code insecure_retrofit} fallback. jadx does NOT inline a {@code static final String BASE_URL}
 * constant into the {@code baseUrl(...)} call site — it keeps the field reference
 * {@code baseUrl(BASE_URL)} on the builder line and the {@code "http://..."} literal on the field
 * declaration line (verified vs real javac&#8594;d8&#8594;jadx:
 * {@code new Retrofit.Builder().baseUrl(BASE_URL).build()} stays one line with NO {@code "http://}
 * literal on it). The per-line {@code RETROFIT_BASE_HTTP} arm (which needs the {@code "http://}
 * literal on the {@code baseUrl} line) missed this form entirely — a silent HIGH FN. Recovered by
 * {@link NetworkTrafficScanCommand#BASEURL_ARG} (captures the {@code baseUrl(...)} argument name)
 * paired with a check that the SAME name is assigned an {@code "http://} literal. The name-binding
 * means a Retrofit class whose base URL is https:// but which has an UNRELATED {@code "http://}
 * literal (e.g. a docs URL) does NOT fire {@code insecure_retrofit}.
 */
class NetworkTrafficRetrofitFieldIndirectTest {

	private static final Pattern BASEURL_ARG = NetworkTrafficScanCommand.BASEURL_ARG;

	/**
	 * Mirrors the field-indirect fallback in {@code execute}: capture the {@code baseUrl(...)}
	 * argument, then check whether that SAME name is assigned an {@code "http://} literal in the class.
	 * Returns true iff a baseUrl argument resolves to an http:// literal (the insecure base URL signal).
	 */
	private static boolean fieldIndirectInsecureRetrofit(String code) {
		Matcher bm = BASEURL_ARG.matcher(code);
		while (bm.find()) {
			String argName = bm.group(1);
			Pattern argHttpLiteral = Pattern.compile(
					"\\b" + Pattern.quote(argName) + "\\s*=\\s*\"http://");
			if (argHttpLiteral.matcher(code).find()) {
				return true;
			}
		}
		return false;
	}

	// --- field-indirect insecure base URL MUST fire (40th dim) ---

	@Test
	void screamingSnakeBaseUrlHttpFieldFires() {
		assertTrue(fieldIndirectInsecureRetrofit(
				"private static final String BASE_URL = \"http://insecure.example.com/api/\";\n"
						+ "return new Retrofit.Builder().baseUrl(BASE_URL).build();"),
				"baseUrl(BASE_URL) where BASE_URL is an http:// literal — field-indirect insecure base URL "
						+ "must fire (was a silent HIGH FN: the baseUrl line had no \"http:// literal)");
	}

	@Test
	void camelCaseBaseUrlHttpFieldFires() {
		assertTrue(fieldIndirectInsecureRetrofit(
				"String baseUrl = \"http://insecure.example.com/\";\n"
						+ "return new Retrofit.Builder().baseUrl(baseUrl).build();"),
				"a camelCase baseUrl field/local holding an http:// literal must fire");
	}

	@Test
	void screamingSnakeHttpsBaseUrlWithUnrelatedHttpDocsUrlDoesNotFire() {
		assertFalse(fieldIndirectInsecureRetrofit(
				"private static final String BASE_URL = \"https://secure.example.com/api/\";\n"
						+ "private static final String DOCS_URL = \"http://example.com/docs\";\n"
						+ "return new Retrofit.Builder().baseUrl(BASE_URL).build();"),
				"a https base URL with an UNRELATED http:// literal (docs URL) must NOT fire — "
						+ "the name-binding requires the http:// literal to be the value passed to baseUrl");
	}

	@Test
	void inlineHttpLiteralBaseUrlIsNotFieldIndirect() {
		// The inline form is handled by the per-line RETROFIT_BASE_HTTP arm, NOT the field-indirect
		// fallback: baseUrl("http://...") has NO identifier argument, so BASEURL_ARG does not match.
		assertFalse(fieldIndirectInsecureRetrofit(
				"return new Retrofit.Builder().baseUrl(\"http://inline.example.com/\").build();"),
				"the inline-literal form is matched by the per-line arm, not the field-indirect fallback "
						+ "(no identifier argument to capture)");
	}

	@Test
	void httpsBaseUrlFieldDoesNotFire() {
		assertFalse(fieldIndirectInsecureRetrofit(
				"private static final String BASE_URL = \"https://secure.example.com/api/\";\n"
						+ "return new Retrofit.Builder().baseUrl(BASE_URL).build();"),
				"a https base URL must NOT fire insecure_retrofit");
	}

	@Test
	void noBaseUrlCallDoesNotFire() {
		assertFalse(fieldIndirectInsecureRetrofit(
				"private static final String URL = \"http://example.com/\";\n"
						+ "return new Retrofit.Builder().build();"),
				"an http:// literal with no baseUrl(...) call must NOT fire insecure_retrofit");
	}
}
