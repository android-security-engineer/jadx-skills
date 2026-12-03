package jadx.ai.cli.commands;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Guards the wiring-in of {@link ApiEndpointExtractCommand#RETROFIT_URL} (previously a dead field —
 * declared but never referenced, so {@code @Url} dynamic-URL endpoints were silently missed).
 *
 * <p>A Retrofit method annotated {@code @Url} takes the full URL/path as a runtime argument, so NO
 * literal path appears in code — the {@code @GET("...")}-style extractors all miss it. The
 * {@code URL_LITERAL} fallback only catches literal {@code http(s)://} strings, which a dynamic
 * {@code @Url} endpoint has none. {@code RETROFIT_URL} flags these dynamic-URL endpoints.
 */
class ApiEndpointRetrofitUrlTest {

	private static final java.util.regex.Pattern RETROFIT_URL = ApiEndpointExtractCommand.RETROFIT_URL;
	private static final java.util.regex.Pattern RETROFIT_BASE_URL = ApiEndpointExtractCommand.RETROFIT_BASE_URL;

	@Test
	void urlAnnotationFires() {
		assertTrue(RETROFIT_URL.matcher("    @Url").find(),
				"@Url annotation must fire (was a dead field — dynamic-URL endpoints were silently missed)");
	}

	@Test
	void urlAnnotationWithSpaceFires() {
		assertTrue(RETROFIT_URL.matcher("    @Url Call<ResponseBody> fetch(@Url String u);").find(),
				"@Url with trailing content must fire");
	}

	@Test
	void urlAnnotationLowercaseDoesNotFire() {
		assertFalse(RETROFIT_URL.matcher("    @url").find(),
				"@url (lowercase) is not the Retrofit annotation — must NOT fire");
	}

	@Test
	void urlInWordDoesNotFire() {
		// \b after @Url — "UrlFactory" should not match @Url
		assertFalse(RETROFIT_URL.matcher("    @UrlFactory").find(),
				"@UrlFactory must NOT fire the @Url rule (word boundary)");
	}

	@Test
	void getAnnotationDoesNotFireUrlRule() {
		assertFalse(RETROFIT_URL.matcher("    @GET(\"users/{id}\")").find(),
				"@GET must NOT fire the @Url rule");
	}

	// ---- RETROFIT_BASE_URL: DOTALL for the lambda-anonymous-class builder chain (37th dim) ----
	// A Retrofit builder carrying a lambda/anonymous-class arg (the common .addInterceptor(chain -> ...)
	// / .addConverterFactory(...) shape) decompiles with jadx EXPANDING the lambda to a multi-line
	// anonymous class — so `Retrofit.Builder()` lands on one line and `.baseUrl("...")` on another
	// (verified via real javac→d8→jadx: a builder with .addInterceptor(new Object(){...}) puts baseUrl
	// 4 lines below Retrofit.Builder()). Without DOTALL the `.*?` between them cannot cross \n, so
	// detectedBaseUrl stays null and the relative-path resolver produces no joined URLs. DOTALL lets
	// `.*?` cross the anonymous-class body to bind each Builder to its chain's baseUrl.

	@Test
	void baseUrlAfterLambdaAnonymousClassAcrossLinesFires() {
		// Real jadx form (RetrofitLambdaBaseUrl probe): Retrofit.Builder() on line 1, baseUrl on line 5
		// with a multi-line anonymous class in between. DOTALL is required to cross the \n's.
		String jadxForm = "        return new Retrofit.Builder().addInterceptor(new Object(this) {\n"
				+ "            public String x(String str) {\n"
				+ "                return str;\n"
				+ "            }\n"
				+ "        }).baseUrl(\"https://api.example.com/v2/\").build();";
		assertTrue(RETROFIT_BASE_URL.matcher(jadxForm).find(),
				"a baseUrl separated from Retrofit.Builder() by a multi-line anonymous class MUST fire (DOTALL)");
	}

	@Test
	void baseUrlOnSameLineStillFires() {
		// The single-line chain (no lambda arg) — jadx keeps it on one line — must still fire.
		assertTrue(RETROFIT_BASE_URL.matcher(
				"        return new Retrofit.Builder().baseUrl(\"https://api.example.com/v2/\").build();").find(),
				"a single-line Retrofit.Builder().baseUrl(\"...\") chain must fire");
	}

	@Test
	void baseUrlCapturesLiteral() {
		String jadxForm = "        return new Retrofit.Builder().addInterceptor(new Object(this) {\n"
				+ "        }).baseUrl(\"https://single.example.com/\").build();";
		java.util.regex.Matcher m = RETROFIT_BASE_URL.matcher(jadxForm);
		assertTrue(m.find(), "must match across the anonymous-class body");
		assertEquals("https://single.example.com/", m.group(1),
				"the captured baseUrl literal must be the URL inside baseUrl(\"...\")");
	}

	@Test
	void nonRetrofitBuilderDoesNotFire() {
		// FP guard: a custom builder named RB (not Retrofit.Builder) must NOT fire — the regex is
		// anchored to the Retrofit class name.
		assertFalse(RETROFIT_BASE_URL.matcher(
				"        return new RB().baseUrl(\"https://not.retrofit.com/\").build();").find(),
				"a non-Retrofit builder must NOT fire (anchored to Retrofit.Builder())");
	}
}
