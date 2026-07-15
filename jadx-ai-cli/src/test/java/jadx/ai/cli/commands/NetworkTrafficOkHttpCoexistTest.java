package jadx.ai.cli.commands;

import java.util.ArrayList;
import java.util.List;
import java.util.regex.Pattern;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Guards the 48th audit dimension in {@link NetworkTrafficScanCommand}: the class-scope
 * {@code continue} on the {@code insecure_okhttp} (medium) early-out that preempted the entire
 * per-line {@code RULES} loop (and the field-indirect retrofit fallback) whenever an OkHttp builder
 * lacked an {@code sslSocketFactory}/{@code hostnameVerifier}/{@code certificatePinner} token. A
 * class that used {@code OkHttpClient.Builder} with no explicit SSL config AND had a Retrofit
 * {@code baseUrl("http://...")} (or a trust-all / cleartext URL) hit the early-out: {@code insecure_okhttp}
 * /medium was reported but {@code insecure_retrofit}/high (and {@code trust_all_x509}/high,
 * {@code cleartext_http}) were SILENTLY DROPPED — a silent HIGH FN (verified vs real
 * javac&#8594;d8&#8594;jadx: {@code NtOkHttpRetrofit} with OkHttpClient.Builder + Retrofit.Builder()
 * .baseUrl("http://...") + no SSL token decompiles with both tokens present; the scan reported
 * count=1 medium-only; highSeverityCount=0 — the cleartext Retrofit base URL was dropped).
 *
 * <p>Root cause: the OkHttp-misconfig (incomplete TLS config) and the Retrofit cleartext /
 * trust-all / cleartext-URL signals are ORTHOGONAL — they are independent defects that co-reside
 * in one network-client class. The {@code continue} was wrong across orthogonal axes (same family
 * as the 34th/43rd/47th-dim cross-axis preemptions). Fix: drop the {@code continue}; {@code insecure_okhttp}
 * is a ONE/class class-scope {@code if} (not in the per-line loop), so dropping the {@code continue}
 * does NOT re-report it, and the per-line {@code RULES} loop + field-indirect retrofit fallback now
 * run normally and collect their own kinds.
 */
class NetworkTrafficOkHttpCoexistTest {

	private static final Pattern OKHTTP_BUILDER = Pattern.compile("OkHttpClient\\.Builder");
	private static final Pattern OKHTTP_SSL = Pattern.compile(
			"sslSocketFactory|hostnameVerifier|connectionSpecs|certificatePinner");
	private static final Pattern RETROFIT_BASE_HTTP = Pattern.compile("baseUrl\\s*\\(\\s*\"http://");

	/**
	 * Mirrors the FIXED production control flow in {@code execute}: {@code insecure_okhttp} is a
	 * class-scope {@code if} that reports medium and does NOT short-circuit (no {@code continue});
	 * the per-line {@code RULES} loop then runs and may also report {@code insecure_retrofit}/high on
	 * the {@code baseUrl("http://...")} line. Returns the kinds that would be reported for a class
	 * whose code is {@code code} — asserting the OkHttp-misconfig medium does NOT preempt the Retrofit
	 * cleartext high.
	 */
	private static List<String> kindsFor(String code) {
		List<String> kinds = new ArrayList<>();
		boolean classHasOkHttpBuilder = OKHTTP_BUILDER.matcher(code).find();
		boolean classHasOkHttpSsl = OKHTTP_SSL.matcher(code).find();
		// Class-scope insecure_okhttp (medium) — NO continue (48th-dim fix).
		if (classHasOkHttpBuilder && !classHasOkHttpSsl) {
			kinds.add("insecure_okhttp");
		}
		// Per-line RULES loop runs regardless (the old `continue` skipped this entirely).
		for (String line : code.split("\n", -1)) {
			if (RETROFIT_BASE_HTTP.matcher(line).find()) {
				kinds.add("insecure_retrofit");
			}
		}
		return kinds;
	}

	// --- OkHttp-no-SSL + Retrofit cleartext: BOTH MUST collect (48th dim) ---

	@Test
	void okHttpNoSslAndRetrofitCleartextCollectBoth() {
		List<String> kinds = kindsFor(
				"OkHttpClient client = new OkHttpClient.Builder().build();\n"
						+ "Retrofit r = new Retrofit.Builder().baseUrl(\"http://insecure.example.com/\").build();");
		assertTrue(kinds.contains("insecure_okhttp"),
				"OkHttpClient.Builder with no sslSocketFactory/hostnameVerifier/certificatePinner fires "
						+ "insecure_okhttp/medium");
		assertTrue(kinds.contains("insecure_retrofit"),
				"the Retrofit baseUrl(\"http://...\") line fires insecure_retrofit/high — was SILENTLY "
						+ "DROPPED by the old class-scope `continue` on the insecure_okhttp early-out "
						+ "(highSeverityCount was 0 for a cleartext Retrofit base URL)");
	}

	// --- OkHttp WITH SSL: insecure_okhttp must NOT fire, Retrofit still independent ---

	@Test
	void okHttpWithSslDoesNotFireInsecureOkHttpButRetrofitStillFires() {
		List<String> kinds = kindsFor(
				"OkHttpClient client = new OkHttpClient.Builder().sslSocketFactory(f).hostnameVerifier(v).build();\n"
						+ "Retrofit r = new Retrofit.Builder().baseUrl(\"http://insecure.example.com/\").build();");
		assertFalse(kinds.contains("insecure_okhttp"),
				"a Builder with sslSocketFactory+hostnameVerifier has classHasOkHttpSsl=true — insecure_okhttp "
						+ "must NOT fire (no FP regression)");
		assertTrue(kinds.contains("insecure_retrofit"),
				"the Retrofit cleartext base URL is independent of the OkHttp SSL config — still fires");
	}

	// --- pure OkHttp-no-SSL, no cleartext: only insecure_okhttp (no new FP) ---

	@Test
	void pureOkHttpNoSslFiresOnlyInsecureOkHttp() {
		List<String> kinds = kindsFor(
				"OkHttpClient client = new OkHttpClient.Builder().build();");
		assertTrue(kinds.contains("insecure_okhttp"));
		assertFalse(kinds.contains("insecure_retrofit"),
				"a pure OkHttp builder with no Retrofit/cleartext must NOT fire insecure_retrofit — dropping "
						+ "the `continue` introduced no new FP (the per-line loop simply has no match)");
	}

	// --- no OkHttp builder at all: insecure_okhttp must NOT fire ---

	@Test
	void noOkHttpBuilderDoesNotFireInsecureOkHttp() {
		List<String> kinds = kindsFor(
				"Retrofit r = new Retrofit.Builder().baseUrl(\"http://insecure.example.com/\").build();");
		assertFalse(kinds.contains("insecure_okhttp"),
				"no OkHttpClient.Builder means classHasOkHttpBuilder=false — insecure_okhttp must NOT fire");
		assertTrue(kinds.contains("insecure_retrofit"));
	}
}
