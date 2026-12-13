package jadx.ai.cli.commands;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Guards the provider-name literal arms in {@link LocationScanCommand}.
 *
 * <p>{@code LocationManager.GPS_PROVIDER} / {@code NETWORK_PROVIDER} / {@code PASSIVE_PROVIDER} are
 * {@code static final String} constants, so jadx folds them to the lowercase string literals
 * {@code "gps"} / {@code "network"} / {@code "passive"} — the identifier NEVER appears (verified via
 * real javac&#8594;d8&#8594;jadx: {@code requestLocationUpdates(LocationManager.GPS_PROVIDER, ...)}
 * decompiles as {@code requestLocationUpdates("gps", ...)}). The old rule matched ONLY the identifier,
 * so {@code loc_gps} / {@code loc_network} never fired on real decompiled output and the
 * {@code providers} inventory was always empty. The fix adds literal arms anchored to the
 * {@code requestLocationUpdates("..."} call site (so a bare {@code "network"} string elsewhere does
 * not FP), and scans providers at class scope so they are not preempted by {@code loc_request_updates}
 * on the same line.
 */
class LocationProviderLiteralTest {

	private static long countKind(List<Map<String, Object>> findings, String kind) {
		return findings.stream().filter(f -> kind.equals(f.get("kind"))).count();
	}

	// --- the real jadx-decompiled forms (verified) ---

	@Test
	void gpsProviderLiteralFires() {
		assertTrue(LocationScanCommand.PROVIDER_CALL.matcher(
				"locationManager.requestLocationUpdates(\"gps\", 0L, 0.0f, listener);").find(),
				"the folded \"gps\" literal form must match PROVIDER_CALL");
	}

	@Test
	void networkProviderLiteralFires() {
		assertTrue(LocationScanCommand.PROVIDER_CALL.matcher(
				"lm.requestLocationUpdates(\"network\", 0L, 0.0f, l);").find(),
				"the folded \"network\" literal form must match");
	}

	@Test
	void passiveProviderLiteralFires() {
		assertTrue(LocationScanCommand.PROVIDER_CALL.matcher(
				"lm.requestLocationUpdates(\"passive\", 0L, 0.0f, l);").find(),
				"the folded \"passive\" literal form must match");
	}

	// --- the identifier form (source-form / a constant jadx did not fold) ---

	@Test
	void gpsProviderIdentifierStillFires() {
		assertTrue(LocationScanCommand.PROVIDER_CALL.matcher(
				"lm.requestLocationUpdates(LocationManager.GPS_PROVIDER, 0L, 0.0f, l);").find(),
				"the source-form identifier must still match");
	}

	// --- FP guard: bare provider string NOT in a requestLocationUpdates call ---

	@Test
	void bareNetworkStringDoesNotFire() {
		assertFalse(LocationScanCommand.PROVIDER_CALL.matcher(
				"String tag = \"network\"; // a log tag, not a provider").find(),
				"a bare \"network\" string outside a requestLocationUpdates call must NOT match");
	}

	@Test
	void bareGpsInCommentDoesNotFire() {
		assertFalse(LocationScanCommand.PROVIDER_CALL.matcher(
				"// uses gps internally").find(),
				"\"gps\" in a comment without the call-site anchor must NOT match");
	}

	// --- end-to-end collectProviderFindings ---

	@Test
	void collectGpsNetworkPassiveFindingsAndInventory() {
		String code = "void gps(LocationManager lm) {\n"
				+ "lm.requestLocationUpdates(\"gps\", 0L, 0.0f, l);\n"
				+ "}\n"
				+ "void net(LocationManager lm) {\n"
				+ "lm.requestLocationUpdates(\"network\", 0L, 0.0f, l);\n"
				+ "}\n"
				+ "void passive(LocationManager lm) {\n"
				+ "lm.requestLocationUpdates(\"passive\", 0L, 0.0f, l);\n"
				+ "}\n";
		List<Map<String, Object>> findings = new ArrayList<>();
		List<String> providers = new ArrayList<>();
		LocationScanCommand.collectProviderFindings(code, "demo/Loc", findings, providers);
		assertEquals(3, findings.size(), "all three provider calls must each produce a finding");
		assertEquals(1, countKind(findings, "loc_gps"), "GPS call → loc_gps (high)");
		assertEquals(2, countKind(findings, "loc_network"),
				"NETWORK + PASSIVE calls → loc_network (medium) each");
		assertTrue(providers.contains("GPS"), "GPS must be inventoried");
		assertTrue(providers.contains("NETWORK/PASSIVE"), "NETWORK/PASSIVE must be inventoried");
	}

	@Test
	void perOccurrenceReportingForRepeatedGps() {
		// Two GPS calls → two loc_gps findings (per-occurrence), one inventory entry.
		String code = "lm.requestLocationUpdates(\"gps\", 0L, 0.0f, a);\n"
				+ "lm.requestLocationUpdates(\"gps\", 0L, 0.0f, b);\n";
		List<Map<String, Object>> findings = new ArrayList<>();
		List<String> providers = new ArrayList<>();
		LocationScanCommand.collectProviderFindings(code, "demo/X", findings, providers);
		assertEquals(2, countKind(findings, "loc_gps"), "two distinct GPS calls → two findings");
		assertEquals(1, providers.size(), "GPS inventoried once");
	}

	@Test
	void lineNumberOfCallSiteCorrect() {
		String code = "void a() {}\n"  // line 1
				+ "void b() {\n"       // line 2
				+ "lm.requestLocationUpdates(\"gps\", 0L, 0.0f, l);\n" // line 3
				+ "}\n";
		List<Map<String, Object>> findings = new ArrayList<>();
		List<String> providers = new ArrayList<>();
		LocationScanCommand.collectProviderFindings(code, "demo/X", findings, providers);
		assertEquals(3, findings.get(0).get("lineNumber"),
				"the finding must report the call-site line number (3), not line 1");
	}

	@Test
	void noProviderCallLeavesInventoryEmpty() {
		String code = "lm.getLastKnownLocation(\"gps\");\n"; // getLastKnownLocation, not requestLocationUpdates
		List<Map<String, Object>> findings = new ArrayList<>();
		List<String> providers = new ArrayList<>();
		LocationScanCommand.collectProviderFindings(code, "demo/X", findings, providers);
		assertTrue(findings.isEmpty(), "no requestLocationUpdates call → no provider finding");
		assertTrue(providers.isEmpty());
	}
}
