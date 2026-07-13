package jadx.ai.cli.commands;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.regex.Pattern;

import picocli.CommandLine.Command;
import picocli.CommandLine.Option;

import jadx.ai.cli.output.JsonOutput;
import jadx.api.JadxDecompiler;
import jadx.api.JavaClass;

/**
 * Scans for location acquisition and the anti-spoofing mock-location check. Covers the classic
 * {@link android.location.LocationManager} ({@code requestLocationUpdates} on
 * {@code GPS_PROVIDER / NETWORK_PROVIDER / PASSIVE_PROVIDER}), the modern
 * {@code FusedLocationProviderClient} (Google Play services), and the geocoding/reverse-geocode
 * path ({@code Geocoder}). The flip side is the anti-cheat / anti-spoof check
 * {@code isFromMockProvider} / {@code isMock} — apps that test it are resisting GPS spoofing
 * (dual-use: defensive anti-fraud vs. an analyst's bypass-target). Reports the providers used,
 * whether background/foreground location is declared, and the mock-detection posture. MASVS
 * MSTG-PRIVACY / MSTG-RESILIENCE. Distinct from {@code privacy-scan} (one PII category among
 * many) — this is the location-flavoured deep dive with provider + mock detail.
 *
 * <p>Returns {@code {findings, count, highSeverityCount, tracksLocation, providers,
 * checksMockLocation, usesFusedLocation}}.
 */
@Command(name = "location-scan",
		description = "Scan for location acquisition (LocationManager/FusedLocation/Geocoder) and mock-location anti-spoof checks")
public class LocationScanCommand extends AbstractCommand {

	@Option(names = { "-p", "--package" }, description = "Only scan classes under this package prefix")
	protected String packageFilter;

	@Option(names = { "--limit" }, description = "Maximum number of findings", defaultValue = "200")
	protected int limit = 200;

	private static final Pattern LOC_MARKER = Pattern.compile(
			"LocationManager|LocationProvider|FusedLocationProviderClient|FusedLocation|"
					+ "requestLocationUpdates|getLastKnownLocation|Geocoder|android\\.location|"
					+ "isFromMockProvider|isMock\\b|ACCESS_FINE_LOCATION|GPS_PROVIDER|"
					+ "\"gps\"|\"network\"|\"passive\"");

	/**
	 * A provider-name used in a location-request call. {@code LocationManager.GPS_PROVIDER} /
	 * {@code NETWORK_PROVIDER} / {@code PASSIVE_PROVIDER} are {@code static final String} constants,
	 * so jadx folds them to the lowercase string literals {@code "gps"} / {@code "network"} /
	 * {@code "passive"} — the identifier NEVER appears. Matching only the identifier (the old form)
	 * was dead code on decompiled output: {@code loc_gps}/{@code loc_network} never fired and the
	 * {@code providers} inventory was always empty. The literal arms are anchored to a
	 * {@code requestLocationUpdates("..."} call site so a bare {@code "network"} string elsewhere
	 * (a field name, a log tag) does not false-positive. The identifier arms stay for source-form.
	 * Package-private for testing.
	 */
	static final Pattern PROVIDER_CALL = Pattern.compile(
			"requestLocationUpdates\\s*\\(\\s*(?:[\\w.]*GPS_PROVIDER|\"gps\"|[\\w.]*NETWORK_PROVIDER|\"network\"|[\\w.]*PASSIVE_PROVIDER|\"passive\")");
	/** Maps a matched provider literal to the inventory short tag + kind + severity + detail. Package-private for testing. */
	static final String[][] PROVIDER_KINDS = {
			{ "GPS_PROVIDER", "\"gps\"", "GPS", "loc_gps", "high",
					"Uses GPS_PROVIDER — precise (within metres) satellite location; the high-precision tracking source" },
			{ "NETWORK_PROVIDER", "\"network\"", "NETWORK/PASSIVE", "loc_network", "medium",
					"Uses NETWORK_PROVIDER / PASSIVE_PROVIDER — coarse (cell/wifi) or opportunistic location; less precise but available in background" },
			{ "PASSIVE_PROVIDER", "\"passive\"", "NETWORK/PASSIVE", "loc_network", "medium",
					"Uses NETWORK_PROVIDER / PASSIVE_PROVIDER — coarse (cell/wifi) or opportunistic location; less precise but available in background" },
	};

	private static final class Rule {
		final Pattern pattern;
		final String kind;
		final String severity;
		final String detail;

		Rule(String regex, String kind, String severity, String detail) {
			this.pattern = Pattern.compile(regex);
			this.kind = kind;
			this.severity = severity;
			this.detail = detail;
		}
	}

	private static final List<Rule> RULES = List.of(
			new Rule("requestLocationUpdates\\s*\\(",
					"loc_request_updates", "high",
					"LocationManager.requestLocationUpdates — subscribes to ongoing location updates; the live-tracking primitive (background location = continuous surveillance)"),
			new Rule("getLastKnownLocation\\s*\\(|getLastLocation\\s*\\(",
					"loc_last_known", "medium",
					"getLastKnownLocation / getLastLocation — reads the most recent cached fix; cheaper but still a one-shot location read"),
			new Rule("FusedLocationProviderClient|FusedLocation",
					"loc_fused", "medium",
					"Google Play services FusedLocationProviderClient — the modern location API; combines GPS/network adaptively, often the actual source in shipping apps"),
			new Rule("Geocoder\\b|getFromLocation\\s*\\(|getFromLocationName\\s*\\(",
					"loc_geocode", "low",
					"Geocoder getFromLocation / getFromLocationName — converts between coordinates and addresses (reverse geocoding); enriches raw fixes with place names"),
			new Rule("isFromMockProvider\\s*\\(|\\.isMock\\s*\\(",
					"loc_mock_check", "medium",
					"isFromMockProvider / isMock — checks whether the fix came from a mock-location app; a defensive anti-spoof / anti-fraud check (and an analyst's bypass target)"),
			new Rule("removeUpdates\\s*\\(",
					"loc_remove_updates", "low",
					"LocationManager.removeUpdates — stops location updates; its presence (vs. request without remove) indicates a bounded, well-behaved subscription"));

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
		int highSeverityCount = 0;
		boolean tracksLocation = false;
		List<String> providers = new ArrayList<>();
		boolean checksMockLocation = false;
		boolean usesFusedLocation = false;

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
			if (code == null || code.isEmpty() || !LOC_MARKER.matcher(code).find()) {
				continue;
			}
			tracksLocation = true;

			// Provider-category findings are scanned at class scope (NOT in the per-line RULES loop)
			// so they are not preempted by `loc_request_updates` on the same line — a single call
			// `requestLocationUpdates("gps", ...)` carries BOTH the behaviour signal (loc_request_updates)
			// and the provider-category signal (loc_gps); the two are orthogonal. This also populates
			// the providers inventory, which the old `code.contains("GPS_PROVIDER")` form left empty
			// because jadx folds the constant to "gps".
			collectProviderFindings(code, fullName, findings, providers);
			if (findings.size() >= limit) {
				break;
			}

			String[] lines = code.split("\n", -1);
			for (int i = 0; i < lines.length && findings.size() < limit; i++) {
				String line = lines[i];
				for (Rule r : RULES) {
					if (!r.pattern.matcher(line).find()) {
						continue;
					}
					findings.add(finding(fullName, i + 1, r.kind, r.severity, r.detail));
					if ("loc_fused".equals(r.kind)) {
						usesFusedLocation = true;
					}
					if ("loc_mock_check".equals(r.kind)) {
						checksMockLocation = true;
					}
					break;
				}
			}
		}
		// highSeverityCount is derived from all collected findings so the class-scope provider
		// findings (added before the per-line loop) are counted too.
		highSeverityCount = 0;
		for (Map<String, Object> f : findings) {
			if ("high".equals(f.get("severity"))) {
				highSeverityCount++;
			}
		}

		Map<String, Object> data = new LinkedHashMap<>();
		data.put("findings", findings);
		data.put("count", findings.size());
		data.put("highSeverityCount", highSeverityCount);
		data.put("tracksLocation", tracksLocation);
		data.put("providers", providers);
		data.put("usesFusedLocation", usesFusedLocation);
		data.put("checksMockLocation", checksMockLocation);
		data.put("truncated", findings.size() >= limit);
		return JsonOutput.ok(data);
	}

	/**
	 * Scans {@code code} for every {@code requestLocationUpdates("<provider>", ...)} call site and
	 * appends a provider-category finding ({@code loc_gps} / {@code loc_network}) for each, while
	 * populating the {@code providers} inventory. Each distinct provider is inventoried once; each
	 * call site produces its own finding (per-occurrence — two GPS calls report two findings). The
	 * literal-vs-identifier match is taken from {@link #PROVIDER_KINDS}. Package-private for testing.
	 */
	static void collectProviderFindings(String code, String fullName,
			List<Map<String, Object>> findings, List<String> providers) {
		java.util.regex.Matcher cm = PROVIDER_CALL.matcher(code);
		while (cm.find()) {
			String matched = cm.group();
			for (String[] pk : PROVIDER_KINDS) {
				String identifier = pk[0];
				String literal = pk[1];
				String tag = pk[2];
				if (!matched.contains(identifier) && !matched.contains(literal)) {
					continue;
				}
				if (!providers.contains(tag)) {
					providers.add(tag);
				}
				findings.add(finding(fullName, lineNumberAt(code, cm.start()), pk[3], pk[4], pk[5]));
				break; // a call site uses exactly one provider
			}
		}
	}

	/** 1-based line number of a character offset. Package-private for testing. */
	static int lineNumberAt(String code, int offset) {
		int line = 1;
		int end = Math.min(offset, code.length());
		for (int i = 0; i < end; i++) {
			if (code.charAt(i) == '\n') {
				line++;
			}
		}
		return line;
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
		return "location-scan";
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
