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
import jadx.ai.cli.util.ManifestUtil;
import jadx.api.JadxDecompiler;
import jadx.api.JavaClass;

/**
 * Scans for NFC handling — an externally-reachable attack surface where another app or a
 * physical tag can dispatch an intent into the app. Covers manifest NFC intent-filters
 * ({@code ACTION_NDEF_DISCOVERED / ACTION_TECH_DISCOVERED / ACTION_TAG_DISCOVERED} + the
 * {@code <tech-list>}), and the runtime API: {@code Ndef} read/write, {@code NdefMessage}
 * parsing, {@code enableForegroundDispatch} / {@code enableReaderMode}, and tag I/O
 * ({@code transceive} / {@code MifareClassic} / {@code IsoDep}). Risky shapes: writing
 * attacker-controlled NDEF to a writable tag, or trusting tag payloads without validation.
 * MASVS MSTG-PLATFORM. Distinct from {@code deeplink-scan} (URI attack surface) and
 * {@code intent-scan} (IPC) — this is the NFC channel.
 *
 * <p>Returns {@code {findings, count, highSeverityCount, handlesNfc, hasNfcManifestFilter,
 * nfcTechList, hasNdefWrite}}.
 */
@Command(name = "nfc-scan",
		description = "Scan for NFC intent handling + Ndef read/write + foreground dispatch (NFC attack surface)")
public class NfcScanCommand extends AbstractCommand {

	@Option(names = { "-p", "--package" }, description = "Only scan classes under this package prefix")
	protected String packageFilter;

	@Option(names = { "--limit" }, description = "Maximum number of findings", defaultValue = "200")
	protected int limit = 200;

	// NFC intent-filter actions. The identifier arms (ACTION_NDEF_DISCOVERED etc.) match source-form
	// code; the literal arms match jadx's folded form — Intent.ACTION_NDEF_DISCOVERED is a
	// compile-time String constant that folds to "android.nfc.action.NDEF_DISCOVERED", so a code
	// branch like equals(Intent.ACTION_NDEF_DISCOVERED) decompiles to equals("android.nfc.action.
	// NDEF_DISCOVERED") and the identifier never appears. Both forms covered. Package-private for
	// testing (19th audit dimension).
	static final String NFC_ACTION_REGEX =
			"ACTION_NDEF_DISCOVERED|ACTION_TECH_DISCOVERED|ACTION_TAG_DISCOVERED|"
					+ "android\\.nfc\\.action\\.NDEF_DISCOVERED|android\\.nfc\\.action\\.TECH_DISCOVERED|"
					+ "android\\.nfc\\.action\\.TAG_DISCOVERED";

	/**
	 * Gate: only scan classes touching NFC. Includes the folded action literals
	 * (see {@link #NFC_ACTION_REGEX}). Package-private for testing (19th audit dimension).
	 */
	static final Pattern NFC_MARKER = Pattern.compile(
			"android\\.nfc|NfcAdapter|NdefMessage|NdefRecord|Ndef\\.|NfcManager|"
					+ NFC_ACTION_REGEX + "|Tag\\b");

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
			new Rule(NFC_ACTION_REGEX,
					"nfc_intent_filter", "medium",
					"NFC intent-filter action — the app is launched when a tag matching its filter is scanned; an externally-reachable entry point (verify payload handling)"),
			new Rule("enableForegroundDispatch\\s*\\(|enableReaderMode\\s*\\(",
					"nfc_foreground_dispatch", "medium",
					"NfcAdapter.enableForegroundDispatch / enableReaderMode — app actively grabs NFC events while foregrounded; pairs with tag I/O"),
			new Rule("\\.writeNdefMessage\\s*\\(|\\.writeNdef\\s*\\(|new\\s+NdefMessage\\s*\\(",
					"nfc_ndef_write", "high",
					"Writes an NdefMessage to a tag (writeNdefMessage / writeNdef / new NdefMessage) — can overwrite/corrupt writable tags; verify the message source is not attacker-controlled"),
			new Rule("\\.getNdefMessage\\s*\\(|createNdefMessage\\s*\\(|NdefRecord\\.create",
					"nfc_ndef_parse", "low",
					"Parses/constructs NdefMessage — the data path from a tag payload into app logic; validate before use"),
			new Rule("\\.transceive\\s*\\(|MifareClassic|IsoDep|MifareUltralight",
					"nfc_tag_io", "medium",
					"Low-level tag I/O (transceive / MifareClassic / IsoDep) — raw APDU/protocol exchanges with the tag, prone to injection if commands are built from untrusted data"),
			new Rule("\\.connect\\s*\\(.*\\).*\\bTag\\b|Tag\\.getTechList",
					"nfc_tag_connect", "low",
					"Connects to a Tag and enumerates its supported tech list — the setup step before tag I/O"));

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
		boolean handlesNfc = false;
		boolean hasNdefWrite = false;
		boolean hasNfcManifestFilter = false;
		List<String> nfcTechList = new ArrayList<>();

		String manifest = ManifestUtil.loadManifestText(decompiler);
		if (manifest != null) {
			// jadx decodes the binary manifest to literal action names, e.g.
			// <action android:name="android.nfc.action.NDEF_DISCOVERED"/> — the value is the FULL
			// action string, which does NOT contain the Java-identifier substring
			// "ACTION_NDEF_DISCOVERED" (it's "action.NDEF_DISCOVERED": lowercase "action" + dot).
			// So contains("ACTION_...") never matched and hasNfcManifestFilter was always false
			// on a real decoded manifest. Match the decoded literal form. (19th audit dimension.)
			if (manifest.contains("android.nfc.action.NDEF_DISCOVERED")
					|| manifest.contains("android.nfc.action.TECH_DISCOVERED")
					|| manifest.contains("android.nfc.action.TAG_DISCOVERED")) {
				hasNfcManifestFilter = true;
			}
			// <tech> entries live in a tech-list XML RESOURCE (res/xml/<name>.xml), referenced from the
			// manifest via <meta-data android:name="android.nfc.action.TECH_DISCOVERED"
			// android:resource="@xml/<name>"/>. The <tech> element NEVER appears in the manifest itself,
			// so scanning the manifest for <tech> (the old code) found nothing — nfcTechList was always
			// empty (silent FN on the NFC attack-surface inventory, 65th audit dim). Resolve the resource
			// reference and scan the tech-list resource text instead.
			nfcTechList = extractTechList(decompiler, manifest);
		}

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
			if (code == null || code.isEmpty() || !NFC_MARKER.matcher(code).find()) {
				continue;
			}
			handlesNfc = true;

			String[] lines = code.split("\n", -1);
			for (int i = 0; i < lines.length && findings.size() < limit; i++) {
				String line = lines[i];
				for (Rule r : RULES) {
					if (!r.pattern.matcher(line).find()) {
						continue;
					}
					findings.add(finding(fullName, i + 1, r.kind, r.severity, r.detail));
					if ("high".equals(r.severity)) {
						highSeverityCount++;
						hasNdefWrite = true;
					}
					break;
				}
			}
		}

		Map<String, Object> data = new LinkedHashMap<>();
		data.put("findings", findings);
		data.put("count", findings.size());
		data.put("highSeverityCount", highSeverityCount);
		data.put("handlesNfc", handlesNfc || hasNfcManifestFilter);
		data.put("hasNfcManifestFilter", hasNfcManifestFilter);
		data.put("hasNdefWrite", hasNdefWrite);
		data.put("nfcTechList", nfcTechList);
		data.put("truncated", findings.size() >= limit);
		return JsonOutput.ok(data);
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

	/**
	 * Extracts the declared NFC tech classes from the tech-list XML RESOURCE referenced by the manifest.
	 * Android's tech-list is a separate {@code res/xml/<name>.xml} resource (containing
	 * {@code <tech-list><tech>android.nfc.tech.Ndef</tech>...</tech-list>}), referenced from the manifest via
	 * {@code <meta-data android:name="android.nfc.action.TECH_DISCOVERED" android:resource="@xml/<name>"/>}.
	 * The {@code <tech>} element NEVER appears in the manifest itself, so the old manifest-only scan found
	 * nothing — {@code nfcTechList} was always empty (65th audit dim, silent FN). This resolves the
	 * {@code @xml/<name>} reference and scans the resource text; if the reference is missing/ unloadable it
	 * falls back to scanning any XML resource whose name contains "tech" (a tech-list resource). The
	 * {@code ([\w.]+)} capture tolerates jadx's multi-line form {@code <tech>android.nfc.tech.Ndef\n</tech>}
	 * (DOTALL + trim). Package-private for testing.
	 */
	static List<String> extractTechList(JadxDecompiler decompiler, String manifest) {
		List<String> techs = new ArrayList<>();
		if (manifest == null) {
			return techs;
		}
		// Resolve the @xml/<name> resource referenced by the TECH_DISCOVERED meta-data.
		String resName = resolveTechListResourceName(manifest);
		String techXml = null;
		if (resName != null) {
			techXml = ManifestUtil.loadResourceText(decompiler, resName);
		}
		if (techXml == null) {
			// Fallback: scan any XML resource whose name contains "tech" (a tech-list resource) — covers
			// apps whose meta-data reference jadx couldn't surface or that use a non-standard name.
			techXml = ManifestUtil.loadResourceText(decompiler, "tech");
		}
		if (techXml == null) {
			return techs;
		}
		return parseTechEntries(techXml);
	}

	/**
	 * Resolves the {@code @xml/<name>} resource referenced by the TECH_DISCOVERED meta-data from the manifest
	 * text. The manifest value is {@code "android.nfc.action.TECH_DISCOVERED"} (dots), and the meta-data's
	 * {@code android:resource} may sit on a separate line from {@code android:name}, so the {@code [^>]*}
	 * (matches newlines) bridges them. Returns {@code null} if no TECH_DISCOVERED meta-data references a
	 * resource. Package-private for testing (65th audit dim).
	 */
	static String resolveTechListResourceName(String manifest) {
		if (manifest == null) {
			return null;
		}
		java.util.regex.Matcher md = Pattern.compile(
				"TECH_DISCOVERED\"[^>]*android:resource=\"@xml/([^\"]+)\"").matcher(manifest);
		return md.find() ? md.group(1) : null;
	}

	/**
	 * Parses the {@code <tech>} class entries from a tech-list XML resource text. The {@code ([\w.]+)}
	 * capture tolerates jadx's multi-line form {@code <tech>android.nfc.tech.Ndef\n</tech>} (DOTALL + trim).
	 * Package-private for testing.
	 */
	static List<String> parseTechEntries(String techXml) {
		List<String> techs = new ArrayList<>();
		if (techXml == null) {
			return techs;
		}
		java.util.regex.Matcher techM = Pattern.compile(
				"<tech\\b[^>]*>\\s*([\\w.]+)\\s*</tech>", Pattern.DOTALL).matcher(techXml);
		while (techM.find()) {
			techs.add(techM.group(1).trim());
		}
		return techs;
	}

	@Override
	protected String getDaemonCommandName() {
		return "nfc-scan";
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
