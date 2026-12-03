package jadx.ai.cli.commands;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import picocli.CommandLine.Command;
import picocli.CommandLine.Option;

import jadx.ai.cli.output.JsonOutput;
import jadx.api.JadxDecompiler;
import jadx.api.JavaClass;
import jadx.api.ResourceFile;

/**
 * Discovers APK entry points: Application subclasses, launcher Activities,
 * ContentProviders, BroadcastReceivers, Services, and static initializers.
 * Absorbs the Phase 1 reconnaissance design from
 * {@code ai-mobile-reverse-skills} (which generates an "entrypoints" report
 * covering manifest-declared components and code-level entry hooks) and
 * reimplements it natively over jadx's manifest parser and class model.
 */
@Command(name = "entrypoint-scan", description = "Discover APK entry points (Application, Activities, Providers, Receivers, Services)")
public class EntrypointScanCommand extends AbstractCommand {

	@Option(names = { "--limit" }, description = "Maximum entry points per category", defaultValue = "50")
	protected int limit = 50;

	private static final Pattern LAUNCHER_FILTER = Pattern.compile("android.intent.category.LAUNCHER");
	private static final Pattern MAIN_ACTION = Pattern.compile("android.intent.action.MAIN");

	/**
	 * A REAL {@code System.loadLibrary(} / {@code System.load(} call — CODE-sink, matched OUTSIDE string
	 * literals. Package-private for testing (75th audit dim). The old jni-load gate was
	 * {@code code.contains("System.loadLibrary(") || code.contains("System.load(")} — bare substring
	 * matches that ALSO matched a string literal like
	 * {@code "use System.loadLibrary(\"mynative\") to load"} (verified vs real javac→d8→jadx: jadx
	 * preserves string-literal values), FP'ing a {@code jni-load} entrypoint on a class that never loaded
	 * a native lib (same shape as command-injection 68th / webview-url 69th / serialization 70th — the
	 * CODE-sink-in-string-literal FP family). {@code System\.load(?:Library)?\s*\(} covers both
	 * {@code System.load(} (no Library) and {@code System.loadLibrary(} — they share the {@code System.load}
	 * prefix and differ by {@code Library} before {@code (}; the optional group distinguishes them without
	 * one swallowing the other.
	 */
	static final Pattern SYSTEM_LOAD_SINK = Pattern.compile("System\\.load(?:Library)?\\s*\\(");

	/** Extracts android:exported="..." from a manifest component block; null if absent. */
	private static final Pattern EXPORTED_ATTR = Pattern.compile(
			"android:exported\\s*=\\s*\"(true|false)\"");

	@Override
	protected void applyArgs(Map<String, Object> args) {
		if (args.containsKey("limit")) {
			this.limit = ((Number) args.get("limit")).intValue();
		}
	}

	@Override
	protected Object execute(JadxDecompiler decompiler) throws Exception {
		List<Map<String, Object>> entrypoints = new ArrayList<>();

		// 1. Parse AndroidManifest.xml for declared components
		String manifestXml = null;
		for (ResourceFile res : decompiler.getResources()) {
			String name = res.getOriginalName();
			if (name != null && name.replace('\\', '/').endsWith("AndroidManifest.xml")) {
				try {
					manifestXml = res.loadContent().getText().toString();
				} catch (Exception e) {
					// Skip
				}
				break;
			}
		}

		if (manifestXml != null) {
			scanManifestEntrypoints(manifestXml, entrypoints);
		}

		// 2. Scan code for Application subclasses
		for (JavaClass cls : decompiler.getClasses()) {
			String fullName = cls.getFullName();
			String code;
			try {
				code = cls.getCode();
			} catch (Exception e) {
				continue;
			}
			if (code == null || code.isEmpty()) continue;

			// Application subclass
			if (code.contains("extends Application") && !fullName.startsWith("android.")) {
				if (entrypoints.stream().noneMatch(e -> "application".equals(e.get("kind")) && fullName.equals(e.get("className")))) {
					Map<String, Object> ep = new LinkedHashMap<>();
					ep.put("kind", "application");
					ep.put("className", fullName);
					ep.put("source", "code-analysis");
					if (entrypoints.size() < limit * 4) entrypoints.add(ep);
				}
			}

			// Static initializer (clinit)
			if (code.contains("static {") || code.contains("static\n{")) {
				if (entrypoints.stream().noneMatch(e -> "static-init".equals(e.get("kind")) && fullName.equals(e.get("className")))) {
					Map<String, Object> ep = new LinkedHashMap<>();
					ep.put("kind", "static-init");
					ep.put("className", fullName);
					ep.put("source", "code-analysis");
					ep.put("note", "Class has static initializer block — runs when class is loaded");
					if (entrypoints.size() < limit * 4) entrypoints.add(ep);
				}
			}

			// JNI loadLibrary — System.loadLibrary( / System.load( matched OUTSIDE string literals (75th
			// audit dim): the old code.contains("System.loadLibrary(") bare-substring gate ALSO matched a
			// string literal like "use System.loadLibrary(\"mynative\")" (jadx preserves string-literal
			// values), FP'ing a jni-load entrypoint on a class that never loaded a native lib.
			if (jadx.ai.cli.util.CodeScanUtil.sinkOutsideStrings(code, SYSTEM_LOAD_SINK)) {
				Map<String, Object> ep = new LinkedHashMap<>();
				ep.put("kind", "jni-load");
				ep.put("className", fullName);
				ep.put("source", "code-analysis");
				if (entrypoints.size() < limit * 4) entrypoints.add(ep);
			}
		}

		// Categorize entrypoints
		Map<String, List<Map<String, Object>>> byKind = new LinkedHashMap<>();
		for (Map<String, Object> ep : entrypoints) {
			String kind = (String) ep.get("kind");
			byKind.computeIfAbsent(kind, k -> new ArrayList<>()).add(ep);
		}

		Map<String, Object> data = new LinkedHashMap<>();
		data.put("entrypoints", entrypoints);
		data.put("entrypointCount", entrypoints.size());
		data.put("byKind", byKind);
		data.put("hasManifest", manifestXml != null);
		// Silent-truncation signal: code-scan entrypoint kinds (application/static-init/jni-load) are
		// capped at `limit * 4` (an unusual multiplier — note for the AI consumer: re-run with a limit
		// ~4x larger to surface more). Manifest-sourced entrypoints are NOT capped. Without this flag a
		// large app silently drops tail entrypoints.
		data.put("truncated", entrypoints.size() >= limit * 4);
		return JsonOutput.ok(data);
	}

	private void scanManifestEntrypoints(String xml, List<Map<String, Object>> entrypoints) {
		entrypoints.addAll(parseManifestEntrypoints(xml));
	}

	/**
	 * Pure manifest-component parser, extracted for testability. Returns launcher-activities, services,
	 * receivers, providers, activity-aliases and the application class declared in the manifest, each
	 * with its {@code android:exported} value when declared. Package-private so a synthetic-XML test
	 * can assert the exported-attribute surfacing (the realisation of the dead MANIFEST_COMPONENT
	 * regex's captured-but-unused exported group).
	 */
	static List<Map<String, Object>> parseManifestEntrypoints(String xml) {
		List<Map<String, Object>> entrypoints = new ArrayList<>();
		// Application class
		Matcher appM = Pattern.compile("<application[^>]*android:name\\s*=\\s*\"([^\"]+)\"").matcher(xml);
		if (appM.find()) {
			Map<String, Object> ep = new LinkedHashMap<>();
			ep.put("kind", "application");
			ep.put("className", appM.group(1));
			ep.put("source", "manifest");
			entrypoints.add(ep);
		}

		// Launcher activities (with MAIN+LAUNCHER intent filter).
		// `<activity` is a PREFIX of `<activity-alias`, so a bare `split("<activity")` also slices every
		// `<activity-alias ...>` into a fragment starting with `-alias ...` — an alias that carries a
		// MAIN+LAUNCHER filter (a legitimate launcher pattern: the alias points at the real activity and
		// declares the launcher filter) was double-counted as BOTH `launcher-activity` here AND
		// `activity-alias` in the dedicated loop below. Skip fragments whose remainder starts with
		// `-alias` so only real <activity> blocks enter this loop. Also truncate each block at the first
		// `</activity>` so a trailing `<activity-alias>` (whose remainder attaches to the preceding
		// activity's split fragment) does not leak its intent-filter into the MAIN/LAUNCHER check of the
		// preceding activity. The same prefix trap was fixed in ManifestSecurityAuditCommand via
		// `<activity(?!-alias)\b`. (33rd audit dimension — activity-alias double-count.)
		String[] blocks = xml.split("<activity");
		for (int i = 1; i < blocks.length; i++) {
			if (blocks[i].startsWith("-alias")) {
				continue; // belongs to the <activity-alias> loop below
			}
			String block = "<activity" + blocks[i];
			int close = block.indexOf("</activity>");
			if (close >= 0) {
				block = block.substring(0, close);
			}
			// Check for MAIN + LAUNCHER
			boolean hasMain = MAIN_ACTION.matcher(block).find();
			boolean hasLauncher = LAUNCHER_FILTER.matcher(block).find();
			if (hasMain && hasLauncher) {
				Matcher nameM = Pattern.compile("android:name\\s*=\\s*\"([^\"]+)\"").matcher(block);
				if (nameM.find()) {
					Map<String, Object> ep = new LinkedHashMap<>();
					ep.put("kind", "launcher-activity");
					ep.put("className", nameM.group(1));
					ep.put("source", "manifest");
					ep.put("note", "Main launcher activity — app entry point");
					putExported(ep, block);
					entrypoints.add(ep);
				}
			}
		}

		// Services
		blocks = xml.split("<service");
		for (int i = 1; i < blocks.length; i++) {
			Matcher nameM = Pattern.compile("android:name\\s*=\\s*\"([^\"]+)\"").matcher(blocks[i]);
			if (nameM.find()) {
				Map<String, Object> ep = new LinkedHashMap<>();
				ep.put("kind", "service");
				ep.put("className", nameM.group(1));
				ep.put("source", "manifest");
				putExported(ep, blocks[i]);
				entrypoints.add(ep);
			}
		}

		// Broadcast receivers
		blocks = xml.split("<receiver");
		for (int i = 1; i < blocks.length; i++) {
			Matcher nameM = Pattern.compile("android:name\\s*=\\s*\"([^\"]+)\"").matcher(blocks[i]);
			if (nameM.find()) {
				Map<String, Object> ep = new LinkedHashMap<>();
				ep.put("kind", "receiver");
				ep.put("className", nameM.group(1));
				ep.put("source", "manifest");
				putExported(ep, blocks[i]);
				entrypoints.add(ep);
			}
		}

		// Content providers
		blocks = xml.split("<provider");
		for (int i = 1; i < blocks.length; i++) {
			Matcher nameM = Pattern.compile("android:name\\s*=\\s*\"([^\"]+)\"").matcher(blocks[i]);
			if (nameM.find()) {
				Map<String, Object> ep = new LinkedHashMap<>();
				ep.put("kind", "provider");
				ep.put("className", nameM.group(1));
				ep.put("source", "manifest");
				putExported(ep, blocks[i]);
				entrypoints.add(ep);
			}
		}

		// Activity aliases
		blocks = xml.split("<activity-alias");
		for (int i = 1; i < blocks.length; i++) {
			Matcher nameM = Pattern.compile("android:name\\s*=\\s*\"([^\"]+)\"").matcher(blocks[i]);
			Matcher targetM = Pattern.compile("android:targetActivity\\s*=\\s*\"([^\"]+)\"").matcher(blocks[i]);
			if (nameM.find()) {
				Map<String, Object> ep = new LinkedHashMap<>();
				ep.put("kind", "activity-alias");
				ep.put("className", nameM.group(1));
				if (targetM.find()) {
					ep.put("targetActivity", targetM.group(1));
				}
				ep.put("source", "manifest");
				putExported(ep, blocks[i]);
				entrypoints.add(ep);
			}
		}
		return entrypoints;
	}

	/**
	 * Attaches the component's {@code android:exported} value to the entrypoint, when declared. A null
	 * (absent) exported attr is itself significant on older targetSdkVersions (implicit-export rules),
	 * so absent → no field, declared → "true"/"false". The dead {@code MANIFEST_COMPONENT} regex
	 * captured this group but never surfaced it; this realises that intent for attack-surface triage.
	 *
	 * <p>The block is truncated at the component's own first {@code >} so a self-closing component
	 * (e.g. {@code <receiver .../>}) does not absorb the {@code exported} of a following sibling — the
	 * same cross-component misattribution class fixed in {@link ManifestSecurityAuditCommand}.
	 */
	private static void putExported(Map<String, Object> ep, String block) {
		int tagEnd = block.indexOf('>');
		String tag = tagEnd >= 0 ? block.substring(0, tagEnd) : block;
		Matcher m = EXPORTED_ATTR.matcher(tag);
		if (m.find()) {
			ep.put("exported", m.group(1));
		}
	}

	@Override
	protected String getDaemonCommandName() {
		return "entrypoint-scan";
	}

	@Override
	protected Map<String, Object> buildDaemonArgs() {
		Map<String, Object> args = new LinkedHashMap<>();
		args.put("limit", limit);
		return args;
	}
}
