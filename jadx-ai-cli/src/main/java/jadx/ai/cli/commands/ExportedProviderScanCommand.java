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
 * Scans {@code ContentProvider} implementations for injection / traversal — MASVS MSTG-PLATFORM-2.
 * Native: reads jadx's parsed model, no external tool.
 *
 * <p>A {@code ContentProvider} is a <em>remotely-reachable attack surface</em>: any app (and, if
 * exported, any installed package) can hit its {@code content://} authority. So an SQL string built
 * from the incoming {@code Uri}/{@code selection}, or an {@code openFile} that maps a URI segment to
 * a {@code File} path, is not a local bug — it is an IPC-reachable SQLi / arbitrary-file-read. This
 * scanner is scoped to provider classes (it would be noise in ordinary DB code) and keys on
 * <em>URI-derived</em> untrusted input, which is what makes the finding provider-specific. Pairs
 * with {@code manifest-audit} (which flags the {@code android:exported}/permission gap statically)
 * and complements {@code sql-injection-scan} / {@code path-traversal-scan} (which are not
 * provider-aware).
 * <ul>
 *   <li><b>provider_sql_injection</b> (high) — {@code query/insert/update/delete/rawQuery/execSQL}
 *       or {@code SQLiteQueryBuilder.appendWhere/setTables} built by string-concatenation inside a
 *       provider — IPC-reachable SQL injection.</li>
 *   <li><b>provider_path_traversal</b> (high) — {@code openFile/openAssetFile} that derives a
 *       {@code File} from {@code uri.getPathSegments/getLastPathSegment/getPath} with no canonical
 *       guard — IPC-reachable arbitrary file read/write. The URI-source and the {@code new File}/
 *       {@code ParcelFileDescriptor.open} sink are matched at <em>class</em> scope, because a real
 *       openFile pulls the path segment on one line and builds the File on another; a same-line AND
 *       would silently drop the finding on the common form.</li>
 *   <li><b>provider_world_grant</b> (medium) — {@code grantUriPermission} /
 *       {@code FLAG_GRANT_*_URI_PERMISSION} / {@code setGrantUriPermissions} widening access.</li>
 *   <li><b>provider_uri_trusted</b> (info) — reads {@code uri.getLastPathSegment}/etc. into a query;
 *       a hotspot to review even when concatenation isn't obvious on one line.</li>
 * </ul>
 *
 * Returns {@code {findings:[{kind,severity,className,lineNumber,detail}], count, highSeverityCount,
 * providerClasses, truncated}}.
 */
@Command(name = "exported-provider-scan",
		description = "Scan ContentProvider implementations for IPC-reachable SQLi (concat into query/appendWhere) and openFile path traversal (URI segment → File). Provider-scoped; pairs with manifest-audit (exported flags)")
public class ExportedProviderScanCommand extends AbstractCommand {

	@Option(names = { "-p", "--package" }, description = "Only scan classes under this package prefix")
	protected String packageFilter;

	@Option(names = { "--limit" }, description = "Maximum number of findings", defaultValue = "300")
	protected int limit = 300;

	/** Class-level gate: only ContentProvider implementations. */
	private static final Pattern PROVIDER_MARKER = Pattern.compile(
			"extends\\s+ContentProvider|ContentProvider|SQLiteQueryBuilder|"
					+ "public\\s+Cursor\\s+query\\s*\\(\\s*Uri|openFile\\s*\\(\\s*Uri|getType\\s*\\(\\s*Uri");

	// String concatenation on a line: a quote adjacent to a + (or + adjacent to a quote).
	private static final Pattern CONCAT = Pattern.compile("\"\\s*\\+|\\+\\s*\"");

	/**
	 * A provider SQL argument built dynamically on the same line as a SQL sink, but NOT via {@code +} —
	 * {@code String.format}, {@code StringBuilder.append}, {@code .concat}, or {@code MessageFormat}.
	 * Same IPC-reachable injection class as {@code +} concatenation, but {@code CONCAT} does not match
	 * it, so the line fell through to {@code provider_uri_trusted/info} instead of
	 * {@code provider_sql_injection/high} (e.g. {@code db.rawQuery(String.format("...WHERE id=%s",
	 * uri.getLastPathSegment()), null)}). Matched only inside a SQL-sink argument (up to the next
	 * {@code ;}) so a {@code String.format} used elsewhere on the line is not a false positive.
	 * Package-private for testing.
	 */
	static final Pattern PROVIDER_SQL_DYNAMIC_ARG = Pattern.compile(
			"(?:appendWhere\\s*\\(|setTables\\s*\\(|compileStatement\\s*\\(|"
					+ "\\.rawQuery\\s*\\(|\\.execSQL\\s*\\(|\\.query\\s*\\(|\\.insert\\s*\\(|\\.update\\s*\\(|\\.delete\\s*\\()[^;]*?"
					+ "(?:String\\.format|MessageFormat|new\\s+StringBuilder)"
					+ "|(?:appendWhere\\s*\\(|setTables\\s*\\(|compileStatement\\s*\\(|"
					+ "\\.rawQuery\\s*\\(|\\.execSQL\\s*\\(|\\.query\\s*\\(|\\.insert\\s*\\(|\\.update\\s*\\(|\\.delete\\s*\\()[^;]*?"
					+ "\\.(?:concat|append)\\s*\\(");

	private static final Pattern SQL_SINK = Pattern.compile(
			"\\.rawQuery\\s*\\(|\\.execSQL\\s*\\(|\\.query\\s*\\(|appendWhere\\s*\\(|setTables\\s*\\(|"
					+ "\\.insert\\s*\\(|\\.update\\s*\\(|\\.delete\\s*\\(|compileStatement\\s*\\(");
	/** File-construction / open sinks inside an openFile implementation. Package-private for testing. */
	static final Pattern FILE_SINK = Pattern.compile(
			"new\\s+File\\s*\\(|ParcelFileDescriptor\\.open|openFileHelper\\s*\\(");
	private static final Pattern OPENFILE_CTX = Pattern.compile("openFile\\s*\\(|openAssetFile\\s*\\(");
	// NOTE: OPENFILE_CTX stays private — tests reach the method-scoped decision via the public-ish
	// providerPathTraversalSignal + methodGuardsPath entry points (the openFile context is not asserted
	// directly in ExportedProviderMethodScopedGuardFnTest; it is exercised end-to-end on the real dex).
	/**
	 * Untrusted URI-derived path input. Matched at <em>class</em> scope for path-traversal (a real
	 * openFile reads the path segment on one line and builds the File on another). Package-private for
	 * testing.
	 */
	static final Pattern URI_SOURCE = Pattern.compile(
			"uri\\.getPathSegments|getLastPathSegment|uri\\.getPath|getPathSegments\\s*\\(|"
					+ "uri\\.getQueryParameter|ContentUris\\.parseId");
	/**
	 * A canonical-path / normalize guard that suppresses path traversal. Package-private for testing.
	 *
	 * <p>Only genuine path-normalisation APIs qualify — {@code getCanonicalPath} / {@code getCanonicalFile}
	 * / {@code toRealPath} / {@code normalize(...)}. A bare {@code .startsWith(} is NOT a canonicalisation
	 * guard: it is an unchecked prefix string-compare, routinely used on an unrelated value such as
	 * {@code authority.startsWith("com.example")} for authority ROUTING, which has nothing to do with
	 * confining a {@code new File(uri.getLastPathSegment())}. Counting {@code .startsWith(} as a guard let
	 * any such unrelated call swallow the whole path-traversal class — a silent HIGH FN (verified vs real
	 * javac&#8594;d8&#8594;jadx: the provider with {@code authority.startsWith} + an unguarded
	 * {@code new File(getLastPathSegment)} reported only {@code provider_uri_trusted}, no
	 * {@code provider_path_traversal}). {@code .startsWith(} was removed (42nd audit dim).
	 */
	static final Pattern CANONICAL_GUARD = Pattern.compile(
			"getCanonicalPath|getCanonicalFile|toRealPath|normalize\\s*\\(");
	// FLAG_GRANT_READ_URI_PERMISSION=1, FLAG_GRANT_WRITE_URI_PERMISSION=2 — verified against
	// android.jar: in android.content.Intent NO other flag equals 1/2/3, so the small literal
	// is unambiguous. Both static final int, jadx folds to addFlags(1|2|3)/setFlags(1|2|3) —
	// a DISTINCT path from grantUriPermission() (grant via Intent flag), which the surviving
	// grantUriPermission\(/setGrantUriPermissions arms do not cover. Verified via javac->d8->jadx.
	/**
	 * Method-declaration line (104th audit dim, all-or-nothing class-scope guard family — same fix as the
	 * 103rd-dim {@code PathTraversalScanCommand.METHOD_DECL}): a jadx-decompiled method signature like
	 * {@code public ParcelFileDescriptor openFile(Uri uri, String str) throws FileNotFoundException {}.
	 * Used to delimit method bodies so a canonical guard is only credited to a sink in the SAME method.
	 * Package-private for testing.
	 */
	static final Pattern METHOD_DECL = Pattern.compile(
			"^\\s*(?:public|private|protected|static|final|synchronized|abstract|default|native|strictfp)\\s+"
					+ "(?:[A-Za-z_][\\w.<>\\[\\]?]*(?:\\s*<[^>]*>)?\\s+)?[A-Za-z_]\\w*\\s*\\([^)]*\\)"
					+ "(?:\\s*throws\\s+[^{]+)?\\s*\\{\\s*$");

	/**
	 * True iff the decompiled method body enclosing {@code lines[sinkIdx]} contains a canonical guard.
	 * Walks UP from the sink line to the enclosing method-declaration line (METHOD_DECL), then walks the
	 * full method body (brace-depth from the decl's opening {@code {}) and returns true if ANY line matches
	 * CANONICAL_GUARD. If no enclosing method-decl is found (sink at class-init/static block), returns
	 * false (conservative — no guard credited, avoids FN). Mirrors the 103rd-dim
	 * {@code PathTraversalScanCommand.methodGuardsPath} verbatim. Package-private for testing.
	 */
	static boolean methodGuardsPath(String[] lines, int sinkIdx) {
		if (lines == null || sinkIdx < 0 || sinkIdx >= lines.length) {
			return false;
		}
		int declIdx = -1;
		for (int i = sinkIdx; i >= 0; i--) {
			if (METHOD_DECL.matcher(lines[i]).matches()) {
				declIdx = i;
				break;
			}
		}
		if (declIdx < 0) {
			return false;
		}
		int depth = 0;
		for (int i = declIdx; i < lines.length; i++) {
			String l = lines[i];
			for (int c = 0; c < l.length(); c++) {
				char ch = l.charAt(c);
				if (ch == '{') {
					depth++;
				} else if (ch == '}') {
					depth--;
				}
			}
			if (CANONICAL_GUARD.matcher(l).find()) {
				return true;
			}
			if (i > declIdx && depth <= 0) {
				break;
			}
		}
		return false;
	}

	private static final Pattern GRANT = Pattern.compile(
			"grantUriPermission\\s*\\(|addFlags\\s*\\(\\s*(?:1|2|3)\\s*\\)|setFlags\\s*\\(\\s*(?:1|2|3)\\s*\\)|FLAG_GRANT_(READ|WRITE)_URI_PERMISSION|setGrantUriPermissions");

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
		int providerClasses = 0;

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
			if (code == null || code.isEmpty() || !PROVIDER_MARKER.matcher(code).find()) {
				continue;
			}
			providerClasses++;

			boolean classHasOpenFile = OPENFILE_CTX.matcher(code).find();
			// URI_SOURCE is matched at CLASS scope: a real openFile reads the path segment on one line
			// and builds the File on another, so a same-line FILE_SINK ∧ URI_SOURCE AND would miss the
			// common form. The FILE_SINK line stays the per-line anchor for lineNumber.
			boolean classHasUriSource = URI_SOURCE.matcher(code).find();

			String[] lines = code.split("\n", -1);
			// NO ONE/class `reportedPathTraversal` gate — provider_path_traversal is a DATA-VALUE/INSTANCE kind
			// (56th audit dim): a ContentProvider can have MULTIPLE independent openFile/openAssetFile sinks
			// on different lines (e.g. an openFile(Uri) override AND an openAssetFile(Uri,String) override, each
			// building a File from a different URI segment), each an independent IPC-reachable arbitrary
			// file read/write sink needing its own fix. The old gate reported only the FIRST and SILENTLY
			// DROPPED the rest (verified vs real javac→d8→jadx: a provider with two new File(uriSegment) lines
			// reported only the first; the second fell through to provider_uri_trusted/info, losing the high
			// finding). Same family as the 53rd/54th/55th-dim per-line fixes. The provider_path_traversal
			// `continue` is retained so a sink line that already fires high does NOT also fire the lower
			// provider_uri_trusted/info on the same line (same-line cross-kind dedup).
			for (int i = 0; i < lines.length && findings.size() < limit; i++) {
				String line = lines[i];
				int ln = i + 1;

				// Dynamic argument construction: either + concatenation (CONCAT) or a
				// String.format/StringBuilder/.concat form feeding a SQL sink (PROVIDER_SQL_DYNAMIC_ARG).
				// Both are the same IPC-reachable injection class; the dynamic-arg form was previously
				// missed because CONCAT does not match String.format.
				boolean concat = CONCAT.matcher(line).find() || PROVIDER_SQL_DYNAMIC_ARG.matcher(line).find();

				if (SQL_SINK.matcher(line).find() && concat) {
					findings.add(finding(fullName, ln, "provider_sql_injection", "high",
							"SQL built by string-concatenation inside a ContentProvider — IPC-reachable SQL injection (any app can hit this content:// authority). Use parameterized selectionArgs / SQLiteQueryBuilder with bound args"));
					highSeverityCount++;
					continue;
				}
				// PER-LINE (56th dim): every openFile/assetFile File-sink line reports its own
				// provider_path_traversal — multiple sinks in one provider are independent.
				// METHOD-SCOPED GUARD (104th audit dim, all-or-nothing class-scope guard family — same fix as
				// the 103rd-dim PathTraversalScanCommand): the old class-scope `classGuardsPath =
				// CANONICAL_GUARD.matcher(code).find()` treated a canonical guard on ONE override/sink as
				// whole-class safety, suppressing provider_path_traversal/high on sinks in OTHER overrides
				// that lacked the guard. A real ContentProvider can override BOTH openFile and openAssetFile
				// — guard the openFile File with getCanonicalPath() but leave openAssetFile's File unguarded
				// (verified vs real javac→d8→jadx on EpProbe: openFile L47 sink + L49 getCanonicalPath guard
				// same method; openAssetFile L60 unguarded sink different method — the old whole-class
				// `classGuardsPath` dropped the L60 high, reporting only provider_uri_trusted/info). A
				// canonical guard is a PER-SINK validation (it guards the File it is called on), NOT a
				// whole-class property. METHOD scope is the correct granularity: a guard in the SAME method
				// as the sink suppresses it (jadx keeps `File f = new File(...); if (!f.getCanonicalPath()...)`
				// split across lines within one method — both suppressed); a guard in a DIFFERENT method
				// (a different override) does NOT. `methodGuardsPath` walks the decompiled method body
				// enclosing the sink line.
				if (providerPathTraversalSignal(classHasOpenFile, classHasUriSource,
						methodGuardsPath(lines, i), line)) {
					findings.add(finding(fullName, ln, "provider_path_traversal", "high",
							"openFile/openAssetFile maps a URI segment to a File with no canonical-path guard — IPC-reachable arbitrary file read/write via ../ in the content:// path. Canonicalise and confine to an allowed root"));
					highSeverityCount++;
					continue;
				}
				if (GRANT.matcher(line).find()) {
					findings.add(finding(fullName, ln, "provider_world_grant", "medium",
							"grantUriPermission / FLAG_GRANT_*_URI_PERMISSION widens provider access — verify the grant is scoped to a specific URI and recipient, not blanket"));
					continue;
				}
				if (URI_SOURCE.matcher(line).find()) {
					findings.add(finding(fullName, ln, "provider_uri_trusted", "info",
							"Reads an untrusted URI segment (getLastPathSegment / getPathSegments / parseId) — review how it flows into the query/file path"));
				}
			}
		}

		Map<String, Object> data = new LinkedHashMap<>();
		data.put("findings", findings);
		data.put("count", findings.size());
		data.put("highSeverityCount", highSeverityCount);
		data.put("providerClasses", providerClasses);
		data.put("truncated", findings.size() >= limit);
		return JsonOutput.ok(data);
	}

	/**
	 * True if {@code line} is the anchor for a provider path-traversal finding. The class-level facts
	 * (openFile present, URI-derived input present somewhere in the class) and the METHOD-SCOPED guard
	 * fact (a canonical guard in the SAME method as the sink, per the 104th dim — replaces the old
	 * class-scope `classGuardsPath`) are passed in; this method only checks the per-line File sink that
	 * gives the finding its lineNumber.
	 *
	 * <p>Package-private so a test can assert the cross-line fix: a class whose URI_SOURCE and FILE_SINK
	 * are on different lines now fires (when guarded in the SAME method it does not; when guarded in a
	 * DIFFERENT method/override it still fires — the 104th-dim FN fix).
	 */
	static boolean providerPathTraversalSignal(boolean classHasOpenFile, boolean classHasUriSource,
			boolean methodGuardsPath, String line) {
		return classHasOpenFile && classHasUriSource && !methodGuardsPath
				&& line != null && FILE_SINK.matcher(line).find();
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
		return "exported-provider-scan";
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
