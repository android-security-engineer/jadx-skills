package jadx.ai.cli.commands;

import java.io.File;
import java.util.HashMap;
import java.util.Map;

import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

import com.google.gson.Gson;

import jadx.api.JadxArgs;
import jadx.api.JadxDecompiler;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Guards the 17th audit dimension: output-size/limit hardening. Several commands could return
 * unbounded JSON on a large APK (a God-Class decompile can be hundreds of KB of source; a widely-used
 * symbol's useIn/used can be thousands of refs; {@code resources -t XML --content} can dump MBs;
 * {@code graph -t inheritance} with no {@code --class} walks every class). MCP/daemon consumers have
 * token/memory ceilings — an unbounded response is either silently truncated by the transport (an
 * FN amplifier: the tail findings vanish and the AI treats the partial list as complete) or OOMs.
 *
 * <p>The fix mirrors the existing {@code --limit}/{@code --max-chars}+{@code truncated} patterns:
 * <ul>
 *   <li>{@link DecompileCommand} gained {@code --max-chars} (default 200000) symmetric with
 *       {@link SmaliCommand}, capping {@code sourceCode}/{@code smali}/per-method {@code sourceCode}
 *       and flagging {@code truncated}. Before this it returned the full class source verbatim —
 *       the highest-frequency decompile command, with NO ceiling.</li>
 * </ul>
 *
 * <p>Each test drives {@link CommandDispatch#run} (the daemon/MCP/server path) with a LIVE
 * decompiler, because the bug is precisely that the CLI {@code @Option} worked while the dispatch
 * path dropped the cap. The probe sets an artificially small cap so the fixture (small but real)
 * crosses it, then asserts the {@code truncated} flag flips and the source carries the truncation
 * marker — proving the cap reached {@code execute()} AND the truncation logic ran on the real
 * jadx-decompiled source.
 */
class OutputSizeLimitTest {

	private static final Gson GSON = new Gson();
	private static File testApk;
	private static String mainActivityFqn;

	@BeforeAll
	static void setup() throws Exception {
		testApk = new File("../jadx-cli/src/test/resources/samples/small.apk");
		assertTrue(testApk.exists(), "Test APK fixture missing: " + testApk.getAbsolutePath());
		JadxArgs args = new JadxArgs();
		args.setInputFile(testApk);
		JadxDecompiler d = new JadxDecompiler(args);
		d.load();
		try {
			mainActivityFqn = null;
			for (jadx.api.JavaClass c : d.getClasses()) {
				if (c.getFullName().endsWith(".MainActivity")) {
					mainActivityFqn = c.getFullName();
					break;
				}
			}
			assertTrue(mainActivityFqn != null, "small.apk must contain a MainActivity");
		} finally {
			d.close();
		}
	}

	private JadxDecompiler loadDecompiler() {
		JadxArgs args = new JadxArgs();
		args.setInputFile(testApk);
		JadxDecompiler d = new JadxDecompiler(args);
		d.load();
		return d;
	}

	private String jsonOf(Object result) {
		jadx.ai.cli.output.JsonOutput out = (jadx.ai.cli.output.JsonOutput) result;
		assertTrue(out.isSuccess(), "dispatch should succeed: " + GSON.toJson(out));
		return GSON.toJson(out);
	}

	@Test
	void decompileDefaultMaxCharsDoesNotTruncateSmallClass() throws Exception {
		// Default max-chars (200000) is far larger than MainActivity's source, so the clean path must
		// NOT truncate: truncated=false, no marker. Guards that adding the cap didn't regress the
		// normal path (the cap must be inert when output is small).
		try (JadxDecompiler decompiler = loadDecompiler()) {
			Map<String, Object> args = new HashMap<>();
			args.put("class", mainActivityFqn);
			Object result = CommandDispatch.run("decompile", args, decompiler);
			String json = jsonOf(result);
			assertTrue(json.contains("\"truncated\":false"),
					"default cap must not truncate small class: " + json);
			assertFalse(json.contains("[truncated]"),
					"no truncation marker on the clean path: " + json);
		}
	}

	@Test
	void decompileSmallMaxCharsTruncatesSourceAndFlagsIt() throws Exception {
		// Set max-chars=50 (far smaller than MainActivity's onCreate source). The dispatch path must
		// (a) honour the cap — sourceCode is cut + carries the [truncated] marker, (b) flip truncated
		// to true. Proves the cap reached execute() via CommandDispatch AND the truncation logic ran
		// on the real jadx-decompiled source (not a stub).
		try (JadxDecompiler decompiler = loadDecompiler()) {
			Map<String, Object> args = new HashMap<>();
			args.put("class", mainActivityFqn);
			args.put("max-chars", 50);
			Object result = CommandDispatch.run("decompile", args, decompiler);
			String json = jsonOf(result);
			assertTrue(json.contains("\"truncated\":true"),
					"small cap must flag truncated=true: " + json);
			assertTrue(json.contains("[truncated]"),
					"source must carry the truncation marker: " + json);
		}
	}

	@Test
	void decompileMethodSmallMaxCharsTruncatesPerMethodSource() throws Exception {
		// --method path: each method's sourceCode is capped independently. Pin onCreate via short id,
		// set a tiny cap, assert the method source is truncated + flagged. Guards the
		// decompileMethodByShortId path (which had its own bare getCodeStr() with no cap).
		try (JadxDecompiler decompiler = loadDecompiler()) {
			Map<String, Object> args = new HashMap<>();
			args.put("class", mainActivityFqn);
			args.put("methodShortId", "onCreate(Landroid/os/Bundle;)V");
			args.put("max-chars", 30);
			Object result = CommandDispatch.run("decompile", args, decompiler);
			String json = jsonOf(result);
			assertTrue(json.contains("\"truncated\":true"),
					"method source under tiny cap must flag truncated=true: " + json);
			assertTrue(json.contains("[truncated]"),
					"method source must carry the truncation marker: " + json);
		}
	}

	// --- UsageCommand: flat-path --limit cap + depth>=2 visited-set cycle guard ---
	// Fixture: usage-cycle.dex (A.foo calls B.bar1/bar2/bar3 — 3 distinct `used` refs; B.bar1 calls
	// A.foo — a mutual A↔B cycle). Built from /tmp/usage-cycle-verify/{A,B}.java → dex. jadx's
	// getUsed() de-duplicates, so the 3 refs only appear with 3 DISTINCT callees (not 3 calls to one).

	private JadxDecompiler loadCycleDex() {
		JadxArgs args = new JadxArgs();
		args.setInputFile(new File("src/test/resources/samples/usage-cycle.dex"));
		JadxDecompiler d = new JadxDecompiler(args);
		d.load();
		return d;
	}

	@Test
	void usageFlatPathLimitCapsRefsAndFlagsTruncated() throws Exception {
		// A.foo has 3 `used` refs (B.bar1/2/3). With limit=1 the flat path must return exactly 1 ref
		// AND set truncated=true. Before the fix there was no limit at all — a widely-used symbol
		// (java.lang.String, Log.d) with thousands of refs would flood the consumer.
		try (JadxDecompiler decompiler = loadCycleDex()) {
			Map<String, Object> args = new HashMap<>();
			args.put("class", "defpackage.A");
			args.put("method", "foo");
			args.put("type", "used");
			args.put("limit", 1);
			Object result = CommandDispatch.run("usage", args, decompiler);
			jadx.ai.cli.output.JsonOutput out = (jadx.ai.cli.output.JsonOutput) result;
			assertTrue(out.isSuccess(), "usage should succeed: " + GSON.toJson(out));
			String json = GSON.toJson(out);
			assertTrue(json.contains("\"truncated\":true"),
					"limit=1 with 3 refs must flag truncated=true: " + json);
			// Exactly one ref survived — not 3.
			long refCount = json.split("\"name\"").length - 1;
			assertTrue(refCount == 1, "limit=1 must cap refs to 1, got " + refCount + ": " + json);
		}
	}

	@Test
	void usageDepthTwoCycleDoesNotStackOverflowAndVisitedPrunesReExpansion() throws Exception {
		// A.foo → used → B.bar1 → used → A.foo is a CYCLE. Before the fix collectUsageRecursive had
		// no visited set, so at depth>=3 the cycle re-expanded A.foo↔B.bar1 on EVERY path that
		// reached them — exponential blow-up (and on a deeper cycle, eventual stack overflow as the
		// JVM chased the recursion past the depth guard). The visited set expands each distinct node
		// at most once across the whole tree, so the tree stays linear in the number of distinct nodes.
		// Here depth=8: with the visited set, A.foo appears exactly twice (target + once as B.bar1's
		// child, then pruned). WITHOUT the visited set, the A↔B cycle re-expands A.foo at every depth
		// that reaches B.bar1, so A.foo appears 5+ times (verified by temporarily disabling visited).
		// The <=3 bound is therefore a precise probe: it passes only when visited de-duplicates.
		try (JadxDecompiler decompiler = loadCycleDex()) {
			Map<String, Object> args = new HashMap<>();
			args.put("class", "defpackage.A");
			args.put("method", "foo");
			args.put("type", "used");
			args.put("depth", 8);
			args.put("limit", 50);
			// The very fact this returns (not throws) is the regression guard. If the visited set
			// regresses, A.foo/B.bar1 multiply on every path and the count blows past the bound.
			Object result = CommandDispatch.run("usage", args, decompiler);
			jadx.ai.cli.output.JsonOutput out = (jadx.ai.cli.output.JsonOutput) result;
			assertTrue(out.isSuccess(),
					"depth=8 on a cycle must succeed (visited prunes), not blow up: " + GSON.toJson(out));
			String json = GSON.toJson(out);
			assertTrue(json.contains("\"usageTree\""),
					"depth>=2 must return a usageTree: " + json);
			// A.foo appears once as target + once as B.bar1's child (pruned at the 2nd visit) = 2.
			// Without visited it appears 5 times at depth=8, so <=3 catches that regression.
			long aFooCount = countOccurrences(json, "defpackage.A.foo");
			assertTrue(aFooCount <= 3,
					"A.foo must appear <=3 times (visited prunes re-expansion), got " + aFooCount
							+ " — if higher, the visited guard regressed: " + json);
			assertTrue(aFooCount >= 2,
					"A.foo must appear >=2 times (target + 1 child occurrence): got " + aFooCount);
		}
	}

	private static long countOccurrences(String haystack, String needle) {
		long count = 0;
		int idx = 0;
		while ((idx = haystack.indexOf(needle, idx)) != -1) {
			count++;
			idx += needle.length();
		}
		return count;
	}

	// --- ResourcesCommand: --limit cap on the resource list + --max-chars cap on --content ---
	// small.apk bundles 8 resources; its AndroidManifest.xml text is well over 20 chars, so a tiny
	// max-chars forces contentTruncated on the manifest while short text resources stay whole.

	@Test
	void resourcesLimitCapsListAndFlagsTruncated() throws Exception {
		// small.apk has 8 resources. With --limit 1 the list must hold exactly 1 and truncated=true.
		// Before the fix there was no limit — a large APK (thousands of XML/drawable/values entries)
		// flooded the consumer with the full list and no truncation signal.
		try (JadxDecompiler decompiler = loadDecompiler()) {
			Map<String, Object> args = new HashMap<>();
			args.put("limit", 1);
			Object result = CommandDispatch.run("resources", args, decompiler);
			jadx.ai.cli.output.JsonOutput out = (jadx.ai.cli.output.JsonOutput) result;
			assertTrue(out.isSuccess(), "resources should succeed: " + GSON.toJson(out));
			String json = GSON.toJson(out);
			assertTrue(json.contains("\"truncated\":true"),
					"limit=1 with 8 resources must flag truncated=true: " + json);
			assertTrue(json.contains("\"count\":1"),
					"limit=1 must cap count to 1: " + json);
		}
	}

	@Test
	void resourcesContentMaxCharsTruncatesManifestAndFlagsIt() throws Exception {
		// --content + a tiny max-chars (20) must truncate the AndroidManifest.xml text (it is far
		// longer than 20 chars) and set contentTruncated=true on that resource, while leaving short
		// text resources whole. Before the fix --content dumped getText() verbatim — a single
		// values/strings.xml can be megabytes.
		try (JadxDecompiler decompiler = loadDecompiler()) {
			Map<String, Object> args = new HashMap<>();
			args.put("content", true);
			args.put("max-chars", 20);
			args.put("limit", 0); // no list cap — we want to see the manifest entry
			Object result = CommandDispatch.run("resources", args, decompiler);
			jadx.ai.cli.output.JsonOutput out = (jadx.ai.cli.output.JsonOutput) result;
			assertTrue(out.isSuccess(), "resources --content should succeed: " + GSON.toJson(out));
			String json = GSON.toJson(out);
			// The manifest entry must carry contentTruncated:true (its text exceeds 20 chars).
			assertTrue(json.contains("\"contentTruncated\":true"),
					"AndroidManifest.xml content must be truncated under max-chars=20: " + json);
			// And the truncation marker must be present in the capped content string.
			assertTrue(json.contains("[truncated]"),
					"truncated content must carry the marker: " + json);
		}
	}

	// --- GraphCommand: --max-nodes caps the inheritance-all graph ---
	// `graph -t inheritance` with no --class walks every declaring class. small.apk has 8 classes
	// (under the default 5000 cap), so the default path is untruncated; a tiny max-nodes forces it.

	@Test
	void graphInheritanceAllDefaultMaxNodesDoesNotTruncateSmallApk() throws Exception {
		// small.apk has 8 graph nodes — well under the default 5000 cap. The clean path must NOT
		// truncate: truncated=false. Guards that adding the cap didn't regress the normal path.
		try (JadxDecompiler decompiler = loadDecompiler()) {
			Map<String, Object> args = new HashMap<>();
			args.put("type", "inheritance");
			Object result = CommandDispatch.run("graph", args, decompiler);
			jadx.ai.cli.output.JsonOutput out = (jadx.ai.cli.output.JsonOutput) result;
			assertTrue(out.isSuccess(), "graph inheritance should succeed: " + GSON.toJson(out));
			String json = GSON.toJson(out);
			assertTrue(json.contains("\"truncated\":false"),
					"default max-nodes must not truncate small APK graph: " + json);
		}
	}

	@Test
	void graphInheritanceAllSmallMaxNodesTruncatesAndFlagsIt() throws Exception {
		// max-nodes=1 on the inheritance-all graph (8 nodes) must cap to 1 node and set
		// truncated=true. Before the fix there was no node cap — a large APK (tens of thousands of
		// classes) emitted the whole inheritance forest with no bound.
		try (JadxDecompiler decompiler = loadDecompiler()) {
			Map<String, Object> args = new HashMap<>();
			args.put("type", "inheritance");
			args.put("max-nodes", 1);
			Object result = CommandDispatch.run("graph", args, decompiler);
			jadx.ai.cli.output.JsonOutput out = (jadx.ai.cli.output.JsonOutput) result;
			assertTrue(out.isSuccess(), "graph inheritance should succeed: " + GSON.toJson(out));
			String json = GSON.toJson(out);
			assertTrue(json.contains("\"truncated\":true"),
					"max-nodes=1 with 8 classes must flag truncated=true: " + json);
			// Exactly one node survived.
			long nodeCount = countOccurrences(json, "\"type\":\"class\"");
			assertTrue(nodeCount == 1,
					"max-nodes=1 must cap nodes to 1, got " + nodeCount + ": " + json);
		}
	}

	// --- ListCommand: default limit + truncated flag + true count ---
	// `list -t classes` is the highest-frequency recon command. Before the fix its default limit was
	// 0 (unlimited) — a big APK flooded the consumer — and the bare-array output had no truncated
	// flag (a capped list looked complete: the 8th-dimension FN-amplifier). Now: default 500, object
	// output {results, count, truncated}, count is the TRUE total (independent of the cap).

	@Test
	void listClassesDefaultLimitDoesNotTruncateSmallApk() throws Exception {
		// small.apk has <500 classes — under the default cap. The clean path must NOT truncate:
		// truncated=false, and count must equal the number of results actually returned.
		try (JadxDecompiler decompiler = loadDecompiler()) {
			Map<String, Object> args = new HashMap<>();
			args.put("type", "classes");
			Object result = CommandDispatch.run("list", args, decompiler);
			jadx.ai.cli.output.JsonOutput out = (jadx.ai.cli.output.JsonOutput) result;
			assertTrue(out.isSuccess(), "list classes should succeed: " + GSON.toJson(out));
			String json = GSON.toJson(out);
			assertTrue(json.contains("\"truncated\":false"),
					"default limit must not truncate small APK: " + json);
			// count is the true total; on the untruncated path it equals the results list length.
			long fullNameCount = countOccurrences(json, "\"fullName\"");
			assertTrue(json.contains("\"count\":" + fullNameCount + ","),
					"count must equal the number of results on the untruncated path: " + json);
		}
	}

	@Test
	void listClassesSmallLimitCapsAndFlagsTruncatedWithTrueCount() throws Exception {
		// limit=1 must cap results to 1, set truncated=true, AND keep `count` as the TRUE total
		// (the number of classes that WOULD have been returned, >1) — so the consumer can tell how
		// much was dropped. Before the fix: no limit, no truncated, no count.
		try (JadxDecompiler decompiler = loadDecompiler()) {
			Map<String, Object> args = new HashMap<>();
			args.put("type", "classes");
			args.put("limit", 1);
			Object result = CommandDispatch.run("list", args, decompiler);
			jadx.ai.cli.output.JsonOutput out = (jadx.ai.cli.output.JsonOutput) result;
			assertTrue(out.isSuccess(), "list classes should succeed: " + GSON.toJson(out));
			String json = GSON.toJson(out);
			assertTrue(json.contains("\"truncated\":true"),
					"limit=1 with >1 classes must flag truncated=true: " + json);
			// Exactly one result survived.
			long fullNameCount = countOccurrences(json, "\"fullName\"");
			assertTrue(fullNameCount == 1,
					"limit=1 must cap results to 1, got " + fullNameCount + ": " + json);
			// count is the TRUE total — strictly greater than the 1 returned.
			assertTrue(json.contains("\"count\":"),
					"must carry a true count field: " + json);
			// Extract the count value and assert it's > 1 (small.apk has multiple classes).
			int countIdx = json.indexOf("\"count\":");
			int countVal = Integer.parseInt(json.substring(countIdx + 8).replaceAll("[^0-9].*", ""));
			assertTrue(countVal > 1,
					"count must be the TRUE total (>1 since small.apk has multiple classes), got "
							+ countVal + ": " + json);
		}
	}

	// --- MEDIUM: PackageDetail / ClassDetail / LineMap per-list caps ---
	// Each gained --limit (default 500/1000) with a per-list <list>Truncated flag and kept the true
	// total where one existed (classCount, totalDepsCount). limit=1 forces each cap on small.apk.

	@Test
	void packageDetailLimitCapsClassesAndFlagsItWithTrueCount() throws Exception {
		// The smallapp package has 2 classes. limit=1 caps classes to 1, sets classesTruncated=true,
		// and keeps classCount=2 (the true total). Before the fix the classes list was unbounded.
		try (JadxDecompiler decompiler = loadDecompiler()) {
			Map<String, Object> args = new HashMap<>();
			args.put("package", "io.github.skylot.android.smallapp");
			args.put("limit", 1);
			Object result = CommandDispatch.run("package-detail", args, decompiler);
			jadx.ai.cli.output.JsonOutput out = (jadx.ai.cli.output.JsonOutput) result;
			assertTrue(out.isSuccess(), "package-detail should succeed: " + GSON.toJson(out));
			String json = GSON.toJson(out);
			assertTrue(json.contains("\"classesTruncated\":true"),
					"limit=1 with 2 classes must flag classesTruncated=true: " + json);
			// classCount is the true total (2), independent of the cap.
			assertTrue(json.contains("\"classCount\":2"),
					"classCount must stay the true total (2): " + json);
		}
	}

	@Test
	void classDetailLimitCapsMethodsAndFlagsIt() throws Exception {
		// MainActivity has >1 method. limit=1 caps methods to 1, sets methodsTruncated=true.
		try (JadxDecompiler decompiler = loadDecompiler()) {
			Map<String, Object> args = new HashMap<>();
			args.put("class", mainActivityFqn);
			args.put("limit", 1);
			Object result = CommandDispatch.run("class-detail", args, decompiler);
			jadx.ai.cli.output.JsonOutput out = (jadx.ai.cli.output.JsonOutput) result;
			assertTrue(out.isSuccess(), "class-detail should succeed: " + GSON.toJson(out));
			String json = GSON.toJson(out);
			assertTrue(json.contains("\"methodsTruncated\":true"),
					"limit=1 with >1 methods must flag methodsTruncated=true: " + json);
		}
	}

	@Test
	void lineMapLimitCapsLineMapAndFlagsIt() throws Exception {
		// MainActivity decompiles to >1 source line → >1 lineMap entry. limit=1 caps to 1 and sets
		// lineMapTruncated=true. Before the fix the lineMap list was unbounded (a God Class → thousands).
		try (JadxDecompiler decompiler = loadDecompiler()) {
			Map<String, Object> args = new HashMap<>();
			args.put("class", mainActivityFqn);
			args.put("limit", 1);
			Object result = CommandDispatch.run("line-map", args, decompiler);
			jadx.ai.cli.output.JsonOutput out = (jadx.ai.cli.output.JsonOutput) result;
			assertTrue(out.isSuccess(), "line-map should succeed: " + GSON.toJson(out));
			String json = GSON.toJson(out);
			assertTrue(json.contains("\"lineMapTruncated\":true"),
					"limit=1 with >1 line-map entries must flag lineMapTruncated=true: " + json);
		}
	}
}
