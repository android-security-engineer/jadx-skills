package jadx.ai.cli.commands;

import java.io.File;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

import com.google.gson.Gson;

import jadx.api.JadxArgs;
import jadx.api.JadxDecompiler;
import jadx.api.JavaClass;
import jadx.api.JavaMethod;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Guards {@code --method-short-id} on {@link GraphCommand} (call graph).
 *
 * <p>{@code graph -t call --method} matches by NAME and folds ALL same-named overloads into one
 * graph — worse, the node id was {@code clsName + "." + name} (no signature), so two overloads
 * collided into one node id, making the graph ambiguous about which overload's callees were which.
 * {@code --method-short-id} pins a single overload by its jadx short id and (incidentally) the fix
 * also made node ids signature-unique, so even name-based graphs no longer collide.
 *
 * <p>This is the third hop of the short-id capability chain: locate (class-detail) → decompile →
 * call-graph, all by the same short-id vocabulary. Wired through all three transports (CLI @Option,
 * CommandDispatch.graph, jadx_graph MCP schema) — not CLI-only.
 *
 * <p>Harvests a REAL short id from MainActivity (never hardcoded) and exercises match / miss /
 * id-uniqueness via {@link CommandDispatch#run} with a LIVE decompiler.
 */
class GraphMethodShortIdTest {

	private static final Gson GSON = new Gson();
	private static File testApk;
	private static String mainActivityFqn;
	private static String realShortId;
	private static String realMethodName;

	@BeforeAll
	static void setup() throws Exception {
		testApk = new File("../jadx-cli/src/test/resources/samples/small.apk");
		assertTrue(testApk.exists(), "Test APK fixture missing: " + testApk.getAbsolutePath());
		JadxArgs args = new JadxArgs();
		args.setInputFile(testApk);
		JadxDecompiler d = new JadxDecompiler(args);
		d.load();
		try {
			JavaClass cls = null;
			for (JavaClass c : d.getClasses()) {
				if (c.getFullName().endsWith(".MainActivity")) {
					cls = c;
					break;
				}
			}
			assertNotNull(cls, "small.apk must contain a MainActivity");
			mainActivityFqn = cls.getFullName();
			assertFalse(cls.getMethods().isEmpty(), "MainActivity must have methods");
			JavaMethod first = cls.getMethods().get(0);
			realShortId = first.getMethodNode().getMethodInfo().getShortId();
			realMethodName = first.getName();
			assertNotNull(realShortId);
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

	@SuppressWarnings("unchecked")
	private java.util.Map<String, Object> runGraph(Map<String, Object> args) throws Exception {
		try (JadxDecompiler decompiler = loadDecompiler()) {
			Object result = CommandDispatch.run("graph", args, decompiler);
			jadx.ai.cli.output.JsonOutput out = (jadx.ai.cli.output.JsonOutput) result;
			assertTrue(out.isSuccess(), "graph should succeed: " + GSON.toJson(out));
			java.util.Map<String, Object> root = GSON.fromJson(GSON.toJson(out), java.util.Map.class);
			return (java.util.Map<String, Object>) root.get("data");
		}
	}

	@Test
	void shortIdPinsSingleMethodNode() throws Exception {
		Map<String, Object> args = new HashMap<>();
		args.put("type", "call");
		args.put("class", mainActivityFqn);
		args.put("methodShortId", realShortId);
		java.util.Map<String, Object> data = runGraph(args);

		// The graph must contain a method node whose id ends with the short id (signature-unique).
		List<Map<String, Object>> nodes = (List<Map<String, Object>>) data.get("nodes");
		assertNotNull(nodes);
		long methodNodes = nodes.stream()
				.filter(n -> "method".equals(n.get("type")))
				.count();
		assertTrue(methodNodes >= 1, "short-id call graph must include the matched method node");

		boolean hasShortIdNode = nodes.stream().anyMatch(n -> {
			String id = (String) n.get("id");
			return id != null && id.endsWith("." + realShortId);
		});
		assertTrue(hasShortIdNode,
				"a method node id must end with the short id (signature-unique): " + GSON.toJson(nodes));
	}

	@Test
	void unmatchedShortIdReturnsMethodNotFound() throws Exception {
		try (JadxDecompiler decompiler = loadDecompiler()) {
			Map<String, Object> args = new HashMap<>();
			args.put("type", "call");
			args.put("class", mainActivityFqn);
			args.put("methodShortId", "noSuchMethod()V");
			Object result = CommandDispatch.run("graph", args, decompiler);
			jadx.ai.cli.output.JsonOutput out = (jadx.ai.cli.output.JsonOutput) result;
			assertFalse(out.isSuccess(), "unmatched short id must NOT succeed");
			assertEquals("MethodNotFound", out.getErrorType());
		}
	}

	@Test
	void shortIdPrecedenceOverMethodName() throws Exception {
		// Both --method and --method-short-id set: short id wins, graph rooted at the single overload.
		Map<String, Object> args = new HashMap<>();
		args.put("type", "call");
		args.put("class", mainActivityFqn);
		args.put("method", realMethodName);
		args.put("methodShortId", realShortId);
		java.util.Map<String, Object> data = runGraph(args);

		List<Map<String, Object>> nodes = (List<Map<String, Object>>) data.get("nodes");
		// Exactly one method node in the ROOT class (the pinned overload) — no other same-named
		// overload folded in. (Callee nodes in OTHER classes may appear, but the root class must
		// carry only the pinned method.)
		long rootClassMethodNodes = nodes.stream()
				.filter(n -> "method".equals(n.get("type"))
						&& ((String) n.get("id")).startsWith(mainActivityFqn + "."))
				.count();
		assertEquals(1, rootClassMethodNodes,
				"short id must pin exactly one method in the root class, got " + rootClassMethodNodes
						+ ": " + GSON.toJson(nodes));
	}
}
