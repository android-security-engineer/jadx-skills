package jadx.ai.cli.commands;

import java.io.File;
import java.util.HashMap;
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
 * Guards the {@code --method-short-id} option on {@link DecompileCommand}.
 *
 * <p>{@code decompile --method} matches by NAME and returns ALL overloads sharing that name (the
 * caller then filters). But an Agent that already has a method's short id (from smali, a call-graph,
 * or {@code class-detail --method-short-id}) wants that SPECIFIC overload's body — not a list to
 * sift through, and not "the first overload that happened to come first". {@code --method-short-id}
 * pins exactly one method by its jadx short id ({@code name(argtypes)rettype}) and decompiles it.
 *
 * <p>Wired through all three transports (CLI @Option, {@code CommandDispatch.decompile()},
 * {@code jadx_decompile} MCP schema) so the capability is not CLI-only — the lesson of the
 * use-index / class-detail fixes. Takes precedence over {@code --method} when both are set.
 *
 * <p>The test harvests a REAL short id from MainActivity (never hardcoded — robust to fixture
 * bytecode drift) and exercises match / miss via {@link CommandDispatch#run} with a LIVE
 * decompiler, proving the dispatch wiring reaches the new logic.
 */
class DecompileMethodShortIdTest {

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
			// Pick a method that has a non-empty body (onCreate), harvesting its real short id.
			JavaMethod picked = null;
			for (JavaMethod m : cls.getMethods()) {
				String code = m.getCodeStr();
				if (code != null && !code.isBlank()) {
					picked = m;
					break;
				}
			}
			assertNotNull(picked, "MainActivity must have a method with a body");
			realShortId = picked.getMethodNode().getMethodInfo().getShortId();
			realMethodName = picked.getName();
			assertNotNull(realShortId);
			assertTrue(realShortId.startsWith(realMethodName + "("),
					"short id must start with methodName(, got: " + realShortId);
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
	private java.util.Map<String, Object> dataOf(Object result) {
		jadx.ai.cli.output.JsonOutput out = (jadx.ai.cli.output.JsonOutput) result;
		assertTrue(out.isSuccess());
		java.util.Map<String, Object> root = GSON.fromJson(GSON.toJson(out), java.util.Map.class);
		return (java.util.Map<String, Object>) root.get("data");
	}

	@Test
	void shortIdDecompilesExactlyOneMethod() throws Exception {
		try (JadxDecompiler decompiler = loadDecompiler()) {
			Map<String, Object> args = new HashMap<>();
			args.put("class", mainActivityFqn);
			args.put("methodShortId", realShortId);
			Object result = CommandDispatch.run("decompile", args, decompiler);
			java.util.Map<String, Object> data = dataOf(result);
			assertEquals(mainActivityFqn, data.get("className"));
			// Top-level sourceCode is the matched method's body (non-empty).
			String topCode = (String) data.get("sourceCode");
			assertNotNull(topCode, "sourceCode must be set for a short-id match");
			assertFalse(topCode.isBlank(), "sourceCode must be non-empty");
			// The methods list carries exactly one entry echoing the short id.
			java.util.List<java.util.Map<String, Object>> methods =
					(java.util.List<java.util.Map<String, Object>>) data.get("methods");
			assertNotNull(methods);
			assertEquals(1, methods.size(), "short-id match must pin exactly one method");
			assertEquals(realShortId, methods.get(0).get("methodShortId"),
					"the matched method entry must echo methodShortId");
			assertEquals(realMethodName, methods.get(0).get("methodName"));
		}
	}

	@Test
	void shortIdPrecedenceOverMethodName() throws Exception {
		// Both --method and --method-short-id set: short id wins (pins one method, ignores the name
		// which would otherwise return all overloads).
		try (JadxDecompiler decompiler = loadDecompiler()) {
			Map<String, Object> args = new HashMap<>();
			args.put("class", mainActivityFqn);
			args.put("method", realMethodName);
			args.put("methodShortId", realShortId);
			Object result = CommandDispatch.run("decompile", args, decompiler);
			java.util.Map<String, Object> data = dataOf(result);
			java.util.List<java.util.Map<String, Object>> methods =
					(java.util.List<java.util.Map<String, Object>>) data.get("methods");
			assertEquals(1, methods.size(), "short id must take precedence and pin one method");
			assertEquals(realShortId, methods.get(0).get("methodShortId"));
		}
	}

	@Test
	void unmatchedShortIdReturnsMethodNotFound() throws Exception {
		try (JadxDecompiler decompiler = loadDecompiler()) {
			Map<String, Object> args = new HashMap<>();
			args.put("class", mainActivityFqn);
			args.put("methodShortId", "noSuchMethod()V");
			Object result = CommandDispatch.run("decompile", args, decompiler);
			jadx.ai.cli.output.JsonOutput out = (jadx.ai.cli.output.JsonOutput) result;
			assertFalse(out.isSuccess(), "an unmatched short id must NOT succeed");
			assertEquals("MethodNotFound", out.getErrorType());
		}
	}
}
