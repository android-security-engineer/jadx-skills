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
 * Guards {@code --method-short-id} on {@link UsageCommand}.
 *
 * <p>{@code usage --method} matches by NAME and — critically — keeps only {@code methods.get(0)},
 * the FIRST same-named overload, silently dropping the rest. An Agent querying {@code onCreate}'s
 * callers on a class with both {@code onCreate(Bundle)} and {@code onCreate(Bundle, PersistableBundle)}
 * gets the first overload's useIn only; the second's callers vanish with no signal. That's a silent
 * partial-result: the data looks complete but isn't.
 *
 * <p>{@code --method-short-id} pins the exact overload by jadx short id and never folds overloads.
 * The queryMethodUsage body was refactored into buildMethodUsageResult(JavaMethod) shared by both
 * paths. Wired through all three transports (CLI @Option, CommandDispatch.usage, jadx_usage MCP
 * schema) — fourth hop of the short-id chain (locate→decompile→call-graph→usage).
 *
 * <p>Harvests a REAL short id from MainActivity and exercises match / miss / target-is-the-method
 * via {@link CommandDispatch#run} with a LIVE decompiler.
 */
class UsageMethodShortIdTest {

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
	private java.util.Map<String, Object> dataOf(Object result) {
		jadx.ai.cli.output.JsonOutput out = (jadx.ai.cli.output.JsonOutput) result;
		assertTrue(out.isSuccess());
		java.util.Map<String, Object> root = GSON.fromJson(GSON.toJson(out), java.util.Map.class);
		return (java.util.Map<String, Object>) root.get("data");
	}

	@Test
	void shortIdQueriesExactOverload() throws Exception {
		try (JadxDecompiler decompiler = loadDecompiler()) {
			Map<String, Object> args = new HashMap<>();
			args.put("class", mainActivityFqn);
			args.put("methodShortId", realShortId);
			args.put("type", "used"); // what THIS method uses — always populated for a non-empty method
			Object result = CommandDispatch.run("usage", args, decompiler);
			java.util.Map<String, Object> data = dataOf(result);
			assertEquals("method", data.get("targetType"));
			// target is the method's full name (className.name), and must carry the matched method name.
			String target = (String) data.get("target");
			assertNotNull(target);
			assertTrue(target.startsWith(mainActivityFqn + "." + realMethodName),
					"target must be the matched method's full name, got: " + target);
			assertEquals("used", data.get("queryType"));
		}
	}

	@Test
	void unmatchedShortIdReturnsMethodNotFound() throws Exception {
		try (JadxDecompiler decompiler = loadDecompiler()) {
			Map<String, Object> args = new HashMap<>();
			args.put("class", mainActivityFqn);
			args.put("methodShortId", "noSuchMethod()V");
			Object result = CommandDispatch.run("usage", args, decompiler);
			jadx.ai.cli.output.JsonOutput out = (jadx.ai.cli.output.JsonOutput) result;
			assertFalse(out.isSuccess(), "unmatched short id must NOT succeed");
			assertEquals("MethodNotFound", out.getErrorType());
		}
	}

	@Test
	void shortIdPrecedenceOverMethodName() throws Exception {
		// Both --method and --method-short-id set: short id wins.
		try (JadxDecompiler decompiler = loadDecompiler()) {
			Map<String, Object> args = new HashMap<>();
			args.put("class", mainActivityFqn);
			args.put("method", realMethodName);
			args.put("methodShortId", realShortId);
			args.put("type", "used");
			Object result = CommandDispatch.run("usage", args, decompiler);
			java.util.Map<String, Object> data = dataOf(result);
			String target = (String) data.get("target");
			assertTrue(target.startsWith(mainActivityFqn + "." + realMethodName),
					"short id must take precedence and still resolve the method: " + target);
		}
	}
}
