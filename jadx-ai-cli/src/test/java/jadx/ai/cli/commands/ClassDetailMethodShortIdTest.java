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
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Guards the {@code --method-short-id} implementation in {@link ClassDetailCommand}.
 *
 * <p>Before this fix {@code --method-short-id} was a DEAD placeholder: the picocli {@code @Option}
 * was declared but {@code execute()} never read it, and the {@code foundMethod} output field was
 * declared but never assigned. An Agent passing {@code --method-short-id onCreate(Landroid/os/Bundle;)V}
 * got a normal class dump with NO indication the option was silently ignored — a "promised but not
 * delivered" capability, worse than a wiring gap (the option exists, the capability does not).
 *
 * <p>Now the option resolves the short id (jadx {@code MethodInfo.getShortId()} form
 * {@code name(argtypes)rettype}) to a method inside the class: a match fills
 * {@code foundMethod}/{@code foundMethodShortId}; a miss returns {@code MethodNotFound}. Also wired
 * through {@code CommandDispatch.classDetail()} and the {@code jadx_class_detail} MCP schema so the
 * capability is reachable from ALL transports (not CLI-only — the lesson of the use-index fix).
 *
 * <p>The test loads a real decompiler, harvests a REAL short id from {@code MainActivity}'s first
 * method (so it never hardcodes a signature that could drift), then exercises both the match and
 * miss paths through {@link CommandDispatch#run} with a LIVE decompiler — proving the dispatch
 * wiring (not just the CLI path) reaches the new logic.
 */
class ClassDetailMethodShortIdTest {

	private static final Gson GSON = new Gson();
	private static File testApk;
	private static String mainActivityFqn;
	private static String realShortId;

	@BeforeAll
	static void setup() throws Exception {
		testApk = new File("../jadx-cli/src/test/resources/samples/small.apk");
		assertTrue(testApk.exists(), "Test APK fixture missing: " + testApk.getAbsolutePath());
		// Harvest a real short id so the assertions never hardcode a signature that could drift if
		// the fixture's bytecode changes. MainActivity is the app entry class in small.apk.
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
			assertTrue(!cls.getMethods().isEmpty(), "MainActivity must have methods");
			JavaMethod first = cls.getMethods().get(0);
			realShortId = first.getMethodNode().getMethodInfo().getShortId();
			assertNotNull(realShortId);
			assertTrue(realShortId.contains("(") && realShortId.contains(")"),
					"short id must be name(argtypes)rettype form, got: " + realShortId);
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

	@Test
	void matchingShortIdFillsFoundMethod() throws Exception {
		try (JadxDecompiler decompiler = loadDecompiler()) {
			Map<String, Object> args = new HashMap<>();
			args.put("class", mainActivityFqn);
			args.put("methodShortId", realShortId);
			Object result = CommandDispatch.run("class-detail", args, decompiler);
			assertTrue(result instanceof jadx.ai.cli.output.JsonOutput);
			jadx.ai.cli.output.JsonOutput out = (jadx.ai.cli.output.JsonOutput) result;
			assertTrue(out.isSuccess(), "class-detail with a valid short id should succeed");
			// Parse the JSON back (Gson HTML-escapes < in <init>, so substring match on the raw JSON
			// is fragile; read the field values back through Gson instead).
			String json = GSON.toJson(out);
			@SuppressWarnings("unchecked")
			java.util.Map<String, Object> data = GSON.fromJson(json, java.util.Map.class);
			@SuppressWarnings("unchecked")
			java.util.Map<String, Object> dataMap = (java.util.Map<String, Object>) data.get("data");
			assertEquals(realShortId, dataMap.get("foundMethodShortId"),
					"foundMethodShortId must echo the matched short id: " + json);
			String foundMethod = (String) dataMap.get("foundMethod");
			assertNotNull(foundMethod, "foundMethod must be set on a match");
			assertTrue(foundMethod.startsWith(mainActivityFqn + "."),
					"foundMethod must be the className-prefixed full id, got: " + foundMethod);
			assertTrue(foundMethod.endsWith(realShortId),
					"foundMethod must end with the matched short id, got: " + foundMethod);
		}
	}

	@Test
	void unmatchedShortIdReturnsMethodNotFound() throws Exception {
		try (JadxDecompiler decompiler = loadDecompiler()) {
			Map<String, Object> args = new HashMap<>();
			args.put("class", mainActivityFqn);
			// A short id that cannot exist on MainActivity (no such method name).
			args.put("methodShortId", "noSuchMethod()V");
			Object result = CommandDispatch.run("class-detail", args, decompiler);
			assertTrue(result instanceof jadx.ai.cli.output.JsonOutput);
			jadx.ai.cli.output.JsonOutput out = (jadx.ai.cli.output.JsonOutput) result;
			assertEquals(false, out.isSuccess(),
					"an unmatched short id must NOT succeed (must be an explicit MethodNotFound error)");
			assertEquals("MethodNotFound", out.getErrorType(),
					"error type must be MethodNotFound, got: " + out.getErrorType());
			assertNotNull(out.getErrorMessage());
		}
	}

	@Test
	void omittedShortIdLeavesFoundMethodNull() throws Exception {
		try (JadxDecompiler decompiler = loadDecompiler()) {
			Map<String, Object> args = new HashMap<>();
			args.put("class", mainActivityFqn);
			Object result = CommandDispatch.run("class-detail", args, decompiler);
			jadx.ai.cli.output.JsonOutput out = (jadx.ai.cli.output.JsonOutput) result;
			assertTrue(out.isSuccess(), "class-detail without short id should succeed as before");
			// Parse back: foundMethod/foundMethodShortId must be absent (Gson omits nulls) — i.e. the
			// legacy behaviour where the option wasn't supplied, so nothing was resolved.
			@SuppressWarnings("unchecked")
			java.util.Map<String, Object> data = GSON.fromJson(GSON.toJson(out), java.util.Map.class);
			@SuppressWarnings("unchecked")
			java.util.Map<String, Object> dataMap = (java.util.Map<String, Object>) data.get("data");
			assertTrue(!dataMap.containsKey("foundMethod"),
					"omitting --method-short-id must leave foundMethod unset (legacy behaviour)");
			assertTrue(!dataMap.containsKey("foundMethodShortId"),
					"omitting --method-short-id must leave foundMethodShortId unset");
		}
	}
}
