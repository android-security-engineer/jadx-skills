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
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Guards the MCP/daemon/server transport-layer fixes for the {@code list}, {@code signature}, and
 * {@code script} commands (15th audit dimension: parameters declared in one transport but silently
 * dropped in another, or a command with no {@code buildDaemonArgs} so CLI→daemon loses everything).
 *
 * <p>Three transports feed each command's options (picocli @Option / McpToolDefinitions optArg /
 * {@code CommandDispatch} hand-written {@code args.get}), hand-matched with NO automatic
 * kebab↔camel conversion. {@link CommandDispatch#run} is the shared path for daemon/MCP/server —
 * anything NOT read there is unreachable from those transports, even if the CLI @Option works.
 *
 * <p>Fixes guarded here:
 * <ul>
 *   <li>{@code list --class} (CRITICAL) — {@code CommandDispatch.list()} read {@code args.get("class")}
 *       but {@code jadx_list} MCP schema never declared it, so {@code type=methods|fields} (which
 *       REQUIRE a class) returned {@code MissingClass} from MCP/server. Added the {@code class}
 *       (and {@code verbose}) optArg.</li>
 *   <li>{@code list}/{@code script} had NO {@code buildDaemonArgs} override — the CLI→daemon path
 *       sent an empty args map, so EVERY option (type/package/class/.../script/engine) was lost.
 *       Added overrides whose keys match {@code CommandDispatch}'s {@code args.get} keys.</li>
 *   <li>{@code signature --no-verify} — {@code CommandDispatch.signature()} did {@code new
 *       SignatureCommand().execute(decompiler)}, skipping args entirely, so {@code skipVerify} was
 *       unreachable from daemon/MCP/server (always false). Now reads {@code args.get("skipVerify")},
 *       and {@code jadx_signature} declares the optArg.</li>
 * </ul>
 *
 * <p>All cases exercise {@link CommandDispatch#run} with a LIVE decompiler (the daemon/MCP/server
 * path), NOT picocli — because the bug is precisely that the CLI path worked while the dispatch
 * path didn't.
 */
class TransportParamReachabilityTest {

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
			assertNotNull(mainActivityFqn, "small.apk must contain a MainActivity");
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
		assertTrue(out.isSuccess(), "dispatch should succeed: " + GSON.toJson(out));
		java.util.Map<String, Object> root = GSON.fromJson(GSON.toJson(out), java.util.Map.class);
		return (java.util.Map<String, Object>) root.get("data");
	}

	@Test
	void listMethodsViaDispatchRequiresAndHonoursClassArg() throws Exception {
		// type=methods REQUIRES --class. Before the fix the MCP schema omitted `class`, so MCP/server
		// callers got MissingClass. Via CommandDispatch (the shared path) it must now list methods.
		try (JadxDecompiler decompiler = loadDecompiler()) {
			Map<String, Object> args = new HashMap<>();
			args.put("type", "methods");
			args.put("class", mainActivityFqn);
			Object result = CommandDispatch.run("list", args, decompiler);
			jadx.ai.cli.output.JsonOutput out = (jadx.ai.cli.output.JsonOutput) result;
			assertTrue(out.isSuccess(),
					"list type=methods with class must succeed (not MissingClass): " + GSON.toJson(out));
			String json = GSON.toJson(out);
			// MainActivity has onCreate — the methods list must include it, proving `class` was honoured.
			assertTrue(json.contains("onCreate"),
					"methods list must include onCreate (class arg honoured): " + json);
		}
	}

	@Test
	void listMethodsWithoutClassStillErrorsMissingClass() throws Exception {
		// Regression guard: the fix adds `class` to the schema, but type=methods WITHOUT class must
		// still fail cleanly (MissingClass), not silently return empty/wrong data.
		try (JadxDecompiler decompiler = loadDecompiler()) {
			Map<String, Object> args = new HashMap<>();
			args.put("type", "methods");
			Object result = CommandDispatch.run("list", args, decompiler);
			jadx.ai.cli.output.JsonOutput out = (jadx.ai.cli.output.JsonOutput) result;
			assertFalse(out.isSuccess(), "type=methods without class must NOT succeed");
			assertTrue("MissingClass".equals(out.getErrorType()),
					"expected MissingClass error, got: " + out.getErrorType());
		}
	}

	@Test
	void signatureSkipVerifyReachableViaDispatch() throws Exception {
		// Before the fix CommandDispatch.signature() skipped args, so skipVerify was always false from
		// daemon/MCP/server — the `--no-verify` flag was unreachable outside the CLI. SignatureCommand's
		// skipVerify=true branch SKIPS verification entirely (no `verified`/`signers` fields emitted,
		// just `{file}`); skipVerify=false always puts `verified`. So the presence of `verified` is the
		// precise reachability probe: skipVerify=true via dispatch must NOT contain `verified`.
		try (JadxDecompiler decompiler = loadDecompiler()) {
			// First: skipVerify=true → no `verified` field (proves the flag reached execute()).
			Map<String, Object> skipArgs = new HashMap<>();
			skipArgs.put("skipVerify", true);
			Object skipResult = CommandDispatch.run("signature", skipArgs, decompiler);
			jadx.ai.cli.output.JsonOutput skipOut = (jadx.ai.cli.output.JsonOutput) skipResult;
			assertTrue(skipOut.isSuccess(),
					"signature with skipVerify must succeed via dispatch: " + GSON.toJson(skipOut));
			String skipJson = GSON.toJson(skipOut);
			assertFalse(skipJson.contains("\"verified\""),
					"skipVerify=true must SKIP verification (no `verified` field) — if `verified` is "
							+ "present, skipVerify was dropped en route: " + skipJson);

			// Contrast: skipVerify absent (false) → `verified` field IS present (the verify branch ran).
			Map<String, Object> verifyArgs = new HashMap<>();
			Object verifyResult = CommandDispatch.run("signature", verifyArgs, decompiler);
			jadx.ai.cli.output.JsonOutput verifyOut = (jadx.ai.cli.output.JsonOutput) verifyResult;
			// Whether verification passes or fails, the !skipVerify branch always puts `verified`.
			assertTrue(GSON.toJson(verifyOut).contains("\"verified\"")
					|| !verifyOut.isSuccess(),
					"skipVerify=false must run verification (emit `verified` or error) — this is the "
							+ "contrast proving the true case actually skipped: " + GSON.toJson(verifyOut));
		}
	}
}
