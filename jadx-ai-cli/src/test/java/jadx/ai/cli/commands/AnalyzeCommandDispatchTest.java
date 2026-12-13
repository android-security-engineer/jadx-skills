package jadx.ai.cli.commands;

import java.io.File;
import java.util.HashMap;
import java.util.Map;

import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

import jadx.api.JadxArgs;
import jadx.api.JadxDecompiler;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * The analysis engine is reachable through {@link CommandDispatch}, which is what the CLI, the MCP
 * bridge, the daemon and the HTTP server all call. These tests therefore cover all four transports
 * at once: if a capability works here, it works everywhere.
 */
class AnalyzeCommandDispatchTest {

	private static JadxDecompiler engineDex;
	private static JadxDecompiler jniApk;

	@BeforeAll
	static void setup() throws Exception {
		engineDex = open("../jadx-static-analysis/src/test/resources/samples/engine.dex");
		jniApk = open("../jadx-static-analysis/src/test/resources/samples/jni.apk");
	}

	private static JadxDecompiler open(String path) throws Exception {
		File f = new File(path);
		assertTrue(f.exists(), "fixture missing: " + f.getAbsolutePath());
		JadxArgs args = new JadxArgs();
		args.setInputFile(f);
		JadxDecompiler d = new JadxDecompiler(args);
		d.load();
		return d;
	}

	@AfterAll
	static void teardown() throws Exception {
		if (engineDex != null) {
			engineDex.close();
		}
		if (jniApk != null) {
			jniApk.close();
		}
	}

	@Test
	void analyzeIsADispatchedReadOnlyCommand() {
		assertTrue(CommandDispatch.isKnown("analyze"));
		assertTrue(CommandDispatch.isReadOnly("analyze"),
				"analysis queries must be cached and safe; only rename/export mutate");
	}

	@Test
	void callGraphThroughDispatch() throws Exception {
		Map<String, Object> args = new HashMap<>();
		args.put("op", "call-graph");
		args.put("class", "com.example.eng.Flow");
		args.put("method", "passesThrough");
		Object result = CommandDispatch.run("analyze", args, engineDex);
		assertNotNull(result);
		Map<?, ?> data = dataOf(result);
		assertEquals("structural", data.get("origin"));
		assertEquals(true, data.get("complete"));
		assertFalse(((java.util.List<?>) data.get("callees")).isEmpty(), "middle() must be a callee");
	}

	@Test
	void cfgThroughDispatch() throws Exception {
		Map<String, Object> args = new HashMap<>();
		args.put("op", "cfg");
		args.put("class", "com.example.eng.Flow");
		args.put("method", "withLoop");
		Map<?, ?> data = dataOf(CommandDispatch.run("analyze", args, engineDex));
		assertEquals(1, ((Number) data.get("loopCount")).intValue());
		assertEquals(true, data.get("hasCode"));
	}

	@Test
	void dataflowThroughDispatch() throws Exception {
		Map<String, Object> args = new HashMap<>();
		args.put("op", "dataflow");
		args.put("class", "com.example.eng.Flow");
		args.put("method", "passesThrough");
		args.put("direction", "forward");
		args.put("depth", 3);
		Map<?, ?> data = dataOf(CommandDispatch.run("analyze", args, engineDex));
		java.util.List<?> paths = (java.util.List<?>) data.get("paths");
		assertFalse(paths.isEmpty(), "the parameter must flow somewhere");
		assertEquals(true, data.get("complete"));
	}

	@Test
	void nativeListThroughDispatchConfirmsBinding() throws Exception {
		Map<String, Object> args = new HashMap<>();
		args.put("op", "native-list");
		Map<?, ?> data = dataOf(CommandDispatch.run("analyze", args, jniApk));
		java.util.List<?> natives = (java.util.List<?>) data.get("nativeMethods");
		assertEquals(1, natives.size());
		Map<?, ?> nativeMap = (Map<?, ?>) natives.get(0);
		Map<?, ?> binding = (Map<?, ?>) nativeMap.get("binding");
		assertEquals(true, binding.get("confirmed"),
				"the exact long-form symbol exists in the bundled .so");
	}

	@Test
	void nativeAnalyzeEmitsVersionedHandoff() throws Exception {
		Map<String, Object> args = new HashMap<>();
		args.put("op", "native-analyze");
		args.put("class", "com.example.jni.Signer");
		args.put("method", "sign");
		Map<?, ?> data = dataOf(CommandDispatch.run("analyze", args, jniApk));
		Map<?, ?> handoff = (Map<?, ?>) data.get("nativeTarget");
		assertEquals("1.0", handoff.get("schemaVersion"));
		Map<?, ?> library = (Map<?, ?>) handoff.get("library");
		assertEquals(64, ((String) library.get("sha256")).length());
		assertEquals("confirmed-by-export", handoff.get("matchConfidence"));
	}

	@Test
	void obfuscationThroughDispatchKeepsOrigin() throws Exception {
		File obf = new File("../jadx-static-analysis/src/test/resources/samples/obf.dex");
		JadxArgs args = new JadxArgs();
		args.setInputFile(obf);
		JadxDecompiler d = new JadxDecompiler(args);
		d.load();
		try {
			Map<String, Object> call = new HashMap<>();
			call.put("op", "obfuscation");
			Map<?, ?> data = dataOf(CommandDispatch.run("analyze", call, d));
			assertEquals("heuristic", data.get("origin"));
			assertFalse(((java.util.List<?>) data.get("stringDecryptorCandidates")).isEmpty(),
					"the constant-building method must be a candidate");
		} finally {
			d.close();
		}
	}

	@Test
	void unknownOperationIsAStructuredError() throws Exception {
		Map<String, Object> args = new HashMap<>();
		args.put("op", "no-such-op");
		Map<?, ?> out = errorOf(CommandDispatch.run("analyze", args, engineDex));
		assertEquals(false, out.get("success"));
		assertEquals("InvalidOperation", out.get("errorType"));
	}

	@Test
	void missingMethodIsAStructuredError() throws Exception {
		Map<String, Object> args = new HashMap<>();
		args.put("op", "call-graph");
		args.put("class", "com.example.eng.Flow");
		args.put("method", "doesNotExist");
		Map<?, ?> out = errorOf(CommandDispatch.run("analyze", args, engineDex));
		assertEquals(false, out.get("success"));
		assertEquals("MethodNotFound", out.get("errorType"));
	}

	/**
	 * Commands return an opaque JSON-supporting object. Round-tripping through Gson exactly mirrors
	 * what every transport sends, so these assertions cover the wire format too.
	 */
	private static Map<?, ?> dataOf(Object jsonOutput) {
		Map<?, ?> envelope = errorOf(jsonOutput);
		Object data = envelope.get("data");
		return data instanceof Map ? (Map<?, ?>) data : envelope;
	}

	/** Full envelope (success + errorType), for the structured-error cases. */
	private static Map<?, ?> errorOf(Object jsonOutput) {
		Map<?, ?> envelope = (Map<?, ?>) new com.google.gson.Gson().fromJson(
				new com.google.gson.Gson().toJsonTree(jsonOutput), Map.class);
		return envelope;
	}

}
