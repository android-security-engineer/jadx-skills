package jadx.ai.cli.commands;

import java.io.File;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import com.google.gson.Gson;
import com.google.gson.JsonElement;
import com.google.gson.JsonObject;

import jadx.api.JadxArgs;
import jadx.api.JadxDecompiler;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * The three end-to-end scenarios from the project brief, run through the public
 * {@link CommandDispatch} surface (what every transport calls) against real fixtures.
 *
 * <p>These are deliberately end-to-end: each asserts a complete outcome — locate, trace, identify
 * boundary, produce evidence — rather than an isolated helper's return value.
 */
class AnalysisScenariosTest {

	@TempDir
	Path tmp;

	private static JadxDecompiler jniApk;
	private static JadxDecompiler obfDex;

	@BeforeAll
	static void setup() throws Exception {
		jniApk = open("../jadx-static-analysis/src/test/resources/samples/jni.apk");
		obfDex = open("../jadx-static-analysis/src/test/resources/samples/obf.dex");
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
		if (jniApk != null) {
			jniApk.close();
		}
		if (obfDex != null) {
			obfDex.close();
		}
	}

	private static Map<String, Object> run(JadxDecompiler d, Map<String, Object> args) throws Exception {
		JsonObject json = new Gson().toJsonTree(CommandDispatch.run("analyze", args, d)).getAsJsonObject();
		assertTrue(json.get("success").getAsBoolean(), "command failed: " + json);
		JsonElement data = json.get("data");
		assertNotNull(data);
		return new Gson().fromJson(data, Map.class);
	}

	private static Map<String, Object> args(String op) {
		Map<String, Object> a = new HashMap<>();
		a.put("op", op);
		return a;
	}

	/* ===================== Scenario A: request-sign chain ===================== */

	@Test
	void scenarioA_locatesAndTracesTheSignChain() throws Exception {
		// Natural language: "how is the HTTP sign parameter produced?"
		// 1) locate the signing method's callers/callees
		Map<String, Object> cg = args("call-graph");
		cg.put("class", "com.example.jni.Signer");
		cg.put("method", "sign");
		Map<String, Object> callGraph = run(jniApk, cg);
		assertEquals("com.example.jni.Signer.sign(java.lang.String,byte[]):java.lang.String",
				callGraph.get("method"), "the target must be identified by full signature");
		assertFalse(((List<?>) callGraph.get("callers")).isEmpty(),
				"wrapper() and useReturn() call it — the chain exists");

		// 2) trace where the argument to the native call comes from
		Map<String, Object> df = args("dataflow");
		df.put("class", "com.example.jni.Signer");
		df.put("method", "wrapper");
		df.put("direction", "backward");
		df.put("paramIndex", 0);
		Map<String, Object> flow = run(jniApk, df);
		assertTrue(flow.containsKey("paths"));
		assertTrue(flow.containsKey("complete"), "the crop must be reported");

		// 3) the chain terminates at a native boundary, and that must be visible
		Map<String, Object> nl = run(jniApk, args("native-list"));
		List<?> natives = (List<?>) nl.get("nativeMethods");
		assertEquals(1, natives.size());
		Map<?, ?> binding = (Map<?, ?>) ((Map<?, ?>) natives.get(0)).get("binding");
		assertEquals(true, binding.get("confirmed"));

		// 4) every artefact names the library it lives in (evidence, not assertion)
		List<?> libs = (List<?>) nl.get("libraries");
		Map<?, ?> lib = (Map<?, ?>) libs.get(0);
		assertEquals(64, ((String) lib.get("sha256")).length());
	}

	@Test
	void scenarioA_sessionRecordsTheEvidenceChain() throws Exception {
		String session = tmp.resolve("scenario-a.json").toString();
		Map<String, Object> create = args("session-create");
		create.put("sessionPath", session);
		create.put("target", "how the sign parameter is built");
		Map<String, Object> created = run(jniApk, create);
		assertEquals("scenario-a", created.get("sessionId"));
		assertEquals(32 + 32, ((String) ((Map<?, ?>) created.get("analysisTarget"))
				.get("apkSha256")).length(), "the session is bound to one APK by hash");

		Map<String, Object> hyp = args("session-hypothesis");
		hyp.put("sessionPath", session);
		hyp.put("statement", "Signer.sign is the request signer");
		run(jniApk, hyp);

		// No evidence yet ⇒ cannot be SUPPORTED.
		Map<String, Object> ev = args("session-evidence");
		ev.put("sessionPath", session);
		ev.put("hypothesisId", "H1");
		ev.put("evidenceType", "elf-export-match");
		ev.put("class", "com.example.jni.Signer");
		ev.put("method", "sign");
		ev.put("observed", "exact JNI symbol present in the bundled .so");
		Map<String, Object> evidence = run(jniApk, ev);
		assertEquals("E1", evidence.get("evidenceId"));

		Map<String, Object> eval = args("session-evaluate");
		eval.put("sessionPath", session);
		eval.put("hypothesisId", "H1");
		Map<String, Object> h = run(jniApk, eval);
		assertEquals("SUPPORTED", h.get("state"));
		assertEquals(1, ((List<?>) h.get("supportingEvidence")).size());
	}

	/* ===================== Scenario B: JNI method location ===================== */

	@Test
	void scenarioB_resolvesNativeBindingAndExportsTarget() throws Exception {
		// Natural language: "which native method implements request encryption?"
		Map<String, Object> list = run(jniApk, args("native-list"));
		List<?> natives = (List<?>) list.get("nativeMethods");
		Map<?, ?> sign = (Map<?, ?>) natives.get(0);

		// JNI signature is generated correctly
		assertEquals("(Ljava/lang/String;[B)Ljava/lang/String;", sign.get("descriptor"));
		List<?> candidates = (List<?>) sign.get("symbolCandidates");
		assertTrue(candidates.contains("Java_com_example_jni_Signer_sign__Ljava_lang_String_2_3B"));

		// Java wrapper, parameter origins, return-value use, library association
		Map<String, Object> analyze = args("native-analyze");
		analyze.put("class", "com.example.jni.Signer");
		analyze.put("method", "sign");
		String out = tmp.resolve("native-target.json").toString();
		analyze.put("out", out);
		Map<String, Object> report = run(jniApk, analyze);

		Map<?, ?> target = (Map<?, ?>) report.get("nativeTarget");
		assertEquals("1.0", target.get("schemaVersion"), "the hand-off payload is versioned");
		assertEquals("confirmed-by-export", target.get("matchConfidence"));
		assertEquals(2, ((List<?>) ((Map<?, ?>) target.get("javaSide")).get("argumentTypes")).size());
		assertFalse(((List<?>) target.get("argumentOrigins")).isEmpty(), "argument origins recorded");
		assertFalse(((List<?>) target.get("callChain")).isEmpty(), "call chain recorded");
		assertFalse(((List<?>) target.get("limitations")).isEmpty(),
				"limitations must be stated, including that native internals are out of scope");

		// The JSON export is a real, parseable file
		assertTrue(Files.exists(Path.of(out)));
		JsonObject exported = new Gson().fromJson(Files.readString(Path.of(out)), JsonObject.class);
		assertEquals("1.0", exported.get("schemaVersion").getAsString());
		assertTrue(exported.getAsJsonObject("library").has("sha256"));
	}

	@Test
	void scenarioB_neverFabricatesNativeAddresses() throws Exception {
		Map<String, Object> analyze = args("native-analyze");
		analyze.put("class", "com.example.jni.Signer");
		analyze.put("method", "sign");
		Map<String, Object> report = run(jniApk, analyze);
		Map<?, ?> target = (Map<?, ?>) report.get("nativeTarget");
		assertFalse(target.containsKey("nativeAddress"),
				"the payload must not invent an address");
		assertFalse(target.containsKey("resolvedFunction"),
				"no unverified Java↔native function mapping may be claimed");
	}

	/* ===================== Scenario C: obfuscated method semantics ===================== */

	@Test
	void scenarioC_describesObfuscatedMethodWithEvidence() throws Exception {
		// Natural language: "what does the obfuscated method a() actually do?"
		Map<String, Object> cfg = args("cfg");
		cfg.put("class", "com.example.obf.O");
		cfg.put("method", "a");
		Map<String, Object> cfgResult = run(obfDex, cfg);
		assertEquals("structural", cfgResult.get("origin"));
		assertEquals(true, cfgResult.get("hasCode"));

		Map<String, Object> cg = args("call-graph");
		cg.put("class", "com.example.obf.O");
		cg.put("method", "a");
		Map<String, Object> graph = run(obfDex, cg);
		assertFalse(((List<?>) graph.get("callers")).isEmpty(), "four call sites are known");

		// Obfuscation pass identifies the decryptor shape AND the recovered constant
		Map<String, Object> obf = run(obfDex, args("obfuscation"));
		@SuppressWarnings("unchecked")
		List<Map<String, Object>> decryptors = (List<Map<String, Object>>) obf.get("stringDecryptorCandidates");
		boolean foundA = false;
		for (Map<String, Object> d : decryptors) {
			if (String.valueOf(d.get("method")).endsWith(".a():java.lang.String")) {
				foundA = true;
				assertEquals("heuristic", d.get("origin"),
						"the decryptor SHAPE is a heuristic, never stated as fact");
				assertEquals("secret-token", d.get("recoveredValue"),
						"the constant is recovered by static evaluation only");
				assertEquals("pure static evaluation, no code execution", d.get("recoveredBy"));
			}
		}
		assertTrue(foundA);

		// Rename suggestion is a proposal with reasoning + evidence, never auto-applied
		Map<String, Object> ren = args("renames");
		ren.put("class", "com.example.obf.O");
		Map<String, Object> renames = run(obfDex, ren);
		assertEquals(false, renames.get("applied"));
		List<?> suggestions = (List<?>) renames.get("suggestions");
		assertFalse(suggestions.isEmpty());
		for (Object s : suggestions) {
			Map<?, ?> m = (Map<?, ?>) s;
			assertEquals(false, m.get("applied"));
			assertNotNull(m.get("reasoning"));
			assertNotNull(m.get("evidence"));
		}
	}

	@Test
	void scenarioC_refusesToOverClaimFromASingleApiCall() throws Exception {
		// A method that merely calls Cipher must not be described as "the request signer".
		Map<String, Object> obf = run(obfDex, args("obfuscation"));
		assertEquals("heuristic", obf.get("origin"));
		// The report carries measurement + candidates, never a verdict field.
		assertFalse(obf.containsKey("verdict"));
		assertFalse(obf.containsKey("isRequestSigner"));
	}

	@Test
	void scenarioC_reflectionSplitsProvenFromUnknown() throws Exception {
		Map<String, Object> refl = run(obfDex, args("reflection"));
		List<?> sites = (List<?>) refl.get("sites");
		assertFalse(sites.isEmpty());
		int proven = 0;
		int unknown = 0;
		for (Object s : sites) {
			Map<?, ?> site = (Map<?, ?>) s;
			if ("constant-target".equals(site.get("resolution")) && site.get("origin").equals("static_analysis")) {
				proven++;
				assertNotNull(site.get("targets"));
			} else if ("unresolved".equals(site.get("resolution")) && site.get("origin").equals("unknown")) {
				unknown++;
				assertNotNull(site.get("limitation"));
			}
		}
		assertTrue(proven >= 1, "knownReflect() names its class with a constant");
		assertTrue(unknown >= 1, "dynamicReflect(name) cannot be resolved and must say so");
	}
}
