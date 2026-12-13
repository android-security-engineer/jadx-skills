package jadx.staticanalysis.session;

import java.nio.file.Path;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Session acceptance: evidence carries a stable bytecode-level location (never only a line
 * number), hypotheses cannot claim SUPPORTED without evidence, contradictions become INCONCLUSIVE,
 * and a session round-trips through its JSON file with ids still resolvable.
 */
class AnalysisSessionStoreTest {

	@TempDir
	Path tmp;

	@Test
	void evidenceLocationIsBytecodeStable() {
		AnalysisSessionStore s = AnalysisSessionStore.create("s1", "app.apk", "abc", "sign chain");
		Evidence e = s.addEvidence("invoke-site", "app.apk", "com.example.Security",
				"com.example.Security.sign(java.lang.String,byte[]):java.lang.String",
				120, 17, "call-graph-edges", "method invokes Cipher.doFinal", "high");
		java.util.Map<String, Object> map = e.toMap();
		java.util.Map<String, Object> location =
				(java.util.Map<String, Object>) map.get("codeLocation");
		assertNotNull(location.get("methodSignature"));
		assertEquals(120, location.get("bytecodeOffset"));
		assertEquals(17, location.get("decompiledLineHint"));
		assertEquals(false, location.get("decompiledLineIsStable"),
				"line numbers must be labelled as a hint, not a stable location");
	}

	@Test
	void hypothesisCannotBeSupportedWithoutEvidence() {
		AnalysisSessionStore s = AnalysisSessionStore.create("s1", "app.apk", null, "t");
		Hypothesis h = s.addHypothesis("sign() is the request signer");
		h.evaluate();
		assertEquals(Hypothesis.State.INCONCLUSIVE, h.state(),
				"no evidence ⇒ no support claim");

		Evidence e = s.addEvidence("call-graph-edge", "app.apk", "com.example.Net",
				"com.example.Net.post(java.lang.String):void", 40, null, "call-graph",
				"post() invokes Security.sign()", "high");
		h.addSupport(e.evidenceId());
		h.evaluate();
		assertEquals(Hypothesis.State.SUPPORTED, h.state());
	}

	@Test
	void contradictionMakesInconclusive() {
		AnalysisSessionStore s = AnalysisSessionStore.create("s1", "app.apk", null, "t");
		Hypothesis h = s.addHypothesis("a.b.c() computes the HMAC");
		h.addSupport(s.addEvidence("call-graph-edge", null, null, "m", 10, null, "cg", "calls Mac", "high")
				.evidenceId());
		h.addRefutation(s.addEvidence("data-flow-slice", null, null, "m", 20, null, "backward",
				"argument comes from a UI constant", "high").evidenceId());
		h.evaluate();
		assertEquals(Hypothesis.State.INCONCLUSIVE, h.state(),
				"support and refutation together must not collapse to either side");
		assertEquals("interpretation", h.claimKind());
	}

	@Test
	void refutationAloneIsRefuted() {
		AnalysisSessionStore s = AnalysisSessionStore.create("s1", "app.apk", null, "t");
		Hypothesis h = s.addHypothesis("this is a packer");
		h.addRefutation(s.addEvidence("export-scan", null, null, null, null, null, "elf", "no packer strings",
				"high").evidenceId());
		h.evaluate();
		assertEquals(Hypothesis.State.REFUTED, h.state());
	}

	@Test
	void roundTripPreservesIdsAndState() throws Exception {
		AnalysisSessionStore s = AnalysisSessionStore.create("sess-abc", "/tmp/app.apk",
				"deadbeef", "how the sign parameter is built");
		Evidence e = s.addEvidence("invoke-site", "/tmp/app.apk", "com.a.b", "com.a.b.c()V", 6, 3,
				"cfg", "returns constant", "medium");
		Hypothesis h = s.addHypothesis("c() builds the sign string");
		h.addSupport(e.evidenceId());
		h.evaluate();
		s.addUnresolvedQuestion("is the key itself native-encrypted?");
		s.recordToolCall("jadx_trace_dataflow", java.util.Map.of("direction", "backward"), "ok");
		Path file = tmp.resolve("session.json");
		s.save(file);

		AnalysisSessionStore loaded = AnalysisSessionStore.load(file);
		assertEquals("sess-abc", loaded.sessionId());
		assertEquals(1, loaded.evidenceList().size());
		assertNotNull(loaded.evidence("E1"), "evidence id must be preserved");
		assertEquals(Hypothesis.State.SUPPORTED, loaded.hypothesis("H1").state());
		assertFalse(loaded.toMap().get("unresolvedQuestions").toString().isEmpty());

		// Ids must continue from the loaded counters, not restart and collide.
		Evidence next = loaded.addEvidence("x", null, null, null, null, null, "op", "r", "low");
		assertEquals("E2", next.evidenceId());
	}

	@Test
	void resumeKeepsAccumulatedProof() throws Exception {
		AnalysisSessionStore s = AnalysisSessionStore.create("s2", "app.apk", "hash", "jni target");
		s.addEvidence("native-declaration", "app.apk", "com.example.NativeBridge",
				"com.example.NativeBridge.sign(java.lang.String):java.lang.String", null, null,
				"native-scan", "ACC_NATIVE present", "certain");
		s.addFinding("sign is implemented natively", "ACC_NATIVE with matching Java_ export");
		Path file = tmp.resolve("s2.json");
		s.save(file);
		AnalysisSessionStore resume = AnalysisSessionStore.load(file);
		assertEquals("hash", resume.apkSha256(),
				"a resumed session must know which APK it belongs to — a changed APK invalidates it");
		assertEquals(1, resume.evidenceList().size());
	}
}
