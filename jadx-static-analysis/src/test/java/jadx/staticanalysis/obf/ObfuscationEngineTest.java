package jadx.staticanalysis.obf;

import java.io.File;
import java.util.List;
import java.util.Map;

import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

import jadx.api.JadxArgs;
import jadx.api.JadxDecompiler;
import jadx.core.dex.nodes.ClassNode;
import jadx.core.dex.nodes.MethodNode;
import jadx.staticanalysis.model.Budget;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Obfuscation/recovery acceptance. The {@code obf.dex} fixture holds a short-named class whose
 * small method builds a string from constants and is called from three sites, plus a method that
 * builds a value it cannot know statically. Proves: the decryptor shape is detected with a call
 * count, a provably constant return is folded by pure static evaluation, a non-constant one is
 * refused with a reason (never guessed), and reflection sites are either resolved to a constant
 * target or reported unresolved.
 */
class ObfuscationEngineTest {

	private static JadxDecompiler d;
	private static ObfuscationEngine engine;

	@BeforeAll
	static void setup() throws Exception {
		File dex = new File("src/test/resources/samples/obf.dex");
		assertTrue(dex.exists(), "fixture obf.dex must exist: " + dex.getAbsolutePath());
		JadxArgs args = new JadxArgs();
		args.setInputFile(dex);
		JadxDecompiler dec = new JadxDecompiler(args);
		dec.load();
		d = dec;
		engine = new ObfuscationEngine(dec.getRoot());
	}

	@AfterAll
	static void teardown() {
		if (d != null) {
			d.close();
		}
	}

	private static MethodNode m(String cls, String name) {
		ClassNode c = d.getRoot().resolveClass("com.example.obf." + cls);
		assertNotNull(c, "fixture class missing: " + cls);
		MethodNode found = null;
		for (MethodNode mm : c.getMethods()) {
			if (mm.getMethodInfo().getName().equals(name)) {
				found = mm;
			}
	}
		assertNotNull(found, "method missing: " + cls + '.' + name);
		return found;
	}

	@Test
	void constantReturnIsFoldedByStaticEvaluation() {
		StaticStringEvaluator.Result r = StaticStringEvaluator.evaluateReturn(m("O", "a"));
		assertTrue(r.isConstant(), "literal concatenation must fold: " + r.toMap());
		assertEquals("secret-token", r.value());
		assertEquals("java.lang.String", r.type());
	}

	@Test
	void nonConstantReturnIsRefusedWithReason() {
		StaticStringEvaluator.Result r = StaticStringEvaluator.evaluateReturn(m("O", "b"));
		assertFalse(r.isConstant(), "a parameter cannot be folded");
		assertNotNull(r.reason(), "refusal must explain why");
		assertTrue(r.reason().contains("parameter") || r.reason().contains("whitelist"),
				r.reason());
	}

	@Test
	void stringDecryptorShapeIsDetectedWithCallerCount() {
		Map<String, Object> report = engine.detect(new Budget(), 50);
		@SuppressWarnings("unchecked")
		List<Map<String, Object>> decryptors =
				(List<Map<String, Object>>) report.get("stringDecryptorCandidates");
		boolean sawA = false;
		for (Map<String, Object> cand : decryptors) {
			if (String.valueOf(cand.get("method")).endsWith(".a():java.lang.String")) {
				sawA = true;
				assertEquals(4, cand.get("callSiteCount"),
						"a() is called by Caller.one/two/three and O.f()");
				assertEquals("heuristic", cand.get("origin"));
				assertEquals("secret-token", cand.get("recoveredValue"));
			}
		}
		assertTrue(sawA, "the small constant-building method must be a candidate: " + decryptors);
	}

	@Test
	void nameObfuscationIsMeasuredNotDecided() {
		Map<String, Object> report = engine.detect(new Budget(), 50);
		@SuppressWarnings("unchecked")
		Map<String, Object> names = (Map<String, Object>) report.get("nameObfuscation");
		assertTrue((Integer) names.get("shortClassNames") >= 1);
		assertEquals("heuristic", names.get("origin"));
		assertTrue(String.valueOf(names.get("confidence")).contains("legitimate"),
				"measuring short names must not assert obfuscation");
	}

	@Test
	void reflectionWithoutConstantTargetIsUnresolved() {
		Map<String, Object> report = engine.analyzeReflection(new Budget(), 50);
		@SuppressWarnings("unchecked")
		List<Map<String, Object>> sites = (List<Map<String, Object>>) report.get("sites");
		boolean sawReflection = false;
		for (Map<String, Object> site : sites) {
			if (String.valueOf(site.get("api")).contains("forName")) {
				sawReflection = true;
				if (String.valueOf(site.get("method")).contains(".dynamicReflect(")) {
					// c() reflects on a computed name — must be reported unresolved.
					assertEquals("unresolved", site.get("resolution"));
					assertEquals("unknown", site.get("origin"));
				} else {
					assertEquals("constant-target", site.get("resolution"));
					assertNotNull(site.get("targets"));
				}
			}
		}
		assertTrue(sawReflection, "fixture performs Class.forName: " + sites);
	}

	@Test
	void renameSuggestionsAreNeverApplied() {
		List<Map<String, Object>> suggestions = engine.suggestRenames("com.example.obf.O", new Budget(), 20);
		assertFalse(suggestions.isEmpty(), "a 1-character method should yield a suggestion");
		for (Map<String, Object> s : suggestions) {
			assertEquals(false, s.get("applied"), "suggestions must not be applied automatically");
			assertEquals("heuristic", s.get("origin"));
			assertNotNull(s.get("reasoning"));
			assertNotNull(s.get("evidence"));
		}
	}

	@Test
	void wrapperMethodIsDetectedAsForwarder() {
		Map<String, Object> report = engine.detect(new Budget(), 50);
		@SuppressWarnings("unchecked")
		List<Map<String, Object>> wrappers = (List<Map<String, Object>>) report.get("wrapperMethods");
		assertNotNull(wrappers);
		boolean sawForward = false;
		for (Map<String, Object> w : wrappers) {
			if (String.valueOf(w.get("method")).contains(".withArg(")) {
				sawForward = true;
				assertTrue(String.valueOf(w.get("forwardsTo")).contains(".b("));
			}
		}
		assertTrue(sawForward, "f() only forwards to a(): " + wrappers);
	}

	@Test
	void budgetTruncationIsReported() {
		Map<String, Object> report = engine.detect(new Budget(2, 3, 10, 5000), 50);
		@SuppressWarnings("unchecked")
		Map<String, Object> completeness = (Map<String, Object>) report.get("completeness");
		assertEquals(false, completeness.get("complete"), "tiny budget must truncate: " + completeness);
		assertNotNull(completeness.get("truncatedBy"));
	}
}
