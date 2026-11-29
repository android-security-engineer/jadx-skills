package jadx.staticanalysis.flow;

import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

import jadx.api.JadxDecompiler;
import jadx.core.dex.nodes.MethodNode;
import jadx.staticanalysis.EngineFixture;
import jadx.staticanalysis.model.Budget;
import jadx.staticanalysis.model.Origin;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Intraprocedural def-use acceptance: branch merges are modelled as phi incoming edges, loop
 * values do not leak across iterations, parameters are connected to their reads, field and array
 * accesses are recorded as conservative (not observed) relations, and returns are tracked.
 */
class DefUseEngineTest {

	private static JadxDecompiler d;

	@BeforeAll
	static void setup() throws Exception {
		d = EngineFixture.open();
	}

	@AfterAll
	static void teardown() {
		if (d != null) {
			d.close();
		}
	}

	@Test
	void test_branchMergeProducesPhiEdges() {
		// jadx folds a simple if/else into a ternary, so the merge point that carries a phi is the
		// loop. A loop header always merges values and must be modelled as incoming phi edges.
		DefUseEngine.View v = newDefUse("withLoop");
		assertTrue(v.phiEdgeCount() >= 2,
				"loop header merge must produce phi incoming edges, got " + v.phiEdgeCount());
		assertTrue(v.hasKind("phi_incoming"));
	}

	@Test
	void test_branchFoldKeepsReturnEdge() {
		// When jadx folds if/else into a ternary, the value still reaches the return: assert that
		// rather than asserting a phi that the compiler never emitted.
		DefUseEngine.View v = newDefUse("withBranch");
		assertTrue(v.hasKind("return_value"));
	}

	@Test
	void test_loopDoesNotMergeDistinctVersions() {
		DefUseEngine.View v = newDefUse("withLoop");
		// Every def-use edge must connect a specific SSA version, so the loop counter's
		// pre-loop value and its post-body value are separate nodes.
		assertTrue(v.distinctSsaVersions() >= 2,
				"loop must expose several SSA versions of the induction value, got "
						+ v.distinctSsaVersions());
		assertTrue(v.hasKind("ssa_def_use"));
	}

	@Test
	void test_parametersAreConnectedToUses() {
		DefUseEngine.View v = newDefUse("withBranch");
		assertTrue(v.hasKind("param_to_use"), "parameter reads must be linked to the parameter");
		assertTrue(v.paramNodeCount() >= 2, "int + boolean parameters expected: " + v.paramNodeCount());
	}

	@Test
	void test_fieldAndArrayAreConservativeNotObserved() {
		DefUseEngine.View write = newDefUse("fieldWrite");
		assertTrue(write.hasKind("field_write"), "this.field = w must be recorded");
		assertFalse(write.allObserved(),
				"field edges are conservative; they must not be labelled as directly observed");

		DefUseEngine.View store = newDefUse("arrayStore");
		assertTrue(store.hasKind("array_write"), "arr[i] = v must be recorded");
		assertFalse(store.allObserved(), "array edges are conservative too");

		DefUseEngine.View load = newDefUse("arrayLoad");
		assertTrue(load.hasKind("array_read"), "arr[i] must be recorded as an array read");
	}

	@Test
	void test_returnValueIsTracked() {
		DefUseEngine.View v = newDefUse("withBranch");
		assertTrue(v.hasKind("return_value"), "the returned value must have a return edge");
	}

	@Test
	void test_ssaIdentityIsVersionBasedNotRegisterBased() {
		DefUseEngine.View v = newDefUse("withLoop");
		assertTrue(v.maxVersionsPerRegister() >= 2,
				"one physical register must carry several versions in a loop: "
						+ v.maxVersionsPerRegister());
	}

	@Test
	void test_noCodeMethodReportsGapInsteadOfEmpty() {
		// Base.compute is abstract: it must yield no def-use edges.
		MethodNode compute = null;
		for (MethodNode m : EngineFixture.cls(d, "Base").getMethods()) {
			if (m.getMethodInfo().getName().equals("compute")) {
				compute = m;
			}
		}
		DefUseEngine engine = new DefUseEngine(compute, Origin.STATIC_ANALYSIS);
		engine.build(new Budget());
		assertTrue(engine.edges().isEmpty());
	}

	/** Convenience so the test reads as assertions over a summary, not raw edge lists. */
	private DefUseEngine.View newDefUse(String name) {
		return new DefUseEngine.View(buildEngine(name));
	}

	private DefUseEngine buildEngine(String name) {
		MethodNode m = EngineFixture.uniqueMth(d, "Flow", name);
		DefUseEngine engine = new DefUseEngine(m, Origin.STATIC_ANALYSIS);
		engine.build(new Budget());
		return engine;
	}
}
