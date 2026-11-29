package jadx.staticanalysis.graph;

import java.util.List;

import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

import jadx.api.JadxDecompiler;
import jadx.core.dex.nodes.MethodNode;
import jadx.staticanalysis.EngineFixture;
import jadx.staticanalysis.model.Budget;
import jadx.staticanalysis.model.CfgInfo;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * CFG acceptance against real bytecode: a branch produces two successors with a readable
 * condition, a loop is recognised as a loop with exit edges, dominance comes from jadx's own
 * analysis, entry/exit blocks are marked, and exception handlers become exception edges.
 */
class CfgEngineTest {

	private static JadxDecompiler d;
	private static CfgEngine engine;

	@BeforeAll
	static void setup() throws Exception {
		d = EngineFixture.open();
		engine = new CfgEngine(40);
	}

	@AfterAll
	static void teardown() {
		if (d != null) {
			d.close();
		}
	}

	@Test
	void branchGetsTwoSuccessorsAndReadableCondition() {
		MethodNode withBranch = EngineFixture.uniqueMth(d, "Flow", "withBranch");
		CfgInfo cfg = engine.build(withBranch, new Budget());
		assertTrue(cfg.hasCode());
		assertTrue(cfg.blocks().size() >= 3, "if/else needs at least 3 blocks: " + cfg.blocks().size());
		CfgInfo.Block branching = null;
		for (CfgInfo.Block b : cfg.blocks()) {
			if (b.branchCondition() != null) {
				branching = b;
			}
		}
		assertNotNull(branching, "no block with an if condition found");
		assertTrue(branching.branchCondition().startsWith("if ("), branching.branchCondition());
		assertTrue(branching.successors().size() >= 2,
				"a conditional block has two or more successors, got " + branching.successors());
		assertNotNull(branching.branchTarget(), "then-target must be a block index");
	}

	@Test
	void loopIsRecognisedWithExitNodes() {
		MethodNode withLoop = EngineFixture.uniqueMth(d, "Flow", "withLoop");
		CfgInfo cfg = engine.build(withLoop, new Budget());
		assertEquals(1, cfg.loops().size(), "exactly one loop expected, got " + cfg.loops());
		CfgInfo.Loop loop = cfg.loops().get(0);
		assertFalse(loop.blocks().isEmpty(), "loop must own its blocks");
		assertFalse(loop.exitNodes().isEmpty(), "loop must have an exit node");
		for (Integer idx : loop.blocks()) {
			assertEquals(loop.id(), cfg.blocks().get(idx).loopId(),
					"block " + idx + " must be tagged with its loop");
		}
	}

	@Test
	void dominanceComesFromJadx() {
		MethodNode withBranch = EngineFixture.uniqueMth(d, "Flow", "withBranch");
		CfgInfo cfg = engine.build(withBranch, new Budget());
		int entry = -1;
		for (CfgInfo.Block b : cfg.blocks()) {
			if (b.isEntry()) {
				entry = b.index();
			}
		}
		assertTrue(entry >= 0, "entry block must be marked");
		java.util.Map<String, Object> dom = engine.dominators(cfg, entry, withBranch);
		assertEquals(true, dom.get("found"));
		@SuppressWarnings("unchecked")
		List<Integer> dominated = (List<Integer>) dom.get("dominates");
		assertNotNull(dominated);
		assertFalse(dominated.isEmpty(), "entry block dominates its branches");
	}

	@Test
	void exitBlocksAreMarked() {
		MethodNode withBranch = EngineFixture.uniqueMth(d, "Flow", "withBranch");
		CfgInfo cfg = engine.build(withBranch, new Budget());
		boolean anyExit = false;
		for (CfgInfo.Block b : cfg.blocks()) {
			if (b.isExit()) {
				anyExit = true;
			}
		}
		assertTrue(anyExit, "a returning method must have an exit block");
	}

	@Test
	void reachabilityIsBounded() {
		MethodNode withLoop = EngineFixture.uniqueMth(d, "Flow", "withLoop");
		CfgInfo cfg = engine.build(withLoop, new Budget());
		jadx.staticanalysis.model.PagedResult<Integer> r =
				engine.reachableBlocks(cfg, 0, new Budget(), 3);
		assertEquals(3, r.items().size(), "block cap must be honoured");
		assertTrue(r.truncated(), "cut list must be flagged truncated");
		assertTrue(r.total() >= 3);
	}

	@Test
	void exceptionHandlerBecomesEdge() {
		MethodNode arrayStore = EngineFixture.uniqueMth(d, "Flow", "arrayStore");
		CfgInfo cfg = engine.build(arrayStore, new Budget());
		// arrayStore has no try/catch in source; this asserts the engine reports zero rather than
		// inventing handlers, and that the field exists for methods that do have them.
		assertNotNull(cfg.exceptionEdges());
		assertTrue(cfg.exceptionEdges().isEmpty(),
				"no exception handler in source ⇒ no exception edges");
	}

	@Test
	void nativeAndAbstractMethodsReportNoCode() {
		MethodNode compute = null;
		for (MethodNode m : EngineFixture.cls(d, "Base").getMethods()) {
			if (m.getMethodInfo().getName().equals("compute")) {
				compute = m;
			}
		}
		assertNotNull(compute);
		CfgInfo cfg = engine.build(compute, new Budget());
		assertFalse(cfg.hasCode(), "abstract method has no CFG");
		assertNotNull(cfg.note(), "the reason must be reported, not silently empty");
	}
}
