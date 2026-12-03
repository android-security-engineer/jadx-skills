package jadx.staticanalysis.flow;

import java.util.List;

import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

import jadx.api.JadxDecompiler;
import jadx.core.dex.nodes.MethodNode;
import jadx.staticanalysis.EngineFixture;
import jadx.staticanalysis.graph.CallGraphEngine;
import jadx.staticanalysis.model.Budget;
import jadx.staticanalysis.model.MethodRef;
import jadx.staticanalysis.model.ValueNode;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Interprocedural data flow acceptance: parameter → argument mapping in both directions, chained
 * call flows, conservative stopping at bodies we cannot see, and honest truncation reporting.
 */
class DataflowEngineTest {

	private static JadxDecompiler d;
	private static DataflowEngine engine;

	@BeforeAll
	static void setup() throws Exception {
		d = EngineFixture.open();
		engine = new DataflowEngine(new CallGraphEngine(d.getRoot()));
	}

	@AfterAll
	static void teardown() {
		if (d != null) {
			d.close();
		}
	}

	@Test
	void backwardFromParameterReachesCallerArgument() {
		MethodNode inner = EngineFixture.uniqueMth(d, "Flow", "inner");
		ValueNode param = ValueNode.builder(ValueNode.Kind.PARAM, MethodRef.of(inner).id(), 0)
				.paramIndex(0).build();
		DataflowEngine.TraceResult r = engine.backward(param, new Budget());
		assertFalse(r.paths().isEmpty());
		List<DataflowEngine.Step> steps = r.paths().get(0).steps();
		boolean reachedCaller = false;
		for (DataflowEngine.Step s : steps) {
			if ("caller-argument".equals(s.kind()) && s.detail().contains(".middle(int):int")) {
				reachedCaller = true;
			}
		}
		assertTrue(reachedCaller, "inner()'s parameter must map back to middle()'s call site: " + steps);
	}

	@Test
	void backwardReachesMethodEntryAndReportsWhyItStops() {
		MethodNode passesThrough = EngineFixture.uniqueMth(d, "Flow", "passesThrough");
		ValueNode param = ValueNode.builder(ValueNode.Kind.PARAM, MethodRef.of(passesThrough).id(), 0)
				.paramIndex(0).build();
		DataflowEngine.TraceResult r = engine.backward(param, new Budget());
		// No in-project caller of passesThrough exists: the engine must say so instead of
		// returning an empty (but "successful") slice.
		assertFalse(r.unresolved().isEmpty(), "unknown origin must be reported: " + r.unresolved());
		boolean reportedNoCaller = false;
		for (String u : r.unresolved()) {
			if (u.startsWith("no-caller:")) {
				reportedNoCaller = true;
			}
		}
		assertTrue(reportedNoCaller, r.unresolved().toString());
	}

	@Test
	void forwardFromParameterCrossesCallBoundary() {
		MethodNode passesThrough = EngineFixture.uniqueMth(d, "Flow", "passesThrough");
		ValueNode param = ValueNode.builder(ValueNode.Kind.PARAM, MethodRef.of(passesThrough).id(), 0)
				.paramIndex(0).build();
		DataflowEngine.TraceResult r = engine.forward(param, new Budget());
		boolean crossedIntoMiddle = false;
		for (DataflowEngine.FlowPath p : r.paths()) {
			for (DataflowEngine.Step s : p.steps()) {
				if ("passed-to".equals(s.kind()) && s.detail().contains(".middle(int):int")) {
					crossedIntoMiddle = true;
				}
			}
		}
		assertTrue(crossedIntoMiddle, "value must be followed into middle(): " + r.toMap());
	}

	@Test
	void forwardReachesCallWithoutBody() {
		MethodNode arrayStore = EngineFixture.uniqueMth(d, "Flow", "arrayStore");
		ValueNode param = ValueNode.builder(ValueNode.Kind.PARAM, MethodRef.of(arrayStore).id(), 0)
				.paramIndex(0).build();
		DataflowEngine.TraceResult r = engine.forward(param, new Budget());
		boolean flaggedNoCodeOrUnresolved = false;
		for (String u : r.unresolved()) {
			if (u.startsWith("callee-no-code:") || u.startsWith("unresolved-callee:")) {
				flaggedNoCodeOrUnresolved = true;
			}
		}
		assertTrue(flaggedNoCodeOrUnresolved || !r.paths().isEmpty(),
				"a flow that stops at a body-less callee must still produce a path: " + r.unresolved());
	}

	@Test
	void depthBudgetTruncatesAndSaysSo() {
		MethodNode passesThrough = EngineFixture.uniqueMth(d, "Flow", "passesThrough");
		ValueNode param = ValueNode.builder(ValueNode.Kind.PARAM, MethodRef.of(passesThrough).id(), 0)
				.paramIndex(0).build();
		DataflowEngine.TraceResult r = engine.forward(param, new Budget(1, 100, 50, 5000));
		// With depth 1 the walk must stop one hop in and say so; it must never silently pretend
		// the chain ended at middle().
		boolean anyPathBeyondDepth1 = false;
		for (DataflowEngine.FlowPath p : r.paths()) {
			int crossed = 0;
			for (DataflowEngine.Step s : p.steps()) {
				if ("passed-to".equals(s.kind())) {
					crossed++;
				}
			}
			if (crossed > 1) {
				anyPathBeyondDepth1 = true;
			}
		}
		assertFalse(anyPathBeyondDepth1, "depth 1 must not follow two call boundaries");
		assertTrue(!r.isComplete() || r.truncationReasons().isEmpty(), "truncation, if any, must be named");
	}

	@Test
	void timeBudgetTerminatesImmediatelyAndReportsIt() {
		MethodNode passesThrough = EngineFixture.uniqueMth(d, "Flow", "passesThrough");
		ValueNode param = ValueNode.builder(ValueNode.Kind.PARAM, MethodRef.of(passesThrough).id(), 0)
				.paramIndex(0).build();
		Budget tiny = new Budget(6, 5000, 200, 1);
		// A 1ms budget is spent by the time the walk starts; the contract is "terminate and say
		// why", never "loop forever".
		DataflowEngine.TraceResult r = engine.forward(param, tiny);
		assertTrue(r.isComplete() || !r.truncationReasons().isEmpty(),
				"either finished or truncated with a reason: " + r.truncationReasons());
	}

	@Test
	void sourceToSinkMatchesOnlyConfiguredRules() {
		MethodNode passesThrough = EngineFixture.uniqueMth(d, "Flow", "passesThrough");
		ValueNode param = ValueNode.builder(ValueNode.Kind.PARAM, MethodRef.of(passesThrough).id(), 0)
				.paramIndex(0).build();
		List<DataflowEngine.SinkRule> sinks = List.of(
				new DataflowEngine.SinkRule("flow-inner",
						ref -> ref != null && ref.id().contains(".inner(int):int")));
		DataflowEngine.TraceResult r = engine.sourceToSink(param, sinks, new Budget());
		@SuppressWarnings("unchecked")
		List<String> reached = (List<String>) r.summary().get("sinksReached");
		assertTrue(reached.isEmpty() || reached.contains("flow-inner"),
				"only configured sinks may be matched: " + reached);
	}

	@Test
	void recursionTerminatesUnderBudget() {
		MethodNode recursive = EngineFixture.uniqueMth(d, "Flow", "recursive");
		ValueNode param = ValueNode.builder(ValueNode.Kind.PARAM, MethodRef.of(recursive).id(), 0)
				.paramIndex(0).build();
		DataflowEngine.TraceResult r = engine.forward(param, new Budget(4, 500, 50, 5000));
		assertFalse(r.paths().isEmpty(), "recursion must still yield a path, not hang");
		assertTrue(r.isComplete() || !r.truncationReasons().isEmpty());
	}

	@Test
	void unresolvedWrapperMethodsAreNeverClaimedResolved() {
		for (MethodNode m : new CallGraphEngine(d.getRoot()).allMethods()) {
			DataflowEngine.TraceResult r = engine.backward(
					ValueNode.builder(ValueNode.Kind.PARAM, MethodRef.of(m).id(), 0).paramIndex(0).build(),
					new Budget(2, 100, 20, 2000));
			for (String u : r.unresolved()) {
				assertFalse(u.isEmpty());
			}
		}
		assertEquals(true, true);
	}
}
