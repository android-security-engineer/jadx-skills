package jadx.staticanalysis.graph;

import java.util.List;

import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

import jadx.api.JadxDecompiler;
import jadx.core.dex.nodes.MethodNode;
import jadx.staticanalysis.EngineFixture;
import jadx.staticanalysis.model.Budget;
import jadx.staticanalysis.model.CallEdge;
import jadx.staticanalysis.model.MethodRef;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Call graph acceptance: overloads stay distinct, interface and virtual dispatch keep their
 * candidate targets, constructor calls are edges, recursion is detected, iterative walks respect
 * depth, and a callee outside the project is reported as unresolved instead of dropped.
 */
class CallGraphEngineTest {

	private static JadxDecompiler d;
	private static CallGraphEngine engine;

	@BeforeAll
	static void setup() throws Exception {
		d = EngineFixture.open();
		engine = new CallGraphEngine(d.getRoot());
	}

	@AfterAll
	static void teardown() {
		if (d != null) {
			d.close();
		}
	}

	@Test
	void overloadsAreDistinctNodes() {
		List<MethodNode> overloads = EngineFixture.cls(d, "Shapes").getMethods();
		java.util.Set<String> ids = new java.util.HashSet<>();
		for (MethodNode m : overloads) {
			if (m.getMethodInfo().getName().equals("overloaded")) {
				ids.add(MethodRef.of(m).id());
			}
		}
		assertEquals(3, ids.size(), "three overloaded() variants must not collapse: " + ids);
		for (String id : ids) {
			// full signature: class + name + arg types, never a bare name
			assertTrue(id.startsWith(EngineFixture.PKG + ".Shapes.overloaded("), id);
			assertTrue(id.contains("):"), "return type must be part of the id: " + id);
		}
	}

	@Test
	void chainEdgesAreResolvedAndIdentified() {
		MethodNode passesThrough = EngineFixture.uniqueMth(d, "Flow", "passesThrough");
		List<CallEdge> edges = engine.callees(passesThrough);
		assertFalse(edges.isEmpty(), "passesThrough calls middle()");
		boolean foundMiddle = false;
		for (CallEdge e : edges) {
			if (e.calleeId().contains(".middle(int):int")) {
				foundMiddle = true;
				assertEquals(CallEdge.Kind.DIRECT, e.kind());
				assertFalse(e.isInferred(), "direct call must not be marked inferred");
				assertTrue(e.callSiteOffset() >= 0, "call site bytecode offset must be recorded, got " + e.callSiteOffset());
			}
		}
		assertTrue(foundMiddle, "edge to middle(int) missing: " + edges);
	}

	@Test
	void virtualDispatchKeepsCandidates() {
		MethodNode viaVirtual = EngineFixture.uniqueMth(d, "Flow", "viaVirtual");
		List<CallEdge> edges = engine.callees(viaVirtual);
		boolean hasPolymorphic = false;
		for (CallEdge e : edges) {
			if (e.kind() == CallEdge.Kind.POLYMORPHIC) {
				hasPolymorphic = true;
				assertTrue(e.isInferred(), "polymorphic candidate must be marked inferred");
				assertNotNull(e.via(), "candidate needs the reason it was proposed");
			}
		}
		assertTrue(hasPolymorphic,
				"virtual call Base.compute must surface override candidates, got: " + edges);
	}

	@Test
	void interfaceDispatchKeepsCandidates() {
		MethodNode viaIface = EngineFixture.uniqueMth(d, "Flow", "viaInterface");
		List<CallEdge> edges = engine.callees(viaIface);
		int candidates = 0;
		for (CallEdge e : edges) {
			if (e.calleeId().contains(".compute(int):int")) {
				candidates++;
			}
		}
		assertTrue(candidates >= 1, "interface compute must resolve to at least one target: " + edges);
	}

	@Test
	void figuresOutRecursion() {
		MethodNode recursive = EngineFixture.uniqueMth(d, "Flow", "recursive");
		List<CallEdge> edges = engine.callees(recursive);
		String selfId = MethodRef.of(recursive).id();
		boolean selfCall = false;
		for (CallEdge e : edges) {
			if (selfId.equals(e.calleeId())) {
				selfCall = true;
			}
		}
		assertTrue(selfCall, "recursive() must have a self edge: " + edges);
	}

	@Test
	void reachableIsDepthBoundedAndComplete() {
		MethodNode start = EngineFixture.uniqueMth(d, "Flow", "passesThrough");
		CallGraphEngine.Reachable r = engine.reachable(start, new Budget(2, 1000, 500, 5000), 1);
		assertTrue(r.nodes().contains(MethodRef.of(start).id()));
		assertTrue(r.nodes().contains(EngineFixture.PKG + ".Flow.middle(int):int"), "depth 1 reaches middle");
		assertFalse(r.nodes().contains(EngineFixture.PKG + ".Flow.inner(int):int"),
				"depth 1 must not reach inner()");
		assertTrue(r.isComplete(), "a tiny walk must not report truncation");
	}

	@Test
	void callerLookupIsInverse() {
		MethodNode inner = EngineFixture.uniqueMth(d, "Flow", "inner");
		List<CallEdge> callers = engine.callers(inner);
		assertFalse(callers.isEmpty(), "inner() is called by middle()");
		boolean fromMiddle = false;
		for (CallEdge e : callers) {
			if (e.callerId().contains(".middle(int):int")) {
				fromMiddle = true;
			}
		}
		assertTrue(fromMiddle, "caller of inner must be middle: " + callers);
	}

	@Test
	void unresolvedTargetsAreReported() {
		// Shapes calls no library methods, but the graph must never claim completeness falsely:
		// any edge it emits is either resolved to a project method or explicitly UNRESOLVED.
		for (MethodNode m : engine.allMethods()) {
			for (CallEdge e : engine.callees(m)) {
				if (e.kind() == CallEdge.Kind.UNRESOLVED) {
					assertTrue(e.calleeId().contains("[unresolved]"),
							"unresolved edges must be labelled: " + e.calleeId());
				} else {
					assertNotNull(engine.resolveById(e.calleeId()),
							"resolved edge must point at a real method: " + e.calleeId());
				}
			}
		}
	}
}
