package jadx.staticanalysis.graph;

import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;

import jadx.core.dex.info.ClassInfo;
import jadx.core.dex.info.MethodInfo;
import jadx.core.dex.instructions.BaseInvokeNode;
import jadx.core.dex.instructions.InvokeNode;
import jadx.core.dex.instructions.InvokeType;
import jadx.core.dex.instructions.InsnType;
import jadx.core.dex.instructions.mods.ConstructorInsn;
import jadx.core.dex.nodes.ClassNode;
import jadx.core.dex.nodes.InsnNode;
import jadx.core.dex.nodes.MethodNode;
import jadx.core.dex.nodes.RootNode;
import jadx.staticanalysis.core.InstrAccess;
import jadx.staticanalysis.model.Budget;
import jadx.staticanalysis.model.Budget;
import jadx.staticanalysis.model.CallEdge;
import jadx.staticanalysis.model.MethodRef;

/**
 * Method-level call graph built from jadx's IR, not from decompiled Java text.
 *
 * <p>Why IR: substring-matching {@code .foo(} over decompiled source misses wrapped invokes,
 * counts constructor calls ({@code new X(...)}) as nothing, and cannot distinguish an
 * interface dispatch from a static one. Reading {@link BaseInvokeNode}/{@link ConstructorInsn}
 * gives the resolved {@link MethodInfo} plus the invoke type directly.
 *
 * <p>Resolution policy, in order:
 * <ol>
 *   <li>Static/special/direct/new-instance → exactly one target. If the target class is not in
 *       the app, emit an {@code UNRESOLVED} edge instead of dropping it.</li>
 *   <li>Virtual/interface → the declared method plus every overriding implementation discovered
 *       through the class hierarchy. Each is emitted as an inferred {@code POLYMORPHIC} edge; the
 *       declared method itself keeps {@code DIRECT} when it resolves, because that is the target
 *       the bytecode names.</li>
 * </ol>
 * Edges are cached per caller and keyed on the caller's full signature, so overloads never merge.
 */
public final class CallGraphEngine {

	private final RootNode root;
	private final Map<String, List<CallEdge>> calleeCache = new ConcurrentHashMap<>();
	private final Map<String, List<CallEdge>> callerCache = new ConcurrentHashMap<>();
	/** id → method, so an id produced by this engine can always be resolved back. */
	private final Map<String, MethodNode> idIndex = new ConcurrentHashMap<>();
	private volatile boolean idIndexBuilt;

	public CallGraphEngine(RootNode root) {
		this.root = root;
	}

	public RootNode root() {
		return root;
	}

	/** Outgoing edges of one method (callees). Cached. */
	public List<CallEdge> callees(MethodNode mth) {
		MethodRef ref = MethodRef.of(mth);
		List<CallEdge> cached = calleeCache.get(ref.id());
		if (cached != null) {
			return cached;
		}
		List<CallEdge> edges = buildCallees(mth, ref);
		calleeCache.put(ref.id(), edges);
		return edges;
	}

	private List<CallEdge> buildCallees(MethodNode mth, MethodRef callerRef) {
		List<InsnNode> insns = InstrAccess.instructions(mth);
		if (insns.isEmpty()) {
			return Collections.emptyList();
		}
		Set<String> seen = new LinkedHashSet<>();
		List<CallEdge> edges = new ArrayList<>();
		for (InsnNode insn : insns) {
			if (insn == null) {
				continue;
			}
			// Wrapped instructions (insn args) hold their own calls; walk them too.
			collectFromInsn(mth, callerRef, insn, seen, edges);
		}
		return Collections.unmodifiableList(edges);
	}

	private void collectFromInsn(MethodNode mth, MethodRef callerRef, InsnNode insn, Set<String> seen,
			List<CallEdge> edges) {
		InsnType type = insn.getType();
		if (type == InsnType.INVOKE && insn instanceof BaseInvokeNode) {
			addInvokeEdges(mth, callerRef, (BaseInvokeNode) insn, seen, edges);
		} else if (type == InsnType.CONSTRUCTOR && insn instanceof ConstructorInsn) {
			ConstructorInsn ctor = (ConstructorInsn) insn;
			MethodInfo callMth = ctor.getCallMth();
			addResolvedEdge(mth, callerRef, callMth, ctor.getOffset(), ctor.getSourceLine(), seen, edges,
					"new-instance");
		}
		for (jadx.core.dex.instructions.args.InsnArg arg : insn.getArguments()) {
			if (arg.isInsnWrap()) {
				collectFromInsn(mth, callerRef,
						((jadx.core.dex.instructions.args.InsnWrapArg) arg).getWrapInsn(), seen, edges);
			}
		}
	}

	private void addInvokeEdges(MethodNode mth, MethodRef callerRef, BaseInvokeNode invoke, Set<String> seen,
			List<CallEdge> edges) {
		MethodInfo callMth = invoke.getCallMth();
		InvokeType invokeType = invoke instanceof InvokeNode
				? ((InvokeNode) invoke).getInvokeType()
				: InvokeType.STATIC;
		Integer line = invoke.getSourceLine() == 0 ? null : invoke.getSourceLine();

		MethodNode directTarget = root.resolveMethod(callMth);
		if (invokeType != InvokeType.VIRTUAL && invokeType != InvokeType.INTERFACE) {
			addResolvedEdge(mth, callerRef, directTarget, callMth, invoke.getOffset(), line, invokeType.name(),
					seen, edges);
			return;
		}

		// Virtual/interface: the named method is one candidate, the overrides are the rest.
		if (directTarget != null) {
			addEdge(edges, seen, CallEdge.direct(callerRef.id(), MethodRef.of(directTarget).id(),
					callerRef.id(), invoke.getOffset(), line));
		} else {
			addEdge(edges, seen, CallEdge.unresolved(callerRef.id(), symbolicId(callMth),
					callerRef.id(), invoke.getOffset(), line));
		}
		for (MethodNode impl : findOverrides(callMth, directTarget)) {
			addEdge(edges, seen, CallEdge.inferred(callerRef.id(), MethodRef.of(impl).id(),
					callerRef.id(), invoke.getOffset(), line, invokeType.name() + "-override"));
		}
	}

	private void addResolvedEdge(MethodNode mth, MethodRef callerRef, MethodInfo callMth, int offset, int lineNum,
			Set<String> seen, List<CallEdge> edges, String via) {
		addResolvedEdge(mth, callerRef, root.resolveMethod(callMth), callMth, offset,
				lineNum == 0 ? null : lineNum, via, seen, edges);
	}

	private void addResolvedEdge(MethodNode mth, MethodRef callerRef, MethodNode directTarget, MethodInfo callMth,
			int offset, Integer line, String via, Set<String> seen, List<CallEdge> edges) {
		if (directTarget != null) {
			addEdge(edges, seen, CallEdge.direct(callerRef.id(), MethodRef.of(directTarget).id(),
					callerRef.id(), offset, line));
		} else {
			// Keep the gap: a call to a method not present in the app is reported, not dropped.
			addEdge(edges, seen, CallEdge.unresolved(callerRef.id(), symbolicId(callMth),
					callerRef.id(), offset, line));
		}
	}

	private static void addEdge(List<CallEdge> edges, Set<String> seen, CallEdge edge) {
		if (seen.add(edge.dedupKey())) {
			edges.add(edge);
		}
	}

	/** Readable symbolic id for a callee that could not be resolved in the app. */
	static String symbolicId(MethodInfo info) {
		return MethodRef.of(info).id() + "[unresolved]";
	}

	/**
	 * Candidate overriding implementations of {@code callMth}, found through the class hierarchy.
	 * Deliberately conservative: if the class hierarchy is not loaded we return nothing and the
	 * caller sees only the declared target, rather than inventing candidates.
	 */
	public List<MethodNode> findOverrides(MethodInfo callMth, MethodNode declaredTarget) {
		if (root.getClsp() == null) {
			return Collections.emptyList();
		}
		// The class-implementation index is keyed on RAW names (`x.App$Callback`), and
		// `RootNode.resolveClass` only accepts raw names too. Passing the alias-resolved name
		// (`x.App.Callback`) resolves to null and the index lookup returns nothing — which is
		// how every interface/virtual override edge was silently dropped, making callback
		// dispatch (`cb.onDone(x)`) look like it had no implementation at all.
		List<String> impls = new ArrayList<>();
		for (String key : rawNameKeys(callMth)) {
			for (String impl : root.getClsp().getImplementations(key)) {
				if (!impls.contains(impl)) {
					impls.add(impl);
				}
			}
		}
		if (impls.isEmpty()) {
			return Collections.emptyList();
		}
		List<MethodNode> result = new ArrayList<>();
		for (String implClsName : impls) {
			ClassNode implCls = root.resolveClass(implClsName);
			if (implCls == null) {
				continue;
			}
			MethodNode candidate = implCls.searchMethodByShortId(callMth.getShortId());
			if (candidate == null) {
				candidate = root.resolveMethod(
						MethodInfo.fromDetails(root, implCls.getClassInfo(), callMth.getName(),
								callMth.getArgumentsTypes(), callMth.getReturnType()));
			}
			if (candidate == null || candidate.equals(declaredTarget) || candidate.isNoCode()) {
				continue;
			}
			result.add(candidate);
		}
		return result;
	}

	/** Raw (JVM binary) names for the declared class; the implementation index keys on these. */
	private static List<String> rawNameKeys(MethodInfo callMth) {
		List<String> keys = new ArrayList<>(3);
		ClassInfo declClass = callMth.getDeclClass();
		if (declClass != null && declClass.getRawName() != null) {
			keys.add(declClass.getRawName());
		}
		// The alias-resolved full name is what other parts of jadx use; keep it as a fallback in
		// case the index was built from that spelling on some input.
		addIfAbsent(keys, declClass == null ? null : declClass.getFullName());
		return keys;
	}

	private static void addIfAbsent(List<String> keys, String key) {
		if (key != null && !keys.contains(key)) {
			keys.add(key);
		}
	}

	/**
	 * Incoming edges of one method (callers).
	 *
	 * <p>Uses jadx's own usage index when it is available: {@code MethodNode.getUseIn()} is the
	 * caller list the decompiler already computed during load, so answering "who calls this"
	 * costs nothing on an APK with tens of thousands of methods. The full-scan fallback is kept
	 * only for the case where usage info was not built; it is O(all methods × their callees) and
	 * would time out on a large APK, so it is bounded by a budget when one is supplied.
	 *
	 * @param budget optional; when non-null, the fallback stops and marks truncation
	 */
	public List<CallEdge> callers(MethodNode mth, Budget budget) {
		MethodRef ref = MethodRef.of(mth);
		List<CallEdge> cached = callerCache.get(ref.id());
		if (cached != null) {
			return cached;
		}
		List<MethodNode> useIn = mth.getUseIn();
		if (useIn != null) {
			// Usage info exists: trust it. An empty list is a real answer ("nobody calls this").
			List<CallEdge> edges = new ArrayList<>();
			for (MethodNode caller : useIn) {
				edges.add(CallEdge.direct(MethodRef.of(caller).id(), ref.id(),
						MethodRef.of(caller).id(), 0, null));
			}
			List<CallEdge> result = Collections.unmodifiableList(edges);
			callerCache.put(ref.id(), result);
			return result;
		}
		List<CallEdge> edges = new ArrayList<>();
		for (MethodNode caller : allMethods()) {
			if (budget != null && (budget.timeUp() || !budget.visitNode())) {
				break;
			}
			for (CallEdge edge : callees(caller)) {
				if (edge.calleeId().equals(ref.id())) {
					edges.add(edge);
				}
			}
		}
		List<CallEdge> result = Collections.unmodifiableList(edges);
		if (budget == null || budget.isComplete()) {
			// Only memoize a complete answer; a cut-off list must not poison later queries.
			callerCache.put(ref.id(), result);
		}
		return result;
	}

	/** Convenience overload for small inputs / tests. */
	public List<CallEdge> callers(MethodNode mth) {
		return callers(mth, null);
	}

	/** Every method that has code, in a deterministic order. */
	public Iterable<MethodNode> allMethods() {
		List<MethodNode> methods = new ArrayList<>();
		for (ClassNode cls : root.getClasses(true)) {
			for (MethodNode mth : cls.getMethods()) {
				if (!mth.isNoCode()) {
					methods.add(mth);
				}
			}
		}
		return methods;
	}

	/**
	 * Bounded breadth-first search from {@code start} over the call graph.
	 *
	 * @return reachable node ids in visit order (includes the start method), plus whether the walk
	 *         was complete.
	 */
	public Reachable reachable(MethodNode start, Budget budget, int maxDepth) {
		Map<String, Integer> depthOf = new LinkedHashMap<>();
		List<String> order = new ArrayList<>();
		java.util.ArrayDeque<MethodNode> queue = new java.util.ArrayDeque<>();
		queue.add(start);
		depthOf.put(MethodRef.of(start).id(), 0);
		while (!queue.isEmpty()) {
			if (budget.timeUp() || !budget.visitNode()) {
				break;
			}
			MethodNode mth = queue.poll();
			String id = MethodRef.of(mth).id();
			order.add(id);
			int depth = depthOf.get(id);
			if (depth >= maxDepth) {
				continue;
			}
			for (CallEdge edge : callees(mth)) {
				if (edge.kind() == CallEdge.Kind.UNRESOLVED || depthOf.containsKey(edge.calleeId())) {
					continue;
				}
				MethodNode target = resolveById(edge.calleeId());
				if (target == null) {
					continue;
				}
				depthOf.put(edge.calleeId(), depth + 1);
				queue.add(target);
			}
		}
		return new Reachable(order, budget);
	}

	/**
	 * Resolve a graph node id back to its MethodNode.
	 *
	 * <p>The id carries Java-readable types ({@code Foo.bar(int):int}), which is not jadx's
	 * {@code shortId} ({@code bar(I)I}), so it cannot be looked up with
	 * {@link ClassNode#searchMethodByShortId}. A lazily built id index is used instead; a miss
	 * means the id does not belong to this project (an unresolved symbolic callee).
	 */
	public MethodNode resolveById(String id) {
		if (id == null || id.indexOf('(') < 0) {
			return null;
		}
		ensureIdIndex();
		return idIndex.get(id);
	}

	private void ensureIdIndex() {
		if (idIndexBuilt) {
			return;
		}
		synchronized (this) {
			if (idIndexBuilt) {
				return;
			}
			// Index every method, including abstract/interface declarations: a virtual or
			// interface call names one of those, and pointing at it is valid — it just has no body.
			Map<String, MethodNode> map = new java.util.HashMap<>();
			for (ClassNode cls : root.getClasses(true)) {
				for (MethodNode mth : cls.getMethods()) {
					map.put(MethodRef.of(mth).id(), mth);
				}
			}
			idIndex.putAll(map);
			idIndexBuilt = true;
		}
	}

	/** Register a method so ids minted elsewhere in the engine resolve here too. */
	public void register(MethodNode mth) {
		idIndex.putIfAbsent(MethodRef.of(mth).id(), mth);
	}

	public static final class Reachable {
		private final List<String> nodes;
		private final Budget budget;

		Reachable(List<String> nodes, Budget budget) {
			this.nodes = nodes;
			this.budget = budget;
		}

		public List<String> nodes() {
			return nodes;
		}

		public boolean isComplete() {
			return budget.isComplete();
		}

		public List<String> truncationReasons() {
			return budget.truncationReasons();
		}
	}
}
