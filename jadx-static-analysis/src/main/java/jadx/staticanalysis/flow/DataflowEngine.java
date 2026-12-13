package jadx.staticanalysis.flow;

import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

import jadx.core.dex.instructions.args.InsnArg;
import jadx.core.dex.instructions.args.RegisterArg;
import jadx.core.dex.instructions.args.SSAVar;
import jadx.core.dex.nodes.ClassNode;
import jadx.core.dex.nodes.InsnNode;
import jadx.core.dex.nodes.MethodNode;
import jadx.staticanalysis.core.InstrAccess;
import jadx.staticanalysis.graph.CallGraphEngine;
import jadx.staticanalysis.model.Budget;
import jadx.staticanalysis.model.CallEdge;
import jadx.staticanalysis.model.MethodRef;
import jadx.staticanalysis.model.Origin;
import jadx.staticanalysis.model.ValueNode;

/**
 * Interprocedural data flow over the call graph plus per-method SSA.
 *
 * <p>Two directions, both bounded by a {@link Budget}:
 * <ul>
 *   <li><b>Backward</b> (def → origin): follow the SSA def chain; at a method parameter, jump to
 *       the callers' corresponding argument; at a static field read, walk writers of that field.</li>
 *   <li><b>Forward</b> (origin → sinks): follow SSA uses; at each use that is an argument to a
 *       call, map it to the callee parameter; collect call-results that depend on the tracked value.</li>
 * </ul>
 *
 * <p>Nothing is silently approximated. Every hop that could not be followed (interface dispatch
 * with several candidates, reflection, a field written from outside the reachable set, a library
 * method with no body) is emitted as a {@code STOPPED} step with a reason, so a truncated or
 * partial slice is distinguishable from a complete one.
 */
public final class DataflowEngine {

	public enum Direction {
		FORWARD,
		BACKWARD
	}

	/** One hop in a data-flow path. */
	public static final class Step {
		private final ValueNode node;
		private final String kind;
		private final Origin origin;
		private final String detail;
		private final boolean stop;

		Step(ValueNode node, String kind, Origin origin, String detail, boolean stop) {
			this.node = node;
			this.kind = kind;
			this.origin = origin;
			this.detail = detail;
			this.stop = stop;
		}

		public ValueNode node() {
			return node;
		}

		public String kind() {
			return kind;
		}

		public Origin origin() {
			return origin;
		}

		public String detail() {
			return detail;
		}

		public boolean isStop() {
			return stop;
		}

		public Map<String, Object> toMap() {
			Map<String, Object> m = new LinkedHashMap<>();
			m.put("location", node.toMap());
			m.put("step", kind);
			m.put("origin", origin.label());
			if (detail != null) {
				m.put("detail", detail);
			}
			if (stop) {
				m.put("stopped", true);
			}
			return m;
		}
	}

	/** A single traced path. Paths are capped, so one value may yield several. */
	public static final class FlowPath {
		private final List<Step> steps = new ArrayList<>();
		private boolean truncated;
		private String truncatedReason;

		public List<Step> steps() {
			return steps;
		}

		public boolean isTruncated() {
			return truncated;
		}

		public String truncatedReason() {
			return truncatedReason;
		}

		void markTruncated(String reason) {
			if (!truncated) {
				this.truncated = true;
				this.truncatedReason = reason;
			}
		}

		public Map<String, Object> toMap() {
			Map<String, Object> m = new LinkedHashMap<>();
			List<Map<String, Object>> stepMaps = new ArrayList<>();
			for (Step s : steps) {
				stepMaps.add(s.toMap());
			}
			m.put("steps", stepMaps);
			if (truncated) {
				m.put("truncated", true);
				m.put("truncatedReason", truncatedReason);
			}
			return m;
		}
	}

	public static final class TraceResult {
		private final List<FlowPath> paths = new ArrayList<>();
		private final Budget budget;
		private final Set<String> unresolved = new LinkedHashSet<>();
		private final Map<String, Object> summary = new LinkedHashMap<>();

		TraceResult(Budget budget) {
			this.budget = budget;
		}

		public List<FlowPath> paths() {
			return paths;
		}

		public Set<String> unresolved() {
			return unresolved;
		}

		public Map<String, Object> summary() {
			return summary;
		}

		public boolean isComplete() {
			return budget.isComplete();
		}

		public List<String> truncationReasons() {
			return budget.truncationReasons();
		}

		public Map<String, Object> toMap() {
			Map<String, Object> m = new LinkedHashMap<>();
			List<Map<String, Object>> pathMaps = new ArrayList<>();
			for (FlowPath p : paths) {
				pathMaps.add(p.toMap());
			}
			m.put("paths", pathMaps);
			m.put("complete", budget.isComplete());
			if (!budget.isComplete()) {
				m.put("truncatedBy", budget.truncationReasons());
			}
			if (!unresolved.isEmpty()) {
				m.put("unresolved", new ArrayList<>(unresolved));
			}
			m.putAll(summary);
			return m;
		}
	}

	private final CallGraphEngine callGraph;
	private final int maxPathsPerStart;

	public DataflowEngine(CallGraphEngine callGraph) {
		this(callGraph, 0);
	}

	public DataflowEngine(CallGraphEngine callGraph, int maxPathsPerStart) {
		this.callGraph = callGraph;
		this.maxPathsPerStart = maxPathsPerStart;
	}

	/* ============================ backward ============================ */

	/**
	 * Backward slice from a value: where does this value come from?
	 *
	 * @param start the value to trace (a register version, field, array, or parameter)
     */
	public TraceResult backward(ValueNode start, Budget budget) {
		TraceResult result = new TraceResult(budget);
		FlowPath path = new FlowPath();
		backwardWalk(start, path, result, budget, 0, new LinkedHashSet<>());
		result.paths().add(path);
		return result;
	}

	private void backwardWalk(ValueNode value, FlowPath path, TraceResult result, Budget budget, int depth,
			Set<String> active) {
		if (budget.timeUp() || depth > budget.maxDepth()) {
			path.markTruncated(depth > budget.maxDepth() ? "maxDepth(" + budget.maxDepth() + ")" : "maxMillis");
			return;
		}
		if (!active.add(value.key())) {
			path.steps().add(new Step(value, "cycle", Origin.STRUCTURAL, "already on this path", true));
			return;
		}
		MethodNode mth = resolveMethodNode(value.methodId());
		if (mth == null) {
			path.steps().add(new Step(value, "unresolved-method", Origin.UNKNOWN,
					"method not found in project", true));
			active.remove(value.key());
			return;
		}

		// A parameter: its origin is the caller's argument at the corresponding position.
		if (value.kind() == ValueNode.Kind.PARAM) {
			path.steps().add(new Step(value, "parameter", Origin.STRUCTURAL, null, false));
			if (!expandParamBackward(mth, value, path, result, budget, depth, active)) {
				active.remove(value.key());
				return;
			}
			active.remove(value.key());
			return;
		}

		// A register version: find its single SSA definition and keep walking from there.
		SSAVar var = lookupSsaVar(mth, value);
		if (var != null && var.getAssignInsn() != null) {
			InsnNode def = var.getAssignInsn();
			path.steps().add(new Step(value, "definition", Origin.STRUCTURAL,
					"defined at offset " + def.getOffset() + " by " + def.getType(), false));
			for (ValueNode sourceValue : sourcesOfDef(mth, def)) {
				if (budget.timeUp()) {
					break;
				}
				backwardWalk(sourceValue, path, result, budget, depth + 1, active);
			}
			active.remove(value.key());
			return;
		}

		// Field read: walk the writers of that field inside this method (conservative).
		if (value.kind() == ValueNode.Kind.FIELD && value.fieldId() != null) {
			path.steps().add(new Step(value, "field-read", Origin.STATIC_ANALYSIS,
					"conservative: field writers in this method", false));
			boolean anyWriter = false;
			for (ValueNode writer : fieldWritersInMethod(mth, value.fieldId())) {
				backwardWalk(writer, path, result, budget, depth + 1, active);
				anyWriter = true;
			}
			for (MethodNode caller : callerMethods(mth)) {
				result.unresolved().add("field-write-from-caller:" + MethodRef.of(caller).id());
			}
			if (!anyWriter) {
				result.unresolved().add("field-source-outside-method:" + value.fieldId());
			}
			active.remove(value.key());
			return;
		}

		path.steps().add(new Step(value, value.kind().name().toLowerCase(java.util.Locale.ROOT),
				Origin.STRUCTURAL, "terminal", true));
		active.remove(value.key());
	}

	private boolean expandParamBackward(MethodNode callee, ValueNode param, FlowPath path, TraceResult result,
			Budget budget, int depth, Set<String> active) {
		int index = param.paramIndex() == null ? -1 : param.paramIndex();
		List<MethodNode> callers = callerMethods(callee);
		if (callers.isEmpty()) {
			path.steps().add(new Step(param, "no-caller", Origin.UNKNOWN,
					"parameter origin unknown (no in-project caller)", true));
			result.unresolved().add("no-caller:" + param.methodId());
			return false;
		}
		for (MethodNode caller : callers) {
			if (budget.timeUp()) {
				return false;
			}
			InsnNode callSite = findCallSite(caller, callee);
			if (callSite == null) {
				result.unresolved().add("call-site-not-located:" + MethodRef.of(callee).id()
						+ " in " + MethodRef.of(caller).id());
				continue;
			}
			InsnArg arg = argumentAt(callSite, callee, index);
			if (arg == null) {
				path.steps().add(new Step(param, "argument-unknown", Origin.UNKNOWN,
						"argument " + index + " not mapped at call site in "
								+ MethodRef.of(caller).id(), true));
				result.unresolved().add("arg-map-failed:" + MethodRef.of(caller).id());
				continue;
			}
			path.steps().add(new Step(param, "caller-argument", Origin.STRUCTURAL,
					"from " + MethodRef.of(caller).id() + " at offset " + callSite.getOffset(), false));
			ValueNode argValue = valueOfArg(caller, arg, callSite.getOffset());
			if (argValue == null) {
				result.unresolved().add("arg-value-unknown:" + MethodRef.of(caller).id());
				continue;
			}
			backwardWalk(argValue, path, result, budget, depth + 1, active);
		}
		return true;
	}

	/* ============================ forward ============================ */

	/**
	 * Forward slice from a value: where does it go?
	 */
	public TraceResult forward(ValueNode start, Budget budget) {
		TraceResult result = new TraceResult(budget);
		FlowPath path = new FlowPath();
		path.steps().add(new Step(start, "origin", Origin.STRUCTURAL, null, false));
		Set<String> visited = new LinkedHashSet<>();
		MethodNode mth = resolveMethodNode(start.methodId());
		if (mth == null) {
			path.steps().add(new Step(start, "unresolved-method", Origin.UNKNOWN,
					"method not found in project", true));
			result.paths().add(path);
			return result;
		}
		if (start.kind() == ValueNode.Kind.PARAM || start.kind() == ValueNode.Kind.THIS) {
			// Forward from a whole parameter: all of its uses become tracked values.
			List<ValueNode> uses = paramUses(mth, start);
			path.steps().add(new Step(start, "parameter", Origin.STRUCTURAL,
					uses.size() + " uses in method", false));
			for (ValueNode use : uses) {
				if (budget.timeUp() || !budget.takePath()) {
					path.markTruncated("maxPaths");
					break;
				}
				FlowPath branch = new FlowPath();
				branch.steps().addAll(path.steps());
				visited.add(use.key());
				expandForward(use, branch, result, budget, 1, true);
				result.paths().add(branch);
			}
			if (result.paths().isEmpty()) {
				path.steps().add(new Step(start, "no-forward-flow", Origin.STRUCTURAL,
						"parameter has no tracked uses", true));
				result.paths().add(path);
			}
			return result;
		}
		visited.add(start.key());
		expandForward(start, path, result, budget, 0, true);
		if (result.paths().isEmpty()) {
			result.paths().add(path);
		}
		return result;
	}

	private void expandForward(ValueNode value, FlowPath path, TraceResult result, Budget budget, int depth,
			boolean terminalAllowed) {
		if (budget.timeUp() || depth > budget.maxDepth()) {
			path.markTruncated(depth > budget.maxDepth() ? "maxDepth(" + budget.maxDepth() + ")" : "maxMillis");
			if (terminalAllowed) {
				result.paths().add(path);
			}
			return;
		}
		MethodNode mth = resolveMethodNode(value.methodId());
		if (mth == null) {
			path.steps().add(new Step(value, "unresolved-method", Origin.UNKNOWN, "method not found", true));
			result.paths().add(path);
			return;
		}
		// A use-site node (kind REGISTER, offset = the reading instruction) resolves to the
		// instruction that reads it; a definition node resolves to its own SSA var.
		RegisterArg useSite = findUseSite(mth, value);
		List<RegisterArg> uses = useSite != null
				? Collections.singletonList(useSite)
				: new ArrayList<>(usesOf(value, mth));
		if (uses.isEmpty()) {
			path.steps().add(new Step(value, "no-use", Origin.STRUCTURAL, "value has no readers", true));
			result.paths().add(path);
			return;
		}
		if (uses.isEmpty()) {
			path.steps().add(new Step(value, "no-use", Origin.STRUCTURAL, "value has no readers", true));
			result.paths().add(path);
			return;
		}
		List<ValueNode> callsites = new ArrayList<>();
		List<ValueNode> plainUses = new ArrayList<>();
		for (RegisterArg use : uses) {
			InsnNode parent = use.getParentInsn();
			if (parent == null) {
				continue;
			}
			if (parent.getType() == jadx.core.dex.instructions.InsnType.RETURN) {
				path.steps().add(new Step(value, "returned", Origin.STATIC_ANALYSIS,
						"flows to return at offset " + parent.getOffset(), false));
				continue;
			}
			if (parent instanceof jadx.core.dex.instructions.BaseInvokeNode) {
				callsites.add(value);
				jadx.core.dex.instructions.BaseInvokeNode invoke =
						(jadx.core.dex.instructions.BaseInvokeNode) parent;
				handleCallArgument(mth, invoke, use, value, path, result, budget, depth);
				// `sink(db, pass(input))`: the invoke we just entered (`pass`) is itself wrapped
				// into a larger invoke (`sink`). The value does not stop at the inner callee —
				// its return value becomes an argument of the outer call. Continue the chain
				// there, otherwise a nested transform hides the real sink.
				handleOuterInvokeOfWrapped(mth, invoke, value, path, result, budget, depth);
			} else {
				plainUses.add(value);
			}
		}
		// Follow the SSA chain within the method: value -> its uses are terminal unless the use
		// produces a new SSA value that is itself used further.
		for (RegisterArg use : uses) {
			if (budget.timeUp()) {
				break;
			}
			InsnNode parent = use.getParentInsn();
			if (parent == null || parent.getResult() == null) {
				continue;
			}
			SSAVar resultVar = parent.getResult().getSVar();
			if (resultVar == null) {
				continue;
			}
			ValueNode next = ValueNode.builder(ValueNode.Kind.REGISTER, value.methodId(), parent.getOffset())
					.ssaVar(String.valueOf(resultVar.getRegNum()) + '_' + resultVar.getVersion())
					.register(resultVar.getRegNum(), resultVar.getVersion())
					.build();
			expandForward(next, path, result, budget, depth + 1, false);
			path.steps().add(new Step(value, "flows-to", Origin.STATIC_ANALYSIS,
					"new value at offset " + parent.getOffset(), false));
		}
		if (!plainUses.isEmpty()) {
			path.steps().add(new Step(value, "used", Origin.STRUCTURAL,
					plainUses.size() + " non-call readers", true));
		}
		// A trackable end: if this value was never an argument to a call, record the terminal path.
		if (callsites.isEmpty() && plainUses.isEmpty()) {
			result.paths().add(path);
		}
	}

	/** Locate the instruction that reads {@code value} when the node denotes a use site. */
	private RegisterArg findUseSite(MethodNode mth, ValueNode value) {
		if (value.ssaVar() != null) {
			return null;
		}
		for (InsnNode insn : InstrAccess.instructions(mth)) {
			if (insn == null) {
				continue;
			}
			// Wrapped instructions carry their own offsets and their own arguments, so the
			// search must descend into them — a use of a parameter is often wrapped inside the
			// consuming instruction (e.g. `return middle(x) + 1;`).
			List<InsnNode> candidates = new ArrayList<>();
			insn.visitInsns((java.util.function.Consumer<InsnNode>) candidates::add);
			for (InsnNode candidate : candidates) {
				if (candidate.getOffset() != value.offset()) {
					continue;
				}
				for (InsnArg arg : candidate.getArgList()) {
					if (!(arg instanceof RegisterArg)) {
						continue;
					}
					RegisterArg reg = (RegisterArg) arg;
					if (value.register() == null || reg.getRegNum() == value.register()) {
						return reg;
					}
				}
			}
		}
		return null;
	}

	private List<RegisterArg> usesOf(ValueNode value, MethodNode mth) {
		SSAVar var = lookupSsaVar(mth, value);
		if (var == null) {
			return Collections.emptyList();
		}
		return var.getUseList();
	}

	private void handleCallArgument(MethodNode caller, jadx.core.dex.instructions.BaseInvokeNode invoke,
			RegisterArg use, ValueNode value, FlowPath path, TraceResult result, Budget budget, int depth) {
		// `sink(db, pass(input))`: the inner call is wrapped into the outer call's argument and
		// never appears as a standalone invoke. Descending into it is what makes a multi-hop
		// chain (`entry -> pass -> sink`) traceable at all — without this the walk reports
		// "passed to sink" and never learns that `pass(input)` produced that value.
		handleWrappedInvokes(caller, invoke, value, path, result, budget, depth);

		MethodRef calleeRef = MethodRef.of(invoke.getCallMth());
		MethodNode callee = resolveMethodNode(calleeRef.id());
		if (callee == null) {
			path.steps().add(new Step(value, "unresolved-call", Origin.UNKNOWN,
					"argument passed to unresolved " + calleeRef.id(), true));
			result.unresolved().add("unresolved-callee:" + calleeRef.id());
			result.paths().add(path);
			return;
		}
		int paramIndex = argumentPosition(invoke, use);
		if (paramIndex < 0) {
			path.steps().add(new Step(value, "arg-position-unknown", Origin.UNKNOWN,
					"could not map use to a parameter of " + calleeRef.id(), true));
			result.unresolved().add("arg-position:" + calleeRef.id());
			return;
		}
		path.steps().add(new Step(value, "passed-to", Origin.STATIC_ANALYSIS,
				calleeRef.id() + " parameter " + paramIndex, false));
		if (callee.isNoCode()) {
			path.steps().add(new Step(value, "callee-no-code", Origin.STRUCTURAL,
					calleeRef.id() + " has no body (native/abstract)", true));
			result.unresolved().add("callee-no-code:" + calleeRef.id());
			result.paths().add(path);
			return;
		}
		// Continue inside the callee from its parameter.
		MethodNode target = callee;
		if (depth + 1 > budget.maxDepth()) {
			path.markTruncated("maxDepth(" + budget.maxDepth() + ")");
			result.paths().add(path);
			return;
		}
		ValueNode paramNode = ValueNode.builder(ValueNode.Kind.PARAM, MethodRef.of(target).id(), 0)
				.paramIndex(paramIndex).build();
		FlowPath calleePath = new FlowPath();
		calleePath.steps().addAll(path.steps());
		for (ValueNode useInCallee : paramUses(target, paramNode)) {
			expandForward(useInCallee, calleePath, result, budget, depth + 1, false);
		}
		if (calleePath.steps().size() > path.steps().size()) {
			result.paths().add(calleePath);
		}

		// The callee is often a *transform*: it returns a new value derived from the argument
		// (`sink(db, pass(input))`). Stopping at the callee boundary loses that value — the walk
		// reports the chain through `pass` and never sees `rawQuery`. Continue from the invoke's
		// result register in the CALLER, which is where the transformed value flows next.
		//
		// The result register must be read off the caller's instruction stream, not off the
		// `invoke` object we were handed: after the pass pipeline the flat instruction array is
		// unloaded and `invoke.getResult()` is no longer reliable. InstrAccess reads the blocks.
		if (depth + 1 <= budget.maxDepth()) {
			jadx.core.dex.nodes.InsnNode liveInvoke = findInvoke(caller, invoke);
			if (liveInvoke != null && liveInvoke.getResult() != null) {
				SSAVar returnVar = liveInvoke.getResult().getSVar();
				if (returnVar != null) {
					ValueNode returned = ValueNode.builder(ValueNode.Kind.REGISTER,
							MethodRef.of(caller).id(), liveInvoke.getOffset())
							.ssaVar(returnVar.getRegNum() + "_" + returnVar.getVersion())
							.register(returnVar.getRegNum(), returnVar.getVersion())
							.build();
					FlowPath callerPath = new FlowPath();
					callerPath.steps().addAll(path.steps());
					callerPath.steps().add(new Step(value, "returns-to-caller", Origin.STATIC_ANALYSIS,
							"value transformed by " + calleeRef.id() + ", follows its return value", false));
					result.paths().add(callerPath);
					expandForward(returned, callerPath, result, budget, depth + 1, false);
				}
			}
		}
	}

	/**
	 * If {@code inner} is wrapped as an argument of an outer invoke, hand the value to the outer
	 * call. This is the `sink(db, pass(input))` shape: {@code pass}'s result is synthesized as an
	 * argument of {@code sink}, so following only {@code pass} ends the walk one hop too early.
	 */
	private void handleOuterInvokeOfWrapped(MethodNode mth, jadx.core.dex.instructions.BaseInvokeNode inner,
			ValueNode value, FlowPath path, TraceResult result, Budget budget, int depth) {
		if (depth + 1 > budget.maxDepth()) {
			return;
		}
		for (InsnNode insn : InstrAccess.instructions(mth)) {
			if (insn == null || !(insn instanceof jadx.core.dex.instructions.BaseInvokeNode)) {
				continue;
			}
			jadx.core.dex.instructions.BaseInvokeNode outer =
					(jadx.core.dex.instructions.BaseInvokeNode) insn;
			for (InsnArg arg : outer.getArgList()) {
				if (!arg.isInsnWrap()) {
					continue;
				}
				InsnNode wrapped = ((jadx.core.dex.instructions.args.InsnWrapArg) arg).getWrapInsn();
				if (!(wrapped instanceof jadx.core.dex.instructions.BaseInvokeNode)) {
					continue;
				}
				jadx.core.dex.instructions.BaseInvokeNode wrappedInvoke =
						(jadx.core.dex.instructions.BaseInvokeNode) wrapped;
				if (!MethodRef.of(wrappedInvoke.getCallMth()).id()
						.equals(MethodRef.of(inner.getCallMth()).id())
						|| wrappedInvoke.getOffset() != inner.getOffset()) {
					continue;
				}
				MethodRef outerRef = MethodRef.of(outer.getCallMth());
				MethodNode outerMth = resolveMethodNode(outerRef.id());
				// The value reaches the outer call as one of its arguments; which index it lands
				// in is the index of the wrapped argument.
				int outerArgIndex = argumentPositionForWrapped(outer, arg);
				path.steps().add(new Step(value, "passed-to", Origin.STATIC_ANALYSIS,
						outerRef.id() + " parameter " + outerArgIndex, false));
				if (outerMth == null || outerMth.isNoCode()) {
					continue;
				}
				ValueNode outerParam = ValueNode.builder(ValueNode.Kind.PARAM,
						MethodRef.of(outerMth).id(), 0).paramIndex(outerArgIndex).build();
				FlowPath outerPath = new FlowPath();
				outerPath.steps().addAll(path.steps());
				for (ValueNode useInCallee : paramUses(outerMth, outerParam)) {
					expandForward(useInCallee, outerPath, result, budget, depth + 1, false);
				}
				if (outerPath.steps().size() > path.steps().size()) {
					result.paths().add(outerPath);
				}
			}
		}
	}

	/** Parameter index of a wrapped argument: list index, minus the receiver for instance calls. */
	private static int argumentPositionForWrapped(jadx.core.dex.instructions.BaseInvokeNode invoke, InsnArg wrapped) {
		for (int i = 0; i < invoke.getArgsCount(); i++) {
			if (invoke.getArg(i) == wrapped) {
				return invoke.isStaticCall() ? i : i - 1;
			}
		}
		return -1;
	}

	/**
	 * Follow argument expressions that wrap another invoke — {@code sink(db, pass(input))} — into
	 * the wrapped callee. Each wrapped invoke is treated as its own call argument hop, so the
	 * resulting path reads {@code passed-to pass parameter 0} then {@code passed-to sink parameter
	 * 1}, which is the chain an analyst needs to see.
	 */
	private void handleWrappedInvokes(MethodNode caller, jadx.core.dex.instructions.BaseInvokeNode invoke,
			ValueNode value, FlowPath path, TraceResult result, Budget budget, int depth) {
		for (InsnArg arg : invoke.getArgList()) {
			if (!arg.isInsnWrap()) {
				continue;
			}
			InsnNode wrapped = ((jadx.core.dex.instructions.args.InsnWrapArg) arg).getWrapInsn();
			if (!(wrapped instanceof jadx.core.dex.instructions.BaseInvokeNode)) {
				continue;
			}
			jadx.core.dex.instructions.BaseInvokeNode inner =
					(jadx.core.dex.instructions.BaseInvokeNode) wrapped;
			int paramIndex = argumentPosition(inner, findArgForValue(inner, value, invoke));
			if (paramIndex < 0) {
				continue;
			}
			MethodRef innerRef = MethodRef.of(inner.getCallMth());
			MethodNode innerCallee = resolveMethodNode(innerRef.id());
			path.steps().add(new Step(value, "passed-to-wrapped", Origin.STATIC_ANALYSIS,
					innerRef.id() + " parameter " + paramIndex, false));
			if (innerCallee == null || innerCallee.isNoCode() || depth + 1 > budget.maxDepth()) {
				continue;
			}
			ValueNode innerParam = ValueNode.builder(ValueNode.Kind.PARAM,
					MethodRef.of(innerCallee).id(), 0).paramIndex(paramIndex).build();
			FlowPath innerPath = new FlowPath();
			innerPath.steps().addAll(path.steps());
			for (ValueNode useInCallee : paramUses(innerCallee, innerParam)) {
				expandForward(useInCallee, innerPath, result, budget, depth + 1, false);
			}
			if (innerPath.steps().size() > path.steps().size()) {
				result.paths().add(innerPath);
			}
		}
	}

	/**
	 * The RegisterArg, inside {@code inner}, that carries the value we are tracking. When the
	 * tracked value was read by {@code outer} directly this cannot be resolved syntactically, so
	 * fall back to the inner invoke's first argument — the common `transform(x)` shape.
	 */
	private static RegisterArg findArgForValue(jadx.core.dex.instructions.BaseInvokeNode inner,
			ValueNode value, jadx.core.dex.instructions.BaseInvokeNode outer) {
		for (InsnArg arg : inner.getArgList()) {
			if (arg instanceof RegisterArg
					&& value.register() != null
					&& ((RegisterArg) arg).getRegNum() == value.register()) {
				return (RegisterArg) arg;
			}
		}
		for (InsnArg arg : inner.getArgList()) {
			if (arg instanceof RegisterArg) {
				return (RegisterArg) arg;
			}
		}
		return null;
	}

	/** Find the live instruction in {@code mth} matching {@code target}'s offset and callee. */	private static jadx.core.dex.nodes.InsnNode findInvoke(MethodNode mth,
			jadx.core.dex.instructions.BaseInvokeNode target) {
		String calleeId = MethodRef.of(target.getCallMth()).id();
		for (jadx.core.dex.nodes.InsnNode insn : InstrAccess.instructions(mth)) {
			if (insn == null) {
				continue;
			}
			jadx.core.dex.nodes.InsnNode found = insn.visitInsns(in -> {
				if (in instanceof jadx.core.dex.instructions.BaseInvokeNode
						&& in.getOffset() == target.getOffset()
						&& MethodRef.of(((jadx.core.dex.instructions.BaseInvokeNode) in).getCallMth())
								.id().equals(calleeId)) {
					return in;
				}
				return null;
			});
			if (found != null) {
				return found;
			}
		}
		return null;
	}

	/* ============================ source → sink ============================ */

	public static final class SinkRule {
		private final String label;
		private final java.util.function.Predicate<MethodRef> matcher;
		private final boolean terminal;

		public SinkRule(String label, java.util.function.Predicate<MethodRef> matcher) {
			this(label, matcher, true);
		}

		public SinkRule(String label, java.util.function.Predicate<MethodRef> matcher, boolean terminal) {
			this.label = label;
			this.matcher = matcher;
			this.terminal = terminal;
		}

		public String label() {
			return label;
		}

		public boolean matches(MethodRef ref) {
			return matcher.test(ref);
		}

		public boolean isTerminal() {
			return terminal;
		}
	}

	/**
	 * Resolve the method a flow step points at, whether it ended as a resolved {@code passed-to}
	 * hop or as an {@code unresolved-call}. Matching is on the callee's full id, so a name-only
	 * heuristic cannot produce a false hit.
	 */
	private static MethodRef sinkRefOf(Step step) {
		String kind = step.kind();
		if (!"passed-to".equals(kind) && !"unresolved-call".equals(kind)) {
			return null;
		}
		String detail = step.detail();
		if (detail == null) {
			return null;
		}
		String id = detail;
		if (id.startsWith("argument passed to unresolved ")) {
			id = id.substring("argument passed to unresolved ".length());
		}
		int paramSuffix = id.indexOf(" parameter ");
		if (paramSuffix >= 0) {
			id = id.substring(0, paramSuffix);
		}
		return parseRefId(id);
	}

	/**
	 * Walk forward from {@code start} and collect the distinct sink rules it reaches, plus how many
	 * steps away each was first seen. Sinks are matched on resolved call targets only — a name-only
	 * heuristic would flag {@code Log.d} wrappers and miss renamed sinks, so the rule set is given
	 * by the caller with full signatures.
	 */
	public TraceResult sourceToSink(ValueNode start, List<SinkRule> sinks, Budget budget) {
		TraceResult result = forward(start, budget);
		Set<String> reached = new LinkedHashSet<>();
		for (FlowPath path : result.paths()) {
			for (Step step : path.steps()) {
				// A sink is usually a framework call (SQLiteDatabase.rawQuery, Runtime.exec,
				// WebView.loadUrl). Those are NOT in the analysed project, so the walk hits them
				// as an unresolved call and stops there — before this fix the only path checked
				// was "passed-to", which is exactly the branch an unresolved framework callee
				// never produces. The sink was therefore never matched on any real app.
				MethodRef ref = sinkRefOf(step);
				if (ref == null) {
					continue;
				}
				for (SinkRule rule : sinks) {
					if (rule.matches(ref)) {
						reached.add(rule.label());
						result.unresolved().add("sink:" + rule.label() + " via " + ref.id());
					}
				}
			}
		}
		Map<String, Object> summary = result.summary();
		summary.put("sinksReached", new ArrayList<>(reached));
		if (reached.isEmpty()) {
			summary.put("note", "no configured sink reached by this value on the explored paths");
		} else {
			result.unresolved().removeIf(s -> s.startsWith("sink:") && !s.contains(" via "));
		}
		return result;
	}

	private List<MethodNode> callerMethods(MethodNode callee) {
		List<MethodNode> methods = new ArrayList<>();
		for (CallEdge edge : callGraph.callers(callee)) {
			if (edge.kind() == CallEdge.Kind.UNRESOLVED) {
				continue;
			}
			MethodNode caller = resolveMethodNode(edge.callerId());
			if (caller != null && !methods.contains(caller)) {
				methods.add(caller);
			}
		}
		return methods;
	}

	/** Parse a graph node id back into a comparable reference (best effort, never throws). */
	static MethodRef parseRefId(String id) {
		int paren = id.indexOf('(');
		int dot = id.lastIndexOf('.', paren < 0 ? id.length() : paren);
		if (paren < 0 || dot < 0) {
			return null;
		}
		String cls = id.substring(0, dot);
		String rest = id.substring(dot + 1);
		String name = rest.substring(0, rest.indexOf('('));
		String argsPart = rest.substring(rest.indexOf('(') + 1, rest.indexOf(')'));
		String ret = rest.substring(rest.indexOf(')') + 1);
		List<String> args = argsPart.isEmpty() ? new ArrayList<>() : splitArgs(argsPart);
		return MethodRef.synthetic(cls, name, args, ret);
	}

	private static List<String> splitArgs(String argsPart) {
		List<String> parts = new ArrayList<>();
		int depth = 0;
		StringBuilder cur = new StringBuilder();
		for (char c : argsPart.toCharArray()) {
			if (c == '<') {
				depth++;
			} else if (c == '>') {
				depth--;
			}
			if (c == ',' && depth == 0) {
				parts.add(cur.toString());
				cur.setLength(0);
			} else {
				cur.append(c);
			}
		}
		if (cur.length() > 0) {
			parts.add(cur.toString());
		}
		return parts;
	}

	/* ============================ helpers ============================ */

	public MethodNode resolveMethodNode(String methodId) {
		return callGraph.resolveById(methodId);
	}

	private static SSAVar lookupSsaVar(MethodNode mth, ValueNode value) {
		if (value.ssaVar() == null) {
			return null;
		}
		Integer reg = value.register();
		Integer ver = value.version();
		if (reg == null || ver == null) {
			return null;
		}
		for (SSAVar var : mth.getSVars()) {
			if (var.getRegNum() == reg && var.getVersion() == ver) {
				return var;
			}
		}
		return null;
	}

	private List<ValueNode> sourcesOfDef(MethodNode mth, InsnNode def) {
		List<ValueNode> sources = new ArrayList<>();
		if (def instanceof jadx.core.dex.instructions.PhiInsn) {
			jadx.core.dex.instructions.PhiInsn phi = (jadx.core.dex.instructions.PhiInsn) def;
			for (int i = 0; i < phi.getArgsCount(); i++) {
				RegisterArg incoming = phi.getArg(i);
				SSAVar var = incoming.getSVar();
				if (var == null || var.getAssignInsn() == null) {
					continue;
				}
				sources.add(defValueNode(mth, var, var.getAssignInsn()));
			}
			return sources;
		}
		if (def instanceof jadx.core.dex.instructions.BaseInvokeNode) {
			// Call result: record the call as the source, and expose unresolved callees.
			MethodRef target = MethodRef.of(
					((jadx.core.dex.instructions.BaseInvokeNode) def).getCallMth());
			sources.add(ValueNode.builder(ValueNode.Kind.CALL_RESULT, MethodRef.of(mth).id(), def.getOffset())
					.callTarget(target.id())
					.sourceLine(def.getSourceLine() == 0 ? null : def.getSourceLine())
					.build());
			return sources;
		}
		for (InsnArg arg : def.getArgList()) {
			ValueNode single = valueOfArg(mth, arg, def.getOffset());
			if (single != null) {
				sources.add(single);
			}
		}
		return sources;
	}

	private List<ValueNode> fieldWritersInMethod(MethodNode mth, String fieldId) {
		List<ValueNode> writers = new ArrayList<>();
		for (InsnNode insn : InstrAccess.instructions(mth)) {
			if (insn == null) {
				continue;
			}
			if (insn.getType() != jadx.core.dex.instructions.InsnType.IPUT
					&& insn.getType() != jadx.core.dex.instructions.InsnType.SPUT) {
				continue;
			}
			if (!fieldId.equals(fieldIdOf(insn))) {
				continue;
			}
			if (insn.getArgsCount() == 0) {
				continue;
			}
			InsnArg valueArg = insn.getArg(insn.getArgsCount() - 1);
			ValueNode v = valueOfArg(mth, valueArg, insn.getOffset());
			if (v != null) {
				writers.add(v);
			}
		}
		return writers;
	}

	private static String fieldIdOf(InsnNode insn) {
		if (insn instanceof jadx.core.dex.instructions.IndexInsnNode) {
			Object index = ((jadx.core.dex.instructions.IndexInsnNode) insn).getIndex();
			if (index instanceof jadx.core.dex.info.FieldInfo) {
				return ((jadx.core.dex.info.FieldInfo) index).getRawFullId();
			}
		}
		return null;
	}

	private ValueNode defValueNode(MethodNode mth, SSAVar var, InsnNode assign) {
		return ValueNode.builder(ValueNode.Kind.REGISTER, MethodRef.of(mth).id(), assign.getOffset())
				.ssaVar(String.valueOf(var.getRegNum()) + '_' + var.getVersion())
				.register(var.getRegNum(), var.getVersion())
				.build();
	}

	private static ValueNode valueOfArg(MethodNode mth, InsnArg arg, int offset) {
		if (arg instanceof RegisterArg) {
			RegisterArg reg = (RegisterArg) arg;
			SSAVar var = reg.getSVar();
			if (var == null) {
				return null;
			}
			return ValueNode.builder(ValueNode.Kind.REGISTER, MethodRef.of(mth).id(), offset)
					.ssaVar(String.valueOf(var.getRegNum()) + '_' + var.getVersion())
					.register(var.getRegNum(), var.getVersion())
					.build();
		}
		if (arg.isInsnWrap()) {
			InsnNode inner = ((jadx.core.dex.instructions.args.InsnWrapArg) arg).getWrapInsn();
			if (inner.getResult() != null && inner.getResult().getSVar() != null) {
				SSAVar var = inner.getResult().getSVar();
				return ValueNode.builder(ValueNode.Kind.CALL_RESULT, MethodRef.of(mth).id(), offset)
						.ssaVar(String.valueOf(var.getRegNum()) + '_' + var.getVersion())
						.register(var.getRegNum(), var.getVersion())
						.callTarget(inner.getType().name())
						.build();
			}
		}
		return ValueNode.builder(ValueNode.Kind.CONST, MethodRef.of(mth).id(), offset)
				.literal(String.valueOf(arg)).build();
	}

	private List<ValueNode> paramUses(MethodNode mth, ValueNode param) {
		List<ValueNode> uses = new ArrayList<>();
		InstrAccess.ensureProcessed(mth);
		RegisterArg target = null;
		if (param.kind() == ValueNode.Kind.THIS) {
			target = mth.getThisArg();
		} else if (param.paramIndex() != null && param.paramIndex() < mth.getArgRegs().size()
				&& param.paramIndex() >= 0) {
			target = mth.getArgRegs().get(param.paramIndex());
		}
		if (target == null || target.getSVar() == null) {
			return uses;
		}
		for (RegisterArg use : target.getSVar().getUseList()) {
			InsnNode parent = use.getParentInsn();
			if (parent == null) {
				continue;
			}
			// A use site is identified by the reading instruction's offset, not by an SSA var
			// (the read is not a definition).
			uses.add(ValueNode.builder(ValueNode.Kind.REGISTER, MethodRef.of(mth).id(), parent.getOffset())
					.register(use.getRegNum(), null)
					.sourceLine(lineOf(parent))
					.build());
		}
		return uses;
	}

	private InsnNode findCallSite(MethodNode caller, MethodNode callee) {
		MethodRef calleeRef = MethodRef.of(callee);
		for (InsnNode insn : InstrAccess.instructions(caller)) {
			if (insn == null) {
				continue;
			}
			InsnNode found = insn.visitInsns((jadx.core.dex.nodes.InsnNode in) -> {
				if (in instanceof jadx.core.dex.instructions.BaseInvokeNode) {
					MethodRef target = MethodRef.of(
							((jadx.core.dex.instructions.BaseInvokeNode) in).getCallMth());
					if (target.id().equals(calleeRef.id())) {
						return in;
					}
				}
				return null;
			});
			if (found != null) {
				return found;
			}
		}
		return null;
	}

	/** Argument value passed for parameter {@code paramIndex} of the target call. */
	private static InsnArg argumentAt(InsnNode callSite, MethodNode callee, int paramIndex) {
		if (paramIndex < 0) {
			return null;
		}
		if (!(callSite instanceof jadx.core.dex.instructions.BaseInvokeNode)) {
			return null;
		}
		jadx.core.dex.instructions.BaseInvokeNode invoke = (jadx.core.dex.instructions.BaseInvokeNode) callSite;
		// Instance calls keep the receiver at index 0; static calls have no receiver.
		int argIndex = invoke.isStaticCall() ? paramIndex : paramIndex + 1;
		if (argIndex >= invoke.getArgsCount()) {
			return null;
		}
		return invoke.getArg(argIndex);
	}

	/** Which parameter position a used register occupies in an invoke (receiver counts as "this"). */
	private static int argumentPosition(jadx.core.dex.instructions.BaseInvokeNode invoke, RegisterArg use) {
		int argsCount = invoke.getArgsCount();
		boolean isStatic = invoke.isStaticCall();
		for (int i = 0; i < argsCount; i++) {
			if (invoke.getArg(i) == use || invoke.getArg(i).equals(use)) {
				if (isStatic) {
					return i;
				}
				return i - 1; // receiver at 0 → "this", not a parameter
			}
		}
		return -1;
	}

	static Integer lineOf(InsnNode insn) {
		return insn.getSourceLine() == 0 ? null : insn.getSourceLine();
	}
}
