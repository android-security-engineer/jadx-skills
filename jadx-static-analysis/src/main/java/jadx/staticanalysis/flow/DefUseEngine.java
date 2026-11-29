package jadx.staticanalysis.flow;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

import jadx.core.dex.instructions.PhiInsn;
import jadx.core.dex.instructions.args.InsnArg;
import jadx.core.dex.instructions.args.InsnWrapArg;
import jadx.core.dex.instructions.args.RegisterArg;
import jadx.core.dex.instructions.args.SSAVar;
import jadx.core.dex.nodes.BlockNode;
import jadx.core.dex.nodes.InsnNode;
import jadx.core.dex.nodes.MethodNode;
import jadx.staticanalysis.core.InstrAccess;
import jadx.staticanalysis.model.AnalysisCompleteness;
import jadx.staticanalysis.model.Budget;
import jadx.staticanalysis.model.MethodRef;
import jadx.staticanalysis.model.Origin;
import jadx.staticanalysis.model.ValueNode;

/**
 * Intraprocedural def-use over jadx SSA.
 *
 * <p>jadx's {@code SSATransform} gives every assignment its own {@link SSAVar} and inserts
 * {@link PhiInsn} at merge points, so def-use is a direct graph walk:
 * <ul>
 *   <li>use → def: {@code RegisterArg.getSVar().getAssignInsn()} (the single defining instruction)</li>
 *   <li>def → uses: {@code SSAVar.getUseList()} (every read of that version)</li>
 * </ul>
 * A register version never appears twice, so a loop body's value does not look like it flows
 * from every other assignment to the same physical register.
 *
 * <p>Phi nodes expand into their incoming argument edges, each tagged with the predecessor block
 * it arrives from, so a merge keeps its provenance instead of becoming opaque.
 */
public final class DefUseEngine {

	/** Kind of a def-use relationship, kept explicit so callers can filter. */
	public enum EdgeKind {
		SSA_DEF_USE,
		PHI_INCOMING,
		PARAM_TO_USE,
		FIELD_READ,
		FIELD_WRITE,
		ARRAY_READ,
		ARRAY_WRITE,
		RETURN_VALUE
	}

	public static final class DefUseEdge {
		private final ValueNode from;
		private final ValueNode to;
		private final EdgeKind kind;
		private final Integer viaBlock;
		private final boolean directlyObserved;

		DefUseEdge(ValueNode from, ValueNode to, EdgeKind kind, Integer viaBlock, boolean directlyObserved) {
			this.from = from;
			this.to = to;
			this.kind = kind;
			this.viaBlock = viaBlock;
			this.directlyObserved = directlyObserved;
		}

		public ValueNode from() {
			return from;
		}

		public ValueNode to() {
			return to;
		}

		public EdgeKind kind() {
			return kind;
		}

		public Integer viaBlock() {
			return viaBlock;
		}

		/**
		 * True when the edge is read straight off jadx's SSA/IR. Field and array edges are
		 * conservative: a write is assumed visible to any later read in the same method.
		 */
		public boolean isDirectlyObserved() {
			return directlyObserved;
		}

		public Map<String, Object> toMap() {
			Map<String, Object> m = new LinkedHashMap<>();
			m.put("from", from.toMap());
			m.put("to", to.toMap());
			m.put("kind", kind.name().toLowerCase(java.util.Locale.ROOT));
			m.put("provenance", directlyObserved ? Origin.STRUCTURAL.label() : Origin.STATIC_ANALYSIS.label()
					+ " (conservative)");
			if (viaBlock != null) {
				m.put("viaBlock", viaBlock);
			}
			return m;
		}
	}

	private final MethodNode mth;
	private final MethodRef ref;
	private final Origin origin;
	private final List<DefUseEdge> edges = new ArrayList<>();
	private final Map<String, ValueNode> nodes = new LinkedHashMap<>();
	private AnalysisCompleteness completeness = AnalysisCompleteness.COMPLETE;

	public DefUseEngine(MethodNode mth, Origin origin) {
		this.mth = mth;
		this.ref = MethodRef.of(mth);
		this.origin = origin;
	}

	public DefUseEngine build(Budget budget) {
		if (mth.isNoCode()) {
			return this;
		}
		InstrAccess.ensureProcessed(mth);
		if (mth.getSVars() == null || mth.getSVars().isEmpty()) {
			List<InsnNode> insns = InstrAccess.instructions(mth);
			if (!insns.isEmpty()) {
				completeness = AnalysisCompleteness.cutBy(List.of("ssaUnavailable(method not processed)"));
			}
			return this;
		}
		addParameterNodes();
		for (SSAVar var : mth.getSVars()) {
			if (budget.timeUp()) {
				break;
			}
			InsnNode assignInsn = var.getAssignInsn();
			if (assignInsn == null) {
				continue;
			}
			ValueNode defNode = defNodeFor(var, assignInsn);
			nodes.put(defNode.key(), defNode);
			if (assignInsn instanceof PhiInsn) {
				expandPhi(var, (PhiInsn) assignInsn);
				continue;
			}
			for (RegisterArg use : var.getUseList()) {
				if (budget.timeUp()) {
					break;
				}
				ValueNode useNode = useNodeFor(use);
				nodes.put(useNode.key(), useNode);
				edges.add(new DefUseEdge(defNode, useNode, EdgeKind.SSA_DEF_USE, blockIndexOf(use), true));
			}
		}
		collectMemoryAccesses(budget);
		collectReturnEdges(budget);
		if (!budget.isComplete()) {
			completeness = AnalysisCompleteness.from(budget);
		}
		return this;
	}

	private void addParameterNodes() {
		RegisterArg thisArg = mth.getThisArg();
		if (thisArg != null) {
			ValueNode node = ValueNode.builder(ValueNode.Kind.THIS, ref.id(), 0)
					.register(thisArg.getRegNum(), null)
					.build();
			nodes.put(node.key(), node);
			linkParamUses(thisArg, node);
		}
		List<RegisterArg> argRegs = mth.getArgRegs();
		for (int i = 0; i < argRegs.size(); i++) {
			RegisterArg arg = argRegs.get(i);
			ValueNode node = ValueNode.builder(ValueNode.Kind.PARAM, ref.id(), 0)
					.register(arg.getRegNum(), null)
					.paramIndex(i)
					.build();
			nodes.put(node.key(), node);
			linkParamUses(arg, node);
		}
	}

	private void linkParamUses(RegisterArg paramReg, ValueNode paramNode) {
		SSAVar var = paramReg.getSVar();
		if (var == null) {
			return;
		}
		for (RegisterArg use : var.getUseList()) {
			ValueNode useNode = useNodeFor(use);
			nodes.put(useNode.key(), useNode);
			edges.add(new DefUseEdge(paramNode, useNode, EdgeKind.PARAM_TO_USE, blockIndexOf(use), true));
		}
	}

	private void expandPhi(SSAVar phiVar, PhiInsn phi) {
		for (int i = 0; i < phi.getArgsCount(); i++) {
			RegisterArg incoming = phi.getArg(i);
			BlockNode fromBlock = phi.getBlockByArgIndex(i);
			SSAVar sourceVar = incoming.getSVar();
			ValueNode sourceNode;
			if (sourceVar != null && sourceVar.getAssignInsn() != null) {
				sourceNode = defNodeFor(sourceVar, sourceVar.getAssignInsn());
			} else {
				sourceNode = ValueNode.builder(ValueNode.Kind.UNKNOWN, ref.id(), phi.getOffset()).build();
			}
			nodes.put(sourceNode.key(), sourceNode);
			ValueNode phiNode = defNodeFor(phiVar, phi);
			nodes.put(phiNode.key(), phiNode);
			edges.add(new DefUseEdge(sourceNode, phiNode, EdgeKind.PHI_INCOMING,
					fromBlock == null ? null : mth.getBasicBlocks().indexOf(fromBlock), true));
		}
	}

	/**
	 * Field and array accesses are collected by scanning instructions, not per-SSA-var: a store
	 * ({@code IPUT}/{@code APUT}/{@code SPUT}) has no result register and therefore no SSA var to
	 * hang off. Reading them off the def-use chain would silently lose every field write.
	 */
	private void collectMemoryAccesses(Budget budget) {
		for (InsnNode insn : InstrAccess.instructions(mth)) {
			if (insn == null || budget.timeUp()) {
				continue;
			}
			for (InsnNode inner : wrapAware(insn)) {
				switch (inner.getType()) {
					case IPUT:
					case SPUT: {
						String fieldId = fieldIdOf(inner);
						if (fieldId == null || inner.getArgsCount() == 0) {
							break;
						}
						ValueNode source = valueNodeForArg(inner.getArg(inner.getArgsCount() - 1),
								inner.getOffset());
						if (source == null) {
							break;
						}
						ValueNode fieldNode = ValueNode.builder(ValueNode.Kind.FIELD, ref.id(),
								inner.getOffset())
								.fieldId(fieldId).sourceLine(lineOf(inner)).build();
						edges.add(new DefUseEdge(source, fieldNode, EdgeKind.FIELD_WRITE, null, false));
						nodes.put(fieldNode.key(), fieldNode);
						nodes.put(source.key(), source);
						break;
					}
					case IGET:
					case SGET: {
						String fieldId = fieldIdOf(inner);
						if (fieldId == null) {
							break;
						}
						ValueNode fieldNode = ValueNode.builder(ValueNode.Kind.FIELD, ref.id(),
								inner.getOffset())
								.fieldId(fieldId).sourceLine(lineOf(inner)).build();
						ValueNode result = resultValueNode(inner);
						if (result != null) {
							edges.add(new DefUseEdge(fieldNode, result, EdgeKind.FIELD_READ, null, false));
							nodes.put(result.key(), result);
						}
						nodes.put(fieldNode.key(), fieldNode);
						break;
					}
					case APUT: {
						ValueNode source = inner.getArgsCount() == 0
								? null
								: valueNodeForArg(inner.getArg(inner.getArgsCount() - 1), inner.getOffset());
						ValueNode arrNode = ValueNode.builder(ValueNode.Kind.ARRAY, ref.id(),
								inner.getOffset())
								.arrayBase(baseOf(inner)).sourceLine(lineOf(inner)).build();
						edges.add(new DefUseEdge(source == null ? arrNode : source, arrNode,
								EdgeKind.ARRAY_WRITE, null, false));
						nodes.put(arrNode.key(), arrNode);
						break;
					}
					case AGET: {
						ValueNode arrNode = ValueNode.builder(ValueNode.Kind.ARRAY, ref.id(),
								inner.getOffset())
								.arrayBase(baseOf(inner)).sourceLine(lineOf(inner)).build();
						ValueNode result = resultValueNode(inner);
						if (result != null) {
							edges.add(new DefUseEdge(arrNode, result, EdgeKind.ARRAY_READ, null, false));
							nodes.put(result.key(), result);
						}
						nodes.put(arrNode.key(), arrNode);
						break;
					}
					default:
						break;
				}
			}
		}
	}

	/**
	 * The node representing the value produced by a read. When jadx inlined the read into a
	 * wrapper (e.g. {@code return arr[i];}) the result register may have been dropped; the access
	 * is still real, so a synthetic node at the instruction offset stands in for it rather than
	 * losing the relation.
	 */
	private ValueNode resultValueNode(InsnNode insn) {
		RegisterArg result = insn.getResult();
		if (result != null) {
			SSAVar var = result.getSVar();
			if (var != null) {
				return defNodeFor(var, insn);
			}
		}
		return ValueNode.builder(ValueNode.Kind.UNKNOWN, ref.id(), insn.getOffset())
				.sourceLine(lineOf(insn))
				.build();
	}

	private void collectReturnEdges(Budget budget) {
		for (InsnNode insn : InstrAccess.instructions(mth)) {
			if (insn == null || budget.timeUp()) {
				continue;
			}
			if (insn.getType() == jadx.core.dex.instructions.InsnType.RETURN && insn.getArgsCount() > 0) {
				ValueNode sourceNode = valueNodeForArg(insn.getArg(0), insn.getOffset());
				if (sourceNode == null) {
					continue;
				}
				nodes.put(sourceNode.key(), sourceNode);
				ValueNode returnNode = ValueNode.builder(ValueNode.Kind.UNKNOWN, ref.id(), insn.getOffset())
						.callTarget(ref.id()).sourceLine(lineOf(insn)).build();
				edges.add(new DefUseEdge(sourceNode, returnNode, EdgeKind.RETURN_VALUE, null, true));
			}
		}
	}

	private static List<InsnNode> wrapAware(InsnNode insn) {
		List<InsnNode> out = new ArrayList<>(2);
		insn.visitInsns((java.util.function.Consumer<InsnNode>) out::add);
		return out;
	}

	private ValueNode valueNodeForArg(InsnArg arg, int offset) {
		if (arg instanceof RegisterArg) {
			RegisterArg reg = (RegisterArg) arg;
			SSAVar var = reg.getSVar();
			if (var == null || var.getAssignInsn() == null) {
				return ValueNode.builder(ValueNode.Kind.UNKNOWN, ref.id(), offset).build();
			}
			return defNodeFor(var, var.getAssignInsn());
		}
		if (arg instanceof InsnWrapArg) {
			InsnNode inner = ((InsnWrapArg) arg).getWrapInsn();
			if (inner.getResult() != null && inner.getResult().getSVar() != null) {
				return defNodeFor(inner.getResult().getSVar(), inner);
			}
		}
		return ValueNode.builder(ValueNode.Kind.CONST, ref.id(), offset).literal(String.valueOf(arg)).build();
	}

	private ValueNode defNodeFor(SSAVar var, InsnNode assignInsn) {
		ValueNode.Kind kind = classifyDef(assignInsn);
		ValueNode.Builder b = ValueNode.builder(kind, ref.id(), assignInsn.getOffset())
				.ssaVar(String.valueOf(var.getRegNum()) + '_' + var.getVersion())
				.register(var.getRegNum(), var.getVersion())
				.sourceLine(lineOf(assignInsn));
		switch (kind) {
			case CONST:
				b.literal(String.valueOf(assignInsn.getArg(0)));
				break;
			case FIELD:
				b.fieldId(fieldIdOf(assignInsn));
				break;
			case CALL_RESULT:
				b.callTarget(callTargetOf(assignInsn));
				break;
			default:
				break;
		}
		return b.build();
	}

	private ValueNode useNodeFor(RegisterArg use) {
		InsnNode parent = use.getParentInsn();
		return ValueNode.builder(ValueNode.Kind.REGISTER, ref.id(), parent == null ? 0 : parent.getOffset())
				.ssaVar(String.valueOf(use.getRegNum()) + '_'
						+ (use.getSVar() == null ? 0 : use.getSVar().getVersion()))
				.register(use.getRegNum(), use.getSVar() == null ? null : use.getSVar().getVersion())
				.sourceLine(parent == null ? null : lineOf(parent))
				.build();
	}

	private static ValueNode.Kind classifyDef(InsnNode insn) {
		switch (insn.getType()) {
			case CONST:
				return ValueNode.Kind.CONST;
			case IGET:
			case SGET:
				return ValueNode.Kind.FIELD;
			case AGET:
				return ValueNode.Kind.ARRAY;
			case INVOKE:
			case CONSTRUCTOR:
			case STR_CONCAT:
				return ValueNode.Kind.CALL_RESULT;
			default:
				return ValueNode.Kind.REGISTER;
			}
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

	private static String callTargetOf(InsnNode insn) {
		if (insn instanceof jadx.core.dex.instructions.BaseInvokeNode) {
			return MethodRef.of(((jadx.core.dex.instructions.BaseInvokeNode) insn).getCallMth()).id();
		}
		if (insn instanceof jadx.core.dex.instructions.mods.ConstructorInsn) {
			return MethodRef.of(((jadx.core.dex.instructions.mods.ConstructorInsn) insn).getCallMth()).id();
		}
		return insn.getType().name();
	}

	private static String baseOf(InsnNode insn) {
		if (insn.getArgsCount() >= 1) {
			InsnArg base = insn.getArg(0);
			if (base instanceof RegisterArg) {
				RegisterArg reg = (RegisterArg) base;
				SSAVar var = reg.getSVar();
				return var == null ? "reg" + reg.getRegNum()
						: "reg" + var.getRegNum() + '_' + var.getVersion();
			}
			return String.valueOf(base);
		}
		return "unknown";
	}

	private static Integer lineOf(InsnNode insn) {
		return insn == null || insn.getSourceLine() == 0 ? null : insn.getSourceLine();
	}

	private Integer blockIndexOf(RegisterArg use) {
		InsnNode parent = use.getParentInsn();
		if (parent == null || mth.getBasicBlocks() == null) {
			return null;
		}
		for (BlockNode block : mth.getBasicBlocks()) {
			if (block.getInstructions().contains(parent)) {
				return block.getPos();
			}
		}
		return null;
	}

	public List<DefUseEdge> edges() {
		return edges;
	}

	public Map<String, ValueNode> nodes() {
		return nodes;
	}

	public AnalysisCompleteness completeness() {
		return completeness;
	}

	public MethodRef methodRef() {
		return ref;
	}

	public Origin origin() {
		return origin;
	}

	public Map<String, Object> toMap(int limit) {
		Map<String, Object> m = new LinkedHashMap<>();
		m.put("method", ref.id());
		m.put("origin", origin.label());
		m.put("nodeCount", nodes.size());
		m.put("edgeCount", edges.size());
		List<Map<String, Object>> edgeMaps = new ArrayList<>();
		int emitted = 0;
		for (DefUseEdge edge : edges) {
			if (limit > 0 && emitted >= limit) {
				break;
			}
			edgeMaps.add(edge.toMap());
			emitted++;
		}
		m.put("edges", edgeMaps);
		if (limit > 0 && edges.size() > limit) {
			m.put("edgesTruncated", true);
			m.put("trueEdgeCount", edges.size());
		}
		m.putAll(completeness.toMap());
		return m;
	}

	/** Read-only summary used by tests and by callers that only want statistics. */
	public static final class View {
		private final DefUseEngine engine;

		public View(DefUseEngine engine) {
			this.engine = engine;
		}

		public boolean hasKind(String kindName) {
			String needle = kindName.toUpperCase(java.util.Locale.ROOT);
			for (DefUseEdge e : engine.edges()) {
				if (e.kind().name().equals(needle)) {
					return true;
				}
			}
			return false;
		}

		public int phiEdgeCount() {
			int count = 0;
			for (DefUseEdge e : engine.edges()) {
				if (e.kind() == EdgeKind.PHI_INCOMING) {
					count++;
				}
			}
			return count;
		}

		public int paramNodeCount() {
			int count = 0;
			for (ValueNode n : engine.nodes().values()) {
				if (n.kind() == ValueNode.Kind.PARAM) {
					count++;
				}
			}
			return count;
		}

		public boolean allObserved() {
			for (DefUseEdge e : engine.edges()) {
				if (!e.isDirectlyObserved()) {
					return false;
				}
			}
			return true;
		}

		public int distinctSsaVersions() {
			Set<String> versions = new LinkedHashSet<>();
			for (DefUseEdge e : engine.edges()) {
				if (e.from().ssaVar() != null) {
					versions.add(e.from().register() + "_" + e.from().version());
				}
				if (e.to().ssaVar() != null) {
					versions.add(e.to().register() + "_" + e.to().version());
				}
			}
			return versions.size();
		}

		public int maxVersionsPerRegister() {
			Map<Integer, Set<Integer>> versionsByReg = new LinkedHashMap<>();
			for (ValueNode n : engine.nodes().values()) {
				if (n.register() != null && n.version() != null) {
					versionsByReg.computeIfAbsent(n.register(), k -> new LinkedHashSet<>()).add(n.version());
				}
			}
			int max = 0;
			for (Set<Integer> versions : versionsByReg.values()) {
				max = Math.max(max, versions.size());
			}
			return max;
		}
	}
}
