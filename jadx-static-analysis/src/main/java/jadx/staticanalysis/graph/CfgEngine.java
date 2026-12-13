package jadx.staticanalysis.graph;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;

import jadx.core.dex.attributes.AType;
import jadx.core.dex.attributes.nodes.LoopInfo;
import jadx.core.dex.instructions.IfNode;
import jadx.core.dex.instructions.InsnType;
import jadx.core.dex.instructions.SwitchInsn;
import jadx.core.dex.nodes.BlockNode;
import jadx.core.dex.nodes.InsnNode;
import jadx.core.dex.nodes.MethodNode;
import jadx.core.dex.trycatch.ExceptionHandler;
import jadx.core.dex.trycatch.TryCatchBlockAttr;
import jadx.staticanalysis.core.InstrAccess;
import jadx.staticanalysis.model.AnalysisCompleteness;
import jadx.staticanalysis.model.Budget;
import jadx.staticanalysis.model.CfgInfo;
import jadx.staticanalysis.model.MethodRef;
import jadx.staticanalysis.model.PagedResult;

/**
 * CFG queries over jadx basic blocks.
 *
 * <p>Uses the block graph jadx already built (predecessors/successors/dominators/loops), so
 * dominance and loop answers come from the compiler's own analysis instead of a re-derivation
 * from decompiled text. If a method was never processed, {@link InstrAccess#ensureProcessed}
 * runs the pipeline; if blocks are still absent the method genuinely has no analyzable control
 * flow (abstract/native) or failed to decode, and the result says so via {@code hasCode=false}.
 */
public final class CfgEngine {

	private final int maxInstructionsPerBlock;

	public CfgEngine() {
		this(40);
	}

	public CfgEngine(int maxInstructionsPerBlock) {
		this.maxInstructionsPerBlock = maxInstructionsPerBlock;
	}

	public CfgInfo build(MethodNode mth, Budget budget) {
		MethodRef ref = MethodRef.of(mth);
		if (mth.isNoCode()) {
			return new CfgInfo(ref.id(), false, "method has no code (abstract or native)");
		}
		InstrAccess.ensureProcessed(mth);
		List<BlockNode> jadxBlocks = mth.getBasicBlocks();
		if (jadxBlocks == null || jadxBlocks.isEmpty()) {
			return new CfgInfo(ref.id(), false, "no basic blocks available (decode failed or no code)");
		}

		CfgInfo cfg = new CfgInfo(ref.id());
		// Index every block BEFORE resolving any edge: a successor often has a higher position
		// than its predecessor, so a single-pass index would drop forward edges.
		Map<BlockNode, Integer> indexOf = new java.util.IdentityHashMap<>();
		for (int i = 0; i < jadxBlocks.size(); i++) {
			indexOf.put(jadxBlocks.get(i), i);
		}
		for (int i = 0; i < jadxBlocks.size(); i++) {
			BlockNode bn = jadxBlocks.get(i);
			CfgInfo.Block block = new CfgInfo.Block(i, bn.getStartOffset());
			block.setEntry(bn.equals(mth.getEnterBlock()));
			block.setExit(bn.isMthExitBlock() || bn.isReturnBlock());
			for (InsnNode insn : bn.getInstructions()) {
				if (insn == null) {
					continue;
				}
				block.instructions().add(insn.toString());
				// A conditional can appear as its own insn or nested inside a RETURN ternary.
				for (InsnNode inner : wrapAware(insn)) {
					if (inner.getType() == InsnType.IF && inner instanceof IfNode) {
						IfNode ifNode = (IfNode) inner;
						block.setBranchCondition(describeIf(ifNode));
						Integer thenIdx = indexOf.get(ifNode.getThenBlock());
						if (thenIdx != null) {
							block.setBranchTarget(thenIdx);
						}
					} else if (inner.getType() == InsnType.SWITCH && inner instanceof SwitchInsn) {
						SwitchInsn sw = (SwitchInsn) inner;
						block.setBranchCondition("switch(" + argsToString(sw) + ")");
					}
				}
			}
			List<Integer> succ = new ArrayList<>();
			for (BlockNode s : bn.getSuccessors()) {
				Integer idx = indexOf.get(s);
				if (idx != null) {
					succ.add(idx);
				}
			}
			block.successors().addAll(succ);
			List<Integer> pred = new ArrayList<>();
			for (BlockNode p : bn.getPredecessors()) {
				Integer idx = indexOf.get(p);
				if (idx != null) {
					pred.add(idx);
				}
			}
			block.predecessors().addAll(pred);
			BlockNode idom = bn.getIDom();
			if (idom != null && indexOf.containsKey(idom)) {
				block.setImmediateDominator(indexOf.get(idom));
			}
			cfg.blocks().add(block);
		}

		collectLoops(mth, indexOf, cfg);
		collectExceptionEdges(mth, indexOf, cfg);

		if (budget.timeUp()) {
			cfg.setCompleteness(AnalysisCompleteness.from(budget));
		}
		return cfg;
	}

	private static List<InsnNode> wrapAware(InsnNode insn) {
		List<InsnNode> out = new ArrayList<>(2);
		insn.visitInsns((java.util.function.Consumer<InsnNode>) out::add);
		return out;
	}

	private static String describeIf(IfNode ifNode) {
		StringBuilder sb = new StringBuilder();
		sb.append("if (");
		for (int i = 0; i < ifNode.getArgsCount(); i++) {
			if (i > 0) {
				sb.append(' ').append(ifNode.getOp().getSymbol()).append(' ');
			}
			sb.append(ifNode.getArg(i));
		}
		sb.append(')');
		return sb.toString();
	}

	private static String argsToString(SwitchInsn sw) {
		List<String> parts = new ArrayList<>();
		for (int i = 0; i < sw.getArgsCount(); i++) {
			parts.add(String.valueOf(sw.getArg(i)));
		}
		return String.join(", ", parts);
	}

	private void collectLoops(MethodNode mth, Map<BlockNode, Integer> indexOf, CfgInfo cfg) {
		Iterable<LoopInfo> loops = mth.getLoops();
		if (loops == null) {
			return;
		}
		for (LoopInfo loop : loops) {
			if (configBudgetExceeded) {
				return;
			}
			Integer headerIdx = indexOf.get(loop.getStart());
			if (headerIdx == null) {
				continue;
			}
			LoopInfo parent = loop.getParentLoop();
			Integer parentLoopId = parent == null ? null : parent.getId();
			CfgInfo.Loop info = new CfgInfo.Loop(loop.getId(), headerIdx, parentLoopId);
			for (BlockNode bn : loop.getLoopBlocks()) {
				Integer idx = indexOf.get(bn);
				if (idx != null) {
					info.blocks().add(idx);
					cfg.blocks().get(idx).setLoopId(loop.getId());
				}
			}
			for (BlockNode exit : loop.getExitNodes()) {
				Integer idx = indexOf.get(exit);
				if (idx != null) {
					info.exitNodes().add(idx);
				}
			}
			cfg.loops().add(info);
		}
	}

	private boolean configBudgetExceeded;

	private void collectExceptionEdges(MethodNode mth, Map<BlockNode, Integer> indexOf, CfgInfo cfg) {
		Iterable<ExceptionHandler> handlers = mth.getExceptionHandlers();
		if (handlers == null) {
			return;
		}
		for (ExceptionHandler handler : handlers) {
			Integer handlerIdx = indexOf.get(handler.getHandlerBlock());
			if (handlerIdx == null) {
				continue;
			}
			TryCatchBlockAttr tryBlock = handler.getTryBlock();
			int tryBlockCount = tryBlock == null ? 0 : tryBlock.getBlocks().size();
			CfgInfo.ExceptionEdge edge = new CfgInfo.ExceptionEdge(tryBlockCount, handlerIdx, handler.isCatchAll());
			for (jadx.core.dex.info.ClassInfo catchType : handler.getCatchTypes()) {
				edge.catchTypes().add(catchType.getFullName());
			}
			cfg.exceptionEdges().add(edge);
		}
	}

	/**
	 * Forward reachability from a block: which blocks can be reached on at least one path.
	 * Returns block indices in visit order.
     */
	public PagedResult<Integer> reachableBlocks(CfgInfo cfg, int fromBlock, Budget budget, int maxBlocks) {
		List<Integer> order = new ArrayList<>();
		if (cfg.blocks().isEmpty()) {
			return PagedResult.of(order, 0, false);
		}
		java.util.ArrayDeque<Integer> queue = new java.util.ArrayDeque<>();
		java.util.Set<Integer> visitedSet = new java.util.LinkedHashSet<>();
		int start = clampIndex(fromBlock, cfg.blocks());
		queue.add(start);
		visitedSet.add(start);
		boolean truncated = false;
		while (!queue.isEmpty()) {
			if (budget.timeUp()) {
				truncated = true;
				break;
			}
			int idx = queue.poll();
			if (order.size() >= maxBlocks) {
				budget.truncate("maxBlocks(" + maxBlocks + ")");
				truncated = true;
				break;
			}
			order.add(idx);
			for (Integer s : cfg.blocks().get(idx).successors()) {
				if (visitedSet.add(s)) {
					queue.add(s);
				}
			}
		}
		return PagedResult.of(order, order.size(), truncated);
	}

	/** Dominator set of a block (indices), from jadx's own dominance analysis. */
	public Map<String, Object> dominators(CfgInfo cfg, int blockIndex, MethodNode mth) {
		Map<String, Object> result = new java.util.LinkedHashMap<>();
		if (mth.getBasicBlocks() == null || blockIndex < 0 || blockIndex >= mth.getBasicBlocks().size()) {
			result.put("found", false);
			return result;
		}
		BlockNode bn = mth.getBasicBlocks().get(blockIndex);
		List<Integer> doms = new ArrayList<>();
		java.util.BitSet bits = bn.getDoms();
		for (int i = bits.nextSetBit(0); i >= 0; i = bits.nextSetBit(i + 1)) {
			doms.add(i);
		}
		result.put("found", true);
		result.put("block", blockIndex);
		result.put("isDominatedBy", doms);
		Integer idom = bn.getIDom() == null ? null : mth.getBasicBlocks().indexOf(bn.getIDom());
		if (idom != null) {
			result.put("immediateDominator", idom);
		}
		List<Integer> dominatedOn = new ArrayList<>();
		for (BlockNode d : bn.getDominatesOn()) {
			int idx = mth.getBasicBlocks().indexOf(d);
			if (idx >= 0) {
				dominatedOn.add(idx);
			}
		}
		if (!dominatedOn.isEmpty()) {
			result.put("dominates", dominatedOn);
		}
		return result;
	}

	static int clampIndex(int idx, List<?> list) {
		return Math.max(0, Math.min(idx, list.size() - 1));
	}

	/** Attribute-only presence check used by callers that want to know whether loops exist. */
	boolean hasLoops(MethodNode mth) {
		return mth.contains(AType.LOOP);
	}

	public int maxInstructionsPerBlock() {
		return maxInstructionsPerBlock;
	}
}
