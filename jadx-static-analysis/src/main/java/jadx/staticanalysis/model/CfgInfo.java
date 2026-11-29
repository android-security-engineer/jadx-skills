package jadx.staticanalysis.model;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Structured CFG description for one method, built from jadx basic blocks.
 *
 * <p>Blocks carry a stable index (jadx's own block position) plus the bytecode start offset, so a
 * caller gets a location that survives redecompilation. Branch targets are indices into
 * {@link #blocks}, never Java line numbers.
 */
public final class CfgInfo {

	public static final class Block {
		private final int index;
		private final int startOffset;
		private final List<String> instructions = new ArrayList<>();
		private final List<Integer> successors = new ArrayList<>();
		private final List<Integer> predecessors = new ArrayList<>();
		private Integer branchTarget;
		private String branchCondition;
		private boolean exit;
		private boolean entry;
		private Integer immediateDominator;
		private int loopId = -1;

		public Block(int index, int startOffset) {
			this.index = index;
			this.startOffset = startOffset;
		}

		public int index() {
			return index;
		}

		public int startOffset() {
			return startOffset;
		}

		public List<String> instructions() {
			return instructions;
		}

		public List<Integer> successors() {
			return successors;
		}

		public List<Integer> predecessors() {
			return predecessors;
		}

		public void setEntry(boolean entry) {
			this.entry = entry;
		}

		public void setExit(boolean exit) {
			this.exit = exit;
		}

		public void setBranchTarget(Integer branchTarget) {
			this.branchTarget = branchTarget;
		}

		public void setBranchCondition(String branchCondition) {
			this.branchCondition = branchCondition;
		}

		public void setImmediateDominator(Integer immediateDominator) {
			this.immediateDominator = immediateDominator;
		}

		public void setLoopId(int loopId) {
			this.loopId = loopId;
		}

		public Integer branchTarget() {
			return branchTarget;
		}

		public String branchCondition() {
			return branchCondition;
		}

		public boolean isExit() {
			return exit;
		}

		public boolean isEntry() {
			return entry;
		}

		public Integer immediateDominator() {
			return immediateDominator;
		}

		public int loopId() {
			return loopId;
		}

		public Map<String, Object> toMap() {
			Map<String, Object> m = new LinkedHashMap<>();
			m.put("index", index);
			m.put("startOffset", startOffset);
			if (entry) {
				m.put("entry", true);
			}
			if (exit) {
				m.put("exit", true);
			}
			m.put("successors", successors);
			m.put("predecessors", predecessors);
			if (branchCondition != null) {
				m.put("branchCondition", branchCondition);
			}
			if (branchTarget != null) {
				m.put("branchTarget", branchTarget);
			}
			if (immediateDominator != null) {
				m.put("idom", immediateDominator);
			}
			if (loopId >= 0) {
				m.put("loopId", loopId);
			}
			m.put("instructions", instructions);
			return m;
		}
	}

	public static final class Loop {
		private final int id;
		private final int headerBlock;
		private final List<Integer> blocks = new ArrayList<>();
		private final Integer parentLoopId;
		private final List<Integer> exitNodes = new ArrayList<>();

		public Loop(int id, int headerBlock, Integer parentLoopId) {
			this.id = id;
			this.headerBlock = headerBlock;
			this.parentLoopId = parentLoopId;
		}

		public int id() {
			return id;
		}

		public int headerBlock() {
			return headerBlock;
		}

		public List<Integer> blocks() {
			return blocks;
		}

		public Integer parentLoopId() {
			return parentLoopId;
		}

		public List<Integer> exitNodes() {
			return exitNodes;
		}

		public Map<String, Object> toMap() {
			Map<String, Object> m = new LinkedHashMap<>();
			m.put("id", id);
			m.put("headerBlock", headerBlock);
			m.put("blocks", blocks);
			if (parentLoopId != null) {
				m.put("parentLoopId", parentLoopId);
			}
			if (!exitNodes.isEmpty()) {
				m.put("exitNodes", exitNodes);
			}
			return m;
		}
	}

	public static final class ExceptionEdge {
		private final int tryBlockCount;
		private final List<String> catchTypes = new ArrayList<>();
		private final int handlerBlock;
		private final boolean catchAll;

		public ExceptionEdge(int tryBlockCount, int handlerBlock, boolean catchAll) {
			this.tryBlockCount = tryBlockCount;
			this.handlerBlock = handlerBlock;
			this.catchAll = catchAll;
		}

		public List<String> catchTypes() {
			return catchTypes;
		}

		public Map<String, Object> toMap() {
			Map<String, Object> m = new LinkedHashMap<>();
			m.put("catchTypes", catchTypes);
			m.put("handlerBlock", handlerBlock);
			m.put("tryBlocks", tryBlockCount);
			m.put("catchAll", catchAll);
			return m;
		}
	}

	private final String methodId;
	private final List<Block> blocks = new ArrayList<>();
	private final List<Loop> loops = new ArrayList<>();
	private final List<ExceptionEdge> exceptionEdges = new ArrayList<>();
	private final boolean hasCode;
	private final String note;
	private AnalysisCompleteness completeness = AnalysisCompleteness.COMPLETE;

	public CfgInfo(String methodId, boolean hasCode, String note) {
		this.methodId = methodId;
		this.hasCode = hasCode;
		this.note = note;
	}

	public CfgInfo(String methodId) {
		this(methodId, true, null);
	}

	public String methodId() {
		return methodId;
	}

	public List<Block> blocks() {
		return blocks;
	}

	public List<Loop> loops() {
		return loops;
	}

	public List<ExceptionEdge> exceptionEdges() {
		return exceptionEdges;
	}

	public boolean hasCode() {
		return hasCode;
	}

	public String note() {
		return note;
	}

	public int blockCount() {
		return blocks.size();
	}

	public void setCompleteness(AnalysisCompleteness completeness) {
		this.completeness = completeness;
	}

	public AnalysisCompleteness completeness() {
		return completeness;
	}

	public Map<String, Object> toMap(int maxInstructionsPerBlock) {
		Map<String, Object> m = new LinkedHashMap<>();
		m.put("method", methodId);
		m.put("hasCode", hasCode);
		if (note != null) {
			m.put("note", note);
		}
		m.put("blockCount", blocks.size());
		m.put("loopCount", loops.size());
		List<Map<String, Object>> blockList = new ArrayList<>();
		boolean truncated = false;
		for (Block b : blocks) {
			Map<String, Object> bm = b.toMap();
			List<String> insns = b.instructions();
			if (maxInstructionsPerBlock > 0 && insns.size() > maxInstructionsPerBlock) {
				bm.put("instructions", insns.subList(0, maxInstructionsPerBlock));
				bm.put("instructionCount", insns.size());
				bm.put("instructionsTruncated", true);
				truncated = true;
			}
			blockList.add(bm);
		}
		m.put("blocks", blockList);
		if (truncated) {
			m.put("instructionsTruncated", true);
		}
		List<Map<String, Object>> loopList = new ArrayList<>();
		for (Loop l : loops) {
			loopList.add(l.toMap());
		}
		if (!loopList.isEmpty()) {
			m.put("loops", loopList);
		}
		List<Map<String, Object>> excList = new ArrayList<>();
		for (ExceptionEdge e : exceptionEdges) {
			excList.add(e.toMap());
		}
		if (!excList.isEmpty()) {
			m.put("exceptionEdges", excList);
		}
		m.putAll(completeness.toMap());
		return m;
	}
}
