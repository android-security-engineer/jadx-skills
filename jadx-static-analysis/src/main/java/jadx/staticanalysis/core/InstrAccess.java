package jadx.staticanalysis.core;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

import jadx.core.dex.nodes.BlockNode;
import jadx.core.dex.nodes.InsnNode;
import jadx.core.dex.nodes.MethodNode;

/**
 * Lazy access to a method's IR and process state.
 *
 * <p>Two pitfalls this class exists to avoid:
 * <ul>
 *   <li>{@link MethodNode#getInstructions()} is {@code null} until the method is loaded.</li>
 *   <li>Jadx <b>unloads</b> a class after code generation, which clears basic blocks, SSA
 *       variables and instructions. Calling {@code decompile()} therefore returns a class whose
 *       IR is gone again — and a naive structural query would report "no basic blocks" for
 *       perfectly analysable code.</li>
 * </ul>
 *
 * <p>{@link jadx.core.ProcessClass#forceProcess} runs the analysis passes (blocks, SSA, def-use)
 * <i>without</i> codegen, so the state stays {@code PROCESS_COMPLETE} and the IR remains
 * available for every subsequent query. That is what every engine entry point uses.
 */
public final class InstrAccess {

	private InstrAccess() {
	}

	/**
	 * @return the instruction array as a list, or an empty list when the method has no code
	 *         (abstract, native, or failed to decode). Never {@code null}.
	 */
	public static List<InsnNode> instructions(MethodNode mth) {
		if (mth.isNoCode()) {
			return Collections.emptyList();
		}
		// After the pass pipeline runs, instructions live in basic blocks and the flat array is
		// left partially emptied (BlockSplitter detaches the ones it moved). Reading the flat
		// array then silently loses almost every instruction, so blocks win whenever they exist.
		List<BlockNode> blocks = mth.getBasicBlocks();
		if (blocks != null && !blocks.isEmpty()) {
			return flattened(blocks);
		}
		InsnNode[] arr = mth.getInstructions();
		if (arr == null) {
			try {
				mth.load();
			} catch (Exception e) {
				// A decode failure leaves the method without IR; callers report unknown, not empty.
				return Collections.emptyList();
			}
			arr = mth.getInstructions();
		}
		if (arr == null) {
			return Collections.emptyList();
		}
		List<InsnNode> list = new ArrayList<>(arr.length);
		Collections.addAll(list, arr);
		return list;
	}

	/**
	 * Every instruction in the method including those inlined as arguments of another instruction.
	 *
	 * <p>After jadx's shrink/inline passes, most of a small method's body ends up nested inside a
	 * single {@code RETURN} (or inside a wrapper arg). A scan that only looks at top-level
	 * instructions would see one instruction for a ten-operation method, so anything counting or
	 * matching instructions must use this instead of {@link #instructions(MethodNode)}.
	 */
	public static List<InsnNode> allInstructions(MethodNode mth) {
		List<InsnNode> flat = new ArrayList<>();
		for (InsnNode insn : instructions(mth)) {
			if (insn == null) {
				continue;
			}
			insn.visitInsns((java.util.function.Consumer<InsnNode>) flat::add);
		}
		return flat;
	}

	private static List<InsnNode> flattened(List<BlockNode> blocks) {
		List<InsnNode> list = new ArrayList<>();
		for (BlockNode block : blocks) {
			for (InsnNode insn : block.getInstructions()) {
				if (insn != null) {
					list.add(insn);
				}
			}
		}
		return list;
	}

	/** True when the method currently has IR in memory (flat array or basic blocks). */
	public static boolean hasCode(MethodNode mth) {
		return !mth.isNoCode()
				&& (mth.getInstructions() != null
						|| (mth.getBasicBlocks() != null && !mth.getBasicBlocks().isEmpty()));
	}

	/**
	 * Bring the method through the analysis passes so basic blocks, dominators, loops and SSA
	 * variables exist — without triggering code generation (which would unload them again).
	 *
	 * <p>Idempotent: returns immediately when the class is already process-complete.
     */
	public static void ensureProcessed(MethodNode mth) {
		if (mth.isNoCode()) {
			return;
		}
		if (mth.getBasicBlocks() != null && !mth.getSVars().isEmpty()) {
			return;
		}
		try {
			// forceProcess = process(codegen=false); it re-loads a GENERATED_AND_UNLOADED class
			// and leaves it at PROCESS_COMPLETE, so the IR survives.
			mth.root().getProcessClasses().forceProcess(mth.getParentClass());
		} catch (Throwable t) {
			// Deliberately swallow: callers check getBasicBlocks()/getSVars() and report the gap.
			// A malformed method must not take the whole analysis request down.
		}
		if (mth.getBasicBlocks() == null) {
			try {
				mth.load();
			} catch (Exception e) {
				// same as above
			}
		}
	}

	/** True when the method is in a state where blocks/SSA/dominators are queryable. */
	public static boolean isProcessed(MethodNode mth) {
		return mth.getBasicBlocks() != null && !mth.getSVars().isEmpty();
	}
}
