package jadx.staticanalysis.model;

import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;

/**
 * Resource limits for one analysis request. Every traversal in the engine takes one of these and
 * records why it stopped, so a caller can tell the difference between "the answer is empty" and
 * "the answer was cut off".
 *
 * <p>Defaults are deliberately small: a request that never asks for limits must still terminate on
 * a multi-tens-of-thousands-of-classes APK.
 */
public final class Budget {

	public static final Budget DEFAULT = new Budget(0, 0, 0, 0);

	public static final int DEFAULT_MAX_DEPTH = 6;
	public static final int DEFAULT_MAX_NODES = 200_000;
	public static final int DEFAULT_MAX_PATHS = 200;
	public static final int DEFAULT_MAX_MILLIS = 20_000;

	private final int maxDepth;
	private final int maxNodes;
	private final int maxPaths;
	private final long maxMillis;

	private final long startedAt;
	private int visitedNodes;
	private int emittedPaths;
	private final Set<String> truncationReasons = new LinkedHashSet<>();
	private boolean timeExceeded;

	public Budget() {
		this(DEFAULT_MAX_DEPTH, DEFAULT_MAX_NODES, DEFAULT_MAX_PATHS, DEFAULT_MAX_MILLIS);
	}

	/**
	 * A limit of zero or less means "use the default", never "allow one". Getting this wrong
	 * silently reduced every default-budget analysis to a single visited node.
	 */
	public Budget(int maxDepth, int maxNodes, int maxPaths, long maxMillis) {
		this.maxDepth = clamp(maxDepth <= 0 ? DEFAULT_MAX_DEPTH : maxDepth, 1, 64);
		this.maxNodes = clamp(maxNodes <= 0 ? DEFAULT_MAX_NODES : maxNodes, 1, 5_000_000);
		this.maxPaths = clamp(maxPaths <= 0 ? DEFAULT_MAX_PATHS : maxPaths, 1, 100_000);
		this.maxMillis = maxMillis <= 0
				? DEFAULT_MAX_MILLIS
				: Math.min(maxMillis, 600_000);
		this.startedAt = System.currentTimeMillis();
	}

	private static int clamp(int v, int min, int max) {
		return v > max ? max : Math.max(v, min);
	}

	public int maxDepth() {
		return maxDepth;
	}

	public int maxNodes() {
		return maxNodes;
	}

	public int maxPaths() {
		return maxPaths;
	}

	public long maxMillis() {
		return maxMillis;
	}

	public long elapsedMillis() {
		return System.currentTimeMillis() - startedAt;
	}

	/** Time check used by every loop. Records the reason once and stays true afterwards. */
	public boolean timeUp() {
		if (timeExceeded) {
			return true;
		}
		if (elapsedMillis() >= maxMillis) {
			timeExceeded = true;
			truncate("maxMillis(" + maxMillis + ")");
			return true;
		}
		return false;
	}

	public boolean timeExceeded() {
		return timeExceeded;
	}

	public void truncate(String reason) {
		truncationReasons.add(reason);
	}

	/** Count a visited node. Returns false once the node budget is spent. */
	public boolean visitNode() {
		visitedNodes++;
		if (visitedNodes > maxNodes) {
			truncate("maxNodes(" + maxNodes + ")");
			return false;
		}
		return true;
	}

	public int visitedNodes() {
		return visitedNodes;
	}

	/** Reserve a path slot. Returns false once the path budget is spent. */
	public boolean takePath() {
		emittedPaths++;
		if (emittedPaths > maxPaths) {
			truncate("maxPaths(" + maxPaths + ")");
			emittedPaths--;
			return false;
		}
		return true;
	}

	public int emittedPaths() {
		return emittedPaths;
	}

	public boolean isComplete() {
		return truncationReasons.isEmpty() && !timeExceeded;
	}

	public List<String> truncationReasons() {
		return new ArrayList<>(truncationReasons);
	}

	public void mergeReasonsFrom(Budget other) {
		truncationReasons.addAll(other.truncationReasons);
	}

	@Override
	public String toString() {
		return "Budget{depth=" + maxDepth + ", nodes=" + maxNodes + ", paths=" + maxPaths
				+ ", millis=" + maxMillis + ", used=" + visitedNodes + ", truncated=" + !isComplete() + '}';
	}
}
