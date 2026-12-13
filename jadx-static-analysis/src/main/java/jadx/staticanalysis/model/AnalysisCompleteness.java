package jadx.staticanalysis.model;

import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Crop of an analysis result. Every analysis result that can be cut off carries one of these so a
 * caller can distinguish "nothing found" from "stopped early".
 *
 * <p>{@code complete=false} with an empty {@code reasons} list must not happen; {@link #cutBy}
 * always names the limit that was hit.
 */
public final class AnalysisCompleteness {

	public static final AnalysisCompleteness COMPLETE = new AnalysisCompleteness(true, Collections.emptyList());

	private final boolean complete;
	private final List<String> reasons;

	private AnalysisCompleteness(boolean complete, List<String> reasons) {
		this.complete = complete;
		this.reasons = reasons;
	}

	public static AnalysisCompleteness cutBy(List<String> reasons) {
		if (reasons == null || reasons.isEmpty()) {
			return COMPLETE;
		}
		return new AnalysisCompleteness(false, List.copyOf(reasons));
	}

	public static AnalysisCompleteness from(Budget budget) {
		return budget.isComplete() ? COMPLETE : cutBy(budget.truncationReasons());
	}

	public boolean isComplete() {
		return complete;
	}

	public List<String> reasons() {
		return reasons;
	}

	public Map<String, Object> toMap() {
		Map<String, Object> m = new LinkedHashMap<>();
		m.put("complete", complete);
		if (!reasons.isEmpty()) {
			m.put("truncatedBy", reasons);
		}
		return m;
	}

	@Override
	public String toString() {
		return complete ? "complete" : "truncated" + reasons;
	}
}
