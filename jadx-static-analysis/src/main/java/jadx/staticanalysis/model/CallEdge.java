package jadx.staticanalysis.model;

/**
 * One caller → callee relationship.
 *
 * <p>{@code kind} records how confident the relation is, which is the whole point of this engine:
 * <ul>
 *   <li>{@code DIRECT} — a single statically resolved target (static/special/direct/new-instance
 *       call, or a non-virtual call whose target class search found exactly one method).</li>
 *   <li>{@code POLYMORPHIC} — several candidate targets (virtual/interface dispatch). One edge is
 *       emitted per candidate, each marked {@code inferred=true}, because we cannot prove which
 *       one runs.</li>
 *   <li>{@code UNRESOLVED} — the callee could not be resolved to a method in the app; {@code id}
 *       carries the symbolic reference so the gap is visible instead of silently dropped.</li>
 * </ul>
 */
public final class CallEdge {

	public enum Kind {
		DIRECT,
		POLYMORPHIC,
		UNRESOLVED
	}

	private final String callerId;
	private final String calleeId;
	private final Kind kind;
	private final boolean inferred;
	private final String callSiteMethod;
	private final int callSiteOffset;
	private final Integer sourceLine;
	private final String via;

	private CallEdge(String callerId, String calleeId, Kind kind, boolean inferred,
			String callSiteMethod, int callSiteOffset, Integer sourceLine, String via) {
		this.callerId = callerId;
		this.calleeId = calleeId;
		this.kind = kind;
		this.inferred = inferred;
		this.callSiteMethod = callSiteMethod;
		this.callSiteOffset = callSiteOffset;
		this.sourceLine = sourceLine;
		this.via = via;
	}

	public static CallEdge direct(String callerId, String calleeId, String siteMth, int offset, Integer line) {
		return new CallEdge(callerId, calleeId, Kind.DIRECT, false, siteMth, offset, line, null);
	}

	public static CallEdge inferred(String callerId, String calleeId, String siteMth, int offset, Integer line,
			String via) {
		return new CallEdge(callerId, calleeId, Kind.POLYMORPHIC, true, siteMth, offset, line, via);
	}

	public static CallEdge unresolved(String callerId, String symbolicCallee, String siteMth, int offset,
			Integer line) {
		return new CallEdge(callerId, symbolicCallee, Kind.UNRESOLVED, true, siteMth, offset, line, null);
	}

	public String callerId() {
		return callerId;
	}

	public String calleeId() {
		return calleeId;
	}

	public Kind kind() {
		return kind;
	}

	/** True when the engine could not prove this specific edge exists. */
	public boolean isInferred() {
		return inferred;
	}

	public String callSiteMethod() {
		return callSiteMethod;
	}

	public int callSiteOffset() {
		return callSiteOffset;
	}

	public Integer sourceLine() {
		return sourceLine;
	}

	/** For inferred edges: why this candidate was proposed (interface/virtual/override). */
	public String via() {
		return via;
	}

	/** Dedup key: the same call site must not produce duplicate edges per traversal pass. */
	public String dedupKey() {
		return callerId + '\0' + calleeId + '\0' + kind + '\0' + callSiteMethod + '\0' + callSiteOffset;
	}

	@Override
	public String toString() {
		return callerId + " -> " + calleeId + " [" + kind + (inferred ? ", inferred" : "") + ']';
	}
}
