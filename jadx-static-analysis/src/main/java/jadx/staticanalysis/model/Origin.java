package jadx.staticanalysis.model;

/**
 * Provenance of a fact, ordered by trust. Every result that carries a claim is tagged with one of
 * these so an AI consumer can decide whether to treat it as a program fact or as a guess.
 *
 * <ul>
 *   <li>{@code STRUCTURAL} — read straight off jadx's model: a method exists, a field is written
 *       here, bytecode offset X holds an invoke. Not interpretation.</li>
 *   <li>{@code STATIC_ANALYSIS} — derived by the engine from structural facts with a defined rule
 *       (SSA def-use, resolved call target, reachability). Sound with respect to that rule.</li>
 *   <li>{@code HEURISTIC} — pattern/inference with a confidence score (string-decryptor shape,
 *       override candidate). Can be wrong; never presented as proof.</li>
 *   <li>{@code UNKNOWN} — the analysis could not decide (unresolved dispatch, reflection, code we
 *       could not decode). Reported as a gap, never silently dropped.</li>
 * </ul>
 */
public enum Origin {
	STRUCTURAL,
	STATIC_ANALYSIS,
	HEURISTIC,
	UNKNOWN;

	public String label() {
		return name().toLowerCase(java.util.Locale.ROOT);
	}
}
