package jadx.staticanalysis.session;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * An analysis claim with its supporting and refuting evidence and an explicit state.
 *
 * <p>The states force the distinction the whole project hinges on: {@code SUPPORTED} means
 * evidence exists, {@code INCONCLUSIVE} means it is contradictory or thin, {@code REFUTED} means
 * evidence against. Nothing can jump straight from {@code PROPOSED} to "true" without evidence
 * being attached first — {@link #evaluate()} refuses that transition.
 */
public final class Hypothesis {

	public enum State {
		PROPOSED,
		INVESTIGATING,
		SUPPORTED,
		REFUTED,
		INCONCLUSIVE
	}

	private final String hypothesisId;
	private String statement;
	/** How the claim is phrased: a hard structural claim vs an interpretation. */
	private String claimKind = "interpretation";
	private State state = State.PROPOSED;
	private final List<String> supportingEvidence = new ArrayList<>();
	private final List<String> refutingEvidence = new ArrayList<>();
	private final List<String> openQuestions = new ArrayList<>();
	private String evaluatedBy;
	private String evaluationNotes;
	private final long createdAt;
	private long updatedAt;

	Hypothesis(String hypothesisId, String statement) {
		this.hypothesisId = hypothesisId;
		this.statement = statement;
		this.createdAt = System.currentTimeMillis();
		this.updatedAt = this.createdAt;
	}

	public String hypothesisId() {
		return hypothesisId;
	}

	public String statement() {
		return statement;
	}

	public State state() {
		return state;
	}

	public String claimKind() {
		return claimKind;
	}

	public void setClaimKind(String claimKind) {
		this.claimKind = claimKind;
		touch();
	}

	public List<String> supportingEvidence() {
		return supportingEvidence;
	}

	public List<String> refutingEvidence() {
		return refutingEvidence;
	}

	public List<String> openQuestions() {
		return openQuestions;
	}

	public void setStatement(String statement) {
		this.statement = statement;
		touch();
	}

	public void addSupport(String evidenceId) {
		if (!supportingEvidence.contains(evidenceId)) {
			supportingEvidence.add(evidenceId);
		}
		if (state == State.PROPOSED) {
			state = State.INVESTIGATING;
		}
		touch();
	}

	public void addRefutation(String evidenceId) {
		if (!refutingEvidence.contains(evidenceId)) {
			refutingEvidence.add(evidenceId);
		}
		if (state == State.PROPOSED) {
			state = State.INVESTIGATING;
		}
		touch();
	}

	public void addOpenQuestion(String question) {
		if (!openQuestions.contains(question)) {
			openQuestions.add(question);
		}
		touch();
	}

	/**
	 * Derive the state from the evidence actually attached. A requested state that the evidence
	 * does not support is downgraded, never silently accepted.
	 */
	public void evaluate() {
		if (refutingEvidence.isEmpty() && supportingEvidence.isEmpty()) {
			state = openQuestions.isEmpty() ? State.INCONCLUSIVE : State.INVESTIGATING;
		} else if (!refutingEvidence.isEmpty() && !supportingEvidence.isEmpty()) {
			state = State.INCONCLUSIVE;
		} else if (!refutingEvidence.isEmpty()) {
			state = State.REFUTED;
		} else {
			state = State.SUPPORTED;
		}
		touch();
	}

	void setEvaluation(String evaluatedBy, String notes) {
		this.evaluatedBy = evaluatedBy;
		this.evaluationNotes = notes;
		touch();
	}

	void restoreState(State state) {
		this.state = state;
	}

	private void touch() {
		this.updatedAt = System.currentTimeMillis();
	}

	public Map<String, Object> toMap() {
		Map<String, Object> m = new LinkedHashMap<>();
		m.put("hypothesisId", hypothesisId);
		m.put("statement", statement);
		m.put("claimKind", claimKind);
		m.put("state", state.name());
		m.put("supportingEvidence", supportingEvidence);
		m.put("refutingEvidence", refutingEvidence);
		if (!openQuestions.isEmpty()) {
			m.put("openQuestions", openQuestions);
		}
		if (evaluatedBy != null) {
			m.put("evaluatedBy", evaluatedBy);
			}
		if (evaluationNotes != null) {
			m.put("evaluationNotes", evaluationNotes);
			}
		m.put("createdAt", createdAt);
		m.put("updatedAt", updatedAt);
		return m;
	}
}
