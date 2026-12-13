package jadx.staticanalysis.session;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import jadx.staticanalysis.model.Origin;

/**
 * One verifiable observation behind a hypothesis.
 *
 * <p>Location is recorded in bytecode terms first — class, full method signature, bytecode offset
 * — and the decompiled line number only as an auxiliary hint. Line numbers move whenever the
 * decompiler changes its formatting or options; offsets and signatures do not. A reader must be
 * able to re-locate this evidence in a fresh decompiler run.
 */
public final class Evidence {

	private final String evidenceId;
	private final String evidenceType;
	private final Origin origin;
	private final String sourceArtifact;
	private final String className;
	private final String methodSignature;
	private final Integer bytecodeOffset;
	private final Integer sourceLine;
	private final List<String> relatedNodes = new ArrayList<>();
	private final String analysisOperation;
	private final String observedResult;
	private final String confidence;
	private final List<String> limitations = new ArrayList<>();
	private final long createdAt;

	Evidence(String evidenceId, String evidenceType, Origin origin, String sourceArtifact,
			String className, String methodSignature, Integer bytecodeOffset, Integer sourceLine,
			String analysisOperation, String observedResult, String confidence) {
		this.evidenceId = evidenceId;
		this.evidenceType = evidenceType;
		this.origin = origin;
		this.sourceArtifact = sourceArtifact;
		this.className = className;
		this.methodSignature = methodSignature;
		this.bytecodeOffset = bytecodeOffset;
		this.sourceLine = sourceLine;
		this.analysisOperation = analysisOperation;
		this.observedResult = observedResult;
		this.confidence = confidence;
		this.createdAt = System.currentTimeMillis();
	}

	public String evidenceId() {
		return evidenceId;
	}

	public String evidenceType() {
		return evidenceType;
	}

	public Origin origin() {
		return origin;
	}

	public List<String> relatedNodes() {
		return relatedNodes;
	}

	public List<String> limitations() {
		return limitations;
	}

	public Map<String, Object> toMap() {
		Map<String, Object> m = new LinkedHashMap<>();
		m.put("evidenceId", evidenceId);
		m.put("evidenceType", evidenceType);
		m.put("origin", origin.label());
		if (sourceArtifact != null) {
			m.put("sourceArtifact", sourceArtifact);
		}
		if (className != null) {
			m.put("className", className);
		}
		if (methodSignature != null) {
			m.put("methodSignature", methodSignature);
			}
		Map<String, Object> location = new LinkedHashMap<>();
		if (methodSignature != null) {
			location.put("methodSignature", methodSignature);
		}
		if (bytecodeOffset != null) {
			location.put("bytecodeOffset", bytecodeOffset);
		}
		if (sourceLine != null) {
			location.put("decompiledLineHint", sourceLine);
			location.put("decompiledLineIsStable", false);
		}
		if (!location.isEmpty()) {
			m.put("codeLocation", location);
			}
		if (!relatedNodes.isEmpty()) {
			m.put("relatedNodes", relatedNodes);
		}
		m.put("analysisOperation", analysisOperation);
		m.put("observedResult", observedResult);
		m.put("confidence", confidence);
		if (!limitations.isEmpty()) {
			m.put("limitations", limitations);
		}
		m.put("createdAt", createdAt);
		return m;
	}
}
