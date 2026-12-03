package jadx.staticanalysis.session;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import com.google.gson.Gson;
import com.google.gson.GsonBuilder;

/**
 * Persistent analysis session: the thread an AI follows across many tool calls.
 *
 * <p>Why a session at all: each individual query is stateless, so without this an AI re-searches
 * the APK every round and can never accumulate proof. The session records the target, the
 * hypotheses with their evidence, the evidence itself, what is still unknown, and which tools were
 * used — so a later round continues from structured facts instead of re-doing discovery.
 *
 * <p>Storage is a single JSON file (<b>not</b> a database), written atomically, and it is the
 * portable unit of "resume this analysis".
 */
public final class AnalysisSessionStore {

	public static final String SCHEMA_VERSION = "1.0";

	private static final Gson GSON = new GsonBuilder().disableHtmlEscaping().setPrettyPrinting().create();

	private final String sessionId;
	private String apkPath;
	private String apkSha256;
	private String analysisTarget;
	private final List<Map<String, Object>> findings = new ArrayList<>();
	private final List<Map<String, Object>> toolCallHistory = new ArrayList<>();
	private final List<String> unresolvedQuestions = new ArrayList<>();
	private final Map<String, Evidence> evidence = new LinkedHashMap<>();
	private final Map<String, Hypothesis> hypotheses = new LinkedHashMap<>();
	private final List<Map<String, Object>> history = new ArrayList<>();
	private int evidenceCounter;
	private int hypothesisCounter;
	private final long createdAt;
	private long updatedAt;

	public AnalysisSessionStore(String sessionId) {
		this.sessionId = sessionId;
		this.createdAt = System.currentTimeMillis();
		this.updatedAt = this.createdAt;
	}

	public static AnalysisSessionStore create(String sessionId, String apkPath, String apkSha256,
			String analysisTarget) {
		AnalysisSessionStore s = new AnalysisSessionStore(sessionId);
		s.apkPath = apkPath;
		s.apkSha256 = apkSha256;
		s.analysisTarget = analysisTarget;
		return s;
	}

	public String sessionId() {
		return sessionId;
	}

	public String apkPath() {
		return apkPath;
	}

	public String apkSha256() {
		return apkSha256;
	}

	public String analysisTarget() {
		return analysisTarget;
	}

	public void setAnalysisTarget(String target) {
		this.analysisTarget = target;
		touch();
	}

	/* ============ evidence ============ */

	public Evidence addEvidence(String evidenceType, String sourceArtifact, String className,
			String methodSignature, Integer bytecodeOffset, Integer sourceLine,
			String analysisOperation, String observedResult, String confidence) {
		String id = "E" + (++evidenceCounter);
		Evidence e = new Evidence(id, evidenceType, jadx.staticanalysis.model.Origin.STATIC_ANALYSIS,
				sourceArtifact, className, methodSignature, bytecodeOffset, sourceLine,
				analysisOperation, observedResult, confidence);
		evidence.put(id, e);
		touch();
		return e;
	}

	public Evidence addEvidence(Evidence e) {
		evidence.put(e.evidenceId(), e);
		touch();
		return e;
	}

	public Evidence evidence(String id) {
		return evidence.get(id);
	}

	public List<Evidence> evidenceList() {
		return new ArrayList<>(evidence.values());
	}

	/* ============ hypotheses ============ */

	public Hypothesis addHypothesis(String statement) {
		String id = "H" + (++hypothesisCounter);
		Hypothesis h = new Hypothesis(id, statement);
		hypotheses.put(id, h);
		touch();
		return h;
	}

	public Hypothesis hypothesis(String id) {
		return hypotheses.get(id);
	}

	public List<Hypothesis> hypotheses() {
		return new ArrayList<>(hypotheses.values());
	}

	public void addFinding(String title, String detail) {
		Map<String, Object> f = new LinkedHashMap<>();
		f.put("title", title);
		f.put("detail", detail);
		f.put("createdAt", System.currentTimeMillis());
		findings.add(f);
		touch();
	}

	public void addUnresolvedQuestion(String question) {
		if (!unresolvedQuestions.contains(question)) {
			unresolvedQuestions.add(question);
			touch();
		}
	}

	public void recordToolCall(String tool, Map<String, Object> args, String outcome) {
		Map<String, Object> call = new LinkedHashMap<>();
		call.put("tool", tool);
		call.put("args", args == null ? new LinkedHashMap<>() : args);
		call.put("outcome", outcome);
		call.put("at", System.currentTimeMillis());
		toolCallHistory.add(call);
		if (toolCallHistory.size() > 500) {
			toolCallHistory.remove(0);
		}
		touch();
	}

	public void addHistoryEntry(String operation, String summary) {
		Map<String, Object> h = new LinkedHashMap<>();
		h.put("operation", operation);
		h.put("summary", summary);
		h.put("at", System.currentTimeMillis());
		history.add(h);
		touch();
	}

	public List<Map<String, Object>> history() {
		return history;
	}

	/* ============ persistence ============ */

	public Map<String, Object> toMap() {
		Map<String, Object> m = new LinkedHashMap<>();
		m.put("schemaVersion", SCHEMA_VERSION);
		m.put("sessionId", sessionId);
		Map<String, Object> target = new LinkedHashMap<>();
		target.put("apkPath", apkPath);
		if (apkSha256 != null) {
			target.put("apkSha256", apkSha256);
		}
		target.put("analysisTarget", analysisTarget);
		m.put("analysisTarget", target);
		List<Map<String, Object>> hypMaps = new ArrayList<>();
		for (Hypothesis h : hypotheses.values()) {
			hypMaps.add(h.toMap());
		}
		m.put("hypotheses", hypMaps);
		List<Map<String, Object>> evMaps = new ArrayList<>();
		for (Evidence e : evidence.values()) {
			evMaps.add(e.toMap());
		}
		m.put("evidence", evMaps);
		m.put("findings", findings);
		if (!unresolvedQuestions.isEmpty()) {
			m.put("unresolvedQuestions", unresolvedQuestions);
		}
		m.put("history", history);
		m.put("toolCallHistory", toolCallHistory);
		m.put("createdAt", createdAt);
		m.put("updatedAt", updatedAt);
		return m;
	}

	public String toJson() {
		return GSON.toJson(toMap());
	}

	/** Atomic write: a crash mid-write must not leave a half-parseable session file. */
	public void save(Path path) throws IOException {
		Path parent = path.toAbsolutePath().getParent();
		if (parent != null) {
			Files.createDirectories(parent);
		}
		Path tmp = path.resolveSibling(path.getFileName() + ".tmp");
		Files.write(tmp, toJson().getBytes(StandardCharsets.UTF_8));
		try {
			Files.move(tmp, path, java.nio.file.StandardCopyOption.REPLACE_EXISTING,
					java.nio.file.StandardCopyOption.ATOMIC_MOVE);
		} catch (java.nio.file.AtomicMoveNotSupportedException e) {
			Files.move(tmp, path, java.nio.file.StandardCopyOption.REPLACE_EXISTING);
		}
	}

	@SuppressWarnings("unchecked")
	public static AnalysisSessionStore load(Path path) throws IOException {
		String json = new String(Files.readAllBytes(path), StandardCharsets.UTF_8);
		Map<String, Object> root = GSON.fromJson(json, Map.class);
		if (root == null) {
			throw new IOException("empty session file: " + path);
		}
		Object version = root.get("schemaVersion");
		if (version != null && !SCHEMA_VERSION.equals(version)) {
			throw new IOException("unsupported session schemaVersion: " + version
					+ " (expected " + SCHEMA_VERSION + ")");
		}
		AnalysisSessionStore s = new AnalysisSessionStore((String) root.get("sessionId"));
		Map<String, Object> target = (Map<String, Object>) root.get("analysisTarget");
		if (target != null) {
			s.apkPath = (String) target.get("apkPath");
			s.apkSha256 = (String) target.get("apkSha256");
			s.analysisTarget = (String) target.get("analysisTarget");
		}
		s.loadEvidence((List<Map<String, Object>>) root.get("evidence"));
		s.loadHypotheses((List<Map<String, Object>>) root.get("hypotheses"));
		if (root.get("findings") != null) {
			s.findings.addAll((List<Map<String, Object>>) root.get("findings"));
		}
		if (root.get("unresolvedQuestions") != null) {
			s.unresolvedQuestions.addAll((List<String>) root.get("unresolvedQuestions"));
		}
		if (root.get("history") != null) {
			s.history.addAll((List<Map<String, Object>>) root.get("history"));
		}
		if (root.get("toolCallHistory") != null) {
			s.toolCallHistory.addAll((List<Map<String, Object>>) root.get("toolCallHistory"));
		}
		return s;
	}

	@SuppressWarnings("unchecked")
	private void loadEvidence(List<Map<String, Object>> maps) {
		if (maps == null) {
			return;
		}
		for (Map<String, Object> m : maps) {
			String id = (String) m.get("evidenceId");
			Map<String, Object> loc = (Map<String, Object>) m.get("codeLocation");
			Integer offset = loc == null ? null : toInt(loc.get("bytecodeOffset"));
			Integer line = loc == null ? null : toInt(loc.get("decompiledLineHint"));
			Evidence e = new Evidence(id, (String) m.get("evidenceType"),
					jadx.staticanalysis.model.Origin.valueOf(
							String.valueOf(m.get("origin")).toUpperCase(java.util.Locale.ROOT)),
					(String) m.get("sourceArtifact"), (String) m.get("className"),
					(String) m.get("methodSignature"), offset, line,
					(String) m.get("analysisOperation"), (String) m.get("observedResult"),
					(String) m.get("confidence"));
			evidence.put(id, e);
			syncCounter(id);
		}
	}

	@SuppressWarnings("unchecked")
	private void loadHypotheses(List<Map<String, Object>> maps) {
		if (maps == null) {
			return;
		}
		for (Map<String, Object> m : maps) {
			String id = (String) m.get("hypothesisId");
			Hypothesis h = new Hypothesis(id, (String) m.get("statement"));
			h.setClaimKind(String.valueOf(m.getOrDefault("claimKind", "interpretation")));
			for (String e : (List<String>) m.getOrDefault("supportingEvidence", new ArrayList<>())) {
				h.addSupport(e);
			}
			for (String e : (List<String>) m.getOrDefault("refutingEvidence", new ArrayList<>())) {
				h.addRefutation(e);
			}
			for (String q : (List<String>) m.getOrDefault("openQuestions", new ArrayList<>())) {
				h.addOpenQuestion(q);
			}
			h.restoreState(Hypothesis.State.valueOf((String) m.get("state")));
			hypotheses.put(id, h);
			syncCounter(id);
		}
	}

	private void syncCounter(String id) {
		try {
			int n = Integer.parseInt(id.substring(1));
			if (id.startsWith("E")) {
				evidenceCounter = Math.max(evidenceCounter, n);
			} else {
				hypothesisCounter = Math.max(hypothesisCounter, n);
			}
		} catch (RuntimeException ignore) {

		}
	}

	private static Integer toInt(Object o) {
		return o == null ? null : ((Number) o).intValue();
	}

	private void touch() {
		this.updatedAt = System.currentTimeMillis();
	}
}
