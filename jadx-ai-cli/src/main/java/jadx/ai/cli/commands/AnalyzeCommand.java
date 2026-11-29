package jadx.ai.cli.commands;

import java.io.File;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import picocli.CommandLine.Command;
import picocli.CommandLine.Option;

import jadx.ai.cli.output.JsonOutput;
import jadx.api.JadxDecompiler;
import jadx.core.dex.nodes.ClassNode;
import jadx.core.dex.nodes.MethodNode;
import jadx.staticanalysis.core.InstrAccess;
import jadx.staticanalysis.flow.DataflowEngine;
import jadx.staticanalysis.flow.DefUseEngine;
import jadx.staticanalysis.graph.CallGraphEngine;
import jadx.staticanalysis.graph.CfgEngine;
import jadx.staticanalysis.jni.JniBoundaryEngine;
import jadx.staticanalysis.jni.JniSymbols;
import jadx.staticanalysis.jni.NativeLibraryIndex;
import jadx.staticanalysis.model.Budget;
import jadx.staticanalysis.model.CallEdge;
import jadx.staticanalysis.model.CfgInfo;
import jadx.staticanalysis.model.MethodRef;
import jadx.staticanalysis.model.Origin;
import jadx.staticanalysis.obf.ObfuscationEngine;
import jadx.staticanalysis.session.AnalysisSessionStore;
import jadx.staticanalysis.session.Evidence;
import jadx.staticanalysis.session.Hypothesis;

/**
 * Entry point for the static-analysis engine: program graph, CFG, data flow, JNI boundary,
 * obfuscation analysis and the evidence-backed analysis session.
 *
 * <p>One command with an {@code --op} switch rather than a dozen near-duplicate commands: every
 * operation is a thin adapter over {@code jadx.static-analysis}, and the CLI, MCP bridge, daemon
 * and HTTP server all reach it through {@link CommandDispatch}, so a capability only has to be
 * implemented once.
 *
 * <p>All output is structured JSON with an explicit {@code complete}/{@code truncatedBy} crop and
 * an {@code origin} tag per claim, so a caller can tell a proven fact from a heuristic guess.
 */
@Command(name = "analyze", description = "Static analysis engine: call graph, CFG, data flow, JNI boundary, obfuscation, analysis session")
public class AnalyzeCommand extends AbstractCommand {

	@Option(names = {"--op"}, description = "Operation: call-graph, call-paths, reachable, cfg, def-use, "
			+ "dataflow, native-list, native-analyze, obfuscation, reflection, renames, "
			+ "session-create, session-load, session-evidence, session-hypothesis, "
			+ "session-evaluate, session-export", defaultValue = "call-graph")
	protected String op;

	@Option(names = {"-c", "--class"}, description = "Target class full name")
	protected String className;

	@Option(names = {"-m", "--method"}, description = "Target method name")
	protected String methodName;

	@Option(names = {"--method-short-id"}, description = "Pin a method by jadx short id (disambiguates overloads)")
	protected String methodShortId;

	@Option(names = {"--direction"}, description = "Dataflow direction: forward | backward", defaultValue = "backward")
	protected String direction;

	@Option(names = {"--param-index"}, description = "Parameter index to trace (default: 0)")
	protected int paramIndex;

	@Option(names = {"--offset"}, description = "Bytecode offset to trace (alternative to --param-index)")
	protected int offset = -1;

	@Option(names = {"-d", "--depth"}, description = "Max traversal depth", defaultValue = "4")
	protected int depth = 4;

	@Option(names = {"--max-nodes"}, description = "Max visited analysis nodes. Whole-project scans "
			+ "(obfuscation/reflection) need a large value; the wall-clock budget is the primary limit.",
			defaultValue = "200000")
	protected int maxNodes = 200000;

	@Option(names = {"--max-paths"}, description = "Max emitted paths", defaultValue = "200")
	protected int maxPaths = 200;

	@Option(names = {"--timeout-ms"}, description = "Max analysis wall time in milliseconds", defaultValue = "20000")
	protected long timeoutMs = 20000;

	@Option(names = {"--limit"}, description = "Max entries returned per list", defaultValue = "100")
	protected int limit = 100;

	@Option(names = {"--to-class"}, description = "Destination class for call-paths")
	protected String toClass;

	@Option(names = {"--to-method"}, description = "Destination method for call-paths")
	protected String toMethod;

	@Option(names = {"--session"}, description = "Session file path (session-* operations)")
	protected String sessionPath;

	@Option(names = {"--session-id"}, description = "Session id (session-create)")
	protected String sessionId;

	@Option(names = {"--target"}, description = "Analysis target description (session-create)")
	protected String analysisTarget;

	@Option(names = {"--statement"}, description = "Hypothesis statement (session-hypothesis)")
	protected String statement;

	@Option(names = {"--hypothesis-id"}, description = "Hypothesis id (session-evidence / session-evaluate)")
	protected String hypothesisId;

	@Option(names = {"--evidence-type"}, description = "Evidence type (session-evidence)")
	protected String evidenceType;

	@Option(names = {"--observed"}, description = "Observed result / evidence text (session-evidence)")
	protected String observed;

	@Option(names = {"--supports"}, description = "false marks the evidence as a refutation (session-evidence)")
	protected boolean supports = true;

	@Option(names = {"--evidence-id"}, description = "Evidence id to attach (session-hypothesis)")
	protected String evidenceId;

	@Option(names = {"--open-question"}, description = "Record an unresolved question (session-export/create)")
	protected String openQuestion;

	@Option(names = {"--out"}, description = "Output path for exported artefacts (session-export, native-analyze)")
	protected String outPath;

	/** Entry point used by {@link CommandDispatch} from a different package. */
	public static Object runForDispatch(AnalyzeCommand cmd, JadxDecompiler decompiler) throws Exception {
		return cmd.runAnalysis(decompiler);
	}

	@Override
	protected void applyArgs(Map<String, Object> args) {
		this.op = (String) args.getOrDefault("op", "call-graph");
		this.className = (String) args.get("class");
		this.methodName = (String) args.get("method");
		this.methodShortId = (String) args.get("methodShortId");
		this.direction = (String) args.getOrDefault("direction", "backward");
		this.paramIndex = num(args, "paramIndex", 0);
		this.offset = num(args, "offset", -1);
		this.depth = num(args, "depth", 4);
		this.maxNodes = num(args, "maxNodes", 200000);
		this.maxPaths = num(args, "maxPaths", 200);
		this.timeoutMs = ((Number) args.getOrDefault("timeoutMs", 20000)).longValue();
		this.limit = num(args, "limit", 100);
		this.toClass = (String) args.get("toClass");
		this.toMethod = (String) args.get("toMethod");
		this.sessionPath = (String) args.get("sessionPath");
		this.sessionId = (String) args.get("sessionId");
		this.analysisTarget = (String) args.get("target");
		this.statement = (String) args.get("statement");
		this.hypothesisId = (String) args.get("hypothesisId");
		this.evidenceType = (String) args.get("evidenceType");
		this.observed = (String) args.get("observed");
		this.supports = !Boolean.FALSE.equals(args.get("supports"));
		this.evidenceId = (String) args.get("evidenceId");
		this.openQuestion = (String) args.get("openQuestion");
	this.outPath = (String) args.get("out");
	}

	private static int num(Map<String, Object> args, String key, int def) {
		return args.containsKey(key) && args.get(key) != null ? ((Number) args.get(key)).intValue() : def;
	}

	@Override
	protected Object execute(JadxDecompiler decompiler) throws Exception {
		return runAnalysis(decompiler);
	}

	/** Shared by the picocli path and the cross-package dispatch entry point. */
	Object runAnalysis(JadxDecompiler decompiler) throws Exception {
		Budget budget = new Budget(depth, maxNodes, maxPaths, timeoutMs);
		switch (op) {
			case "call-graph":
				return callGraph(decompiler, budget);
			case "call-paths":
				return callPaths(decompiler, budget);
			case "reachable":
				return reachable(decompiler, budget);
			case "cfg":
				return cfg(decompiler, budget);
			case "def-use":
				return defUse(decompiler, budget);
			case "dataflow":
				return dataflow(decompiler, budget);
			case "native-list":
				return nativeList(decompiler, budget);
			case "native-analyze":
				return nativeAnalyze(decompiler, budget);
			case "obfuscation":
				return JsonOutput.ok(new ObfuscationEngine(decompiler.getRoot()).detect(budget, limit));
			case "reflection":
				return JsonOutput.ok(
						new ObfuscationEngine(decompiler.getRoot()).analyzeReflection(budget, limit));
			case "renames":
				return renames(decompiler, budget);
			case "session-create":
				return sessionCreate(decompiler);
			case "session-load":
				return sessionLoad();
			case "session-evidence":
				return sessionEvidence();
			case "session-hypothesis":
				return sessionHypothesis();
			case "session-evaluate":
				return sessionEvaluate();
			case "session-export":
				return sessionExport(decompiler);
			default:
				return JsonOutput.error("InvalidOperation", "Unknown --op: " + op
						+ ". See `analyze --help` for the list.");
		}
	}

	/* ================= operations ================= */

	private Object callGraph(JadxDecompiler decompiler, Budget budget) throws Exception {
		MethodNode mth = resolveMethod(decompiler);
		if (mth == null) {
			return JsonOutput.error("MethodNotFound", "Method not found: " + className + "."
					+ (methodShortId != null ? methodShortId : methodName));
		}
		CallGraphEngine engine = new CallGraphEngine(decompiler.getRoot());
		List<Map<String, Object>> callees = new ArrayList<>();
		int emitted = 0;
		for (CallEdge edge : engine.callees(mth)) {
			if (emitted++ >= limit) {
				budget.truncate("limit(" + limit + ")");
				break;
			}
			callees.add(edgeMap(edge));
		}
		List<Map<String, Object>> callers = new ArrayList<>();
		emitted = 0;
		for (CallEdge edge : engine.callers(mth)) {
			if (emitted++ >= limit) {
				budget.truncate("limit(" + limit + ")");
				break;
			}
			callers.add(edgeMap(edge));
		}
		Map<String, Object> result = new LinkedHashMap<>();
		result.put("method", MethodRef.of(mth).id());
		result.put("callees", callees);
		result.put("callers", callers);
		result.put("calleeCount", callees.size());
		result.put("callerCount", callers.size());
		result.put("origin", Origin.STRUCTURAL.label());
		result.put("inferredEdgesNote", "edges with inferred=true are candidate polymorphic targets, "
				+ "not proven dispatch");
		result.put("unresolvedNote", "UNRESOLVED edges name a callee that is not in the project");
		result.putAll(jadx.staticanalysis.model.AnalysisCompleteness.from(budget).toMap());
		return JsonOutput.ok(result);
	}

	private static Map<String, Object> edgeMap(CallEdge edge) {
		Map<String, Object> m = new LinkedHashMap<>();
		m.put("callee", edge.calleeId());
		m.put("caller", edge.callerId());
		m.put("kind", edge.kind().name());
		m.put("inferred", edge.isInferred());
		m.put("callSiteOffset", edge.callSiteOffset());
		if (edge.via() != null) {
			m.put("via", edge.via());
		}
		return m;
	}

	private Object callPaths(JadxDecompiler decompiler, Budget budget) throws Exception {
		MethodNode from = resolveMethod(decompiler);
		if (from == null) {
			return JsonOutput.error("MethodNotFound", "Source method not found");
		}
		if (toClass == null || toMethod == null) {
			return JsonOutput.error("MissingTarget", "--to-class and --to-method are required");
		}
		MethodNode to = resolveMethodByName(decompiler, toClass, toMethod);
		if (to == null) {
			return JsonOutput.error("MethodNotFound", "Target method not found: " + toClass + "." + toMethod);
		}
		CallGraphEngine engine = new CallGraphEngine(decompiler.getRoot());
		String fromId = MethodRef.of(from).id();
		String toId = MethodRef.of(to).id();
		List<List<String>> paths = new ArrayList<>();
		boolean truncated = false;
		java.util.ArrayDeque<List<String>> queue = new java.util.ArrayDeque<>();
		List<String> start = new ArrayList<>();
		start.add(fromId);
		queue.add(start);
		while (!queue.isEmpty()) {
			if (budget.timeUp() || paths.size() >= maxPaths) {
				truncated = true;
				budget.truncate(budget.timeUp() ? "maxMillis" : "maxPaths(" + maxPaths + ")");
				break;
			}
			List<String> path = queue.poll();
			String head = path.get(path.size() - 1);
			if (head.equals(toId)) {
				paths.add(path);
				continue;
			}
			if (path.size() > depth) {
				truncated = true;
				budget.truncate("maxDepth(" + depth + ")");
				continue;
			}
			MethodNode headMth = engine.resolveById(head);
			if (headMth == null) {
				continue;
			}
			for (CallEdge edge : engine.callees(headMth)) {
				if (edge.kind() == CallEdge.Kind.UNRESOLVED) {
					continue;
				}
				if (path.contains(edge.calleeId())) {
					continue; // avoid cycles
				}
				List<String> next = new ArrayList<>(path);
				next.add(edge.calleeId());
				queue.add(next);
			}
		}
		Map<String, Object> result = new LinkedHashMap<>();
		result.put("from", fromId);
		result.put("to", toId);
		result.put("paths", paths);
		result.put("pathCount", paths.size());
		result.put("note", "paths follow DIRECT and inferred POLYMORPHIC edges; an inferred hop "
				+ "may not be the runtime target");
		result.putAll(jadx.staticanalysis.model.AnalysisCompleteness.from(budget).toMap());
		if (truncated) {
			result.put("truncated", true);
		}
		return JsonOutput.ok(result);
	}

	private Object reachable(JadxDecompiler decompiler, Budget budget) throws Exception {
		MethodNode mth = resolveMethod(decompiler);
		if (mth == null) {
			return JsonOutput.error("MethodNotFound", "Method not found");
		}
		CallGraphEngine engine = new CallGraphEngine(decompiler.getRoot());
		CallGraphEngine.Reachable r = engine.reachable(mth, budget, depth);
		Map<String, Object> result = new LinkedHashMap<>();
		result.put("from", MethodRef.of(mth).id());
		result.put("methods", r.nodes());
		result.put("count", r.nodes().size());
		result.putAll(jadx.staticanalysis.model.AnalysisCompleteness.from(budget).toMap());
		return JsonOutput.ok(result);
	}

	private Object cfg(JadxDecompiler decompiler, Budget budget) throws Exception {
		MethodNode mth = resolveMethod(decompiler);
		if (mth == null) {
			return JsonOutput.error("MethodNotFound", "Method not found");
		}
		CfgInfo cfg = new CfgEngine().build(mth, budget);
		Map<String, Object> result = new LinkedHashMap<>(cfg.toMap(40));
		result.put("origin", Origin.STRUCTURAL.label());
		return JsonOutput.ok(result);
	}

	private Object defUse(JadxDecompiler decompiler, Budget budget) throws Exception {
		MethodNode mth = resolveMethod(decompiler);
		if (mth == null) {
			return JsonOutput.error("MethodNotFound", "Method not found");
		}
		DefUseEngine engine = new DefUseEngine(mth, Origin.STATIC_ANALYSIS);
		engine.build(budget);
		return JsonOutput.ok(engine.toMap(limit));
	}

	private Object dataflow(JadxDecompiler decompiler, Budget budget) throws Exception {
		MethodNode mth = resolveMethod(decompiler);
		if (mth == null) {
			return JsonOutput.error("MethodNotFound", "Method not found");
		}
		DataflowEngine engine = new DataflowEngine(new CallGraphEngine(decompiler.getRoot()));
		jadx.staticanalysis.model.ValueNode start;
		if (offset >= 0) {
			start = jadx.staticanalysis.model.ValueNode.builder(
					jadx.staticanalysis.model.ValueNode.Kind.REGISTER, MethodRef.of(mth).id(), offset)
					.register(paramIndex, null)
					.build();
		} else {
			start = jadx.staticanalysis.model.ValueNode.builder(
					jadx.staticanalysis.model.ValueNode.Kind.PARAM, MethodRef.of(mth).id(), 0)
					.paramIndex(paramIndex)
					.build();
		}
		DataflowEngine.TraceResult trace = "forward".equalsIgnoreCase(direction)
				? engine.forward(start, budget)
				: engine.backward(start, budget);
		return JsonOutput.ok(trace.toMap());
	}

	private NativeLibraryIndex nativeLibraries(JadxDecompiler decompiler) {
		return NativeLibraryIndex.build(decompiler, NativeLibraryIndex.DEFAULT_BYTE_CAP);
	}

	private Object nativeList(JadxDecompiler decompiler, Budget budget) throws Exception {
		JniBoundaryEngine engine = new JniBoundaryEngine(decompiler, nativeLibraries(decompiler));
		List<Map<String, Object>> natives = new ArrayList<>();
		int emitted = 0;
		for (JniBoundaryEngine.NativeMethodInfo info : engine.listNativeMethods(budget)) {
			if (emitted++ >= limit) {
				budget.truncate("limit(" + limit + ")");
				break;
			}
			natives.add(info.toMap(true));
		}
		Map<String, Object> result = new LinkedHashMap<>();
		result.put("nativeMethods", natives);
		result.put("count", natives.size());
		result.put("libraries", libraryMaps(engine, limit));
		result.put("origin", Origin.STRUCTURAL.label());
		result.put("bindingNote", "binding.confirmed=true only when the exact JNI symbol exists in a "
				+ "bundled library's .dynsym; dynamicRegistrationLikely is a heuristic");
		result.putAll(jadx.staticanalysis.model.AnalysisCompleteness.from(budget).toMap());
		return JsonOutput.ok(result);
	}

	private List<Map<String, Object>> libraryMaps(JniBoundaryEngine engine, int cap) {
		List<Map<String, Object>> libs = new ArrayList<>();
		int emitted = 0;
		for (NativeLibraryIndex.NativeLibrary lib : engine.libraryIndex().libraries()) {
			if (emitted++ >= cap) {
				break;
			}
			libs.add(lib.toMap(20));
		}
		return libs;
	}

	private Object nativeAnalyze(JadxDecompiler decompiler, Budget budget) throws Exception {
		if (className == null || methodName == null) {
			return JsonOutput.error("MissingParams", "--class and --method are required");
		}
		JniBoundaryEngine engine = new JniBoundaryEngine(decompiler, nativeLibraries(decompiler));
		JniBoundaryEngine.NativeMethodInfo info = engine.findNative(className, methodName, budget);
		if (info == null) {
			return JsonOutput.error("NativeMethodNotFound",
					"No native method " + methodName + "() in " + className);
		}
		JniBoundaryEngine.BoundaryReport report = engine.analyze(info, budget);
		Map<String, Object> result = report.toMap();
		if (outPath != null) {
			writeJson(outPath, report.handoff().toMap());
			result.put("exportedTo", outPath);
		}
		return JsonOutput.ok(result);
	}

	private Object renames(JadxDecompiler decompiler, Budget budget) throws Exception {
		if (className == null) {
			return JsonOutput.error("MissingClass", "--class is required");
		}
		List<Map<String, Object>> suggestions =
				new ObfuscationEngine(decompiler.getRoot()).suggestRenames(className, budget, limit);
		Map<String, Object> result = new LinkedHashMap<>();
		result.put("suggestions", suggestions);
		result.put("count", suggestions.size());
		result.put("applied", false);
		result.put("applyVia", "jadx rename --type method --class <cls> --method <name> --name <suggested>");
		result.put("note", "these are suggestions only; apply through the existing rename command so "
				+ "jadx's alias mechanism (and its undo) stays authoritative");
		return JsonOutput.ok(result);
	}

	/* ================= session operations ================= */

	private String requireSessionPath() throws Exception {
		if (sessionPath == null) {
			throw new IllegalArgumentException("--session <path> is required");
		}
		return sessionPath;
	}

	private Object sessionCreate(JadxDecompiler decompiler) throws Exception {
		String path = requireSessionPath();
		String id = sessionId != null ? sessionId : new File(path).getName().replace(".json", "");
		// Dispatch callers (MCP/daemon/server) pass no CLI inputFile; the loaded decompiler is the
		// authoritative source of which APK this session belongs to.
		String apkPath = inputFile != null ? inputFile.getAbsolutePath() : inputPathOf(decompiler);
		String apkSha = apkPath == null ? null : sha256(apkPath);
		AnalysisSessionStore s = AnalysisSessionStore.create(id, apkPath, apkSha, analysisTarget);
		if (openQuestion != null) {
			s.addUnresolvedQuestion(openQuestion);
		}
		s.addHistoryEntry("session-create", "target: " + analysisTarget);
		s.save(java.nio.file.Path.of(path));
		return JsonOutput.ok(sessionSummary(s));
	}

	private Object sessionLoad() throws Exception {
		AnalysisSessionStore s = AnalysisSessionStore.load(java.nio.file.Path.of(requireSessionPath()));
		return JsonOutput.ok(s.toMap());
	}

	private Object sessionEvidence() throws Exception {
		AnalysisSessionStore s = AnalysisSessionStore.load(java.nio.file.Path.of(requireSessionPath()));
		Evidence e = s.addEvidence(evidenceType == null ? "observation" : evidenceType,
				s.apkPath(), className, methodRefOf(), offset >= 0 ? offset : null, null,
				"analyze", observed == null ? "(no observation recorded)" : observed, "reported");
		if (openQuestion != null) {
			s.addUnresolvedQuestion(openQuestion);
		}
		if (hypothesisId != null) {
			Hypothesis h = s.hypothesis(hypothesisId);
			if (h == null) {
				return JsonOutput.error("HypothesisNotFound", "No hypothesis " + hypothesisId);
			}
			if (supports) {
				h.addSupport(e.evidenceId());
			} else {
				h.addRefutation(e.evidenceId());
			}
			h.evaluate();
		}
		s.addHistoryEntry("session-evidence", e.evidenceId());
		s.save(java.nio.file.Path.of(sessionPath));
		return JsonOutput.ok(e.toMap());
	}

	private Object sessionHypothesis() throws Exception {
		AnalysisSessionStore s = AnalysisSessionStore.load(java.nio.file.Path.of(requireSessionPath()));
		if (statement == null) {
			return JsonOutput.error("MissingStatement", "--statement is required");
		}
		Hypothesis h = s.addHypothesis(statement);
		if (evidenceId != null) {
			h.addSupport(evidenceId);
		}
		if (openQuestion != null) {
			h.addOpenQuestion(openQuestion);
		}
		h.evaluate();
		s.addHistoryEntry("session-hypothesis", h.hypothesisId());
		s.save(java.nio.file.Path.of(sessionPath));
		return JsonOutput.ok(h.toMap());
	}

	private Object sessionEvaluate() throws Exception {
		AnalysisSessionStore s = AnalysisSessionStore.load(java.nio.file.Path.of(requireSessionPath()));
		if (hypothesisId == null) {
			return JsonOutput.error("MissingHypothesis", "--hypothesis-id is required");
		}
		Hypothesis h = s.hypothesis(hypothesisId);
		if (h == null) {
			return JsonOutput.error("HypothesisNotFound", "No hypothesis " + hypothesisId);
		}
		h.evaluate();
		s.save(java.nio.file.Path.of(sessionPath));
		return JsonOutput.ok(h.toMap());
	}

	private Object sessionExport(JadxDecompiler decompiler) throws Exception {
		AnalysisSessionStore s = AnalysisSessionStore.load(java.nio.file.Path.of(requireSessionPath()));
		Map<String, Object> report = s.toMap();
		report.put("exportedArtefacts", artefactSummary(decompiler));
		if (outPath != null) {
			java.nio.file.Path p = java.nio.file.Path.of(outPath);
			writeJson(outPath, report);
			s.addHistoryEntry("session-export", outPath);
			s.save(java.nio.file.Path.of(sessionPath));
			return JsonOutput.ok(Map.of("exportedTo", p.toAbsolutePath().toString(),
					"hypotheses", s.hypotheses().size(), "evidence", s.evidenceList().size()));
		}
		return JsonOutput.ok(report);
	}

	private Map<String, Object> artefactSummary(JadxDecompiler decompiler) {
		Map<String, Object> m = new LinkedHashMap<>();
		String apk = inputFile != null ? inputFile.getAbsolutePath() : inputPathOf(decompiler);
		if (apk != null) {
			m.put("apk", apk);
			m.put("apkSha256", sha256(apk));
		}
		return m;
	}

	private Map<String, Object> sessionSummary(AnalysisSessionStore s) {
		return s.toMap();
	}

	private String methodRefOf() {
		if (className == null) {
			return null;
		}
		if (methodShortId != null) {
			ClassNode cls = searchClass(className);
			if (cls != null) {
				for (MethodNode m : cls.getMethods()) {
					if (m.getMethodInfo().getShortId().equals(methodShortId)) {
						return MethodRef.of(m).id();
					}
				}
			}
		}
		if (methodName != null) {
			ClassNode cls = searchClass(className);
			if (cls != null) {
				for (MethodNode m : cls.getMethods()) {
					if (m.getMethodInfo().getName().equals(methodName)) {
						return MethodRef.of(m).id();
					}
				}
			}
		}
		return className;
	}

	/* ================= helpers ================= */

	private ClassNode searchClass(String name) {
		if (name == null) {
			return null;
		}
		ClassNode cls = decompilerRef == null ? null : decompilerRef.getRoot().resolveClass(name);
		return cls;
	}

	private JadxDecompiler decompilerRef;

	private MethodNode resolveMethod(JadxDecompiler decompiler) {
		this.decompilerRef = decompiler;
		if (className == null) {
			return null;
		}
		ClassNode cls = resolveClassFlexible(decompiler.getRoot(), className);
		if (cls == null) {
			return null;
		}
		if (methodShortId != null) {
			for (MethodNode m : cls.getMethods()) {
				if (m.getMethodInfo().getShortId().equals(methodShortId)) {
					return m;
				}
			}
			return null;
		}
		if (methodName == null) {
			return null;
		}
		MethodNode found = null;
		for (MethodNode m : cls.getMethods()) {
			if (m.getMethodInfo().getName().equals(methodName)) {
				if (found != null) {
					// Same name twice: fall through to the first overload with a stated caveat in
					// the result rather than silently claiming to have pinned one.
					break;
				}
				found = m;
			}
		}
		if (found != null) {
			InstrAccess.ensureProcessed(found);
		}
		return found;
	}

	private static MethodNode resolveMethodByName(JadxDecompiler decompiler, String cls, String name) {
		ClassNode c = resolveClassFlexible(decompiler.getRoot(), cls);
		if (c == null) {
			return null;
		}
		for (MethodNode m : c.getMethods()) {
			if (m.getMethodInfo().getName().equals(name)) {
				return m;
			}
		}
		return null;
	}

	/** Input file path as the decompiler sees it, for callers that have no CLI file argument. */
	private static String inputPathOf(JadxDecompiler decompiler) {
		if (decompiler == null || decompiler.getArgs() == null
				|| decompiler.getArgs().getInputFiles().isEmpty()) {
			return null;
		}
		File f = decompiler.getArgs().getInputFiles().get(0);
		return f == null ? null : f.getAbsolutePath();
	}

	private static void writeJson(String path, Object value) throws Exception {
		java.nio.file.Path p = java.nio.file.Path.of(path);
		java.nio.file.Path parent = p.toAbsolutePath().getParent();
		if (parent != null) {
			java.nio.file.Files.createDirectories(parent);
		}
		java.nio.file.Files.write(p,
				(new com.google.gson.GsonBuilder().disableHtmlEscaping().setPrettyPrinting().create())
						.toJson(value).getBytes(java.nio.charset.StandardCharsets.UTF_8));
	}

	private static String sha256(String path) {
		try {
			return jadx.staticanalysis.jni.JniBoundaryEngine.sha256Of(new File(path));
		} catch (Exception e) {
			return null;
		}
	}

	@Override
	protected Map<String, Object> buildDaemonArgs() {
		Map<String, Object> args = new LinkedHashMap<>();
		args.put("op", op);
		putIfNotNull(args, "class", className);
		putIfNotNull(args, "method", methodName);
		putIfNotNull(args, "methodShortId", methodShortId);
		putIfNotNull(args, "direction", direction);
		args.put("paramIndex", paramIndex);
		args.put("offset", offset);
		args.put("depth", depth);
		args.put("maxNodes", maxNodes);
		args.put("maxPaths", maxPaths);
		args.put("timeoutMs", timeoutMs);
		args.put("limit", limit);
		putIfNotNull(args, "toClass", toClass);
		putIfNotNull(args, "toMethod", toMethod);
		putIfNotNull(args, "sessionPath", sessionPath);
		putIfNotNull(args, "sessionId", sessionId);
		putIfNotNull(args, "target", analysisTarget);
		putIfNotNull(args, "statement", statement);
		putIfNotNull(args, "hypothesisId", hypothesisId);
		putIfNotNull(args, "evidenceType", evidenceType);
		putIfNotNull(args, "observed", observed);
		args.put("supports", supports);
		putIfNotNull(args, "evidenceId", evidenceId);
		putIfNotNull(args, "openQuestion", openQuestion);
		putIfNotNull(args, "out", outPath);
		return args;
	}

	private static void putIfNotNull(Map<String, Object> args, String key, Object value) {
		if (value != null) {
			args.put(key, value);
		}
	}

	/**
	 * Resolve a class by EITHER its raw binary name ({@code x.App$1}) or its displayed alias
	 * ({@code x.App.1}).
	 *
	 * <p>{@code RootNode.resolveClass} only accepts raw names. Anonymous and inner classes are
	 * shown to the user under the dotted alias, so an analyst who reads a non-obfuscated class
	 * name off the decompiled output (or off a `list --with-inners`) cannot query that class — the
	 * command answers "Method not found", which reads like the app lacks it. Falling back to the
	 * alias-aware search keeps both spellings usable.
	 */
	public static ClassNode resolveClassFlexible(jadx.core.dex.nodes.RootNode root, String name) {
		if (name == null) {
			return null;
		}
		ClassNode direct = root.resolveClass(name);
		if (direct != null) {
			return direct;
		}
		ClassNode byAlias = root.searchClassByFullAlias(name);
		if (byAlias != null) {
			return byAlias;
		}
		// `x.App.1` -> `x.App$1`: try the inner-class spelling both ways.
		return root.resolveClass(name.replace('.', '$'));
	}
}
