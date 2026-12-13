package jadx.staticanalysis.jni;

import java.io.BufferedInputStream;
import java.io.File;
import java.io.FileInputStream;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

import jadx.api.JadxDecompiler;
import jadx.core.dex.instructions.args.InsnArg;
import jadx.core.dex.instructions.args.RegisterArg;
import jadx.core.dex.instructions.args.SSAVar;
import jadx.core.dex.nodes.ClassNode;
import jadx.core.dex.nodes.InsnNode;
import jadx.core.dex.nodes.MethodNode;
import jadx.core.dex.nodes.RootNode;
import jadx.staticanalysis.core.InstrAccess;
import jadx.staticanalysis.flow.DataflowEngine;
import jadx.staticanalysis.graph.CallGraphEngine;
import jadx.staticanalysis.model.Budget;
import jadx.staticanalysis.model.CallEdge;
import jadx.staticanalysis.model.MethodRef;
import jadx.staticanalysis.model.ValueNode;

/**
 * Finds the Java↔Native boundary and describes it without over-claiming.
 *
 * <p>The analysis has three independently verifiable layers:
 * <ol>
 *   <li><b>Declared natives</b> — methods with the {@code native} access flag, read from the
 *       class model. This is a structure fact.</li>
 *   <li><b>Symbol candidates</b> — the {@code Java_*} names a linker would search for, generated
 *       per the JNI mangling rules, then matched against the real export set of the APK's
 *       libraries. A match is confirmed; no match with {@code JNI_OnLoad} present is reported as
 *       "dynamic registration likely" (a heuristic).</li>
 *   <li><b>Argument origins</b> — where each call argument comes from, via the intraprocedural
 *       def-use walk, and the caller chain from the public entry point down to the native call.</li>
 * </ol>
 * What it never does: invent a native function address or an unverified Java↔library mapping.
 */
public final class JniBoundaryEngine {

	private final RootNode root;
	private final CallGraphEngine callGraph;
	private final DataflowEngine dataflow;
	private final NativeLibraryIndex libraryIndex;

	public JniBoundaryEngine(JadxDecompiler decompiler, NativeLibraryIndex libraryIndex) {
		this.root = decompiler.getRoot();
		this.callGraph = new CallGraphEngine(root);
		this.dataflow = new DataflowEngine(callGraph);
		this.libraryIndex = libraryIndex;
	}

	/* ======================= scanning ======================= */

	public static final class NativeMethodInfo {
		private final MethodNode method;
		private final String declaringClass;
		private final String signature;
		private final String descriptor;
		private final List<String> candidates;
		private final List<String> loadsLibrary;
		private JniSymbols.Match match;

		NativeMethodInfo(MethodNode method, List<String> loadsLibrary) {
			this.method = method;
			this.declaringClass = method.getMethodInfo().getDeclClass().getFullName();
			this.signature = MethodRef.of(method).id();
			this.descriptor = "(" + joinArgs(method) + ")" + JniSymbols.descriptor(method.getReturnType());
			this.candidates = JniSymbols.candidates(method);
			this.loadsLibrary = loadsLibrary;
		}

		private static String joinArgs(MethodNode m) {
			StringBuilder sb = new StringBuilder();
			for (jadx.core.dex.instructions.args.ArgType t : m.getArgTypes()) {
				sb.append(JniSymbols.descriptor(t));
			}
			return sb.toString();
		}

		public MethodNode method() {
			return method;
		}

		public String signature() {
			return signature;
		}

		public String declaringClass() {
			return declaringClass;
		}

		public String descriptor() {
			return descriptor;
		}

		public List<String> candidates() {
			return candidates;
		}

		/** Libraries {@code System.loadLibrary}ed by this class or a class in its outer chain. */
		public List<String> loadsLibrary() {
			return loadsLibrary;
		}

		public JniSymbols.Match match() {
			return match;
		}

		public Map<String, Object> toMap(boolean includeLoads) {
			Map<String, Object> m = new LinkedHashMap<>();
			m.put("signature", signature);
			m.put("class", declaringClass);
			m.put("descriptor", descriptor);
			m.put("symbolCandidates", candidates);
			if (includeLoads && !loadsLibrary.isEmpty()) {
				m.put("loadLibrary", loadsLibrary);
			}
			if (match != null) {
				Map<String, Object> matchMap = new LinkedHashMap<>();
				if (match.isConfirmed()) {
					matchMap.put("confirmed", true);
					matchMap.put("symbol", match.matchedSymbol());
					matchMap.put("libraries", match.definedIn());
				} else {
					matchMap.put("confirmed", false);
					matchMap.put("dynamicRegistrationLikely", match.isDynamicRegistrationLikely());
					matchMap.put("reason", match.isDynamicRegistrationLikely()
							? "no matching export but JNI_OnLoad is present (RegisterNatives is likely)"
							: "no matching export and no JNI_OnLoad export");
				}
				m.put("binding", matchMap);
			}
			return m;
		}
	}

	/** All declared native methods, each with its binding status against the APK's libraries. */
	public List<NativeMethodInfo> listNativeMethods(Budget budget) {
		boolean jniOnLoadExport = hasJniOnLoad();
		List<NativeMethodInfo> result = new ArrayList<>();
		for (ClassNode cls : root.getClasses(true)) {
			if (budget.timeUp()) {
				break;
			}
			List<String> loads = loadLibrariesOf(cls);
			for (MethodNode mth : cls.getMethods()) {
				if (!mth.getAccessFlags().isNative()) {
					continue;
				}
				if (!budget.visitNode()) {
					break;
				}
				NativeMethodInfo info = new NativeMethodInfo(mth, loads);
				info.match = match(info, jniOnLoadExport);
				result.add(info);
			}
		}
		return result;
	}

	private JniSymbols.Match match(NativeMethodInfo info, boolean jniOnLoadExport) {
		JniSymbols.Match match = new JniSymbols.Match();
		match.candidates().addAll(info.candidates);
		match.setJniOnLoadPresent(jniOnLoadExport);
		Map<String, List<NativeLibraryIndex.NativeLibrary>> symbols = libraryIndex.jniSymbolIndex();
		for (String candidate : info.candidates) {
			List<NativeLibraryIndex.NativeLibrary> libs = symbols.get(candidate);
			if (libs != null && !libs.isEmpty()) {
				match.setMatchedSymbol(candidate);
				for (NativeLibraryIndex.NativeLibrary lib : libs) {
					match.definedIn().add(lib.entryName());
				}
				break;
			}
		}
		return match;
	}

	private boolean hasJniOnLoad() {
		for (NativeLibraryIndex.NativeLibrary lib : libraryIndex.libraries()) {
			if (lib.jniExports().contains("JNI_OnLoad")) {
				return true;
			}
		}
		return false;
	}

	/** {@code System.loadLibrary("x")} calls made by a class or its inner classes. */
	static List<String> loadLibrariesOf(ClassNode cls) {
		Set<String> names = new LinkedHashSet<>();
		collectLoads(cls, names);
		for (ClassNode inner : cls.getInnerClasses()) {
			collectLoads(inner, names);
		}
		return new ArrayList<>(names);
	}

	private static void collectLoads(ClassNode cls, Set<String> out) {
		for (MethodNode mth : cls.getMethods()) {
			if (mth.isNoCode()) {
				continue;
			}
			for (InsnNode insn : InstrAccess.instructions(mth)) {
				if (insn == null || insn.getType() != jadx.core.dex.instructions.InsnType.INVOKE) {
					continue;
				}
				if (!(insn instanceof jadx.core.dex.instructions.BaseInvokeNode)) {
					continue;
				}
				MethodRef ref = MethodRef.of(
						((jadx.core.dex.instructions.BaseInvokeNode) insn).getCallMth());
				if (!ref.className().equals("java.lang.System")
						|| !(ref.name().equals("loadLibrary") || ref.name().equals("load"))) {
					continue;
				}
				String literal = literalArgOf(insn);
				if (literal != null) {
					out.add(literal);
				}
			}
		}
	}

	private static String literalArgOf(InsnNode insn) {
		// A string constant reaches an invoke either inlined as a wrapped instruction or as a
		// register whose defining instruction is a CONST_STR.
		InsnNode found = insn.visitInsns((jadx.core.dex.nodes.InsnNode candidate) ->
				candidate instanceof jadx.core.dex.instructions.ConstStringNode ? candidate : null);
		if (found != null) {
			return ((jadx.core.dex.instructions.ConstStringNode) found).getString();
		}
		for (InsnArg arg : insn.getArgList()) {
			if (!(arg instanceof RegisterArg)) {
				continue;
			}
			SSAVar var = ((RegisterArg) arg).getSVar();
			if (var == null) {
				continue;
			}
			InsnNode def = var.getAssignInsn();
			if (def instanceof jadx.core.dex.instructions.ConstStringNode) {
				return ((jadx.core.dex.instructions.ConstStringNode) def).getString();
			}
		}
		return null;
	}

	/* ======================= deep dive ======================= */

	public static final class BoundaryReport {
		private final NativeMethodInfo target;
		private final NativeAnalysisTarget handoff = new NativeAnalysisTarget();
		private final List<Map<String, Object>> callers = new ArrayList<>();
		private final List<Map<String, Object>> returnUses = new ArrayList<>();
		private final List<String> unresolved = new ArrayList<>();
		private final List<String> notes = new ArrayList<>();

		BoundaryReport(NativeMethodInfo target) {
			this.target = target;
		}

		public NativeAnalysisTarget handoff() {
			return handoff;
		}

		public List<Map<String, Object>> callers() {
			return callers;
		}

		public List<Map<String, Object>> returnUses() {
			return returnUses;
		}

		public List<String> unresolved() {
			return unresolved;
		}

		public List<String> notes() {
			return notes;
		}

		public Map<String, Object> toMap() {
			Map<String, Object> m = new LinkedHashMap<>();
			m.put("nativeMethod", target.toMap(true));
			m.put("callers", callers);
			if (!returnUses.isEmpty()) {
				m.put("returnValueUses", returnUses);
			}
			if (!unresolved.isEmpty()) {
				m.put("unresolved", unresolved);
			}
			if (!notes.isEmpty()) {
				m.put("notes", notes);
			}
			m.put("nativeTarget", handoff.toMap());
			return m;
		}
	}

	/**
	 * Full boundary report for one native method: symbol candidates, binding evidence, argument
	 * origins, caller chain, and return-value consumers.
	 */
	public BoundaryReport analyze(NativeMethodInfo info, Budget budget) {
		BoundaryReport report = new BoundaryReport(info);
		NativeAnalysisTarget handoff = report.handoff();

		String apkPath = root.getArgs() == null ? null
				: root.getArgs().getInputFiles().isEmpty() ? null
						: root.getArgs().getInputFiles().get(0).getAbsolutePath();
		handoff.setApk(apkPath, apkPath == null ? null : sha256Of(new File(apkPath)));
		String shortName = info.candidates.get(info.candidates.size() - 1);
		String longName = info.candidates.size() > 1 ? info.candidates.get(0) : null;
		handoff.setSymbols(shortName, longName);
		handoff.setJava(info.declaringClass, info.method.getMethodInfo().getName(), info.descriptor);
		for (jadx.core.dex.instructions.args.ArgType type : info.method.getArgTypes()) {
			handoff.argumentTypes().add(type.toString());
		}

		// Binding evidence.
		Map<String, Object> evidence = new LinkedHashMap<>();
		evidence.put("evidenceType", "native-method-declaration");
		evidence.put("className", info.declaringClass);
		evidence.put("methodSignature", info.signature);
		evidence.put("bytecodeOffset", info.method.getMethodCodeOffset());
		evidence.put("observedResult", "method carries the ACC_NATIVE flag; no bytecode body exists");
		evidence.put("confidence", "certain");
		handoff.evidence().add(evidence);

		if (info.match != null && info.match.isConfirmed()) {
			handoff.setMatchConfidence("confirmed-by-export");
			Map<String, Object> symbolEvidence = new LinkedHashMap<>();
			symbolEvidence.put("evidenceType", "elf-export-match");
			symbolEvidence.put("observedResult", info.match.matchedSymbol());
			symbolEvidence.put("libraries", info.match.definedIn());
			symbolEvidence.put("confidence", "high (symbol present in .dynsym of a bundled library)");
			handoff.evidence().add(symbolEvidence);
			String lib = info.match.definedIn().isEmpty() ? null : info.match.definedIn().get(0);
			if (lib != null) {
				String libHash = libraryShaOf(lib);
				handoff.setLibrary(lib, libHash);
			}
		} else {
			boolean dynamic = info.match != null && info.match.isDynamicRegistrationLikely();
			handoff.setMatchConfidence(dynamic ? "dynamic-registration-likely" : "unresolved");
			handoff.setDynamicRegistrationLikely(dynamic);
			String reason = dynamic
					? "no Java_* export matches, but JNI_OnLoad is exported ⇒ RegisterNatives is the "
							+ "most likely binding path; the concrete mapping cannot be derived from Java"
					: "no matching Java_* export and no JNI_OnLoad export; binding is unknown";
			handoff.limitations().add(reason);
			report.unresolved().add("native-binding:" + reason);
			if (!info.loadsLibrary.isEmpty()) {
				handoff.candidateLibraries().addAll(info.loadsLibrary);
			}
		}

		// Argument origins: purely intraprocedural (native has no body to trace into).
		handoff.limitations().add("argument origins are intraprocedural; values crossing a JNI call "
				+ "cannot be followed into the library without native tooling");
		describeArguments(info, handoff, report, budget);

		// Caller chain, bounded.
		collectCallers(info, report, handoff, budget);

		// Return-value consumers.
		describeReturnUses(info, report, budget);

		return report;
	}

	private void describeArguments(NativeMethodInfo info, NativeAnalysisTarget handoff, BoundaryReport report,
			Budget budget) {
		// Whoever calls this native method passes the arguments; we look at the call sites to
		// describe where each argument value comes from.
		List<CallEdge> callers = callGraph.callers(info.method);
		if (callers.isEmpty()) {
			report.notes().add("no in-project caller found; argument origins unavailable");
			handoff.limitations().add("no in-project caller; argument origins not derivable");
			return;
		}
		CallEdge site = callers.get(0);
		MethodNode callerMth = callGraph.resolveById(site.callerId());
		if (callerMth == null) {
			return;
		}
		InstrAccess.ensureProcessed(callerMth);
		InsnNode callInsn = findInvokeTo(callerMth, info.method);
		if (callInsn == null || !(callInsn instanceof jadx.core.dex.instructions.BaseInvokeNode)) {
			report.unresolved().add("callSiteInstructionNotFound:" + site.callerId());
			return;
		}
		jadx.core.dex.instructions.BaseInvokeNode invoke = (jadx.core.dex.instructions.BaseInvokeNode) callInsn;
		boolean isStatic = invoke.isStaticCall();
		int paramCount = info.method.getArgTypes().size();
		for (int i = 0; i < paramCount; i++) {
			int argIndex = isStatic ? i : i + 1;
			if (argIndex >= invoke.getArgsCount()) {
				break;
			}
			InsnArg arg = invoke.getArg(argIndex);
			Map<String, Object> origin = new LinkedHashMap<>();
			origin.put("parameterIndex", i);
			origin.put("parameterType", info.method.getArgTypes().get(i).toString());
			origin.put("caller", MethodRef.of(callerMth).id());
			origin.put("callSiteOffset", invoke.getOffset());
			if (arg instanceof RegisterArg) {
				RegisterArg reg = (RegisterArg) arg;
				SSAVar var = reg.getSVar();
				origin.put("argumentRegister", reg.getRegNum());
				if (var != null) {
					origin.put("ssaVersion", var.getVersion());
				}
				origin.put("argumentExpression", arg.toString());
			} else {
				origin.put("argumentExpression", arg.toString());
			}
			handoff.argumentOrigins().add(origin);
		}
		handoff.evidence().add(evidenceOf("argument-origin-scan", MethodRef.of(callerMth).id(),
				"arguments read at bytecode offset " + invoke.getOffset(), "static-analysis"));
	}

	private void collectCallers(NativeMethodInfo info, BoundaryReport report, NativeAnalysisTarget handoff,
			Budget budget) {
		Set<String> visited = new LinkedHashSet<>();
		List<MethodNode> frontier = new ArrayList<>();
		MethodNode nativeNode = info.method;
		visited.add(MethodRef.of(nativeNode).id());
		frontier.add(nativeNode);
		// The native method itself is the last hop of the chain; walk backwards to entry points.
		handoff.callChain().add(chainEntry(info.signature, "native-boundary", "native method declaration"));
		List<String> unresolved = new ArrayList<>();
		for (int depth = 1; depth <= budget.maxDepth(); depth++) {
			if (budget.timeUp()) {
				break;
			}
			List<MethodNode> next = new ArrayList<>();
			for (MethodNode mth : frontier) {
				for (CallEdge edge : callGraph.callers(mth)) {
					if (edge.kind() == CallEdge.Kind.UNRESOLVED) {
						continue;
					}
					if (!visited.add(edge.callerId())) {
						continue;
					}
					MethodNode caller = callGraph.resolveById(edge.callerId());
					if (caller == null) {
						continue;
					}
					next.add(caller);
					Map<String, Object> chain = chainEntry(edge.callerId(), "caller",
							"calls " + MethodRef.of(mth).id() + " at offset " + edge.callSiteOffset()
									+ (edge.isInferred() ? " (inferred dispatch)" : ""));
					if (edge.isInferred()) {
						chain.put("inferred", true);
						chain.put("via", edge.via());
					}
					handoff.callChain().add(chain);
					Map<String, Object> callerMap = new LinkedHashMap<>();
					callerMap.put("method", edge.callerId());
					callerMap.put("callee", MethodRef.of(mth).id());
					callerMap.put("callSiteOffset", edge.callSiteOffset());
					callerMap.put("inferred", edge.isInferred());
					report.callers().add(callerMap);
				}
			}
			if (next.isEmpty()) {
				break;
			}
			frontier = next;
		}
		if (!unresolved.isEmpty()) {
			report.unresolved().addAll(unresolved);
		}
	}

	private void describeReturnUses(NativeMethodInfo info, BoundaryReport report, Budget budget) {
		List<CallEdge> callers = callGraph.callers(info.method);
		if (callers.isEmpty()) {
			report.notes().add("native method has no caller ⇒ its return value is unused in the app");
			return;
		}
		for (CallEdge edge : callers) {
			MethodNode caller = callGraph.resolveById(edge.callerId());
			if (caller == null) {
				continue;
			}
			InsnNode callInsn = findInvokeTo(caller, info.method);
			if (callInsn == null || callInsn.getResult() == null) {
				continue;
			}
			RegisterArg result = callInsn.getResult();
			SSAVar var = result.getSVar();
			if (var == null) {
				continue;
			}
			for (RegisterArg use : var.getUseList()) {
				Map<String, Object> useMap = new LinkedHashMap<>();
				useMap.put("caller", edge.callerId());
				useMap.put("callSiteOffset", callInsn.getOffset());
				useMap.put("usedAtOffset", use.getParentInsn() == null ? null : use.getParentInsn().getOffset());
				useMap.put("usedIn", use.getParentInsn() == null ? null
						: use.getParentInsn().getType().name());
				report.returnUses().add(useMap);
			}
		}
	}

	private static Map<String, Object> chainEntry(String method, String role, String detail) {
		Map<String, Object> m = new LinkedHashMap<>();
		m.put("method", method);
		m.put("role", role);
		m.put("detail", detail);
		return m;
	}

	private static Map<String, Object> evidenceOf(String type, String methodId, String observed,
			String confidence) {
		Map<String, Object> m = new LinkedHashMap<>();
		m.put("evidenceType", type);
		m.put("methodSignature", methodId);
		m.put("observedResult", observed);
		m.put("confidence", confidence);
		return m;
	}

	private String libraryShaOf(String entryName) {
		for (NativeLibraryIndex.NativeLibrary lib : libraryIndex.libraries()) {
			if (lib.entryName().equals(entryName)) {
				return lib.sha256();
			}
		}
		return null;
	}

	/** Locate an invoke to the given native method inside a caller. */
	private static InsnNode findInvokeTo(MethodNode caller, MethodNode target) {
		String targetId = MethodRef.of(target).id();
		InstrAccess.ensureProcessed(caller);
		for (InsnNode insn : InstrAccess.instructions(caller)) {
			if (insn == null) {
				continue;
			}
			InsnNode found = insn.visitInsns((jadx.core.dex.nodes.InsnNode candidate) -> {
				if (candidate instanceof jadx.core.dex.instructions.BaseInvokeNode) {
					String id = MethodRef.of(
							((jadx.core.dex.instructions.BaseInvokeNode) candidate).getCallMth()).id();
					if (id.equals(targetId)) {
						return candidate;
					}
				}
				return null;
			});
			if (found != null) {
				return found;
			}
		}
		return null;
	}

	/** Convenience: locate a native method by class + name. */
	public NativeMethodInfo findNative(String className, String methodName, Budget budget) {
		for (NativeMethodInfo info : listNativeMethods(budget)) {
			if (info.declaringClass.equals(className)
					&& info.method.getMethodInfo().getName().equals(methodName)) {
				return info;
			}
		}
		return null;
	}

	public NativeLibraryIndex libraryIndex() {
		return libraryIndex;
	}

	public DataflowEngine dataflow() {
		return dataflow;
	}

	public static String sha256Of(File file) {
		if (file == null || !file.isFile()) {
			return null;
		}
		try (BufferedInputStream in = new BufferedInputStream(new FileInputStream(file))) {
			MessageDigest md = MessageDigest.getInstance("SHA-256");
			byte[] buf = new byte[1 << 16];
			int read;
			while ((read = in.read(buf)) > 0) {
				md.update(buf, 0, read);
			}
			byte[] digest = md.digest();
			StringBuilder sb = new StringBuilder(digest.length * 2);
			for (byte b : digest) {
				sb.append(String.format(Locale.ROOT, "%02x", b));
			}
			return sb.toString();
		} catch (Exception e) {
			return null;
		}
	}
}
