package jadx.staticanalysis.obf;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.regex.Pattern;

import jadx.core.dex.instructions.BaseInvokeNode;
import jadx.core.dex.instructions.ConstStringNode;
import jadx.core.dex.instructions.InsnType;
import jadx.core.dex.instructions.args.InsnArg;
import jadx.core.dex.instructions.args.InsnWrapArg;
import jadx.core.dex.instructions.args.SSAVar;
import jadx.core.dex.nodes.ClassNode;
import jadx.core.dex.nodes.InsnNode;
import jadx.core.dex.nodes.MethodNode;
import jadx.core.dex.nodes.RootNode;
import jadx.staticanalysis.core.InstrAccess;
import jadx.staticanalysis.graph.CallGraphEngine;
import jadx.staticanalysis.model.Budget;
import jadx.staticanalysis.model.CallEdge;
import jadx.staticanalysis.model.MethodRef;
import jadx.staticanalysis.model.Origin;

/**
 * Obfuscation pattern detection and semantic-recovery helpers.
 *
 * <p>Every finding carries {@code origin} (heuristic vs structural) and a {@code confidence} string
 * plus the evidence that produced it. There is deliberately no "verdict" field: this engine
 * reports patterns, and the interpretation belongs to the analysing AI, which must cite the
 * evidence.
 */
public final class ObfuscationEngine {

	private static final Pattern SHORT_NAME = Pattern.compile("^[a-zA-Z]{1,2}$|^[a-z][0-9a-z]{0,2}$");
	private static final Pattern REFLECT_API = Pattern.compile(
			"Class\\.forName|\\.getDeclaredMethod|\\.getDeclaredField|\\.getMethod\\(|\\.getField\\(|"
					+ "Method\\.invoke|\\.newInstance\\(|setAccessible");
	private static final Pattern DEX_CLASS_LOADER = Pattern.compile("DexClassLoader|PathClassLoader|InMemoryDexClassLoader|BaseDexClassLoader");
	private static final Pattern OPAQUE_PREDICATE = Pattern.compile("\\b(?:true|false)\\s*(?:&&|\\|\\||\\?)|\\?\\s*1\\s*:\\s*0");

	private final RootNode root;
	private final CallGraphEngine callGraph;

	public ObfuscationEngine(RootNode root) {
		this.root = root;
		this.callGraph = new CallGraphEngine(root);
	}

	/* ===================== 1. pattern detection ===================== */

	public Map<String, Object> detect(Budget budget, int limit) {
		int totalClasses = 0;
		int shortNameClasses = 0;
		int totalMethods = 0;
		int shortNameMethods = 0;
		int reflectionSites = 0;
		int dynamicLoadRefs = 0;
		List<Map<String, Object>> stringDecryptors = new ArrayList<>();
		List<Map<String, Object>> wrapperMethods = new ArrayList<>();
		List<Map<String, Object>> jniDelegation = new ArrayList<>();
		List<Map<String, Object>> opaqueCandidates = new ArrayList<>();
		List<Map<String, Object>> proxyCandidates = new ArrayList<>();


		for (ClassNode cls : root.getClasses(true)) {
			if (budget.timeUp()) {
				budget.truncate("maxMillis");
				break;
			}
			totalClasses++;
			String fullName = cls.getClassInfo().getFullName();
			String shortName = cls.getClassInfo().getShortName();
			if (SHORT_NAME.matcher(shortName).matches()) {
				shortNameClasses++;
			}
			for (MethodNode mth : cls.getMethods()) {
				if (!budget.visitNode()) {
					return partial(budget, totalClasses, shortNameClasses, totalMethods,
							shortNameMethods, reflectionSites, dynamicLoadRefs, stringDecryptors,
							wrapperMethods, jniDelegation, opaqueCandidates, proxyCandidates);
				}
				totalMethods++;
				if (SHORT_NAME.matcher(mth.getMethodInfo().getName()).matches()) {
					shortNameMethods++;
				}
				if (mth.getAccessFlags().isNative()) {
					if (jniDelegation.size() < limit) {
						Map<String, Object> j = new LinkedHashMap<>();
						j.put("method", MethodRef.of(mth).id());
						j.put("pattern", "jni-delegation");
						j.put("origin", Origin.STRUCTURAL.label());
						j.put("confidence", "high");
						j.put("evidence", "declared ACC_NATIVE; body lives in a bundled .so");
						jniDelegation.add(j);
					}
					continue;
				}
				if (mth.isNoCode()) {
					continue;
				}
				List<InsnNode> insns = InstrAccess.allInstructions(mth);
				int callSites = 0;
				int constCount = 0;
				int insnCount = 0;
				for (InsnNode insn : insns) {
					if (insn == null) {
						continue;
					}
					insnCount++;
					if (insn.getType() == InsnType.CONST || insn.getType() == InsnType.CONST_STR) {
						constCount++;
					}
					if (insn.getType() == InsnType.INVOKE && insn instanceof BaseInvokeNode) {
						callSites++;
						MethodRef ref = MethodRef.of(((BaseInvokeNode) insn).getCallMth());
						String api = ref.className() + '.' + ref.name();
						if (REFLECT_API.matcher(api).find()) {
							reflectionSites++;
						}
						if (DEX_CLASS_LOADER.matcher(api).find()) {
							dynamicLoadRefs++;
						}
					}
					if (insn.getType() == InsnType.IF || insn.getType() == InsnType.TERNARY) {
						String s = insn.toString();
						if (insn.getType() == InsnType.TERNARY && OPAQUE_PREDICATE.matcher(s).find()
								&& opaqueCandidates.size() < limit) {
							Map<String, Object> o = new LinkedHashMap<>();
							o.put("method", MethodRef.of(mth).id());
							o.put("offset", insn.getOffset());
							o.put("sourceLine", insn.getSourceLine() == 0 ? null : insn.getSourceLine());
							o.put("origin", Origin.HEURISTIC.label());
							o.put("confidence", "low");
							o.put("evidence", "ternary whose condition is a constant literal: " + s);
							opaqueCandidates.add(o);
						}
					}
				}

				// String-decryptor shape: few instructions, called from many sites, returns a
				// constant-built value. Structural (IS a decryptor shape) + heuristic (is it
				// actually used for hiding strings).
				MethodRef ref = MethodRef.of(mth);
				int inDegree = inDegreeOf(mth);
				StaticStringEvaluator.Result eval = StaticStringEvaluator.evaluateReturn(mth);
				if (insnCount <= 12 && constCount >= 1 && inDegree >= 2
						&& (mth.getMethodInfo().getReturnType().toString().equals("java.lang.String")
								|| mth.getMethodInfo().getReturnType().toString().equals("char"))) {
					if (stringDecryptors.size() < limit) {
						Map<String, Object> d = new LinkedHashMap<>();
						d.put("method", ref.id());
						d.put("callSiteCount", inDegree);
						d.put("instructionCount", insnCount);
						d.put("origin", Origin.HEURISTIC.label());
						d.put("confidence", inDegree >= 5 ? "medium" : "low");
						d.put("evidence", "small constant-building method with " + inDegree
								+ " distinct callers returning a string");
						d.put("staticEvaluation", eval.toMap());
						if (eval.isConstant()) {
							d.put("recoveredValue", eval.value());
							d.put("recoveredBy", "pure static evaluation, no code execution");
						}
						stringDecryptors.add(d);
					}
				}

				// Wrapper / proxy: tiny body that only forwards its arguments.
				if (insnCount <= 6 && callSites >= 1
						&& mth.getArgTypes().size() <= 4 && wrapperMethods.size() < limit) {
					MetaCall meta = singleForwardingCall(mth, insns);
					if (meta != null) {
						Map<String, Object> w = new LinkedHashMap<>();
						w.put("method", ref.id());
						w.put("forwardsTo", meta.target);
						w.put("offset", meta.offset);
						w.put("origin", Origin.HEURISTIC.label());
						w.put("confidence", "medium");
						w.put("evidence", "body is a single call that consumes the method's parameters");
						if (meta.looksLikeProxy()) {
							w.put("pattern", "proxy-method");
							if (proxyCandidates.size() < limit) {
								proxyCandidates.add(w);
							}
						} else {
							w.put("pattern", "wrapper-method");
							wrapperMethods.add(w);
						}
					}
				}
			}
		}

		Map<String, Object> result = new LinkedHashMap<>();
		result.put("scope", "whole project");
		result.put("classCount", totalClasses);
		result.put("nameObfuscation", nameStats(totalClasses, shortNameClasses, totalMethods, shortNameMethods));
		result.put("reflectionCallSites", reflectionSites);
		result.put("dynamicClassLoaderRefs", dynamicLoadRefs);
		result.put("stringDecryptorCandidates", stringDecryptors);
		result.put("wrapperMethods", wrapperMethods);
		result.put("proxyMethods", proxyCandidates);
		result.put("jniDelegation", jniDelegation);
		result.put("opaquePredicateCandidates", opaqueCandidates);
		result.put("origin", Origin.HEURISTIC.label());
		result.put("completeness", jadx.staticanalysis.model.AnalysisCompleteness.from(budget).toMap());
		return result;
	}

	/**
	 * Number of distinct callers, taken from jadx's own usage index.
	 *
	 * <p>The obvious implementation (walk every method's callee edges and count) is
	 * O(methods × callees) — on a 9k-class APK that alone ran for minutes before the first finding.
	 * {@code getUseIn()} is already populated during load, so this is O(1).
	 */
	private static int inDegreeOf(MethodNode mth) {
		return mth.getUseIn() == null ? 0 : mth.getUseIn().size();
	}

	private Map<String, Object> partial(Budget budget, int totalClasses, int shortNameClasses,
			int totalMethods, int shortNameMethods, int reflectionSites, int dynamicLoadRefs,
			List<Map<String, Object>> stringDecryptors, List<Map<String, Object>> wrapperMethods,
			List<Map<String, Object>> jniDelegation, List<Map<String, Object>> opaqueCandidates,
			List<Map<String, Object>> proxyCandidates) {
		Map<String, Object> result = new LinkedHashMap<>();
		result.put("scope", "partial (budget exhausted)");
		result.put("classCount", totalClasses);
		result.put("nameObfuscation", nameStats(totalClasses, shortNameClasses, totalMethods, shortNameMethods));
		result.put("reflectionCallSites", reflectionSites);
		result.put("dynamicClassLoaderRefs", dynamicLoadRefs);
		result.put("stringDecryptorCandidates", stringDecryptors);
		result.put("wrapperMethods", wrapperMethods);
		result.put("proxyMethods", proxyCandidates);
		result.put("jniDelegation", jniDelegation);
		result.put("opaquePredicateCandidates", opaqueCandidates);
		result.put("origin", Origin.HEURISTIC.label());
		result.put("completeness", jadx.staticanalysis.model.AnalysisCompleteness.from(budget).toMap());
		return result;
	}

	private static Map<String, Object> nameStats(int totalClasses, int shortClasses, int totalMethods,
			int shortMethods) {
		Map<String, Object> m = new LinkedHashMap<>();
		m.put("shortClassNames", shortClasses);
		m.put("shortMethodNames", shortMethods);
		m.put("classRatio", totalClasses == 0 ? 0.0 : Math.round(shortClasses * 10000.0 / totalClasses) / 100.0);
		m.put("methodRatio", totalMethods == 0 ? 0.0
				: Math.round(shortMethods * 10000.0 / totalMethods) / 100.0);
		m.put("origin", Origin.HEURISTIC.label());
		m.put("confidence", "medium — a legitimate app can use 1–2 character names");
		return m;
	}

	private static final class MetaCall {
		final String target;
		final int offset;
		final List<String> passedRegisters = new ArrayList<>();
		final boolean receiverPassed;

		MetaCall(String target, int offset, boolean receiverPassed) {
			this.target = target;
			this.offset = offset;
			this.receiverPassed = receiverPassed;
		}

		boolean looksLikeProxy() {
			// A proxy forwards the incoming receiver object unchanged (invocation handler shape).
			return receiverPassed;
		}
	}

	private static MetaCall singleForwardingCall(MethodNode mth, List<InsnNode> insns) {
		InsnNode onlyCall = null;
		for (InsnNode insn : insns) {
			if (insn == null) {
				continue;
			}
			if (insn.getType() == InsnType.INVOKE && insn instanceof BaseInvokeNode) {
				if (onlyCall != null) {
					return null; // more than one call: not a simple forwarder
				}
				onlyCall = insn;
			}
		}
		if (onlyCall == null) {
			return null;
		}
		BaseInvokeNode invoke = (BaseInvokeNode) onlyCall;
		boolean receiverPassed = !invoke.isStaticCall() && invoke.getArgsCount() > 0
				&& invoke.getArg(0) instanceof jadx.core.dex.instructions.args.RegisterArg
				&& ((jadx.core.dex.instructions.args.RegisterArg) invoke.getArg(0)).getRegNum()
						== (mth.getThisArg() != null ? mth.getThisArg().getRegNum() : -1);
		return new MetaCall(MethodRef.of(invoke.getCallMth()).id(), invoke.getOffset(), receiverPassed);
	}

	/* ===================== 2. reflection analysis ===================== */

	/**
	 * Reflection sites with whatever constant target can be recovered.
	 *
	 * <p>Only string constants that flow syntactically into the reflective call (as an argument or
	 * through a single SSA definition) are reported. When several candidates exist all are listed;
	 * when none can be proven the site is {@code unresolved}, which is the honest answer.
	 */
	public Map<String, Object> analyzeReflection(Budget budget, int limit) {
		List<Map<String, Object>> sites = new ArrayList<>();
		List<String> unresolved = new ArrayList<>();
		for (MethodNode mth : callGraph.allMethods()) {
			if (budget.timeUp()) {
				break;
			}
			if (!budget.visitNode()) {
				break;
			}
			for (InsnNode insn : InstrAccess.allInstructions(mth)) {
				if (insn == null || insn.getType() != InsnType.INVOKE || !(insn instanceof BaseInvokeNode)) {
					continue;
				}
				MethodRef ref = MethodRef.of(((BaseInvokeNode) insn).getCallMth());
				String api = ref.className() + '.' + ref.name();
				if (!REFLECT_API.matcher(api).find()) {
					continue;
				}
				if (sites.size() >= limit) {
					budget.truncate("maxResults(" + limit + ")");
					break;
				}
				Map<String, Object> site = new LinkedHashMap<>();
				site.put("method", MethodRef.of(mth).id());
				site.put("offset", insn.getOffset());
				site.put("sourceLine", insn.getSourceLine() == 0 ? null : insn.getSourceLine());
				site.put("api", api);
				List<String> constants = constantArgsOf((BaseInvokeNode) insn);
				if (constants.isEmpty()) {
					site.put("resolution", "unresolved");
					site.put("origin", Origin.UNKNOWN.label());
					site.put("limitation", "no constant class/method name reachable from this call site");
					unresolved.add(MethodRef.of(mth).id() + "@" + insn.getOffset() + ":" + api);
				} else {
					site.put("resolution", "constant-target");
					site.put("origin", Origin.STATIC_ANALYSIS.label());
					site.put("targets", constants);
				}
				site.put("impact", "a reflective call is an unresolved edge in the call graph");
				sites.add(site);
			}
		}
		Map<String, Object> result = new LinkedHashMap<>();
		result.put("sites", sites);
		result.put("unresolvedCount", unresolved.size());
		if (!unresolved.isEmpty()) {
			result.put("unresolved", unresolved);
		}
		result.put("completeness", jadx.staticanalysis.model.AnalysisCompleteness.from(budget).toMap());
		return result;
	}

	private static List<String> constantArgsOf(BaseInvokeNode invoke) {
		List<String> constants = new ArrayList<>();
		for (InsnArg arg : invoke.getArgList()) {
			String constant = constantOf(arg, 0);
			if (constant != null && !constants.contains(constant)) {
				constants.add(constant);
			}
		}
		return constants;
	}

	private static String constantOf(InsnArg arg, int depth) {
		if (depth > 6 || arg == null) {
			return null;
		}
		if (arg.isInsnWrap()) {
			InsnNode wrapped = ((InsnWrapArg) arg).getWrapInsn();
			if (wrapped instanceof ConstStringNode) {
				return ((ConstStringNode) wrapped).getString();
			}
			return null;
		}
		if (arg instanceof jadx.core.dex.instructions.args.RegisterArg) {
			SSAVar var = ((jadx.core.dex.instructions.args.RegisterArg) arg).getSVar();
			if (var == null) {
				return null;
			}
			InsnNode def = var.getAssignInsn();
			if (def instanceof ConstStringNode) {
				return ((ConstStringNode) def).getString();
			}
			return null;
		}
		return null;
	}

	/* ===================== 3. rename suggestions ===================== */

	/**
	 * Produces renames as suggestions only. Nothing is applied here; applying goes through the
	 * existing {@code rename} command so jadx's alias mechanism (and its undo) stays authoritative.
	 */
	public List<Map<String, Object>> suggestRenames(String className, Budget budget, int limit) {
		List<Map<String, Object>> suggestions = new ArrayList<>();
		ClassNode cls = root.resolveClass(className);
		if (cls == null) {
			return suggestions;
		}
		for (MethodNode mth : cls.getMethods()) {
			if (suggestions.size() >= limit) {
				budget.truncate("maxResults(" + limit + ")");
				break;
			}
			if (!SHORT_NAME.matcher(mth.getMethodInfo().getName()).matches()) {
				continue;
			}
			Evidence evidence = gatherNamingEvidence(mth);
			if (evidence.score == 0) {
				continue;
			}
			Map<String, Object> s = new LinkedHashMap<>();
			s.put("target", "method");
			s.put("originalName", MethodRef.of(mth).id());
			s.put("suggestedName", evidence.suggestion);
			s.put("confidence", evidence.score >= 3 ? "medium" : "low");
			s.put("origin", Origin.HEURISTIC.label());
			s.put("reasoning", evidence.reasoning);
			s.put("evidence", evidence.evidence);
			s.put("impactScope", "declaration plus every caller; jadx alias propagates on decompile");
			s.put("applied", false);
			suggestions.add(s);
		}
		return suggestions;
	}

	private static final class Evidence {
		String suggestion;
		int score;
		String reasoning;
		final List<String> evidence = new ArrayList<>();
	}

	private Evidence gatherNamingEvidence(MethodNode mth) {
		Evidence ev = new Evidence();
		List<String> callees = new ArrayList<>();
		List<String> constants = new ArrayList<>();
		Set<String> fieldReads = new LinkedHashSet<>();
		for (InsnNode insn : InstrAccess.allInstructions(mth)) {
			if (insn == null) {
				continue;
			}
			if (insn.getType() == InsnType.INVOKE && insn instanceof BaseInvokeNode) {
				MethodRef ref = MethodRef.of(((BaseInvokeNode) insn).getCallMth());
				String simple = ref.className() + '.' + ref.name();
				if (!callees.contains(simple)) {
					callees.add(simple);
				}
			}
			if (insn instanceof ConstStringNode) {
				String s = ((ConstStringNode) insn).getString();
				if (s.length() >= 3 && constants.size() < 5) {
					constants.add(s);
				}
			}
			for (InsnNode inner : new ArrayList<InsnNode>() {
				{
					insn.visitInsns((java.util.function.Consumer<InsnNode>) this::add);
				}
			}) {
				if (inner instanceof jadx.core.dex.instructions.IndexInsnNode
						&& inner.getType() == InsnType.IGET) {
					Object index = ((jadx.core.dex.instructions.IndexInsnNode) inner).getIndex();
					if (index instanceof jadx.core.dex.info.FieldInfo) {
						fieldReads.add(((jadx.core.dex.info.FieldInfo) index).getName());
					}
				}
			}
		}
		if (!callees.isEmpty()) {
			ev.score++;
			ev.evidence.add("invokes " + String.join(", ", callees.subList(0, Math.min(4, callees.size()))));
		}
		if (!constants.isEmpty()) {
			ev.score++;
			ev.evidence.add("references literals " + constants);
		}
		if (!fieldReads.isEmpty()) {
			ev.score++;
			ev.evidence.add("reads fields " + fieldReads);
		}
		if (ev.score == 0) {
			return ev;
		}

		// Name derived from the strongest single signal. Deliberately mechanical and prefixed with
		// "suggested" markers so a human/AI must confirm before applying.
		for (String c : callees) {
			String lower = c.toLowerCase(Locale.ROOT);
			if (lower.contains("cipher") || lower.contains("encrypt") || lower.contains("digest")
					|| lower.contains("mac") || lower.contains("hmac") || lower.contains("sha")
					|| lower.contains("sign")) {
				ev.suggestion = "computeCryptoValue";
				ev.reasoning = "calls crypto primitives (" + c + "); whether it is signing, hashing "
						+ "or encryption cannot be distinguished from the call list alone";
				return ev;
			}
			if (lower.contains("httpurlconnection") || lower.contains("okhttp") || lower.contains("request")) {
				ev.suggestion = "performNetworkRequest";
				ev.reasoning = "drives an HTTP client (" + c + ")";
				return ev;
			}
		}
		if (!constants.isEmpty()) {
			String sample = constants.get(0).replaceAll("[^A-Za-z0-9]+", "_");
			if (sample.length() > 24) {
				sample = sample.substring(0, 24);
			}
			ev.suggestion = "handle_" + sample;
			ev.reasoning = "no dominant callee; the name is derived from the first stable literal";
			return ev;
		}
		ev.suggestion = "derivedFrom_" + (fieldReads.isEmpty() ? "calls" : fieldReads.iterator().next());
		ev.reasoning = "named from the field it reads";
		return ev;
	}

	/** Find the direct callers of a suspected decryptor, for evidence and reachability. */
	public List<CallEdge> callSites(MethodNode mth) {
		return callGraph.callers(mth);
	}
}
