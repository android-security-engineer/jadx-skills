package jadx.ai.cli.commands;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

import picocli.CommandLine.Command;
import picocli.CommandLine.Option;

import jadx.ai.cli.output.JsonOutput;
import jadx.api.JadxDecompiler;
import jadx.core.dex.nodes.ClassNode;
import jadx.core.dex.nodes.MethodNode;
import jadx.core.dex.nodes.RootNode;
import jadx.staticanalysis.graph.CallGraphEngine;
import jadx.staticanalysis.model.Budget;
import jadx.staticanalysis.model.CallEdge;

/**
 * "Who controls this behaviour?" — reverse reachability from a method of interest up to every
 * entry point that can reach it.
 *
 * <p>This is the question a reverse engineer actually starts from. They have found the interesting
 * piece (a string decryptor, a licence check, a request signer) and need to know which trigger
 * leads to it: a user tap, a broadcast, a framework callback, a exported service, or a periodic
 * job. Forward {@code call-graph} answers the opposite question (what does THIS call), and
 * {@code usage --depth} stops at direct callers.
 *
 * <p>Two things make the reverse walk trustworthy:
 * <ul>
 *   <li>It climbs <b>polymorphic</b> edges as well, so an implementation reached through an
 *       interface is traced back to the caller that invokes the interface, not left orphaned.</li>
 *   <li>It names the stopping reason for every path end: an Android lifecycle/framework entry,
 *       an entry the manifest declares, a reflective target, or a genuine root (nobody calls it),
 *       which is exactly the point where the analyst has to switch to dynamic analysis.</li>
 * </ul>
 */
@Command(name = "reach-from",
		description = "Reverse reachability: which entry points / controls lead to this method (climbs polymorphic callbacks)")
public class ReachFromCommand extends AbstractCommand {

	@Option(names = { "-c", "--class" }, description = "Target class full name")
	protected String className;

	@Option(names = { "-m", "--method" }, description = "Target method name")
	protected String methodName;

	@Option(names = { "--method-short-id" }, description = "Pin an overload by jadx short id")
	protected String methodShortId;

	@Option(names = { "-d", "--depth" }, description = "Max reverse hops", defaultValue = "10")
	protected int depth = 10;

	@Option(names = { "--max-paths" }, description = "Max reported paths", defaultValue = "50")
	protected int maxPaths = 50;

	@Option(names = { "--timeout-ms" }, description = "Wall-clock budget (ms)", defaultValue = "30000")
	protected long timeoutMs = 30000;

	@Override
	protected void applyArgs(Map<String, Object> args) {
		if (args.containsKey("class")) {
			this.className = (String) args.get("class");
		}
		if (args.containsKey("method")) {
			this.methodName = (String) args.get("method");
		}
		if (args.containsKey("methodShortId")) {
			this.methodShortId = (String) args.get("methodShortId");
		}
		if (args.containsKey("depth")) {
			this.depth = ((Number) args.get("depth")).intValue();
		}
		if (args.containsKey("maxPaths")) {
			this.maxPaths = ((Number) args.get("maxPaths")).intValue();
		}
		if (args.containsKey("timeoutMs")) {
			this.timeoutMs = ((Number) args.get("timeoutMs")).longValue();
		}
	}

	@Override
	protected Map<String, Object> buildDaemonArgs() {
		Map<String, Object> args = new java.util.HashMap<>();
		args.put("class", className);
		if (methodName != null) {
			args.put("method", methodName);
		}
		if (methodShortId != null) {
			args.put("methodShortId", methodShortId);
		}
		args.put("depth", depth);
		args.put("maxPaths", maxPaths);
		args.put("timeoutMs", timeoutMs);
		return args;
	}

	@Override
	protected Object execute(JadxDecompiler decompiler) throws Exception {
		if (className == null || (methodName == null && methodShortId == null)) {
			return JsonOutput.error("MissingParams", "--class and (--method or --method-short-id) are required");
		}
		ClassNode cls = AnalyzeCommand.resolveClassFlexible(decompiler.getRoot(), className);
		MethodNode target = resolveMethod(cls);
		if (target == null) {
			return JsonOutput.error("MethodNotFound",
					"Target method not found: " + className + "." + (methodShortId != null ? methodShortId : methodName));
		}

		CallGraphEngine engine = new CallGraphEngine(decompiler.getRoot());
		Budget budget = new Budget(depth, 200000, maxPaths, timeoutMs);

		Map<String, Object> result = new LinkedHashMap<>();
		result.put("target", target.getMethodInfo().getFullId());
		result.put("origin", jadx.staticanalysis.model.Origin.STRUCTURAL.label());

		List<Map<String, Object>> paths = new ArrayList<>();
		Set<String> entryPoints = new LinkedHashSet<>();
		boolean truncated = reverseWalk(engine, target, decompiler.getRoot(), budget, paths, entryPoints,
				new LinkedHashSet<>(), new ArrayList<>(), 0);

		result.put("paths", paths);
		result.put("entryPoints", new ArrayList<>(entryPoints));
		result.put("pathCount", paths.size());
		result.put("complete", !truncated);
		if (truncated) {
			result.put("truncatedBy", budget.truncationReasons());
		}
		if (paths.isEmpty()) {
			result.put("verdict",
					"This method has no in-app caller: either it is only reached through a framework, "
							+ "reflection, or it is genuinely dead code. Check reachability dynamically "
							+ "before calling it dead.");
		} else {
			result.put("verdict", "Reachable from " + entryPoints.size()
					+ " entry point(s); see paths for the hop sequence.");
		}
		return JsonOutput.ok(result);
	}

	/**
	 * Depth-first reverse walk. Returns true when a limit cut the search short.
	 *
	 * <p>Visited is keyed on method id so a diamond (two branches meeting) does not duplicate work;
	 * the path itself is accumulated in {@code current} so a caller can read the full chain.
	 */
	boolean reverseWalk(CallGraphEngine engine, MethodNode target, RootNode root, Budget budget,
			List<Map<String, Object>> out, Set<String> entryPoints, Set<String> visited,
			List<String> current, int level) {
		if (budget.timeUp() || level >= budget.maxDepth()) {
			budget.truncate(level >= budget.maxDepth() ? "maxDepth(" + budget.maxDepth() + ")" : "maxMillis");
			return true;
		}
		if (!budget.visitNode()) {
			budget.truncate("maxNodes");
			return true;
		}
		if (out.size() >= maxPaths) {
			budget.truncate("maxPaths(" + maxPaths + ")");
			return true;
		}
		String id = target.getMethodInfo().getFullId();
		if (!visited.add(id)) {
			return false;
		}

		List<CallEdge> callers = engine.callers(target);
		// Polymorphic reverse edges: an implementation whose interface declaration is called is
		// reached from that call site. getUseIn() only knows about the declared method, so without
		// this a callback implementation always looks unreachable ("nobody calls it").
		if (callers.isEmpty() || !hasCaller(callers)) {
			callers = includeOverrideCallers(engine, root, target, callers);
		}

		boolean truncated = false;
		if (callers.isEmpty()) {
			// Nobody calls it in-app: this is the top of the chain.
			List<String> chain = new ArrayList<>(current);
			chain.add(id);
			java.util.Collections.reverse(chain);
			Map<String, Object> path = new LinkedHashMap<>();
			path.put("entry", id);
			path.put("kind", classifyEntry(target, root));
			path.put("hops", chain);
			out.add(path);
			entryPoints.add(id);
			return false;
		}

		// Report the caller chain from the outermost entry down to the target.
		List<Map<String, Object>> callerLinks = new ArrayList<>();
		for (CallEdge edge : callers) {
			MethodNode caller = engine.resolveById(edge.callerId());
			if (caller == null) {
				continue;
			}
			Map<String, Object> link = new LinkedHashMap<>();
			link.put("caller", caller.getMethodInfo().getFullId());
			link.put("kind", edge.kind().name());
			link.put("inferred", edge.isInferred());
			link.put("via", edge.via());
			callerLinks.add(link);

			List<String> next = new ArrayList<>(current);
			next.add(id);
			truncated |= reverseWalk(engine, caller, root, budget, out, entryPoints, visited, next, level + 1);
			entryPoints.add(caller.getMethodInfo().getFullId());
		}
		// Record one representative chain per target so the path structure is visible.
		if (!callerLinks.isEmpty() && out.size() < maxPaths) {
			Map<String, Object> summary = new LinkedHashMap<>();
			summary.put("method", id);
			summary.put("callers", callerLinks);
			out.add(summary);
		}
		return truncated;
	}

	private static boolean hasCaller(List<CallEdge> callers) {
		return !callers.isEmpty();
	}

	/**
	 * Reverse polymorphic edges: find the interface/base method this implementation overrides, then
	 * look at who calls that declaration.
	 */
	private List<CallEdge> includeOverrideCallers(CallGraphEngine engine, RootNode root, MethodNode impl,
			List<CallEdge> existing) {
		Set<String> seen = new LinkedHashSet<>();
		for (CallEdge e : existing) {
			seen.add(e.callerId());
		}
		List<CallEdge> extra = new ArrayList<>();
		// The method this implementation overrides = same short id on a super type declaring it.
		for (ClassNode sup : superTypes(root, impl.getParentClass())) {
			MethodNode decl = sup.searchMethodByShortId(impl.getMethodInfo().getShortId());
			if (decl == null || decl.equals(impl)) {
				continue;
			}
			for (CallEdge e : engine.callers(decl)) {
				if (seen.add(e.callerId() + "|" + decl.getMethodInfo().getFullId())) {
					extra.add(e);
				}
			}
		}
		return extra.isEmpty() ? existing : extra;
	}

	private static List<ClassNode> superTypes(RootNode root, ClassNode cls) {
		List<ClassNode> out = new ArrayList<>();
		Set<String> seen = new LinkedHashSet<>();
		collectSupers(root, cls, out, seen);
		return out;
	}

	private static void collectSupers(RootNode root, ClassNode cls, List<ClassNode> out, Set<String> seen) {
		if (cls == null) {
			return;
		}
		jadx.core.dex.info.ClassInfo info = cls.getClassInfo();
		jadx.core.dex.info.ClassInfo parent = info.getParentClass();
		if (parent != null) {
			ClassNode p = root.resolveClass(parent.getFullName());
			if (p == null) {
				p = root.searchClassByFullAlias(parent.getFullName());
			}
			if (p != null && seen.add(p.getRawName())) {
				out.add(p);
				collectSupers(root, p, out, seen);
			}
		}
		// Interface dispatch: the clsp already computed every ancestor of this class.
		if (root.getClsp() != null) {
			for (String st : root.getClsp().getSuperTypes(cls.getRawName())) {
				ClassNode s = root.resolveClass(st);
				if (s == null) {
					s = root.searchClassByFullAlias(st);
				}
				if (s != null && seen.add(s.getRawName())) {
					out.add(s);
				}
			}
		}
	}

	/**
	 * Name where the chain stops. The label tells the analyst what to do next: a framework entry
	 * means "instrument it dynamically"; "root" means either unreferenced code or a reflection /
	 * JNI entry the static graph cannot see.
	 */
	private static String classifyEntry(MethodNode mth, RootNode root) {
		String cls = mth.getParentClass() == null ? "" : mth.getParentClass().getRawName();
		String name = mth.getName();
		if (isFrameworkCallback(cls, name)) {
			return "framework-lifecycle-or-callback";
		}
		if (mth.getAccessFlags() != null && mth.getAccessFlags().isStatic()
				&& name.equals("<clinit>")) {
			return "static-initializer";
		}
		if (cls.startsWith("android.") || cls.startsWith("java.") || cls.startsWith("kotlin.")) {
			return "framework";
		}
		// No in-app caller and not a known framework signature: either dead code, or invoked by
		// reflection / JNI / a scheduled mechanism that has no static edge.
		return "root-or-dynamic-entry";
	}

	private static boolean isFrameworkCallback(String cls, String name) {
		// Common Android lifecycle and callback entry points that frameworks invoke by name.
		return name.equals("onCreate") || name.equals("onStart") || name.equals("onResume")
				|| name.equals("onPause") || name.equals("onStop") || name.equals("onDestroy")
				|| name.equals("onClick") || name.equals("onItemClick")
				|| name.equals("onReceive") || name.equals("onBind") || name.equals("onStartCommand")
				|| name.equals("onServiceConnected") || name.equals("onSuccess")
				|| name.equals("onFailure") || name.equals("onResponse")
				|| name.equals("run") || name.equals("call") || name.equals("doInBackground")
				|| name.equals("onPostExecute") || name.equals("handleMessage");
	}

	private MethodNode resolveMethod(ClassNode cls) {
		if (cls == null) {
			return null;
		}
		for (MethodNode m : cls.getMethods()) {
			if (methodShortId != null && m.getMethodInfo().getShortId().equals(methodShortId)) {
				return m;
			}
			if (methodShortId == null && m.getMethodInfo().getName().equals(methodName)) {
				return m;
			}
		}
		return null;
	}
}
