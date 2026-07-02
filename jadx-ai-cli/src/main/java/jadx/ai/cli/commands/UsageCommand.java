package jadx.ai.cli.commands;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.stream.Collectors;

import picocli.CommandLine.Command;
import picocli.CommandLine.Option;

import jadx.ai.cli.output.JsonOutput;
import jadx.api.JadxDecompiler;
import jadx.api.JavaClass;
import jadx.api.JavaField;
import jadx.api.JavaMethod;
import jadx.api.JavaNode;
import jadx.core.dex.nodes.MethodNode;

@Command(name = "usage", description = "Query usage relationships (call graph, references)")
public class UsageCommand extends AbstractCommand {

	@Option(names = { "-c", "--class" }, description = "Class name to query usage for")
	protected String className;

	@Option(names = { "-m", "--method" }, description = "Method name to query usage for (requires --class; uses the FIRST same-named overload if several exist — use --method-short-id to pin a specific one)")
	protected String methodName;

	@Option(names = { "--method-short-id" }, description =
			"Pin a single method by its short id (e.g. 'onCreate(Landroid/os/Bundle;)V') to query THAT overload's usage. "
					+ "Without this, --method silently uses the first same-named overload and drops the rest. "
					+ "Takes precedence over --method.")
	protected String methodShortId;

	@Option(names = { "-f", "--field" }, description = "Field name to query usage for (requires --class)")
	protected String fieldName;

	@Option(names = { "-t", "--type" }, description = "Query type: useIn (who uses this) or used (what this uses)", defaultValue = "useIn")
	protected String queryType;

	@Option(names = { "-d", "--depth" }, description = "Recursion depth for usage exploration (1=flat, 2+=recursive, default: 1)", defaultValue = "1")
	protected int depth;

	@Option(names = { "--limit" }, description = "Maximum number of refs/nodes in the result (0 = no limit)", defaultValue = "200")
	protected int limit = 200;

	@Override
	protected void applyArgs(Map<String, Object> args) {
		this.className = (String) args.get("class");
		this.methodName = (String) args.get("method");
		this.methodShortId = (String) args.get("methodShortId");
		this.fieldName = (String) args.get("field");
		this.queryType = (String) args.getOrDefault("type", "useIn");
		this.depth = ((Number) args.getOrDefault("depth", 1)).intValue();
		if (args.containsKey("limit") && args.get("limit") != null) {
			this.limit = ((Number) args.get("limit")).intValue();
		}
	}

	@Override
	protected Object execute(JadxDecompiler decompiler) throws Exception {
		if (className == null) {
			return JsonOutput.error("MissingClass", "--class is required");
		}
		JavaClass cls = decompiler.searchJavaClassByOrigFullName(className);
		if (cls == null) {
			List<JavaClass> matches = decompiler.getClasses()
					.stream()
					.filter(c -> c.getFullName().contains(className))
					.collect(Collectors.toList());
			if (matches.isEmpty()) {
				return JsonOutput.error("ClassNotFound", "Class not found: " + className);
			}
			cls = matches.get(0);
		}

		// jadx getCode() (called as a decompile trigger in each query path) and the subsequent
		// getUsed()/getUseIn() traversals throw JadxRuntimeException (unchecked) on malformed
		// classes — guard so the daemon/MCP/server caller gets a structured UsageFailed errorType,
		// not a crash. (ClassNotFound handled above; MethodNotFound/FieldNotFound inside each path.)
		try {
			if (methodShortId != null && !methodShortId.isBlank()) {
				return queryMethodUsageByShortId(cls, methodShortId.trim());
			}
			if (methodName != null) {
				return queryMethodUsage(cls, methodName);
			}
			if (fieldName != null) {
				return queryFieldUsage(cls, fieldName);
			}
			return queryClassUsage(cls);
		} catch (Exception e) {
			return JsonOutput.error("UsageFailed",
					"Failed to analyze usage for " + cls.getFullName() + ": " + e.getMessage());
		}
	}

	private Object queryClassUsage(JavaClass cls) {
		cls.getCode();
		UsageResult result = new UsageResult();
		result.target = cls.getFullName();
		result.targetType = "class";

		if ("used".equals(queryType)) {
			result.queryType = "used";
			List<UsageRef> refs = new ArrayList<>();
			for (JavaMethod m : cls.getMethods()) {
				for (JavaNode node : m.getUsed()) {
					if (limit > 0 && refs.size() >= limit) {
						result.truncated = true;
						break;
					}
					UsageRef ref = new UsageRef();
					ref.name = node.getFullName();
					ref.nodeType = getNodeType(node);
					refs.add(ref);
				}
				if (limit > 0 && refs.size() >= limit) {
					break;
				}
			}
			result.references = refs;
		} else {
			result.queryType = "useIn";
			List<UsageRef> refs = new ArrayList<>();
			for (JavaNode node : cls.getUseIn()) {
				if (limit > 0 && refs.size() >= limit) {
					result.truncated = true;
					break;
				}
				UsageRef ref = new UsageRef();
				ref.name = node.getFullName();
				ref.nodeType = getNodeType(node);
				refs.add(ref);
			}
			result.references = refs;
		}
		return JsonOutput.ok(result);
	}

	private Object queryMethodUsage(JavaClass cls, String mthName) {
		cls.getCode();
		List<JavaMethod> methods = cls.getMethods()
				.stream()
				.filter(m -> m.getName().equals(mthName))
				.collect(Collectors.toList());
		if (methods.isEmpty()) {
			return JsonOutput.error("MethodNotFound", "Method not found: " + mthName);
		}
		// NB: takes the FIRST same-named overload. If the class has several overloads of mthName,
		// the others are silently dropped — use --method-short-id to pin a specific one.
		return buildMethodUsageResult(methods.get(0));
	}

	/**
	 * Pin a single method by its jadx short id ({@code name(argtypes)rettype}) and query THAT
	 * overload's usage. {@link #queryMethodUsage} matches by name and silently keeps only the first
	 * same-named overload — here we fail on ambiguity (no match → MethodNotFound) and never fold
	 * overloads together, so the returned useIn/used belong to exactly the overload the caller asked
	 * about.
	 */
	private Object queryMethodUsageByShortId(JavaClass cls, String shortId) {
		cls.getCode();
		JavaMethod mth = null;
		for (JavaMethod m : cls.getMethods()) {
			MethodNode mn = m.getMethodNode();
			if (shortId.equals(mn.getMethodInfo().getShortId())) {
				mth = m;
				break;
			}
		}
		if (mth == null) {
			return JsonOutput.error("MethodNotFound",
					"No method with short id '" + shortId + "' in class " + cls.getFullName()
							+ ". Use `class-detail` to list method short ids first.");
		}
		return buildMethodUsageResult(mth);
	}

	private Object buildMethodUsageResult(JavaMethod mth) {
		if (depth > 1) {
			UsageTreeResult result = new UsageTreeResult();
			result.target = mth.getFullName();
			result.targetType = "method";
			result.queryType = queryType;
			result.depth = depth;
			UsageTreeRef rootRef = new UsageTreeRef();
			rootRef.name = mth.getFullName();
			rootRef.nodeType = "method";
			// visited guards against cycles (A↔B mutual refs) which would recurse until stack
			// overflow, AND against re-expanding the same node reached via different paths (which
			// inflates the tree exponentially on widely-used symbols). Cap total nodes at `limit`
			// so the JSON stays bounded even on a symbol with thousands of refs.
			Set<String> visited = new HashSet<>();
			visited.add(mth.getFullName());
			collectUsageRecursive(mth, 1, rootRef, visited, new int[]{1});
			result.usageTree = rootRef.children;
			result.truncated = visited.size() - 1 >= limit && limit > 0;
			result.overrideRelatedMethods = new ArrayList<>();
			for (JavaMethod override : mth.getOverrideRelatedMethods()) {
				result.overrideRelatedMethods.add(override.getFullName());
			}
			result.callsSelf = mth.callsSelf();
			return JsonOutput.ok(result);
		}

		List<UsageRef> refs = new ArrayList<>();
		List<JavaNode> nodes = "used".equals(queryType) ? mth.getUsed() : mth.getUseIn();
		boolean truncated = false;
		for (JavaNode node : nodes) {
			if (limit > 0 && refs.size() >= limit) {
				truncated = true;
				break;
			}
			refs.add(buildUsageRef(node));
		}
		UsageResult result = new UsageResult();
		result.target = mth.getFullName();
		result.targetType = "method";
		result.queryType = queryType;
		result.references = refs;
		result.truncated = truncated;
		result.overrideRelatedMethods = new ArrayList<>();
		for (JavaMethod override : mth.getOverrideRelatedMethods()) {
			result.overrideRelatedMethods.add(override.getFullName());
		}
		result.callsSelf = mth.callsSelf();
		result.unresolvedUsed = new ArrayList<>();
		for (jadx.api.plugins.input.data.IMethodRef ref : mth.getUnresolvedUsed()) {
			result.unresolvedUsed.add(ref.toString());
		}
		return JsonOutput.ok(result);
	}

	private Object queryFieldUsage(JavaClass cls, String fldName) {
		cls.getCode();
		JavaField target = null;
		for (JavaField f : cls.getFields()) {
			if (f.getName().equals(fldName)) {
				target = f;
				break;
			}
		}
		if (target == null) {
			return JsonOutput.error("FieldNotFound", "Field not found: " + fldName);
		}
		List<UsageRef> refs = new ArrayList<>();
		boolean truncated = false;
		for (JavaNode node : target.getUseIn()) {
			if (limit > 0 && refs.size() >= limit) {
				truncated = true;
				break;
			}
			UsageRef ref = new UsageRef();
			ref.name = node.getFullName();
			ref.nodeType = getNodeType(node);
			refs.add(ref);
		}
		UsageResult result = new UsageResult();
		result.target = target.getFullName();
		result.targetType = "field";
		result.references = refs;
		result.truncated = truncated;
		return JsonOutput.ok(result);
	}

	private String getNodeType(JavaNode node) {
		if (node instanceof JavaClass) {
			return "class";
		}
		if (node instanceof JavaMethod) {
			return "method";
		}
		if (node instanceof JavaField) {
			return "field";
		}
		return "unknown";
	}

	private UsageRef buildUsageRef(JavaNode node) {
		UsageRef ref = new UsageRef();
		ref.name = node.getFullName();
		ref.nodeType = getNodeType(node);
		return ref;
	}

	/**
	 * Recursively collect the usage tree. {@code visited} (keyed by {@link JavaNode#getFullName()})
	 * breaks cycles (A↔B mutual refs would otherwise recurse to stack overflow) and prevents
	 * re-expanding a node reached via a different path (which inflates the tree). {@code nodeCount}
	 * is a 1-element array used as a mutable counter: once it exceeds {@code limit} we stop adding
	 * children so the JSON stays bounded on widely-used symbols (java.lang.String, Log.d, etc.).
	 */
	private void collectUsageRecursive(JavaNode node, int currentDepth, UsageTreeRef parent,
			Set<String> visited, int[] nodeCount) {
		List<JavaNode> nodes;
		if (node instanceof JavaMethod) {
			nodes = "used".equals(queryType) ? ((JavaMethod) node).getUsed() : node.getUseIn();
		} else {
			nodes = "used".equals(queryType) ? new ArrayList<>() : node.getUseIn();
		}
		for (JavaNode child : nodes) {
			if (limit > 0 && nodeCount[0] >= limit) {
				return;
			}
			String childKey = child.getFullName();
			UsageTreeRef childRef = new UsageTreeRef();
			childRef.name = childKey;
			childRef.nodeType = getNodeType(child);
			// Visit (expand) each distinct node at most once across the whole tree.
			// Visit (expand) each distinct node at most once across the whole tree.
			if (visited.add(childKey)) {
				nodeCount[0]++;
				if (currentDepth < depth) {
					collectUsageRecursive(child, currentDepth + 1, childRef, visited, nodeCount);
				}
			}
			parent.children.add(childRef);
		}
	}

	static class UsageResult {
		String target;
		String targetType;
		String queryType;
		List<UsageRef> references;
		List<String> overrideRelatedMethods;
		boolean callsSelf;
		List<String> unresolvedUsed;
		boolean truncated;
	}

	static class UsageRef {
		String name;
		String nodeType;
	}

	static class UsageTreeResult {
		String target;
		String targetType;
		String queryType;
		int depth;
		List<UsageTreeRef> usageTree;
		List<String> overrideRelatedMethods;
		boolean callsSelf;
		boolean truncated;
	}

	static class UsageTreeRef {
		String name;
		String nodeType;
		List<UsageTreeRef> children = new ArrayList<>();
	}
	@Override
	protected Map<String, Object> buildDaemonArgs() {
		Map<String, Object> args = new HashMap<>();
		if (className != null) {
			args.put("class", className);
		}
		if (methodName != null) {
			args.put("method", methodName);
		}
		if (fieldName != null) {
			args.put("field", fieldName);
		}
		args.put("type", queryType);
		args.put("depth", depth);
		args.put("limit", limit);
		return args;
	}

}
