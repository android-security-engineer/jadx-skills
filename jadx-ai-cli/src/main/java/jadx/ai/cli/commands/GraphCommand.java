package jadx.ai.cli.commands;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

import picocli.CommandLine.Command;
import picocli.CommandLine.Option;

import jadx.ai.cli.output.JsonOutput;
import jadx.api.JadxDecompiler;
import jadx.api.JavaClass;
import jadx.api.JavaMethod;
import jadx.api.JavaNode;
import jadx.core.dex.nodes.MethodNode;

@Command(name = "graph", description = "Generate call graph, inheritance graph, or usage graph")
public class GraphCommand extends AbstractCommand {

	@Option(names = {"-t", "--type"}, description = "Graph type: call, inheritance, usage", defaultValue = "call")
	protected String graphType;

	@Option(names = {"-c", "--class"}, description = "Target class name (full name)")
	protected String className;

	@Option(names = {"-m", "--method"}, description = "Target method name (within class; matches ALL overloads of that name)")
	protected String methodName;

	@Option(names = {"--method-short-id"}, description =
			"Pin a single method by its short id (e.g. 'onCreate(Landroid/os/Bundle;)V') for the call graph. "
					+ "Disambiguates overloaded methods that share a name. Takes precedence over --method.")
	protected String methodShortId;

	@Option(names = {"-d", "--depth"}, description = "Max traversal depth", defaultValue = "3")
	protected int depth;

	@Option(names = {"--graph-format"}, description = "Graph serialization: json, mermaid, dot", defaultValue = "json")
	protected String outputFormat;

	@Option(names = {"--max-nodes"}, description = "Cap on graph node count (0 = no limit); an inheritance graph with no --class walks every class, so this bounds it", defaultValue = "5000")
	protected int maxNodes = 5000;

	@Override
	protected void applyArgs(Map<String, Object> args) {
		this.graphType = (String) args.getOrDefault("type", "call");
		this.className = (String) args.get("class");
		this.methodName = (String) args.get("method");
		this.methodShortId = (String) args.get("methodShortId");
		this.depth = ((Number) args.getOrDefault("depth", 3)).intValue();
		this.outputFormat = (String) args.getOrDefault("format", "json");
		if (args.containsKey("max-nodes") && args.get("max-nodes") != null) {
			this.maxNodes = ((Number) args.get("max-nodes")).intValue();
		}
	}

	@Override
	protected Object execute(JadxDecompiler decompiler) throws Exception {
		if (className == null && !"inheritance".equals(graphType)) {
			return JsonOutput.error("MissingClass", "--class is required for " + graphType + " graph");
		}

		// jadx getUsed()/getUseIn()/getMethodNode() (used across the call/inheritance/usage
		// traversals) can throw on edge-case classes — guard so the daemon/MCP/server caller
		// gets a structured GraphBuildFailed errorType, not a crash. (MissingClass/InvalidType
		// above stay outside the guard.)
		try {
			switch (graphType) {
				case "call":
					return buildCallGraph(decompiler);
				case "inheritance":
					return buildInheritanceGraph(decompiler);
				case "usage":
					return buildUsageGraph(decompiler);
				default:
					return JsonOutput.error("InvalidType", "Unknown graph type: " + graphType);
			}
		} catch (Exception e) {
			String ctx = className != null ? className : "(inheritance all-classes)";
			return JsonOutput.error("GraphBuildFailed",
					"Failed to build " + graphType + " graph for " + ctx + ": " + e.getMessage());
		}
	}

	private Object buildCallGraph(JadxDecompiler decompiler) throws Exception {
		JavaClass cls = decompiler.searchJavaClassByOrigFullName(className);
		if (cls == null) {
			return JsonOutput.error("ClassNotFound", "Class not found: " + className);
		}

		// If a short id is given, pin the single matching method NOW (fail fast on miss) so the graph
		// is rooted at exactly that overload, not every same-named method. Without this, --method
		// matches by name and folds all overloads into one graph — their node ids would collide
		// (clsName + "." + name is not unique across overloads) and the caller couldn't tell which
		// overload's callees are which.
		if (methodShortId != null && !methodShortId.isBlank()) {
			String needle = methodShortId.trim();
			boolean found = false;
			for (JavaMethod m : cls.getMethods()) {
				MethodNode mn = m.getMethodNode();
				if (needle.equals(mn.getMethodInfo().getShortId())) {
					found = true;
					break;
				}
			}
			if (!found) {
				return JsonOutput.error("MethodNotFound",
						"No method with short id '" + needle + "' in class " + cls.getFullName()
								+ ". Use `class-detail` to list method short ids first.");
			}
		}

		GraphData graph = new GraphData();
		graph.type = "call";
		graph.root = cls.getFullName();

		Set<String> visited = new HashSet<>();
		collectCallGraph(cls, methodName, methodShortId, depth, 0, visited, graph);

		return formatGraph(graph);
	}

	private void collectCallGraph(JavaClass cls, String targetMethod, String targetShortId,
			int maxDepth, int currentDepth, Set<String> visited, GraphData graph) {
		String clsName = cls.getFullName();
		// Visit key includes the short id when pinning a single overload, so two same-named overloads
		// don't collapse onto each other's visit record.
		String visitKey = clsName + "." + (targetShortId != null ? targetShortId : targetMethod);
		if (currentDepth > maxDepth || !visited.add(visitKey)) {
			return;
		}

		GraphNode node = new GraphNode();
		node.id = clsName;
		node.type = "class";
		node.label = clsName;
		graph.nodes.add(node);

		for (JavaMethod m : cls.getMethods()) {
			MethodNode mn = m.getMethodNode();
			String sid = mn.getMethodInfo().getShortId();
			if (targetShortId != null) {
				// Pin a single overload by short id; skip every other method (incl. same-named overloads).
				if (!sid.equals(targetShortId)) {
					continue;
				}
			} else if (targetMethod != null && !m.getName().equals(targetMethod)) {
				continue;
			}
			// Include the short id in the node id so same-named overloads don't collide in the graph.
			String methodId = clsName + "." + sid;
			GraphNode methodNode = new GraphNode();
			methodNode.id = methodId;
			methodNode.type = "method";
			methodNode.label = m.getName();
			graph.nodes.add(methodNode);

			GraphEdge classToMethod = new GraphEdge();
			classToMethod.source = clsName;
			classToMethod.target = methodId;
			classToMethod.type = "contains";
			graph.edges.add(classToMethod);

			for (JavaNode used : m.getUsed()) {
				String usedId;
				String usedType;
				if (used instanceof JavaMethod) {
					JavaMethod usedMethod = (JavaMethod) used;
					JavaClass parent = usedMethod.getDeclaringClass();
					// Disambiguate overloaded callees by short id (same scheme as caller node ids).
					String usedSid = usedMethod.getMethodNode().getMethodInfo().getShortId();
					usedId = parent.getFullName() + "." + usedSid;
					usedType = "method";
				} else if (used instanceof JavaClass) {
					usedId = ((JavaClass) used).getFullName();
					usedType = "class";
				} else {
					continue;
				}

				GraphEdge edge = new GraphEdge();
				edge.source = methodId;
				edge.target = usedId;
				edge.type = "calls";
				graph.edges.add(edge);

				if (used instanceof JavaMethod && currentDepth < maxDepth) {
					JavaMethod usedMethod = (JavaMethod) used;
					// Recurse following the callee by its OWN short id, so the next hop pins that specific
					// overload in its declaring class (not every same-named method there either).
					String calleeSid = usedMethod.getMethodNode().getMethodInfo().getShortId();
					collectCallGraph(usedMethod.getDeclaringClass(), null, calleeSid,
							maxDepth, currentDepth + 1, visited, graph);
				}
			}
		}
	}

	private Object buildInheritanceGraph(JadxDecompiler decompiler) throws Exception {
		GraphData graph = new GraphData();
		graph.type = "inheritance";

		Set<String> visited = new HashSet<>();
		// nodeCount caps the graph at --max-nodes so an inheritance graph with no --class (which
		// walks every declaring class in the APK) can't emit tens of thousands of nodes/edges.
		int[] nodeCount = new int[]{0};

		if (className != null) {
			JavaClass cls = decompiler.searchJavaClassByOrigFullName(className);
			if (cls == null) {
				return JsonOutput.error("ClassNotFound", "Class not found: " + className);
			}
			graph.root = cls.getFullName();
			collectInheritanceGraph(cls, depth, 0, visited, graph, nodeCount);
		} else {
			graph.root = "all";
			for (JavaClass cls : decompiler.getClasses()) {
				if (maxNodes > 0 && nodeCount[0] >= maxNodes) {
					graph.truncated = true;
					break;
				}
				if (cls.getDeclaringClass() == null) {
					collectInheritanceGraph(cls, depth, 0, visited, graph, nodeCount);
				}
			}
		}

		return formatGraph(graph);
	}

	private void collectInheritanceGraph(JavaClass cls, int maxDepth, int currentDepth,
			Set<String> visited, GraphData graph, int[] nodeCount) {
		if (maxNodes > 0 && nodeCount[0] >= maxNodes) {
			graph.truncated = true;
			return;
		}
		String name = cls.getFullName();
		if (!visited.add(name)) {
			return;
		}
		nodeCount[0]++;

		GraphNode node = new GraphNode();
		node.id = name;
		node.type = "class";
		node.label = name;
		graph.nodes.add(node);

		JavaClass topParent = cls.getTopParentClass();
		if (topParent != null && !topParent.getFullName().equals(name)) {
			GraphEdge edge = new GraphEdge();
			edge.source = name;
			edge.target = topParent.getFullName();
			edge.type = "extends";
			graph.edges.add(edge);
		}

		JavaClass declaring = cls.getDeclaringClass();
		if (declaring != null) {
			GraphEdge edge = new GraphEdge();
			edge.source = declaring.getFullName();
			edge.target = name;
			edge.type = "inner";
			graph.edges.add(edge);
		}

		if (currentDepth < maxDepth) {
			// Dedup implements edges by (source,target): the same interface implemented by a class
			// reached via multiple paths would otherwise emit one edge per path.
			Set<String> implSeen = new HashSet<>();
			for (JavaClass inner : cls.getInnerClasses()) {
				collectInheritanceGraph(inner, maxDepth, currentDepth + 1, visited, graph, nodeCount);
			}
			for (JavaNode useIn : cls.getUseIn()) {
				if (useIn instanceof JavaClass) {
					String src = ((JavaClass) useIn).getFullName();
					String key = src + "\0implements\0" + name;
					if (implSeen.add(key)) {
						GraphEdge edge = new GraphEdge();
						edge.source = src;
						edge.target = name;
						edge.type = "implements";
						graph.edges.add(edge);
					}
				}
			}
		}
	}

	private Object buildUsageGraph(JadxDecompiler decompiler) throws Exception {
		JavaClass cls = decompiler.searchJavaClassByOrigFullName(className);
		if (cls == null) {
			return JsonOutput.error("ClassNotFound", "Class not found: " + className);
		}

		GraphData graph = new GraphData();
		graph.type = "usage";
		graph.root = cls.getFullName();

		GraphNode root = new GraphNode();
		root.id = cls.getFullName();
		root.type = "class";
		root.label = cls.getFullName();
		graph.nodes.add(root);

		Set<String> visited = new HashSet<>();
		visited.add(cls.getFullName());

		for (JavaNode useIn : cls.getUseIn()) {
			String useInName = useIn.getFullName();
			GraphNode useInNode = new GraphNode();
			useInNode.id = useInName;
			useInNode.type = useIn instanceof JavaMethod ? "method" : "class";
			useInNode.label = useInName;
			graph.nodes.add(useInNode);

			GraphEdge edge = new GraphEdge();
			edge.source = useInName;
			edge.target = cls.getFullName();
			edge.type = "uses";
			graph.edges.add(edge);
		}

		return formatGraph(graph);
	}

	private Object formatGraph(GraphData graph) {
		if ("mermaid".equals(outputFormat)) {
			return toMermaid(graph);
		}
		if ("dot".equals(outputFormat)) {
			return toDot(graph);
		}
		return JsonOutput.ok(graph);
	}

	private String toMermaid(GraphData graph) {
		StringBuilder sb = new StringBuilder();
		String direction = "inheritance".equals(graph.type) ? "TB" : "LR";
		sb.append("graph ").append(direction).append("\n");

		Set<String> nodeIds = new LinkedHashSet<>();
		for (GraphNode n : graph.nodes) {
			nodeIds.add(n.id);
		}
		for (String id : nodeIds) {
			String safeId = id.replace(".", "_").replace("$", "__");
			sb.append("  ").append(safeId).append("[\"").append(id).append("\"]\n");
		}
		for (GraphEdge e : graph.edges) {
			String src = e.source.replace(".", "_").replace("$", "__");
			String tgt = e.target.replace(".", "_").replace("$", "__");
			String arrow = "extends".equals(e.type) || "inner".equals(e.type) ? "-->" : "-->";
			sb.append("  ").append(src).append(" ").append(arrow).append(" ").append(tgt).append("\n");
		}
		return sb.toString();
	}

	private String toDot(GraphData graph) {
		StringBuilder sb = new StringBuilder();
		sb.append("digraph {\n");
		sb.append("  rankdir=").append("inheritance".equals(graph.type) ? "TB" : "LR").append(";\n");

		Set<String> nodeIds = new LinkedHashSet<>();
		for (GraphNode n : graph.nodes) {
			nodeIds.add(n.id);
		}
		for (String id : nodeIds) {
			sb.append("  \"").append(id).append("\";\n");
		}
		for (GraphEdge e : graph.edges) {
			sb.append("  \"").append(e.source).append("\" -> \"").append(e.target).append("\"");
			sb.append(" [label=\"").append(e.type).append("\"];\n");
		}
		sb.append("}\n");
		return sb.toString();
	}

	@Override
	protected Map<String, Object> buildDaemonArgs() {
		Map<String, Object> args = new HashMap<>();
		args.put("type", graphType);
		if (className != null) {
			args.put("class", className);
		}
		if (methodName != null) {
			args.put("method", methodName);
		}
		args.put("depth", depth);
		args.put("format", outputFormat);
		args.put("max-nodes", maxNodes);
		return args;
	}

	static class GraphData {
		String type;
		String root;
		List<GraphNode> nodes = new ArrayList<>();
		List<GraphEdge> edges = new ArrayList<>();
		boolean truncated;
	}

	static class GraphNode {
		String id;
		String type;
		String label;
	}

	static class GraphEdge {
		String source;
		String target;
		String type;
	}
}
