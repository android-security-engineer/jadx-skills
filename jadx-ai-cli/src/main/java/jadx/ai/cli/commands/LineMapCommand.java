package jadx.ai.cli.commands;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.stream.Collectors;

import picocli.CommandLine.Command;
import picocli.CommandLine.Option;

import jadx.ai.cli.output.JsonOutput;
import jadx.api.ICodeInfo;
import jadx.api.JadxDecompiler;
import jadx.api.JavaClass;
import jadx.api.JavaField;
import jadx.api.JavaMethod;
import jadx.api.JavaNode;
import jadx.api.JavaPackage;
import jadx.api.JavaVariable;
import jadx.api.metadata.ICodeAnnotation;

@Command(name = "line-map", description = "Get decompiled-to-source line mapping and code annotations")
public class LineMapCommand extends AbstractCommand {

	@Option(names = { "-c", "--class" }, description = "Full class name", required = true)
	protected String className;

	@Option(names = { "--annotations" }, description = "Include code annotations (node refs at each position)")
	protected boolean includeAnnotations;

	@Option(names = { "--usage-map" }, description = "Include usage map (position to node)")
	protected boolean includeUsageMap;

	@Option(names = { "--use-places" }, description = "Show use places for a specific node (format: class.method or class.field)")
	protected String usePlacesNode;

	@Option(names = { "--source-line" }, description = "Get source line for a specific decompiled line number")
	protected int sourceLine = -1;

	@Option(names = { "--node-at" }, description = "Get JavaNode at exact position (character offset)")
	protected int nodeAtPos = -1;

	@Option(names = { "--closest-node" }, description = "Get closest JavaNode above position (character offset)")
	protected int closestNodePos = -1;

	@Option(names = { "--enclosing-node" }, description = "Get enclosing node (class/method) at position (character offset)")
	protected int enclosingNodePos = -1;

	@Option(names = { "--annotation-at" }, description = "Get code annotation at position (character offset)")
	protected int annotationAtPos = -1;

	@Option(names = { "--limit" }, description = "Maximum number of entries per list (lineMap/annotations/usageMap) returned (0 = no limit)", defaultValue = "1000")
	protected int limit = 1000;

	@Override
	protected java.util.Map<String, Object> buildDaemonArgs() {
		// Keys must match CommandDispatch.lineMap(): class, annotations/usageMap(bool), usePlaces,
		// sourceLine/nodeAt/closestNode/enclosingNode/annotationAt(int, default -1), limit. Without this
		// override the CLI→daemon path drops --class (required) and every positional query; daemon-side
		// execute() runs className=null → ClassNotFound, masking the real transport param-drop.
		java.util.Map<String, Object> args = new java.util.HashMap<>();
		if (className != null) {
			args.put("class", className);
		}
		args.put("annotations", includeAnnotations);
		args.put("usageMap", includeUsageMap);
		if (usePlacesNode != null) {
			args.put("usePlaces", usePlacesNode);
		}
		args.put("sourceLine", sourceLine);
		args.put("nodeAt", nodeAtPos);
		args.put("closestNode", closestNodePos);
		args.put("enclosingNode", enclosingNodePos);
		args.put("annotationAt", annotationAtPos);
		args.put("limit", limit);
		return args;
	}

	@Override
	protected Object execute(JadxDecompiler decompiler) throws Exception {
		JavaClass cls = decompiler.searchJavaClassByOrigFullName(className);
		if (cls == null) {
			List<JavaClass> matches = decompiler.getClasses()
					.stream()
					.filter(c -> c.getFullName().contains(className))
					.collect(Collectors.toList());
			if (matches.isEmpty()) {
				return JsonOutput.error("ClassNotFound", "Class not found: " + className);
			}
			if (matches.size() > 1) {
				List<String> names = matches.stream()
						.map(JavaClass::getFullName)
						.collect(Collectors.toList());
				return JsonOutput.error("AmbiguousClass",
						"Multiple classes match. Specify full name: " + names);
			}
			cls = matches.get(0);
		}

		// jadx getCodeInfo() triggers decompilation and throws JadxRuntimeException (unchecked)
		// on malformed classes — guard so the caller gets LineMapFailed, not a crash.
		try {
			ICodeInfo codeInfo = cls.getCodeInfo();
			LineMapResult result = new LineMapResult();
			result.className = cls.getFullName();

			Map<Integer, Integer> lineMapping = codeInfo.getCodeMetadata().getLineMapping();
			result.lineMap = new ArrayList<>();
			for (Map.Entry<Integer, Integer> entry : lineMapping.entrySet()) {
				if (limit > 0 && result.lineMap.size() >= limit) {
					result.lineMapTruncated = true;
					break;
				}
				LineMapping lm = new LineMapping();
				lm.decompiledLine = entry.getKey();
				lm.sourceLine = entry.getValue();
				result.lineMap.add(lm);
			}

			if (includeAnnotations) {
				result.annotations = new ArrayList<>();
				Map<Integer, ICodeAnnotation> annMap = codeInfo.getCodeMetadata().getAsMap();
				for (Map.Entry<Integer, ICodeAnnotation> entry : annMap.entrySet()) {
					if (limit > 0 && result.annotations.size() >= limit) {
						result.annotationsTruncated = true;
						break;
					}
					AnnotationInfo annInfo = new AnnotationInfo();
					annInfo.position = entry.getKey();
					annInfo.type = entry.getValue().getAnnType().name();
					JavaNode node = decompiler.getJavaNodeByCodeAnnotation(codeInfo, entry.getValue());
					if (node != null) {
						annInfo.nodeFullName = node.getFullName();
						annInfo.nodeType = getNodeType(node);
					}
					result.annotations.add(annInfo);
				}
			}

			if (includeUsageMap) {
				result.usageMap = new ArrayList<>();
				Map<Integer, JavaNode> usageMap = cls.getUsageMap();
				for (Map.Entry<Integer, JavaNode> entry : usageMap.entrySet()) {
					if (limit > 0 && result.usageMap.size() >= limit) {
						result.usageMapTruncated = true;
						break;
					}
					UsageMapEntry e = new UsageMapEntry();
					e.position = entry.getKey();
					if (entry.getValue() != null) {
						e.nodeFullName = entry.getValue().getFullName();
						e.nodeType = getNodeType(entry.getValue());
					}
					result.usageMap.add(e);
				}
			}

			if (usePlacesNode != null) {
				JavaNode targetNode = resolveNode(cls, usePlacesNode);
				if (targetNode != null) {
					result.usePlaces = cls.getUsePlacesFor(codeInfo, targetNode);
				} else {
					result.usePlaces = new ArrayList<>();
				}
			}

			if (sourceLine >= 0) {
				Integer srcLine = cls.getSourceLine(sourceLine);
				result.sourceLineResult = srcLine;
			}

			if (nodeAtPos >= 0) {
				JavaNode node = decompiler.getJavaNodeAtPosition(codeInfo, nodeAtPos);
				result.nodeAtPosition = buildNodeRef(node);
				if (result.nodeAtPosition == null) {
					result.nodeAtPosition = new NodeRef();
				}
			}

			if (closestNodePos >= 0) {
				JavaNode node = decompiler.getClosestJavaNode(codeInfo, closestNodePos);
				result.closestNode = buildNodeRef(node);
				if (result.closestNode == null) {
					result.closestNode = new NodeRef();
				}
			}

			if (enclosingNodePos >= 0) {
				JavaNode node = decompiler.getEnclosingNode(codeInfo, enclosingNodePos);
				result.enclosingNode = buildNodeRef(node);
				if (result.enclosingNode == null) {
					result.enclosingNode = new NodeRef();
				}
			}

			if (annotationAtPos >= 0) {
				ICodeAnnotation ann = cls.getAnnotationAt(annotationAtPos);
				AnnotationAtResult annResult = new AnnotationAtResult();
				annResult.position = annotationAtPos;
				if (ann != null) {
					annResult.type = ann.getAnnType().name();
					JavaNode node = decompiler.getJavaNodeByCodeAnnotation(codeInfo, ann);
					if (node != null) {
						annResult.nodeFullName = node.getFullName();
						annResult.nodeType = getNodeType(node);
					}
				}
				result.annotationAt = annResult;
			}

			return JsonOutput.ok(result);
		} catch (Exception e) {
			return JsonOutput.error("LineMapFailed",
					"Failed to build line map for " + cls.getFullName() + ": " + e.getMessage());
		}
	}

	private NodeRef buildNodeRef(JavaNode node) {
		if (node == null) {
			return null;
		}
		NodeRef ref = new NodeRef();
		ref.fullName = node.getFullName();
		ref.nodeType = getNodeType(node);
		ref.defPos = node.getDefPos();
		if (node.getDeclaringClass() != null) {
			ref.declaringClass = node.getDeclaringClass().getFullName();
		}
		return ref;
	}

	private JavaNode resolveNode(JavaClass cls, String nodeRef) {
		int dotIdx = nodeRef.lastIndexOf('.');
		if (dotIdx > 0) {
			String methodName = nodeRef.substring(dotIdx + 1);
			for (JavaMethod m : cls.getMethods()) {
				if (m.getName().equals(methodName)) {
					return m;
				}
			}
			String fieldName = nodeRef.substring(dotIdx + 1);
			for (JavaField f : cls.getFields()) {
				if (f.getName().equals(fieldName)) {
					return f;
				}
			}
		}
		return cls;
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
		if (node instanceof JavaVariable) {
			return "variable";
		}
		if (node instanceof JavaPackage) {
			return "package";
		}
		return "unknown";
	}

	static class UsageMapEntry {
		int position;
		String nodeFullName;
		String nodeType;
	}

	static class LineMapResult {
		String className;
		List<LineMapping> lineMap;
		boolean lineMapTruncated;
		List<AnnotationInfo> annotations;
		boolean annotationsTruncated;
		List<UsageMapEntry> usageMap;
		boolean usageMapTruncated;
		List<Integer> usePlaces;
		Integer sourceLineResult;
		NodeRef nodeAtPosition;
		NodeRef closestNode;
		NodeRef enclosingNode;
		AnnotationAtResult annotationAt;
	}

	static class LineMapping {
		int decompiledLine;
		int sourceLine;
	}

	static class AnnotationInfo {
		int position;
		String type;
		String nodeFullName;
		String nodeType;
	}

	static class NodeRef {
		String fullName;
		String nodeType;
		int defPos;
		String declaringClass;
	}

	static class AnnotationAtResult {
		int position;
		String type;
		String nodeFullName;
		String nodeType;
	}
}
