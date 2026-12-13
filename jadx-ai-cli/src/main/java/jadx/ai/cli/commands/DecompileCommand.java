package jadx.ai.cli.commands;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.stream.Collectors;

import picocli.CommandLine.Command;
import picocli.CommandLine.Option;

import jadx.ai.cli.output.JsonOutput;
import jadx.api.JadxDecompiler;
import jadx.api.JavaClass;
import jadx.api.JavaMethod;
import jadx.core.dex.nodes.MethodNode;

@Command(name = "decompile", description = "Decompile class(es) or method(s) to Java source")
public class DecompileCommand extends AbstractCommand {

	@Option(names = { "-c", "--class" }, description = "Full class name (e.g. com.example.MyClass)", required = true)
	protected String className;

	@Option(names = { "-m", "--method" }, description = "Method name (optional, decompile only this method; returns ALL overloads of that name)")
	protected String methodName;

	@Option(names = { "--method-short-id" },
			description = "Decompile the single method matching this short id (e.g. 'onCreate(Landroid/os/Bundle;)V'). "
					+ "Disambiguates overloaded methods that share a name. Takes precedence over --method when both are set.")
	protected String methodShortId;

	@Option(names = { "--with-smali" }, description = "Include smali/disassembly output")
	protected boolean withSmali;

	@Option(names = { "--line-map" }, description = "Include decompiled-to-source line mapping")
	protected boolean includeLineMap;

	@Option(names = { "--max-chars" }, description = "Cap source/smali output length per string (chars)", defaultValue = "200000")
	protected int maxChars = 200000;

	@Override
	protected void applyArgs(Map<String, Object> args) {
		this.className = (String) args.get("class");
		this.methodName = (String) args.get("method");
		this.methodShortId = (String) args.get("methodShortId");
		this.withSmali = Boolean.TRUE.equals(args.get("withSmali"));
		this.includeLineMap = Boolean.TRUE.equals(args.get("lineMap"));
		if (args.containsKey("max-chars") && args.get("max-chars") != null) {
			this.maxChars = ((Number) args.get("max-chars")).intValue();
		}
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
				return JsonOutput.error("ClassNotFound",
						"No class found matching: " + className);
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

		// Short id takes precedence over bare method name: it pins a single method (disambiguating
		// overloads) whereas --method returns ALL methods of that name and lets the caller pick.
		// jadx getCode()/getCodeStr()/getSmali() throw JadxRuntimeException (unchecked, wrapping
		// CodegenException/DecodeException) on malformed classes — without this guard a single
		// un-decompilable class makes execute() throw, crashing the daemon/MCP/server caller (no
		// structured JSON). Catch and return DecompileFailed so the client sees the errorType.
		try {
			if (methodShortId != null && !methodShortId.isBlank()) {
				return decompileMethodByShortId(cls, methodShortId.trim());
			}
			if (methodName != null && !methodName.isEmpty()) {
				return decompileMethod(cls, methodName);
			}
			return decompileClass(cls);
		} catch (Exception e) {
			return JsonOutput.error("DecompileFailed",
					"Failed to decompile " + cls.getFullName() + ": " + e.getMessage());
		}
	}

	private Object decompileClass(JavaClass cls) {
		DecompileResult result = new DecompileResult();
		result.className = cls.getFullName();
		String src = cls.getCode();
		result.sourceCode = truncate(src, maxChars);
		result.truncated = src != null && src.length() > maxChars;
		if (includeLineMap) {
			result.sourceLineMap = cls.getCodeInfo().getCodeMetadata().getLineMapping();
		}
		if (withSmali) {
			String smali = cls.getSmali();
			result.smali = truncate(smali, maxChars);
			result.truncated = result.truncated || (smali != null && smali.length() > maxChars);
		}
		return JsonOutput.ok(result);
	}

	private Object decompileMethod(JavaClass cls, String methodName) {
		List<JavaMethod> methods = cls.getMethods()
				.stream()
				.filter(m -> m.getName().equals(methodName))
				.collect(Collectors.toList());

		if (methods.isEmpty()) {
			return JsonOutput.error("MethodNotFound",
					"Method '" + methodName + "' not found in " + cls.getFullName());
		}

		List<MethodResult> methodResults = new ArrayList<>();
		for (JavaMethod m : methods) {
			MethodResult mr = new MethodResult();
			mr.methodName = m.getName();
			mr.returnType = m.getReturnType().toString();
			String src = m.getCodeStr();
			mr.sourceCode = truncate(src, maxChars);
			mr.truncated = src != null && src.length() > maxChars;
			methodResults.add(mr);
		}

		DecompileResult result = new DecompileResult();
		result.className = cls.getFullName();
		result.methods = methodResults;
		if (methods.size() == 1) {
			String src = methods.get(0).getCodeStr();
			result.sourceCode = truncate(src, maxChars);
			result.truncated = src != null && src.length() > maxChars;
		}
		return JsonOutput.ok(result);
	}

	/**
	 * Decompile the single method whose jadx short id ({@code name(argtypes)rettype}, e.g.
	 * {@code onCreate(Landroid/os/Bundle;)V}) matches. Unlike {@link #decompileMethod} (which returns
	 * ALL overloads sharing a name), this pins exactly one method — essential when an Agent has the
	 * signature (from smali, a call-graph, or {@code class-detail --method-short-id}) and wants that
	 * specific overload's body, not a list to filter through.
	 */
	private Object decompileMethodByShortId(JavaClass cls, String shortId) {
		JavaMethod matched = null;
		for (JavaMethod m : cls.getMethods()) {
			MethodNode mn = m.getMethodNode();
			if (shortId.equals(mn.getMethodInfo().getShortId())) {
				matched = m;
				break;
			}
		}
		if (matched == null) {
			return JsonOutput.error("MethodNotFound",
					"No method with short id '" + shortId + "' in class " + cls.getFullName()
							+ ". Use `class-detail` to list method short ids first.");
		}
		MethodResult mr = new MethodResult();
		mr.methodName = matched.getName();
		mr.returnType = matched.getReturnType().toString();
		mr.methodShortId = shortId;
		String src = matched.getCodeStr();
		mr.sourceCode = truncate(src, maxChars);
		mr.truncated = src != null && src.length() > maxChars;
		DecompileResult result = new DecompileResult();
		result.className = cls.getFullName();
		result.sourceCode = truncate(src, maxChars);
		result.truncated = src != null && src.length() > maxChars;
		result.methods = new ArrayList<>();
		result.methods.add(mr);
		return JsonOutput.ok(result);
	}

	private static String truncate(String s, int max) {
		if (s == null) {
			return null;
		}
		return s.length() <= max ? s : s.substring(0, max) + "\n... [truncated]";
	}

	static class DecompileResult {
		String className;
		String sourceCode;
		String smali;
		List<MethodResult> methods;
		Map<Integer, Integer> sourceLineMap;
		boolean truncated;
	}

	static class MethodResult {
		String methodName;
		String methodShortId;
		String returnType;
		String sourceCode;
		boolean truncated;
	}

	@Override
	protected Map<String, Object> buildDaemonArgs() {
		Map<String, Object> args = new HashMap<>();
		args.put("class", className);
		if (methodName != null) {
			args.put("method", methodName);
		}
		if (methodShortId != null) {
			args.put("methodShortId", methodShortId);
		}
		args.put("withSmali", withSmali);
		args.put("lineMap", includeLineMap);
		args.put("max-chars", maxChars);
		return args;
	}
}
