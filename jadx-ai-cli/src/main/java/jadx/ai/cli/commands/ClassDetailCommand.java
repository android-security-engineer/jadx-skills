package jadx.ai.cli.commands;

import java.util.ArrayList;
import java.util.List;
import java.util.stream.Collectors;

import picocli.CommandLine.Command;
import picocli.CommandLine.Option;

import jadx.ai.cli.output.JsonOutput;
import jadx.api.JadxDecompiler;
import jadx.api.JavaClass;
import jadx.api.JavaField;
import jadx.api.JavaMethod;
import jadx.core.dex.nodes.MethodNode;

@Command(name = "class-detail", description = "Get detailed class structure (inheritance, inner classes, access flags, method signatures)")
public class ClassDetailCommand extends AbstractCommand {

	@Option(names = { "-c", "--class" }, description = "Full class name", required = true)
	protected String className;

	@Option(names = { "--method-short-id" }, description = "Search method by short ID (e.g. 'onCreate(Landroid/os/Bundle;)V')")
	protected String methodShortId;

	@Option(names = { "--limit" }, description = "Maximum number of list entries (dependencies/methods/fields/inner/inlined classes) returned (0 = no limit)", defaultValue = "500")
	protected int limit = 500;

	@Override
	protected java.util.Map<String, Object> buildDaemonArgs() {
		// Keys must match CommandDispatch.classDetail(): args.get("class") + args.get("methodShortId")
		// + intArg("limit",500). Without this override the CLI→daemon path drops --class (required)
		// and --method-short-id; daemon-side execute() then runs className=null → ClassNotFound, which
		// looks like a real "missing class" error rather than a transport param-drop bug.
		java.util.Map<String, Object> args = new java.util.HashMap<>();
		if (className != null) {
			args.put("class", className);
		}
		if (methodShortId != null) {
			args.put("methodShortId", methodShortId);
		}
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

		ClassDetail detail = new ClassDetail();
		detail.fullName = cls.getFullName();
		detail.simpleName = cls.getName();
		detail.packageName = cls.getPackage();
		detail.rawName = cls.getRawName();
		detail.isInner = cls.isInner();
		detail.accessFlags = cls.getAccessInfo().rawValue();
		detail.accessStr = cls.getAccessInfo().toString();

		if (cls.getDeclaringClass() != null) {
			detail.declaringClass = cls.getDeclaringClass().getFullName();
		}
		detail.topParentClass = cls.getTopParentClass().getFullName();

		detail.innerClasses = new ArrayList<>();
		int innerAdded = 0;
		for (JavaClass inner : cls.getInnerClasses()) {
			if (limit > 0 && innerAdded >= limit) {
				detail.innerClassesTruncated = true;
				break;
			}
			detail.innerClasses.add(inner.getFullName());
			innerAdded++;
		}

		detail.inlinedClasses = new ArrayList<>();
		int inlinedAdded = 0;
		for (JavaClass inlined : cls.getInlinedClasses()) {
			if (limit > 0 && inlinedAdded >= limit) {
				detail.inlinedClassesTruncated = true;
				break;
			}
			detail.inlinedClasses.add(inlined.getFullName());
			inlinedAdded++;
		}

		detail.methods = new ArrayList<>();
		int methodsAdded = 0;
		for (JavaMethod m : cls.getMethods()) {
			if (limit > 0 && methodsAdded >= limit) {
				detail.methodsTruncated = true;
				break;
			}
			MethodDetail md = new MethodDetail();
			md.name = m.getName();
			md.returnType = m.getReturnType().toString();
			md.arguments = new ArrayList<>();
			for (var arg : m.getArguments()) {
				md.arguments.add(arg.toString());
			}
			md.isConstructor = m.isConstructor();
			md.isClassInit = m.isClassInit();
			md.accessFlags = m.getAccessFlags().rawValue();
			md.accessStr = m.getAccessFlags().toString();
			md.defPos = m.getDefPos();
			detail.methods.add(md);
			methodsAdded++;
		}

		detail.fields = new ArrayList<>();
		int fieldsAdded = 0;
		for (JavaField f : cls.getFields()) {
			if (limit > 0 && fieldsAdded >= limit) {
				detail.fieldsTruncated = true;
				break;
			}
			FieldDetail fd = new FieldDetail();
			fd.name = f.getName();
			fd.rawName = f.getRawName();
			fd.type = f.getType().toString();
			fd.accessFlags = f.getAccessFlags().rawValue();
			fd.accessStr = f.getAccessFlags().toString();
			fd.defPos = f.getDefPos();
			detail.fields.add(fd);
			fieldsAdded++;
		}

		// totalDepsCount stays the true total (independent of --limit) so callers can tell how
		// many dependencies were dropped when dependenciesTruncated is set.
		detail.dependencies = new ArrayList<>();
		int depsAdded = 0;
		for (JavaClass dep : cls.getDependencies()) {
			if (limit > 0 && depsAdded >= limit) {
				detail.dependenciesTruncated = true;
				break;
			}
			detail.dependencies.add(dep.getFullName());
			depsAdded++;
		}
		detail.totalDepsCount = cls.getDependencies().size();
		if (cls.getCodeParent() != null) {
			detail.codeParent = cls.getCodeParent().getFullName();
		}
		if (cls.getOriginalTopParentClass() != null) {
			detail.originalTopParentClass = cls.getOriginalTopParentClass().getFullName();
		}
		detail.isNoCode = cls.isNoCode();

		// Resolve `--method-short-id` (e.g. 'onCreate(Landroid/os/Bundle;)V') to the matching method
		// inside this class. jadx's MethodInfo.getShortId() produces exactly this `name(argtypes)rettype`
		// form (TypeGen.signature), so a direct string match is correct. Before this the @Option was a
		// dead placeholder — declared but never read, and `foundMethod` was an unassigned output slot:
		// an Agent passing --method-short-id got a normal class dump with no indication the option was
		// silently ignored. Now an unmatched short id is an explicit error; a match fills foundMethod.
		if (methodShortId != null && !methodShortId.isBlank()) {
			String needle = methodShortId.trim();
			String matchedFullId = null;
			String matchedShortId = null;
			for (JavaMethod m : cls.getMethods()) {
				MethodNode mn = m.getMethodNode();
				String sid = mn.getMethodInfo().getShortId();
				if (needle.equals(sid)) {
					matchedFullId = mn.getMethodInfo().getFullId();
					matchedShortId = sid;
					break;
				}
			}
			if (matchedFullId == null) {
				return JsonOutput.error("MethodNotFound",
						"No method with short id '" + needle + "' in class " + cls.getFullName()
								+ ". Use `decompile --method` or list the class methods first.");
			}
			detail.foundMethod = matchedFullId;
			detail.foundMethodShortId = matchedShortId;
		}

		return JsonOutput.ok(detail);
	}

	static class ClassDetail {
		String fullName;
		String simpleName;
		String packageName;
		String rawName;
		boolean isInner;
		int accessFlags;
		String accessStr;
		String declaringClass;
		String topParentClass;
		List<String> innerClasses;
		boolean innerClassesTruncated;
		List<String> inlinedClasses;
		boolean inlinedClassesTruncated;
		List<MethodDetail> methods;
		boolean methodsTruncated;
		List<FieldDetail> fields;
		boolean fieldsTruncated;
		List<String> dependencies;
		boolean dependenciesTruncated;
		int totalDepsCount;
		String codeParent;
		String originalTopParentClass;
		boolean isNoCode;
		String javaPackage;
		String foundMethod;
		String foundMethodShortId;
	}

	static class MethodDetail {
		String name;
		String returnType;
		List<String> arguments;
		boolean isConstructor;
		boolean isClassInit;
		int accessFlags;
		String accessStr;
		int defPos;
	}

	static class FieldDetail {
		String name;
		String rawName;
		String type;
		int accessFlags;
		String accessStr;
		int defPos;
	}
}
