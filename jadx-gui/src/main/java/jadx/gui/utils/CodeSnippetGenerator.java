package jadx.gui.utils;

import java.util.List;
import java.util.Objects;
import java.util.stream.Collectors;

import org.apache.commons.text.StringEscapeUtils;
import org.jetbrains.annotations.Nullable;

import jadx.api.JavaClass;
import jadx.api.JavaField;
import jadx.api.JavaMethod;
import jadx.core.codegen.TypeGen;
import jadx.core.dex.info.MethodInfo;
import jadx.core.dex.instructions.args.ArgType;
import jadx.core.dex.instructions.args.PrimitiveType;
import jadx.core.dex.nodes.MethodNode;
import jadx.core.utils.exceptions.JadxRuntimeException;
import jadx.gui.settings.XposedCodegenLanguage;
import jadx.gui.treemodel.JClass;
import jadx.gui.treemodel.JField;
import jadx.gui.treemodel.JMethod;
import jadx.gui.treemodel.JNode;

/**
 * Generates Frida and Xposed hook snippets from tree nodes.
 *
 * <p>Extracted from the GUI popup actions so the exact same text can be produced by the
 * automation API (which has no code editor to drive). Both the popup menu and the HTTP
 * bridge call these methods, so they cannot drift apart.
 */
public final class CodeSnippetGenerator {

	private CodeSnippetGenerator() {
	}

	public static String frida(JNode node) {
		if (node instanceof JMethod) {
			return fridaMethod((JMethod) node);
		}
		if (node instanceof JField) {
			return fridaField((JField) node);
		}
		if (node instanceof JClass) {
			return fridaAllMethods((JClass) node);
		}
		throw new JadxRuntimeException("Unsupported node type: " + (node != null ? node.getClass() : "null"));
	}

	public static String xposed(JNode node, XposedCodegenLanguage language) {
		if (node instanceof JMethod) {
			return xposedMethod((JMethod) node, language);
		}
		if (node instanceof JClass) {
			return xposedClass((JClass) node, language);
		}
		if (node instanceof JField) {
			return xposedField((JField) node, language);
		}
		throw new JadxRuntimeException("Unsupported node type: " + (node != null ? node.getClass() : "null"));
	}

	// ------------------------------------------------------------------ Frida

	public static String fridaMethod(JMethod jMth) {
		String classSnippet = fridaClass(jMth.getJParent());
		String methodSnippet = fridaMethod(jMth.getJavaMethod(), jMth.getJParent());
		return String.format("%s\n%s", classSnippet, methodSnippet);
	}

	public static String fridaMethod(JavaMethod javaMethod, JClass jc) {
		MethodNode mth = javaMethod.getMethodNode();
		MethodInfo methodInfo = mth.getMethodInfo();
		String methodName;
		String newMethodName;
		if (methodInfo.isConstructor()) {
			methodName = "$init";
			newMethodName = methodName;
		} else {
			methodName = StringEscapeUtils.escapeEcmaScript(methodInfo.getName());
			newMethodName = StringEscapeUtils.escapeEcmaScript(methodInfo.getAlias());
		}
		String overload;
		if (isOverloaded(mth)) {
			String overloadArgs = methodInfo.getArgumentsTypes().stream()
					.map(CodeSnippetGenerator::parseFridaArgType).collect(Collectors.joining(", "));
			overload = ".overload(" + overloadArgs + ")";
		} else {
			overload = "";
		}
		List<String> argNames = mth.collectArgNodes().stream()
				.map(jadx.api.metadata.annotations.VarNode::getName).collect(Collectors.toList());
		String args = String.join(", ", argNames);
		String logArgs;
		if (argNames.isEmpty()) {
			logArgs = "";
		} else {
			logArgs = ": " + argNames.stream().map(arg -> arg + "=${" + arg + "}").collect(Collectors.joining(", "));
		}
		String shortClassName = mth.getParentClass().getAlias();
		if (methodInfo.isConstructor() || methodInfo.getReturnType() == ArgType.VOID) {
			return shortClassName + "[\"" + methodName + "\"]" + overload + ".implementation = function (" + args + ") {\n"
					+ "    console.log(`" + shortClassName + "." + newMethodName + " is called" + logArgs + "`);\n"
					+ "    this[\"" + methodName + "\"](" + args + ");\n"
					+ "};";
		}
		return shortClassName + "[\"" + methodName + "\"]" + overload + ".implementation = function (" + args + ") {\n"
				+ "    console.log(`" + shortClassName + "." + newMethodName + " is called" + logArgs + "`);\n"
				+ "    let result = this[\"" + methodName + "\"](" + args + ");\n"
				+ "    console.log(`" + shortClassName + "." + newMethodName + " result=${result}`);\n"
				+ "    return result;\n"
				+ "};";
	}

	public static String fridaClass(JClass jc) {
		JavaClass javaClass = jc.getCls();
		String rawClassName = StringEscapeUtils.escapeEcmaScript(javaClass.getRawName());
		String shortClassName = javaClass.getName();
		return String.format("var %s = Java.use(\"%s\");", shortClassName, rawClassName);
	}

	public static String fridaAllMethods(JClass jc) {
		return fridaAllMethods(jc, jc.getCls().getMethods());
	}

	public static String fridaAllMethods(JClass jc, List<JavaMethod> methodList) {
		StringBuilder result = new StringBuilder();
		result.append(fridaClass(jc)).append("\n");
		for (JavaMethod javaMethod : methodList) {
			result.append(fridaMethod(javaMethod, jc)).append("\n");
		}
		return result.toString();
	}

	public static String fridaField(JField jf) {
		JavaField javaField = jf.getJavaField();
		String rawFieldName = StringEscapeUtils.escapeEcmaScript(javaField.getRawName());
		String fieldName = javaField.getName();

		List<MethodNode> methodNodes = javaField.getFieldNode().getParentClass().getMethods();
		for (MethodNode methodNode : methodNodes) {
			if (methodNode.getName().equals(rawFieldName)) {
				rawFieldName = "_" + rawFieldName;
				break;
			}
		}
		JClass jc = jf.getRootClass();
		return String.format("%s\n%s = %s.%s.value;", fridaClass(jc), fieldName, jc.getName(), rawFieldName);
	}

	private static boolean isOverloaded(MethodNode methodNode) {
		return methodNode.getParentClass().getMethods().stream()
				.anyMatch(m -> m.getName().equals(methodNode.getName())
						&& !Objects.equals(methodNode.getMethodInfo().getShortId(), m.getMethodInfo().getShortId()));
	}

	private static String parseFridaArgType(ArgType x) {
		String typeStr;
		if (x.isArray()) {
			typeStr = TypeGen.signature(x).replace("/", ".");
		} else {
			typeStr = x.toString();
		}
		return "'" + typeStr + "'";
	}

	// ------------------------------------------------------------------ Xposed

	private static final java.util.Map<String, String> XPOSED_PRIMITIVE_TYPE_MAPPING = java.util.Map.of(
			"int", "Int",
			"byte", "Byte",
			"short", "Short",
			"long", "Long",
			"float", "Float",
			"double", "Double",
			"char", "Char",
			"boolean", "Boolean");

	private static String xposedMethod(JMethod jMethod, XposedCodegenLanguage language) {
		JavaMethod javaMethod = jMethod.getJavaMethod();
		MethodNode methodNode = javaMethod.getMethodNode();
		MethodInfo methodInfo = methodNode.getMethodInfo();

		String xposedMethod;
		List<String> args = methodInfo.getArgumentsTypes().stream()
				.map(t -> fixXposedTypeContent(t, language))
				.collect(Collectors.toList());
		String rawClassName = javaMethod.getDeclaringClass().getRawName();

		if (methodNode.isConstructor()) {
			xposedMethod = "findAndHookConstructor";
		} else {
			xposedMethod = "findAndHookMethod";
			args.add(0, "\"" + methodInfo.getName() + "\"");
		}

		if (language == XposedCodegenLanguage.KOTLIN) {
			return String.format("XposedHelpers.%s(\"%s\", classLoader, %s, object : XC_MethodHook() {\n"
					+ "    override fun beforeHookedMethod(param: MethodHookParam) {\n"
					+ "        super.beforeHookedMethod(param)\n"
					+ "    }\n"
					+ "\n"
					+ "    override fun afterHookedMethod(param: MethodHookParam) {\n"
					+ "        super.afterHookedMethod(param)\n"
					+ "    }\n"
					+ "})", xposedMethod, rawClassName, String.join(", ", args));
		}
		return String.format("XposedHelpers.%s(\"%s\", classLoader, %s, new XC_MethodHook() {\n"
				+ "    @Override\n"
				+ "    protected void beforeHookedMethod(MethodHookParam param) throws Throwable {\n"
				+ "        super.beforeHookedMethod(param);\n"
				+ "    }\n"
				+ "    @Override\n"
				+ "    protected void afterHookedMethod(MethodHookParam param) throws Throwable {\n"
				+ "        super.afterHookedMethod(param);\n"
				+ "    }\n"
				+ "});", xposedMethod, rawClassName, String.join(", ", args));
	}

	private static String fixXposedTypeContent(ArgType type, XposedCodegenLanguage language) {
		if (type.isGeneric()) {
			return "\"" + type.getObject() + "\"";
		}
		if (type.isGenericType() && type.isObject() && type.isTypeKnown()) {
			return "java.lang.Object";
		}
		if (type.isPrimitive()) {
			if (language == XposedCodegenLanguage.JAVA) {
				return type + ".class";
			}
			PrimitiveType primitive = type.getPrimitiveType();
			if (primitive == null) {
				throw new JadxRuntimeException("Unknown or null primitive type: " + type);
			}
			switch (primitive) {
				case BOOLEAN:
					return "Boolean::class.javaPrimitiveType";
				case CHAR:
					return "Char::class.javaPrimitiveType";
				case BYTE:
					return "Byte::class.javaPrimitiveType";
				case SHORT:
					return "Short::class.javaPrimitiveType";
				case INT:
					return "Int::class.javaPrimitiveType";
				case FLOAT:
					return "Float::class.javaPrimitiveType";
				case LONG:
					return "Long::class.javaPrimitiveType";
				case DOUBLE:
					return "Double::class.javaPrimitiveType";
				case OBJECT:
					return "Any::class.java";
				case ARRAY:
					return "Array::class.java";
				case VOID:
					return "Void::class.javaPrimitiveType";
				default:
					throw new JadxRuntimeException("Unknown or null primitive type: " + type);
			}
		}
		return "\"" + type + "\"";
	}

	private static String xposedClass(JClass jClass, XposedCodegenLanguage language) {
		JavaClass javaClass = jClass.getCls();
		String rawClassName = javaClass.getRawName();
		String className = javaClass.getName();
		if (language == XposedCodegenLanguage.KOTLIN) {
			return String.format("val %sClass = classLoader.loadClass(\"%s\")", className, rawClassName);
		}
		return String.format("Class<?> %sClass = classLoader.loadClass(\"%s\");", className, rawClassName);
	}

	private static String xposedField(JField jField, XposedCodegenLanguage language) {
		JavaField javaField = jField.getJavaField();
		String staticStr = javaField.getAccessFlags().isStatic() ? "Static" : "";
		String type = XPOSED_PRIMITIVE_TYPE_MAPPING.getOrDefault(javaField.getFieldNode().getType().toString(), "Object");
		String xposedMethod = "XposedHelpers.get" + staticStr + type + "Field";
		if (language == XposedCodegenLanguage.KOTLIN) {
			return String.format("%s(/*runtimeObject*/, \"%s\")", xposedMethod,
					javaField.getFieldNode().getFieldInfo().getName());
		}
		return String.format("%s(/*runtimeObject*/, \"%s\");", xposedMethod,
				javaField.getFieldNode().getFieldInfo().getName());
	}
}
