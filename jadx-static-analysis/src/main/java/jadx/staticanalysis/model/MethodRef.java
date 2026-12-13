package jadx.staticanalysis.model;

import java.util.ArrayList;
import java.util.List;

import jadx.core.dex.info.MethodInfo;
import jadx.core.dex.instructions.args.ArgType;
import jadx.core.dex.nodes.MethodNode;

/**
 * Stable, readable identifier for a method.
 *
 * <p>The canonical form is {@code com.example.Security.sign(java.lang.String,byte[]):java.lang.String}
 * — a full signature, never a bare name. Bare names collide across overloads, which makes any
 * graph keyed on them silently wrong; every graph in this module keys on {@link #id()}.
 *
 * <p>Three forms are carried, each for a different job:
 * <ul>
 *   <li>{@link #id()} — human-readable and stable for the same decompiler configuration; used as
 *       the key in all analysis results.</li>
 *   <li>{@link #jadxShortId()} — jadx's own {@code name(Ldesc;)Lret;} short id; the only form
 *       {@code methodShortId} parameters elsewhere in the CLI understand.</li>
 *   <li>{@link #descriptor()} — the JVM descriptor, needed for JNI symbol synthesis and as a
 *       bytecode-level identity that survives decompiler option changes.</li>
 * </ul>
 */
public final class MethodRef {

	private final String className;
	private final String name;
	private final List<String> argTypes;
	private final String returnType;
	private final String jadxShortId;
	private final String descriptor;
	private final String aliasClassName;

	private MethodRef(String className, String name, List<String> argTypes, String returnType,
			String jadxShortId, String descriptor, String aliasClassName) {
		this.className = className;
		this.name = name;
		this.argTypes = argTypes;
		this.returnType = returnType;
		this.jadxShortId = jadxShortId;
		this.descriptor = descriptor;
		this.aliasClassName = aliasClassName;
		this.id = className + '.' + name + '(' + String.join(",", argTypes) + "):" + returnType;
	}

	private final String id;

	/** Build a reference from an already-split id (for callers that only have graph strings). */
	public static MethodRef synthetic(String className, String name, List<String> argTypes, String returnType) {
		return new MethodRef(className, name, argTypes, returnType,
				name + '(' + String.join(",", argTypes) + ')' + returnType, null, className);
	}

	public static MethodRef of(MethodNode mth) {
		return of(mth.getMethodInfo(), mth.getParentClass().getClassInfo().getFullName());
	}

	public static MethodRef of(MethodInfo info) {
		return of(info, info.getDeclClass().getFullName());
	}

	public static MethodRef of(MethodInfo info, String className) {
		List<String> args = new ArrayList<>();
		for (ArgType argType : info.getArgumentsTypes()) {
			args.add(argType.toString());
		}
		return new MethodRef(
				className,
				info.getName(),
				args,
				info.getReturnType().toString(),
				info.getShortId(),
				"(" + joinSignatures(info.getArgumentsTypes()) + ")" + signature(info.getReturnType()),
				info.getDeclClass().getAliasFullName());
	}

	private static String joinSignatures(List<ArgType> types) {
		StringBuilder sb = new StringBuilder();
		for (ArgType t : types) {
			sb.append(signature(t));
		}
		return sb.toString();
	}

	/** JVM type descriptor for a single type (object → {@code Ljava/lang/String;}). */
	public static String signature(ArgType type) {
		return jadx.core.codegen.TypeGen.signature(type);
	}

	public static String classNameOf(jadx.core.dex.nodes.ClassNode cls) {
		return cls.getClassInfo().getFullName();
	}

	public String id() {
		return id;
	}

	public String className() {
		return className;
	}

	public String aliasClassName() {
		return aliasClassName;
	}

	public String name() {
		return name;
	}

	public List<String> argTypes() {
		return argTypes;
	}

	public String returnType() {
		return returnType;
	}

	public String jadxShortId() {
		return jadxShortId;
	}

	public String descriptor() {
		return descriptor;
	}

	public boolean isConstructor() {
		return "<init>".equals(name);
	}

	/** Stable key for a class in graph results. */
	public static String classId(jadx.core.dex.nodes.ClassNode cls) {
		return cls.getClassInfo().getFullName();
	}

	@Override
	public boolean equals(Object o) {
		if (this == o) {
			return true;
		}
		if (!(o instanceof MethodRef)) {
			return false;
		}
		return id.equals(((MethodRef) o).id);
	}

	@Override
	public int hashCode() {
		return id.hashCode();
	}

	@Override
	public String toString() {
		return id;
	}
}
