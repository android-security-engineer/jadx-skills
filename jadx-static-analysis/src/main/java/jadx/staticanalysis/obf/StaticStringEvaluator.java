package jadx.staticanalysis.obf;

import java.util.ArrayList;
import java.util.List;

import jadx.core.dex.instructions.ArithNode;
import jadx.core.dex.instructions.ArithOp;
import jadx.core.dex.instructions.ConstStringNode;
import jadx.core.dex.instructions.InsnType;
import jadx.core.dex.instructions.args.InsnArg;
import jadx.core.dex.instructions.args.InsnWrapArg;
import jadx.core.dex.instructions.args.LiteralArg;
import jadx.core.dex.instructions.args.RegisterArg;
import jadx.core.dex.instructions.args.SSAVar;
import jadx.core.dex.nodes.InsnNode;
import jadx.core.dex.nodes.MethodNode;
import jadx.staticanalysis.core.InstrAccess;

/**
 * Evaluates a method's return expression when every input is a compile-time constant.
 *
 * <p>This exists so string deobfuscation never guesses: the result is only produced when the whole
 * expression is provably constant (literals, string constants and a small set of safe operators /
 * JDK string methods). Anything else — a field read, a parameter, a call into app code, an
 * operator we do not model — returns {@link Result#notConstant(String)} with the reason.
 *
 * <p>No code from the analysed APK is ever executed. The evaluator walks jadx's IR itself and
 * applies a fixed whitelist of operations, so a hostile APK cannot run anything here.
 */
public final class StaticStringEvaluator {

	private static final int MAX_DEPTH = 24;

	public static final class Result {
		private final String value;
		private final String type;
		private final String notConstantReason;

		private Result(String value, String type, String reason) {
			this.value = value;
			this.type = type;
			this.notConstantReason = reason;
		}

		public static Result constant(String value, String type) {
			return new Result(value, type, null);
		}

		public static Result notConstant(String reason) {
			return new Result(null, null, reason);
		}

		public boolean isConstant() {
			return notConstantReason == null;
		}

		public String value() {
			return value;
		}

		public String type() {
			return type;
		}

		public String reason() {
			return notConstantReason;
		}

		public java.util.Map<String, Object> toMap() {
			java.util.Map<String, Object> m = new java.util.LinkedHashMap<>();
			if (isConstant()) {
				m.put("constant", true);
				m.put("value", value);
				m.put("valueType", type);
			} else {
				m.put("constant", false);
				m.put("reason", notConstantReason);
			}
			return m;
		}
	}

	/** A constant is either a boxed number or a string. */
	private static final class Value {
		final Object obj;

		Value(Object obj) {
			this.obj = obj;
		}

		long asLong() {
			if (obj instanceof Character) {
				return (long) (Character) obj;
			}
			return ((Number) obj).longValue();
		}

		int asInt() {
			return (int) asLong();
		}

		String asString() {
			return obj instanceof String ? (String) obj : String.valueOf(obj);
		}
	}

	private StaticStringEvaluator() {
	}

	/** Evaluate the single RETURN expression of a method. */
	public static Result evaluateReturn(MethodNode mth) {
		InstrAccess.ensureProcessed(mth);
		List<InsnNode> returns = new ArrayList<>();
		for (InsnNode insn : InstrAccess.instructions(mth)) {
			if (insn == null) {
				continue;
			}
			insn.visitInsns((java.util.function.Consumer<InsnNode>) candidate -> {
				if (candidate.getType() == InsnType.RETURN || candidate.getType() == InsnType.TERNARY) {
					returns.add(candidate);
				}
			});
		}
		// A method with several returns is only constant if all of them agree.
		List<InsnNode> actualReturns = new ArrayList<>();
		for (InsnNode insn : returns) {
			if (insn.getType() == InsnType.RETURN) {
				actualReturns.add(insn);
			}
		}
		if (actualReturns.isEmpty()) {
			return Result.notConstant("no return instruction");
		}
		Value first = null;
		for (InsnNode ret : actualReturns) {
			if (ret.getArgsCount() == 0) {
				return Result.notConstant("void return");
			}
			Result eval = evalArg(mth, ret.getArg(0), 0, new java.util.HashSet<>());
			if (!eval.isConstant()) {
				return eval;
			}
			Value current = new Value(eval.value());
			if (first == null) {
				first = current;
			} else if (!first.obj.equals(current.obj)) {
				return Result.notConstant("returns disagree across paths");
			}
		}
		if (first == null) {
			return Result.notConstant("no return value");
		}
		String type = first.obj instanceof String ? "java.lang.String"
				: first.obj instanceof Character ? "char" : "int";
		return Result.constant(first.asString(), type);
	}

	private static Result evalArg(MethodNode mth, InsnArg arg, int depth, java.util.Set<String> active) {
		if (depth > MAX_DEPTH) {
			return Result.notConstant("expression too deep");
		}
		if (arg instanceof LiteralArg) {
			LiteralArg lit = (LiteralArg) arg;
			if (lit.getType() != null && lit.getType().isObject()) {
				return Result.notConstant("object literal");
			}
			return Result.constant(String.valueOf(lit.getLiteral()), "int");
		}
		if (arg.isInsnWrap()) {
			InsnNode wrapped = ((InsnWrapArg) arg).getWrapInsn();
			return evalInsn(mth, wrapped, depth + 1, active);
		}
		if (arg instanceof RegisterArg) {
			RegisterArg reg = (RegisterArg) arg;
			SSAVar var = reg.getSVar();
			if (var == null) {
				return Result.notConstant("register without SSA");
			}
			if (!active.add(String.valueOf(var.getRegNum()) + '_' + var.getVersion())) {
				return Result.notConstant("cyclic definition");
			}
			InsnNode def = var.getAssignInsn();
			if (def == null) {
				return Result.notConstant("parameter or unassigned register");
			}
			return evalInsn(mth, def, depth + 1, active);
		}
		return Result.notConstant("unsupported argument: " + arg.getClass().getSimpleName());
	}

	private static Result evalInsn(MethodNode mth, InsnNode insn, int depth, java.util.Set<String> active) {
		if (depth > MAX_DEPTH) {
			return Result.notConstant("expression too deep");
		}
		switch (insn.getType()) {
			case CONST_STR:
				return Result.constant(((ConstStringNode) insn).getString(), "java.lang.String");
			case CONST: {
				if (insn.getArgsCount() == 0) {
					return Result.notConstant("empty const");
				}
				InsnArg a = insn.getArg(0);
				if (a instanceof LiteralArg) {
					return Result.constant(String.valueOf(((LiteralArg) a).getLiteral()), "int");
				}
				return Result.notConstant("non-literal const");
			}
			case ARITH:
				return evalArith(mth, (ArithNode) insn, depth, active);
			case INVOKE:
				return evalStringInvoke(mth, insn, depth, active);
			case STR_CONCAT: {
				StringBuilder sb = new StringBuilder();
				for (InsnArg a : insn.getArgList()) {
					Result part = evalArg(mth, a, depth + 1, active);
					if (!part.isConstant()) {
						return part;
					}
					sb.append(part.value());
				}
				return Result.constant(sb.toString(), "java.lang.String");
			}
			case ONE_ARG:
			case MOVE:
			case CAST: {
				if (insn.getArgsCount() == 0) {
					return Result.notConstant("no argument");
				}
				return evalArg(mth, insn.getArg(0), depth + 1, active);
			}
			default:
				return Result.notConstant("operator not in whitelist: " + insn.getType());
		}
	}

	private static Result evalArith(MethodNode mth, ArithNode arith, int depth, java.util.Set<String> active) {
		Result left = evalArg(mth, arith.getArg(0), depth + 1, active);
		if (!left.isConstant()) {
			return left;
		}
		Result right = evalArg(mth, arith.getArg(1), depth + 1, active);
		if (!right.isConstant()) {
			return right;
		}
		long l = parseLong(left.value());
		long r = parseLong(right.value());
		ArithOp op = arith.getOp();
		switch (op) {
			case ADD:
				return Result.constant(String.valueOf(l + r), "int");
			case SUB:
				return Result.constant(String.valueOf(l - r), "int");
			case MUL:
				return Result.constant(String.valueOf(l * r), "int");
			case DIV:
				if (r == 0) {
					return Result.notConstant("division by zero");
				}
				return Result.constant(String.valueOf(l / r), "int");
			case REM:
				if (r == 0) {
					return Result.notConstant("division by zero");
				}
				return Result.constant(String.valueOf(l % r), "int");
			case XOR:
				return Result.constant(String.valueOf(l ^ r), "int");
			case AND:
				return Result.constant(String.valueOf(l & r), "int");
			case OR:
				return Result.constant(String.valueOf(l | r), "int");
			case SHL:
				return Result.constant(String.valueOf(l << r), "int");
			case SHR:
				return Result.constant(String.valueOf(l >> r), "int");
			case USHR:
				return Result.constant(String.valueOf(l >>> r), "int");
			default:
				return Result.notConstant("arith op not whitelisted: " + op);
		}
	}

	private static long parseLong(String s) {
		try {
			return Long.parseLong(s);
		} catch (NumberFormatException e) {
			return 0;
		}
	}

	/**
	 * Only a fixed set of pure JDK string operations on constants is folded. Anything else is
	 * refused, because calling into the analysed app (or reflecting) would be executing untrusted
	 * code — explicitly out of scope.
	 */
	private static Result evalStringInvoke(MethodNode mth, InsnNode insn, int depth,
			java.util.Set<String> active) {
		if (!(insn instanceof jadx.core.dex.instructions.BaseInvokeNode)) {
			return Result.notConstant("invoke without target");
		}
		jadx.core.dex.info.MethodInfo info =
				((jadx.core.dex.instructions.BaseInvokeNode) insn).getCallMth();
		String cls = info.getDeclClass().getFullName();
		String name = info.getName();
		List<Result> args = new ArrayList<>();
		boolean isStatic = ((jadx.core.dex.instructions.BaseInvokeNode) insn).isStaticCall();
		InsnArg receiver = null;
		int start = 0;
		if (!isStatic && insn.getArgsCount() > 0) {
			receiver = insn.getArg(0);
			start = 1;
		}
		for (int i = start; i < insn.getArgsCount(); i++) {
			args.add(evalArg(mth, insn.getArg(i), depth + 1, active));
		}
		for (Result r : args) {
			if (!r.isConstant()) {
				return r;
			}
		}
		if (cls.equals("java.lang.String") && !isStatic && receiver != null) {
			Result recv = evalArg(mth, receiver, depth + 1, active);
			if (!recv.isConstant()) {
				return recv;
			}
			return foldString(name, recv.value(), args);
		}
		if (cls.equals("java.lang.String") && isStatic) {
			// String.valueOf / format on constants: valueOf only (format is locale-sensitive).
			if (name.equals("valueOf") && args.size() == 1) {
				return Result.constant(args.get(0).value(), "java.lang.String");
			}
			return Result.notConstant("static String method not whitelisted: " + name);
		}
		if (cls.equals("java.lang.StringBuilder") || cls.equals("java.lang.StringBuffer")) {
			return Result.notConstant("builder chain requires sequence tracking");
		}
		return Result.notConstant("call not whitelisted: " + cls + '.' + name);
	}

	private static Result foldString(String name, String recv, List<Result> args) {
		switch (name) {
			case "concat":
				return args.size() == 1
						? Result.constant(recv + args.get(0).value(), "java.lang.String")
						: Result.notConstant("concat arity");
			case "substring": {
				int len = recv.length();
				int a = (int) Long.parseLong(args.get(0).value());
				if (args.size() == 1) {
					if (a < 0 || a > len) {
						return Result.notConstant("substring out of range");
					}
					return Result.constant(recv.substring(a), "java.lang.String");
				}
				int b = (int) Long.parseLong(args.get(1).value());
				if (a < 0 || b > len || a > b) {
					return Result.notConstant("substring out of range");
				}
				return Result.constant(recv.substring(a, b), "java.lang.String");
			}
			case "toLowerCase":
				return Result.constant(recv.toLowerCase(java.util.Locale.ROOT), "java.lang.String");
			case "toUpperCase":
				return Result.constant(recv.toUpperCase(java.util.Locale.ROOT), "java.lang.String");
			case "trim":
				return Result.constant(recv.trim(), "java.lang.String");
			case "toString":
				return Result.constant(recv, "java.lang.String");
			case "length":
				return Result.constant(String.valueOf(recv.length()), "int");
			case "charAt": {
				int i = (int) Long.parseLong(args.get(0).value());
				if (i < 0 || i >= recv.length()) {
					return Result.notConstant("charAt out of range");
				}
				return Result.constant(String.valueOf(recv.charAt(i)), "char");
			}
			case "replace": {
				if (args.size() == 2) {
					return Result.constant(recv.replace(args.get(0).value(), args.get(1).value()),
							"java.lang.String");
				}
				return Result.notConstant("replace arity");
			}
			case "startsWith":
				return args.size() == 1
						? Result.constant(recv.startsWith(args.get(0).value()) ? "1" : "0", "boolean")
						: Result.notConstant("startsWith arity");
			case "equals":
				return args.size() == 1
						? Result.constant(recv.equals(args.get(0).value()) ? "1" : "0", "boolean")
						: Result.notConstant("equals arity");
			default:
				return Result.notConstant("String method not whitelisted: " + name);
		}
	}

}
