package jadx.staticanalysis.jni;

import java.util.ArrayList;
import java.util.List;

import jadx.core.dex.info.MethodInfo;
import jadx.core.dex.instructions.args.ArgType;
import jadx.core.dex.nodes.MethodNode;

/**
 * JNI symbol synthesis and matching.
 *
 * <p>Two symbol shapes exist for a native method:
 * <ul>
 *   <li><b>Short name</b> — {@code Java_<mangled-class>_<mangled-method>}. Used when the method is
 *       not overloaded.</li>
 *   <li><b>Long name</b> — short name plus {@code __} and the mangled argument descriptors. Required
 *       when the name is overloaded, and also legal without an overload.</li>
 * </ul>
 * Mangling follows the JNI spec: {@code '.'/'/' → '_'}, {@code '_' → '_1'}, {@code ';' → '_2'},
 * {@code '[' → '_3'}, and any other non-alphanumeric character becomes {@code _0xxxx}.
 *
 * <p>Being precise here matters: a guessed symbol that does not match anything must never be
 * reported as "confirmed", so callers get candidates plus a separately-recorded match result.
 */
public final class JniSymbols {

	private JniSymbols() {
	}

	/** Mangle a class or method name per the JNI specification. */
	public static String mangle(String name) {
		StringBuilder sb = new StringBuilder(name.length() + 8);
		for (int i = 0; i < name.length(); i++) {
			char c = name.charAt(i);
			switch (c) {
				case '.':
				case '/':
					sb.append('_');
					break;
				case '_':
					sb.append("_1");
					break;
				case ';':
					sb.append("_2");
					break;
				case '[':
					sb.append("_3");
					break;
				default:
					if (isAsciiLetterOrDigit(c)) {
						sb.append(c);
					} else {
						// _0 + four lowercase hex digits of the UTF-16 code unit
						sb.append("_0");
						String hex = Integer.toHexString(c);
						for (int pad = hex.length(); pad < 4; pad++) {
							sb.append('0');
						}
						sb.append(hex);
					}
					break;
			}
		}
		return sb.toString();
	}

	private static boolean isAsciiLetterOrDigit(char c) {
		return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9');
	}

	/** JNI type descriptor for a single argument ({@code int → I}, {@code String → Ljava/lang/String;}). */
	public static String descriptor(ArgType type) {
		return jadx.core.codegen.TypeGen.signature(type);
	}

	/** All symbols a static linker would search for, most-specific first. */
	public static List<String> candidates(MethodNode mth) {
		MethodInfo info = mth.getMethodInfo();
		String clsRaw = info.getDeclClass().makeRawFullName();
		String base = "Java_" + mangle(clsRaw) + '_' + mangle(info.getName());
		StringBuilder argsMangled = new StringBuilder();
		for (ArgType arg : info.getArgumentsTypes()) {
			argsMangled.append(mangle(descriptor(arg)));
		}
		List<String> list = new ArrayList<>(2);
		if (argsMangled.length() > 0) {
			list.add(base + "__" + argsMangled);
		}
		list.add(base);
		return list;
	}

	/** The {@code Java_*} prefix every export of this method's class would start with. */
	public static String classPrefix(MethodNode mth) {
		return "Java_" + mangle(mth.getMethodInfo().getDeclClass().makeRawFullName()) + '_';
	}

	/**
	 * Match result for one native method against an actual export set.
	 *
	 * <p>{@code dynamicRegistrationLikely} is set when the method is declared {@code native}, the
	 * app exports {@code JNI_OnLoad}, and neither candidate symbol is present — that is the
	 * {@code RegisterNatives} signature. It is a heuristic (a stripped/misnamed build looks the
	 * same), so it is reported as such.
	 */
	public static final class Match {
		private final List<String> candidates = new ArrayList<>();
		private String matchedSymbol;
		private boolean jniOnLoadPresent;
		private final List<String> definedIn = new ArrayList<>();

		public boolean isConfirmed() {
			return matchedSymbol != null;
		}

		public boolean isDynamicRegistrationLikely() {
			return matchedSymbol == null && jniOnLoadPresent;
		}

		public List<String> candidates() {
			return candidates;
		}

		public String matchedSymbol() {
			return matchedSymbol;
		}

		public void setMatchedSymbol(String symbol) {
			this.matchedSymbol = symbol;
		}

		public void setJniOnLoadPresent(boolean present) {
			this.jniOnLoadPresent = present;
		}

		public List<String> definedIn() {
			return definedIn;
		}
	}
}
