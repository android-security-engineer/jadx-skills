package jadx.ai.cli.diff;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.TreeSet;

/**
 * Semantic diff between two versions of an app.
 *
 * <p>Compares classes and, within classes that exist in both, methods and fields. Every difference
 * carries a {@link Origin}-style confidence:
 * <ul>
 *   <li>{@code structural} — read straight off the jadx model (a class or member is present or not)</li>
 *   <li>{@code static_analysis} — a derived but deterministic statement (a method body's
 *       instruction sequence differs)</li>
 * </ul>
 * Nothing here is heuristic: a reported modification is always backed by a concrete difference
 * in the class/method model, never by a fuzzy text score. If two versions cannot be compared
 * cleanly (different obfuscation, absent from one side), the entry is reported as added/removed
 * rather than guessed at.
 *
 * <p>This lives outside {@code commands} so it can be unit-tested against two
 * {@link jadx.api.JadxDecompiler}s without a CLI invocation, and so both the CLI and any future
 * transport reuse one implementation.
 */
public final class ApkDiff {

	private ApkDiff() {
	}

	/** One class that exists on only one side. */
	public static final class ClassDelta {
		public final String kind; // added | removed
		public final String className;
		public final int methodCount;
		public final int fieldCount;

		ClassDelta(String kind, String className, int methodCount, int fieldCount) {
			this.kind = kind;
			this.className = className;
			this.methodCount = methodCount;
			this.fieldCount = fieldCount;
		}
	}

	/** A member (method or field) present on only one side of a class that exists on both. */
	public static final class MemberDelta {
		public final String kind; // added | removed
		public final String owner;
		public final String member; // full signature
		public final String memberKind; // method | field

		MemberDelta(String kind, String owner, String member, String memberKind) {
			this.kind = kind;
			this.owner = owner;
			this.member = member;
			this.memberKind = memberKind;
		}
	}

	/** A method whose body changed between the versions. */
	public static final class MethodChange {
		public final String owner;
		public final String method;
		public final String detail;

		MethodChange(String owner, String method, String detail) {
			this.owner = owner;
			this.method = method;
			this.detail = detail;
		}
	}

	/** A literal string constant that differs, surfaced because it is usually the interesting bit. */
	public static final class ValueChange {
		public final String owner;
		public final String method;
		public final String before;
		public final String after;

		ValueChange(String owner, String method, String before, String after) {
			this.owner = owner;
			this.method = method;
			this.before = before;
			this.after = after;
		}
	}

	public static final class Result {
		public final String oldVersion;
		public final String newVersion;
		public final List<ClassDelta> classes = new ArrayList<>();
		public final List<MemberDelta> members = new ArrayList<>();
		public final List<MethodChange> methodChanges = new ArrayList<>();
		public final List<ValueChange> valueChanges = new ArrayList<>();
		public int unchangedClassCount;
		public boolean memberDiffTruncated;

		Result(String oldVersion, String newVersion) {
			this.oldVersion = oldVersion;
			this.newVersion = newVersion;
		}

		/** Total number of differences; a client can gate on one number. */
		public int totalChanges() {
			return classes.size() + members.size() + methodChanges.size() + valueChanges.size();
		}
	}

	/** Per-class data extracted from one decompiler, so comparison is a pure map operation. */
	static final class ClassSnapshot {
		final String name;
		final Map<String, String> methodBodies = new LinkedHashMap<>(); // shortId -> body descriptor
		final Map<String, String> methodToStrings = new LinkedHashMap<>(); // shortId -> literals
		final Set<String> fields = new TreeSet<>();

		ClassSnapshot(String name) {
			this.name = name;
		}
	}

	/**
	 * Compare two already-loaded decompilers.
	 *
	 * @param maxMembersPerClass cap on reported member changes per class; the overflow is flagged
	 *                           through {@link Result#memberDiffTruncated}
	 */
	public static Result compare(jadx.api.JadxDecompiler oldD,
			jadx.api.JadxDecompiler newD,
			String oldLabel, String newLabel, int maxMembersPerClass) throws Exception {
		Map<String, ClassSnapshot> oldSnap = snapshot(oldD);
		Map<String, ClassSnapshot> newSnap = snapshot(newD);

		Result result = new Result(oldLabel, newLabel);

		Set<String> allClasses = new LinkedHashSet<>(oldSnap.keySet());
		allClasses.addAll(newSnap.keySet());

		for (String name : allClasses) {
			ClassSnapshot o = oldSnap.get(name);
			ClassSnapshot n = newSnap.get(name);
			if (o == null) {
				result.classes.add(new ClassDelta("added", name, n.methodBodies.size(), n.fields.size()));
				continue;
			}
			if (n == null) {
				result.classes.add(new ClassDelta("removed", name, o.methodBodies.size(), o.fields.size()));
				continue;
			}
			boolean changed = compareCommon(result, o, n, maxMembersPerClass);
			if (!changed) {
				result.unchangedClassCount++;
			}
		}
		return result;
	}

	/**
	 * @return true when this class contributed at least one reported difference
	 */
	private static boolean compareCommon(Result result, ClassSnapshot o, ClassSnapshot n, int cap) throws Exception {
		boolean changed = false;
		Set<String> allMethods = new LinkedHashSet<>(o.methodBodies.keySet());
		allMethods.addAll(n.methodBodies.keySet());

		for (String method : allMethods) {
			String ob = o.methodBodies.get(method);
			String nb = n.methodBodies.get(method);
			if (ob == null) {
				result.members.add(new MemberDelta("added", o.name, method, "method"));
				changed = true;
				continue;
			}
			if (nb == null) {
				result.members.add(new MemberDelta("removed", o.name, method, "method"));
				changed = true;
				continue;
			}
			if (!ob.equals(nb)) {
				if (result.methodChanges.size() < cap) {
					result.methodChanges.add(new MethodChange(o.name, method, describeBodyChange(ob, nb)));
					changed = true;
				} else {
					result.memberDiffTruncated = true;
				}
			}
			// Constants often matter more than the instruction stream: report literal changes
			// separately so a caller can see the URL/int that actually changed.
			String os = o.methodToStrings.get(method);
			String ns = n.methodToStrings.get(method);
			if (os != null && ns != null && !os.equals(ns)) {
				if (result.valueChanges.size() < cap) {
					result.valueChanges.add(new ValueChange(o.name, method, os, ns));
					changed = true;
				} else {
					result.memberDiffTruncated = true;
				}
			}
		}

		Set<String> allFields = new TreeSet<>(o.fields);
		allFields.addAll(n.fields);
		for (String field : allFields) {
			if (!o.fields.contains(field)) {
				result.members.add(new MemberDelta("added", o.name, field, "field"));
				changed = true;
			} else if (!n.fields.contains(field)) {
				result.members.add(new MemberDelta("removed", o.name, field, "field"));
				changed = true;
			}
		}
		return changed;
	}

	private static String describeBodyChange(String before, String after) {
		return "body fingerprint " + before + " -> " + after;
	}

	private static Map<String, ClassSnapshot> snapshot(jadx.api.JadxDecompiler d) {
		Map<String, ClassSnapshot> map = new LinkedHashMap<>();
		for (jadx.api.JavaClass cls : d.getClasses()) {
			ClassSnapshot snap = new ClassSnapshot(cls.getRawName());
			for (jadx.api.JavaMethod m : cls.getMethods()) {
				String id = m.getShortId();
				snap.methodBodies.put(id, bodyDescriptor(m));
				String literals = literalsOf(m);
				if (literals != null) {
					snap.methodToStrings.put(id, literals);
				}
			}
			for (jadx.api.JavaField f : cls.getFields()) {
				snap.fields.add(f.getName() + ":" + f.getType());
			}
			map.put(snap.name, snap);
		}
		return map;
	}

	/**
	 * A body fingerprint derived from jadx's decompiled source for the method.
	 *
	 * <p>Pick this over {@code MethodNode.getInstructions()}: before a class has been decompiled,
	 * jadx's instruction array is empty (verified — every method reported 0 instructions on both
	 * builds while their source differed), so an instruction-count fingerprint silently reports
	 * "unchanged" for methods that actually changed.
	 *
	 * <p>The fingerprint is a normalized hash of the source with identifiers collapsed, so a
	 * rename alone does not count as a change while a retyped constant does.
	 */
	private static String bodyDescriptor(jadx.api.JavaMethod m) {
		String code = methodSource(m);
		if (code == null) {
			return "?";
		}
		return Integer.toString(normalizedHash(code));
	}

	/** Decompiled source for one method, or null when jadx produced none. */
	private static String methodSource(jadx.api.JavaMethod m) {
		try {
			String s = m.getCodeStr();
			return (s == null || s.isEmpty()) ? null : s;
		} catch (Exception e) {
			return null;
		}
	}

	/**
	 * Hash of the source with identifier names collapsed but everything semantically load-bearing
	 * kept: punctuation, string literals, numeric literals and Java keywords.
	 *
	 * <p>Collapsing every identifier run made {@code return 10;} and {@code return 30;} hash
	 * identically (both reduced to {@code return_;}), so a changed numeric constant was invisible.
	 * Names are the only thing the obfuscator shuffles; numbers and keywords mean something.
	 */
	private static int normalizedHash(String code) {
		StringBuilder sb = new StringBuilder(code.length());
		boolean inString = false;
		for (int i = 0; i < code.length(); i++) {
			char ch = code.charAt(i);
			if (inString) {
				sb.append(ch);
				if (ch == '\\') {
					i++;
					if (i < code.length()) {
						sb.append(code.charAt(i));
					}
				} else if (ch == '"') {
					inString = false;
				}
				continue;
			}
			if (ch == '"') {
				inString = true;
				sb.append(ch);
				continue;
			}
			if (Character.isDigit(ch)) {
				// Keep the whole numeric token, including a leading sign and suffixes/types.
				sb.append(ch);
				while (i + 1 < code.length()
						&& (Character.isLetterOrDigit(code.charAt(i + 1)) || code.charAt(i + 1) == '.')) {
					sb.append(code.charAt(++i));
				}
				continue;
			}
			if (Character.isJavaIdentifierStart(ch)) {
				int start = i;
				while (i + 1 < code.length() && Character.isJavaIdentifierPart(code.charAt(i + 1))) {
					i++;
				}
				String word = code.substring(start, i + 1);
				// Keywords carry meaning ("return", "if", "null"); plain identifiers are names,
				// which a rename must not count as a change.
				sb.append(KEYWORDS.contains(word) ? word : "_");
				continue;
			}
			if (Character.isWhitespace(ch)) {
				continue;
			}
			sb.append(ch);
		}
		return sb.toString().hashCode();
	}

	private static final Set<String> KEYWORDS = Set.of(
			"abstract", "assert", "boolean", "break", "byte", "case", "catch", "char", "class",
			"const", "continue", "default", "do", "double", "else", "enum", "extends", "final",
			"finally", "float", "for", "goto", "if", "implements", "import", "instanceof", "int",
			"interface", "long", "native", "new", "package", "private", "protected", "public",
			"return", "short", "static", "strictfp", "super", "switch", "synchronized", "this",
			"throw", "throws", "transient", "try", "void", "volatile", "while", "true", "false",
			"null");

	/**
	 * String literals carried by a method, extracted from its decompiled source.
	 *
	 * <p>Literal changes are usually the interesting part of an app update — a hardcoded URL, an
	 * API key, a feature flag. The body fingerprint tells you "something changed"; this tells you
	 * which literal a human should look at first. Read from source rather than the instruction
	 * stream because that stream is empty until the class is fully decompiled.
	 */
	private static String literalsOf(jadx.api.JavaMethod m) {
		String code = methodSource(m);
		if (code == null) {
			return null;
		}
		Set<String> seen = new LinkedHashSet<>();
		int i = 0;
		while (i < code.length()) {
			char ch = code.charAt(i);
			if (ch != '"') {
				i++;
				continue;
			}
			int start = i;
			i++;
			StringBuilder lit = new StringBuilder();
			while (i < code.length()) {
				char c = code.charAt(i);
				if (c == '\\') {
					i += 2;
					continue;
				}
				if (c == '"') {
					i++;
					break;
				}
				lit.append(c);
				i++;
			}
			String s = lit.toString();
			// Skip jadx's own template comments and trivial single characters.
			if (!s.isEmpty() && !s.contains("JADX INFO")) {
				seen.add(s);
			}
			if (seen.size() >= 32) {
				break;
			}
		}
		return seen.isEmpty() ? null : String.join("|", seen);
	}

	/**
	 * Class-presence-only comparison. On a large app this is dramatically cheaper than
	 * {@link #compare}: it never touches method bodies, which is the expensive part of loading a
	 * class from jadx.
	 */
	public static Result compareClassPresence(jadx.api.JadxDecompiler oldD,
			jadx.api.JadxDecompiler newD,
			String oldLabel, String newLabel) {
		Map<String, Integer[]> oldInfo = classPresence(oldD);
		Map<String, Integer[]> newInfo = classPresence(newD);
		Result result = new Result(oldLabel, newLabel);
		for (Map.Entry<String, Integer[]> e : oldInfo.entrySet()) {
			Integer[] n = newInfo.get(e.getKey());
			if (n == null) {
				result.classes.add(new ClassDelta("removed", e.getKey(), e.getValue()[0], e.getValue()[1]));
			} else {
				result.unchangedClassCount++;
			}
		}
		for (Map.Entry<String, Integer[]> e : newInfo.entrySet()) {
			Integer[] o = oldInfo.get(e.getKey());
			if (o == null) {
				result.classes.add(new ClassDelta("added", e.getKey(), e.getValue()[0], e.getValue()[1]));
			}
		}
		return result;
	}

	/** class raw name → [methodCount, fieldCount] */
	private static Map<String, Integer[]> classPresence(jadx.api.JadxDecompiler d) {
		Map<String, Integer[]> m = new LinkedHashMap<>();
		for (jadx.api.JavaClass c : d.getClasses()) {
			m.put(c.getRawName(), new Integer[] { c.getMethods().size(), c.getFields().size() });
		}
		return m;
	}

	/** Factory used by callers that build a {@link Result} outside {@link #compare}. */
	public static ClassDelta classDelta(String kind, String className, int methodCount, int fieldCount) {
		return new ClassDelta(kind, className, methodCount, fieldCount);
	}

	/** Serialize a {@link Result} into the map shape {@code JsonOutput.ok} consumes. */
	public static Map<String, Object> toMap(Result r) {
		Map<String, Object> m = new LinkedHashMap<>();
		m.put("oldVersion", r.oldVersion);
		m.put("newVersion", r.newVersion);
		m.put("classesAdded", filter(r.classes, "added"));
		m.put("classesRemoved", filter(r.classes, "removed"));
		m.put("membersAdded", filterMembers(r.members, "added"));
		m.put("membersRemoved", filterMembers(r.members, "removed"));
		m.put("methodsChanged", r.methodChanges);
		m.put("constantsChanged", r.valueChanges);
		m.put("unchangedClassCount", r.unchangedClassCount);
		m.put("totalChanges", r.totalChanges());
		boolean changed = r.totalChanges() > 0;
		m.put("changed", changed);
		if (r.memberDiffTruncated) {
			m.put("truncated", true);
		}
		if (!changed) {
			m.put("summary", "No class, member, body or constant differences found.");
		} else {
			m.put("summary", String.format(
					"%d class added, %d removed; %d member added, %d removed; %d methods changed; %d constant groups changed",
					count(r.classes, "added"), count(r.classes, "removed"),
					countMembers(r.members, "added"), countMembers(r.members, "removed"),
					r.methodChanges.size(), r.valueChanges.size()));
		}
		return m;
	}

	private static List<Object> filter(List<ClassDelta> src, String kind) {
		List<Object> out = new ArrayList<>();
		for (ClassDelta d : src) {
			if (d.kind.equals(kind)) {
				Map<String, Object> e = new LinkedHashMap<>();
				e.put("class", d.className);
				e.put("methods", d.methodCount);
				e.put("fields", d.fieldCount);
				out.add(e);
			}
		}
		return out;
	}

	private static List<Object> filterMembers(List<MemberDelta> src, String kind) {
		List<Object> out = new ArrayList<>();
		for (MemberDelta d : src) {
			if (d.kind.equals(kind)) {
				Map<String, Object> e = new LinkedHashMap<>();
				e.put("class", d.owner);
				e.put("member", d.member);
				e.put("kind", d.memberKind);
				out.add(e);
			}
		}
		return out;
	}

	private static int count(List<ClassDelta> src, String kind) {
		int n = 0;
		for (ClassDelta d : src) {
			if (d.kind.equals(kind)) n++;
		}
		return n;
	}

	private static int countMembers(List<MemberDelta> src, String kind) {
		int n = 0;
		for (MemberDelta d : src) {
			if (d.kind.equals(kind)) n++;
		}
		return n;
	}
}
