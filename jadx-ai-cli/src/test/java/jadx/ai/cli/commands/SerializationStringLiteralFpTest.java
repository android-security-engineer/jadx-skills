package jadx.ai.cli.commands;

import java.util.regex.Pattern;

import org.junit.jupiter.api.Test;

import jadx.ai.cli.util.CodeScanUtil;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Guards the 70th audit dimension (string-literal-FP family, 3rd candidate):
 * {@link SerializationScanCommand}'s {@code java_deserialization}/high rule
 * ({@link SerializationScanCommand#READ_OBJECT_SINK} — {@code .readObject(} / {@code .readUnshared(})
 * and the {@code untrusted_ipc_object}/medium rule
 * ({@link SerializationScanCommand#IPC_OBJECT_SOURCE} — {@code getSerializableExtra(} etc.)
 * false-matched the sink token inside a STRING LITERAL, reporting high/medium findings where NO
 * real (de)serialization call exists.
 *
 * <p><b>Root cause.</b> {@code READ_OBJECT_SINK = \\.readObject\\s*\\(} matches {@code .readObject(}
 * anywhere, including inside a double-quoted string literal. Verified vs real javac→d8→jadx: a probe
 * {@code Ser} that NEVER calls readObject but carries a note string
 * {@code "Avoid ObjectInputStream.readObject() on untrusted input"} decompiled with that string literal
 * intact, and the scan reported {@code java_deserialization}/high on the string-literal line (FP — no
 * object is deserialized). A real {@code ois.readObject()} decompiles with {@code .readObject(} in CODE
 * (not a string), so it still matches. The same shape holds for {@code getSerializableExtra(} in prose.
 *
 * <p><b>Fix.</b> The CODE-sink rules ({@code READ_OBJECT_SINK}, {@code IPC_OBJECT_SOURCE},
 * {@code enableDefaultTyping/activateDefaultTyping}, {@code xml_parser}) now carry a {@code codeSink}
 * flag and route through {@link Rule#matches} → {@link CodeScanUtil#sinkOutsideStringLiteral}; the
 * sink token is tested only on CODE spans. Class-name / annotation rules ({@code XMLDecoder},
 * {@code @JsonTypeInfo}, {@code GSON_RUNTIME_TYPE}) stay plain {@code .find()} — they name a TYPE,
 * not a call sink, and may legitimately appear in prose. These tests pin {@link CodeScanUtil} against
 * the {@code READ_OBJECT_SINK} / {@code IPC_OBJECT_SOURCE} sink tokens (mirroring the 68th/69th-dim
 * command-injection / webview-url string-literal-FP guards).
 */
class SerializationStringLiteralFpTest {

	private static final Pattern READ_OBJECT_SINK = SerializationScanCommand.READ_OBJECT_SINK;
	private static final Pattern IPC_OBJECT_SOURCE = SerializationScanCommand.IPC_OBJECT_SOURCE;

	// --- READ_OBJECT_SINK string-literal FP suppression (70th-dim fix) ---

	@Test
	void readObjectInStringLiteralDoesNotFire() {
		// Real jadx form (verified vs Ser probe): a string literal containing
		// "ObjectInputStream.readObject()" — no real call. The WARN string in the probe was exactly
		// this shape.
		assertFalse(CodeScanUtil.sinkOutsideStringLiteral(
				"private static final String WARN = \"Avoid ObjectInputStream.readObject() on untrusted input\";",
				READ_OBJECT_SINK),
				"\".readObject(\" inside a string literal must NOT fire (was java_deserialization/high FP, 70th dim)");
	}

	@Test
	void readObjectInErrorStringDoesNotFire() {
		assertFalse(CodeScanUtil.sinkOutsideStringLiteral(
				"throw new IllegalStateException(\"never call ois.readObject() here\");", READ_OBJECT_SINK),
				"a string-literal mention of readObject() in an error message must NOT fire");
	}

	@Test
	void readUnsharedInStringLiteralDoesNotFire() {
		assertFalse(CodeScanUtil.sinkOutsideStringLiteral(
				"String note = \"readUnshared() dedupes but is still unsafe\";", READ_OBJECT_SINK),
				"a string-literal mention of readUnshared() must NOT fire");
	}

	// --- Real readObject / readUnshared call no-regression ---

	@Test
	void realReadObjectCallStillFires() {
		// Real jadx form: ObjectInputStream ois = ...; Object o = ois.readObject(); — .readObject( in CODE.
		assertTrue(CodeScanUtil.sinkOutsideStringLiteral(
				"Object o = ois.readObject();", READ_OBJECT_SINK),
				"a real ois.readObject() call must still match (.readObject( is in code, not a string)");
	}

	@Test
	void realReadUnsharedCallStillFires() {
		assertTrue(CodeScanUtil.sinkOutsideStringLiteral(
				"Object o = ois.readUnshared();", READ_OBJECT_SINK),
				"a real ois.readUnshared() call must still match");
	}

	@Test
	void readObjectWithQuotedArgStillFires() {
		// readObject() with no args, but the class may have a string-literal nearby — the sink is in code,
		// the string does not interfere (sink precedes the string here, or follows it on the same line).
		assertTrue(CodeScanUtil.sinkOutsideStringLiteral(
				"Object o = stream.readObject(); // \"safe\"? no", READ_OBJECT_SINK),
				"a real readObject() call must match even with a trailing string-literal comment");
	}

	// --- IPC_OBJECT_SOURCE string-literal FP suppression ---

	@Test
	void getSerializableExtraInStringLiteralDoesNotFire() {
		assertFalse(CodeScanUtil.sinkOutsideStringLiteral(
				"String note = \"avoid intent.getSerializableExtra(\\\"key\\\") from untrusted senders\";",
				IPC_OBJECT_SOURCE),
				"a string-literal mention of getSerializableExtra( must NOT fire (was untrusted_ipc_object FP)");
	}

	@Test
	void realGetSerializableExtraStillFires() {
		assertTrue(CodeScanUtil.sinkOutsideStringLiteral(
				"Serializable s = intent.getSerializableExtra(\"key\");", IPC_OBJECT_SOURCE),
				"a real intent.getSerializableExtra(\"key\") must match — the source call is in code, "
						+ "the \"key\" arg is a string but the getSerializableExtra( call precedes it");
	}

	@Test
	void realGetParcelableArrayExtraStillFires() {
		assertTrue(CodeScanUtil.sinkOutsideStringLiteral(
				"Parcelable[] arr = intent.getParcelableArrayExtra(\"items\");", IPC_OBJECT_SOURCE),
				"a real getParcelableArrayExtra(\"items\") must match");
	}

	// --- Class-scope (sinkOutsideStrings, multi-line) ---

	@Test
	void classScopeReadObjectInStringOnlyDoesNotFire() {
		// A whole class body where .readObject( appears ONLY in a string literal — the SERDE_MARKER gate
		// still lets it in (it sees readObject), but the per-line codeSink rule must NOT fire.
		String code = "public class C {\n"
				+ "  String warn = \"Avoid ObjectInputStream.readObject() on untrusted input\";\n"
				+ "  int compute() { return 1; }\n"
				+ "}";
		assertFalse(CodeScanUtil.sinkOutsideStrings(code, READ_OBJECT_SINK),
				"a class with readObject( only in a string literal must produce no java_deserialization finding");
	}

	@Test
	void classScopeRealReadObjectFires() {
		String code = "public class C {\n"
				+ "  public Object load(InputStream in) throws Exception {\n"
				+ "    return new ObjectInputStream(in).readObject();\n"
				+ "  }\n"
				+ "}";
		assertTrue(CodeScanUtil.sinkOutsideStrings(code, READ_OBJECT_SINK),
				"a class with a real new ObjectInputStream(in).readObject() call must fire (call line is code)");
	}

	@Test
	void classScopeMixedStringAndRealCallFires() {
		// A class that mentions readObject( in a string AND makes a real call — the real call line fires.
		String code = "public class C {\n"
				+ "  String warn = \"never ois.readObject() on untrusted input\";\n"
				+ "  public Object go() throws Exception { return ois.readObject(); }\n"
				+ "}";
		assertTrue(CodeScanUtil.sinkOutsideStrings(code, READ_OBJECT_SINK),
				"a class with both a string-literal mention AND a real call must fire on the real-call line");
	}

	// --- Null / edge robustness ---

	@Test
	void nullLineDoesNotFire() {
		assertFalse(CodeScanUtil.sinkOutsideStringLiteral(null, READ_OBJECT_SINK),
				"null line must not fire (robustness)");
		assertFalse(CodeScanUtil.sinkOutsideStringLiteral("", READ_OBJECT_SINK),
				"empty line must not fire");
		assertFalse(CodeScanUtil.sinkOutsideStringLiteral("int x = 1;", READ_OBJECT_SINK),
				"a line with no sink token must not fire");
	}
}
