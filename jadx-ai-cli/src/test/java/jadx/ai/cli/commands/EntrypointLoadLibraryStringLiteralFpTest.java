package jadx.ai.cli.commands;

import java.util.regex.Pattern;

import org.junit.jupiter.api.Test;

import jadx.ai.cli.util.CodeScanUtil;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Guards the 75th audit dimension (string-literal-FP family, 8th candidate, FP subtype):
 * {@link EntrypointScanCommand}'s {@code jni-load} entrypoint gate used
 * {@code code.contains("System.loadLibrary(") || code.contains("System.load(")} — bare substring matches
 * that ALSO matched a STRING LITERAL mentioning the sink, FP'ing a {@code jni-load} entrypoint where NO
 * real native-lib load exists.
 *
 * <p><b>Root cause.</b> jadx preserves string-literal values (verified vs real javac→d8→jadx). A class that
 * NEVER calls {@code System.loadLibrary(...)}/{@code System.load(...)} but carries a note string
 * {@code "use System.loadLibrary(\"mynative\") to load the native lib"} had {@code contains=true} → a
 * {@code jni-load} entrypoint was reported (FP — no native lib is loaded). Verified vs paired probe/ctrl:
 * identical class body (no real load), only the string literal differed — the probe (mentions
 * {@code System.loadLibrary(}) reported {@code jni-load}; the ctrl (literal "load the native library")
 * did not. Same shape as command-injection 68th / webview-url 69th / serialization 70th — the FP subtype
 * of the CODE-sink-in-string-literal family.
 *
 * <p><b>Fix.</b> The gate now uses {@link CodeScanUtil#sinkOutsideStrings} against
 * {@link EntrypointScanCommand#SYSTEM_LOAD_SINK} ({@code System.load(} / {@code System.loadLibrary(}) —
 * real calls matched on CODE spans only. A string-literal mention no longer fires the gate; a real
 * {@code System.loadLibrary(...)} call still does.
 */
class EntrypointLoadLibraryStringLiteralFpTest {

	private static final Pattern SYSTEM_LOAD_SINK = EntrypointScanCommand.SYSTEM_LOAD_SINK;

	// --- String-literal mention of System.loadLibrary( must NOT fire the jni-load gate (75th-dim FP fix) ---

	@Test
	void loadLibraryInStringLiteralDoesNotFire() {
		// Real jadx form (verified vs JniFp probe): a note string mentioning System.loadLibrary(, no real call.
		assertFalse(CodeScanUtil.sinkOutsideStrings(
				"private static final String NOTE = \"use System.loadLibrary(\\\"mynative\\\") to load\";",
				SYSTEM_LOAD_SINK),
				"a string-literal mention of System.loadLibrary( must NOT fire the jni-load gate (was a jni-load FP)");
	}

	@Test
	void loadLibraryInErrorStringDoesNotFire() {
		assertFalse(CodeScanUtil.sinkOutsideStrings(
				"throw new IllegalStateException(\"missing System.loadLibrary() call\");", SYSTEM_LOAD_SINK),
				"a string-literal mention in an error message must NOT fire the jni-load gate");
	}

	@Test
	void systemLoadInStringLiteralDoesNotFire() {
		assertFalse(CodeScanUtil.sinkOutsideStrings(
				"String note = \"call System.load(\\\"/path/lib.so\\\") for absolute path\";", SYSTEM_LOAD_SINK),
				"a string-literal mention of System.load( must NOT fire the jni-load gate");
	}

	// --- Real loadLibrary / load calls still fire the gate (no regression) ---

	@Test
	void realLoadLibraryFires() {
		assertTrue(CodeScanUtil.sinkOutsideStrings(
				"System.loadLibrary(\"mynative\");", SYSTEM_LOAD_SINK),
				"a real System.loadLibrary(\"mynative\") must fire the jni-load gate (in code)");
	}

	@Test
	void realSystemLoadFires() {
		assertTrue(CodeScanUtil.sinkOutsideStrings(
				"System.load(\"/data/app/libfoo.so\");", SYSTEM_LOAD_SINK),
				"a real System.load(\"/path\") must fire the jni-load gate");
	}

	@Test
	void realLoadLibraryWithSpaceFires() {
		assertTrue(CodeScanUtil.sinkOutsideStrings(
				"System.loadLibrary (\"foo\");", SYSTEM_LOAD_SINK),
				"a real System.loadLibrary (\"foo\") with a space before ( must fire");
	}

	@Test
	void loadLibraryNotConfusedWithBareLoad() {
		// System.loadLibrary( must NOT be reduced to a System.load( match that loses the Library — both
		// arms of the optional group must match their own form. This is a guard that the merged regex
		// System\.load(?:Library)?\s*\( does not swallow loadLibrary into load.
		assertTrue(CodeScanUtil.sinkOutsideStrings("System.loadLibrary(\"x\");", SYSTEM_LOAD_SINK),
				"System.loadLibrary( must match on its own");
		assertTrue(CodeScanUtil.sinkOutsideStrings("System.load(\"x\");", SYSTEM_LOAD_SINK),
				"System.load( must match on its own");
	}

	// --- Class scope (the real jni-load gate input) ---

	@Test
	void classWithStringOnlyDoesNotFire() {
		// A whole class where System.loadLibrary( appears ONLY in a string literal — must NOT fire jni-load.
		String code = "public class C {\n"
				+ "  String note = \"use System.loadLibrary(\\\"mynative\\\") to load\";\n"
				+ "  int compute() { return 42; }\n"
				+ "}";
		assertFalse(CodeScanUtil.sinkOutsideStrings(code, SYSTEM_LOAD_SINK),
				"a class with System.loadLibrary( only in a string literal must NOT report a jni-load entrypoint");
	}

	@Test
	void classWithRealLoadLibraryFires() {
		String code = "public class C {\n"
				+ "  static { System.loadLibrary(\"mynative\"); }\n"
				+ "}";
		assertTrue(CodeScanUtil.sinkOutsideStrings(code, SYSTEM_LOAD_SINK),
				"a class with a real System.loadLibrary(\"mynative\") in a static block must fire the jni-load gate");
	}

	@Test
	void classWithMixedStringAndRealCallFires() {
		// A class that mentions System.loadLibrary( in a string AND makes a real call — the real call fires.
		String code = "public class C {\n"
				+ "  String note = \"don't forget System.loadLibrary(\\\"x\\\")\";\n"
				+ "  static { System.loadLibrary(\"mynative\"); }\n"
				+ "}";
		assertTrue(CodeScanUtil.sinkOutsideStrings(code, SYSTEM_LOAD_SINK),
				"a class with both a string-literal mention AND a real call must fire on the real-call line");
	}

	// --- Null / edge robustness ---

	@Test
	void nullOrEmptyDoesNotFire() {
		assertFalse(CodeScanUtil.sinkOutsideStrings(null, SYSTEM_LOAD_SINK),
				"null code must not fire (robustness)");
		assertFalse(CodeScanUtil.sinkOutsideStrings("", SYSTEM_LOAD_SINK),
				"empty code must not fire");
		assertFalse(CodeScanUtil.sinkOutsideStrings("int x = 1;", SYSTEM_LOAD_SINK),
				"a class with no System.load/loadLibrary call must not fire");
	}
}
