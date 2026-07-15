package jadx.ai.cli.commands;

import java.util.regex.Pattern;

import org.junit.jupiter.api.Test;

import jadx.ai.cli.util.CodeScanUtil;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Guards the 79th audit dimension (string-literal-FP family, 12th candidate, FN+FP subtype):
 * {@link DataResidueScanCommand#contentProviderResidueSignal(String)} used three bare
 * {@code .matcher(code).find()} gates — CONTENT_PROVIDER_MARKER, PROVIDER_WRITE, PROVIDER_DELETE — over the
 * WHOLE class code, so tokens inside STRING LITERAL content were matched.
 *
 * <p><b>Root cause.</b> jadx preserves string-literal values (verified vs real javac→d8→jadx). The
 * {@code hasDelete} gate is a SUPPRESSION gate (its presence means data IS cleaned up). A provider-shaped
 * class that writes ({@code insert(Uri,…)}/{@code update(Uri,…)}) but has NO real {@code delete(} — yet
 * carries a doc/todo string {@code "todo: call repository.delete(TABLE, where, args) in cleanup"} — had
 * {@code hasDelete=true} (the {@code \bdelete\s*\(} matched inside the string) → {@code !hasDelete} false →
 * {@code contentProviderResidueSignal} returned false → the real {@code content_provider_residue}/medium
 * finding was SWALLOWED (silent FN — data-residue / survives-uninstall defect missed). Verified vs paired
 * probe/ctrl: identical class body (provider-shaped, no real delete), only the doc string differed — the
 * probe (doc string with {@code delete(}) reported {@code content_provider_residue} 0 (FN); the ctrl (clean
 * doc string {@code "todo: implement data cleanup logic here"}) reported {@code content_provider_residue}/medium
 * (correct). The {@code hasWrite} gate (detection) had the converse FP: a string-literal {@code insert(}/
 * {@code update(} would mis-fire the signal on a class with no real writes. Same FN+FP shape as
 * insecure-keystore 74th / intent-scan 77th / screen-capture 78th.
 *
 * <p><b>Fix.</b> All three gates route through {@link CodeScanUtil#sinkOutsideStrings} — matched on CODE spans
 * only. A string-literal {@code delete(} mention no longer sets {@code hasDelete=true}; a real {@code delete(}
 * method definition / call (in code) still does.
 */
class DataResidueProviderWriteDeleteStringLiteralFpFnTest {

	private static final Pattern CONTENT_PROVIDER_MARKER = DataResidueScanCommand.CONTENT_PROVIDER_MARKER;
	private static final Pattern PROVIDER_WRITE = DataResidueScanCommand.PROVIDER_WRITE;
	private static final Pattern PROVIDER_DELETE = DataResidueScanCommand.PROVIDER_DELETE;

	// --- PROVIDER_DELETE in a string literal must NOT satisfy the delete gate (FN fix) ---

	@Test
	void deleteInTodoStringDoesNotSatisfyDeleteGate() {
		assertFalse(CodeScanUtil.sinkOutsideStrings(
				"private static final String NOTE = \"todo: call repository.delete(TABLE, where, args) in cleanup\";",
				PROVIDER_DELETE),
				"a delete( mention in a todo/doc string must NOT satisfy the delete gate (was a silent FN)");
	}

	@Test
	void deleteInLogStringDoesNotSatisfyDeleteGate() {
		assertFalse(CodeScanUtil.sinkOutsideStrings(
				"Log.w(\"db\", \"skipping db.delete() for audit row\");", PROVIDER_DELETE),
				"a delete( mention in a log string must NOT satisfy the delete gate");
	}

	@Test
	void deleteCallInStringLiteralDoesNotSatisfyDeleteGate() {
		assertFalse(CodeScanUtil.sinkOutsideStrings(
				"String snippet = \"db.delete(table, where, args);\";", PROVIDER_DELETE),
				"a delete( call snippet in a string literal must NOT satisfy the delete gate");
	}

	// --- A real delete( in code still satisfies the delete gate (no regression) ---

	@Test
	void realDeleteMethodDefSatisfiesDeleteGate() {
		assertTrue(CodeScanUtil.sinkOutsideStrings(
				"public int delete(Uri uri, String selection, String[] selectionArgs) { return 0; }",
				PROVIDER_DELETE),
				"a real delete(Uri, ...) method definition must satisfy the delete gate (in code)");
	}

	@Test
	void realDeleteCallSatisfiesDeleteGate() {
		assertTrue(CodeScanUtil.sinkOutsideStrings("int n = db.delete(\"table\", where, args);", PROVIDER_DELETE),
				"a real db.delete(...) call must satisfy the delete gate (in code)");
	}

	// --- PROVIDER_WRITE in a string literal must NOT satisfy the write gate (FP fix) ---

	@Test
	void insertInDocStringDoesNotSatisfyWriteGate() {
		assertFalse(CodeScanUtil.sinkOutsideStrings(
				"String note = \"call db.insert(table, null, values) to add\";", PROVIDER_WRITE),
				"an insert( mention in a doc string must NOT satisfy the write gate");
	}

	@Test
	void updateInDocStringDoesNotSatisfyWriteGate() {
		assertFalse(CodeScanUtil.sinkOutsideStrings(
				"String note = \"then db.update(table, cv, where, args)\";", PROVIDER_WRITE),
				"an update( mention in a doc string must NOT satisfy the write gate");
	}

	@Test
	void realInsertMethodDefSatisfiesWriteGate() {
		assertTrue(CodeScanUtil.sinkOutsideStrings(
				"public Uri insert(Uri uri, ContentValues values) { return uri; }", PROVIDER_WRITE),
				"a real insert(Uri, ...) method definition must satisfy the write gate (in code)");
	}

	@Test
	void realUpdateMethodDefSatisfiesWriteGate() {
		assertTrue(CodeScanUtil.sinkOutsideStrings(
				"public int update(Uri uri, ContentValues values, String w, String[] wa) { return 0; }",
				PROVIDER_WRITE),
				"a real update(Uri, ...) method definition must satisfy the write gate (in code)");
	}

	// --- CONTENT_PROVIDER_MARKER in a string literal must NOT satisfy the provider gate ---

	@Test
	void providerMarkerInDocStringDoesNotSatisfyProviderGate() {
		// The Uri insert(Uri,…) signature form inside a doc string must NOT count as "this is a provider".
		assertFalse(CodeScanUtil.sinkOutsideStrings(
				"String doc = \"a ContentProvider must implement Uri insert(Uri, ContentValues)\";",
				CONTENT_PROVIDER_MARKER),
				"a provider-signature mention in a doc string must NOT satisfy the provider gate");
	}

	@Test
	void realExtendsContentProviderSatisfiesProviderGate() {
		assertTrue(CodeScanUtil.sinkOutsideStrings("public class MyProvider extends ContentProvider {",
				CONTENT_PROVIDER_MARKER),
				"a real `extends ContentProvider` must satisfy the provider gate (in code)");
	}

	// --- contentProviderResidueSignal end-to-end (all three gates) ---

	@Test
	void residueSignalTrueWhenWriteButNoDeleteAndCleanDoc() {
		// The ctrl: provider-shaped, real insert/update, NO real delete, clean doc string → signal TRUE.
		String code = "public class C {\n"
				+ "  private static final String NOTE = \"todo: implement data cleanup logic here\";\n"
				+ "  public Uri insert(Uri uri, ContentValues values) { return uri; }\n"
				+ "  public int update(Uri uri, ContentValues values, String w, String[] wa) { return 0; }\n"
				+ "}";
		assertTrue(DataResidueScanCommand.contentProviderResidueSignal(code),
				"a provider-shaped class with real writes, no delete, clean doc → residue signal TRUE");
	}

	@Test
	void residueSignalFalseWhenDocStringMentionsDelete() {
		// The probe: same shape but a doc string mentioning delete( — must NOT suppress the signal (FN fix).
		String code = "public class C {\n"
				+ "  private static final String NOTE = \"todo: call repository.delete(TABLE, where, args)\";\n"
				+ "  public Uri insert(Uri uri, ContentValues values) { return uri; }\n"
				+ "  public int update(Uri uri, ContentValues values, String w, String[] wa) { return 0; }\n"
				+ "}";
		assertTrue(DataResidueScanCommand.contentProviderResidueSignal(code),
				"a doc-string delete( mention must NOT suppress the residue signal (was FN) — signal must be TRUE");
	}

	@Test
	void residueSignalFalseWhenRealDeletePresent() {
		// A provider with a real delete() method — signal must be FALSE (data IS cleaned up).
		String code = "public class C {\n"
				+ "  public Uri insert(Uri uri, ContentValues values) { return uri; }\n"
				+ "  public int delete(Uri uri, String w, String[] wa) { return 0; }\n"
				+ "}";
		assertFalse(DataResidueScanCommand.contentProviderResidueSignal(code),
				"a provider with a real delete() must NOT report residue (signal FALSE, no regression)");
	}

	@Test
	void residueSignalFalseWhenNoRealWrite() {
		// A provider-shaped class whose only insert( mention is in a doc string — no real write → signal FALSE.
		String code = "public class C {\n"
				+ "  String note = \"call insert(Uri, ContentValues) to add rows\";\n"
				+ "  public int compute() { return 1; }\n"
				+ "}";
		assertFalse(DataResidueScanCommand.contentProviderResidueSignal(code),
				"a class with insert( only in a doc string (no real write) must NOT report residue");
	}

	// --- Null / edge robustness ---

	@Test
	void nullOrEmptyDoesNotFire() {
		assertFalse(DataResidueScanCommand.contentProviderResidueSignal(null),
				"null code must not fire (robustness)");
		assertFalse(DataResidueScanCommand.contentProviderResidueSignal(""),
				"empty code must not fire");
		assertFalse(DataResidueScanCommand.contentProviderResidueSignal("int x = 1;"),
				"a class with no provider markers must not fire");
		assertFalse(CodeScanUtil.sinkOutsideStrings(null, PROVIDER_DELETE),
				"null code must not satisfy the delete gate");
	}
}
