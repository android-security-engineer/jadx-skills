package jadx.ai.cli.commands;

import java.util.regex.Pattern;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Guards the 106th audit dimension (all-or-nothing class-scope guard FN — the
 * {@code ContentProviderScanCommand} {@code classHasCallerCheck} whole-class suppress family):
 * {@link ContentProviderScanCommand} computed {@code classHasCallerCheck = CALLER_CHECK.matcher(code).find()}
 * (class-scope) and gated all 5 {@code unvalidated_*}/high findings behind {@code if (!classHasCallerCheck)} —
 * so a ContentProvider whose {@code query()} override checks the caller with {@code getCallingPackage()}
 * (caller check in ONE method) AND whose {@code insert()}/{@code call()} overrides do NOT (DIFFERENT methods)
 * had the unguarded overrides' highs dropped. {@code getCallingPackage()}/{@code checkCallingPermission()} are
 * PER-METHOD caller validations (they validate the caller of the CRUD/call method they appear IN), NOT a
 * whole-class property — the whole-class suppress was a silent high FN. Verified pre-fix:
 * {@code content-provider-scan} on CpProbe (guarded {@code query()} + unguarded {@code insert()}/{@code call()})
 * → count=0, highSeverityCount=0; the unguarded overrides' highs were silently dropped.
 *
 * <p><b>Fix.</b> Demote the caller check from class-scope to METHOD-scope (same fix class as the 103rd-dim
 * {@code PathTraversalScanCommand.methodGuardsPath}, but anchored on the METHOD SIGNATURE line rather than the
 * sink line, because a CRUD override is "validated" iff ITS OWN body checks the caller): each CRUD/call
 * override is now reported iff {@code methodHasCallerCheck(lines, METHOD_SIG)} is false — the method body of
 * the FIRST override matching the signature Pattern is walked (brace-depth from the decl's opening brace) and
 * returns true if ANY line in that body matches CALLER_CHECK. Verified vs real javac→d8→jadx: CpProbe (guard in
 * {@code query()} → that override suppressed; unguarded {@code insert()}/{@code update()}/{@code delete()}/
 * {@code call()} → fire high).
 */
class ContentProviderMethodScopedCallerCheckFnTest {

	// Mirror execute()'s method-scoped decision: an override is "validated" iff its OWN body has a
	// caller-check call. Uses the package-private QUERY/INSERT/CALL method-signature Patterns.
	private static boolean validated(String code, Pattern methodSig) {
		String[] lines = code.split("\n", -1);
		return ContentProviderScanCommand.methodHasCallerCheck(lines, methodSig);
	}

	// === the FN: caller check in a DIFFERENT override does NOT validate this override (106th-dim fix) ===

	@Test
	void callerCheckInQueryDoesNotValidateInsertOrCall() {
		// Mirrors the real jadx-decompiled CpProbe form: query() guards with getCallingPackage (caller check
		// same method), insert()/call() do NOT (different methods). The unguarded overrides fire high.
		String code = "public class CpProbe extends ContentProvider {\n"
				+ "    public Cursor query(Uri uri, String[] strArr, String str, String[] strArr2, String str2) {\n"
				+ "        String callingPackage = getCallingPackage();\n"
				+ "        return (callingPackage == null || !\"com.trusted\".equals(callingPackage)) ? null : null;\n"
				+ "    }\n"
				+ "    public Uri insert(Uri uri, ContentValues contentValues) {\n"
				+ "        return null;\n"
				+ "    }\n"
				+ "    public Bundle call(String str, String str2, Bundle bundle) {\n"
				+ "        return null;\n"
				+ "    }\n"
				+ "}";
		assertTrue(validated(code, ContentProviderScanCommand.QUERY_METHOD),
				"query() (caller check in its OWN body) is validated — suppressed");
		assertFalse(validated(code, ContentProviderScanCommand.INSERT_METHOD),
				"insert() has NO caller check in its own body — a getCallingPackage in query() does NOT "
						+ "validate it (the 106th-dim FN fix)");
		assertFalse(validated(code, ContentProviderScanCommand.CALL_METHOD),
				"call() has NO caller check in its own body — a getCallingPackage in query() does NOT "
						+ "validate it (the 106th-dim FN fix)");
	}

	// === caller check in the SAME override validates it (no FP on the common guarded idiom) ===

	@Test
	void callerCheckSameOverrideValidates() {
		// Mirrors a real guarded call() override: getCallingPackage in its own body → validated.
		String code = "public class CpGuarded extends ContentProvider {\n"
				+ "    public Bundle call(String str, String str2, Bundle bundle) {\n"
				+ "        String pkg = getCallingPackage();\n"
				+ "        if (pkg == null) return null;\n"
				+ "        return null;\n"
				+ "    }\n"
				+ "}";
		assertTrue(validated(code, ContentProviderScanCommand.CALL_METHOD),
				"call() with getCallingPackage in its OWN body is validated — suppressed (no FP)");
	}

	// === no caller check anywhere → not validated (baseline, no regression) ===

	@Test
	void noCallerCheckNotValidated() {
		String code = "public class CpUnguarded extends ContentProvider {\n"
				+ "    public Cursor query(Uri uri, String[] strArr, String str, String[] strArr2, String str2) {\n"
				+ "        return null;\n"
				+ "    }\n"
				+ "}";
		assertFalse(validated(code, ContentProviderScanCommand.QUERY_METHOD),
				"query() with NO caller check is not validated — fires high (no regression)");
	}

	// === methodHasCallerCheck returns false when the override is absent ===

	@Test
	void methodAbsentReturnsFalse() {
		// A class that does NOT override call() at all — methodHasCallerCheck finds no signature → false
		// (caller not checked). execute()'s `hasCall` (class-scope) gate means this override is not reported
		// anyway (the method is absent), but the helper itself returns false (no caller check credited).
		String code = "public class CpNoCall extends ContentProvider {\n"
				+ "    public boolean onCreate() { return true; }\n"
				+ "}";
		assertFalse(ContentProviderScanCommand.methodHasCallerCheck(
						code.split("\n", -1), ContentProviderScanCommand.CALL_METHOD),
				"an absent override → methodHasCallerCheck=false (no caller check credited)");
	}
}
