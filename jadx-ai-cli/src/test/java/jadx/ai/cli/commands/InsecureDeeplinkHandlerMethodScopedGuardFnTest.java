package jadx.ai.cli.commands;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Guards the 105th audit dimension (all-or-nothing class-scope guard FN — the
 * {@code InsecureDeeplinkHandlerScanCommand} {@code classGuardsPath} whole-class suppress family):
 * {@link InsecureDeeplinkHandlerScanCommand} computed {@code classGuardsPath =
 * DEEPLINK_CANONICAL_GUARD.matcher(code).find()} (class-scope) and fed it to
 * {@code deeplinkPathTraversalSignal(classHasSource, classGuardsPath, line)} — so an Activity whose
 * {@code safeLoad} method guards its File with {@code getCanonicalPath()} (canonical guard in ONE
 * method) AND whose {@code unsafeLoad} method opens an UNGUARDED
 * {@code new FileInputStream(new File(getFilesDir(), data.getLastPathSegment()))} (a DIFFERENT method)
 * suppressed the unguarded method's {@code deeplink_path_traversal}/high. A canonical guard is a
 * PER-SINK validation (it guards the File it is called on), NOT a whole-class property — the
 * whole-class suppress was a silent high FN. Verified pre-fix: {@code insecure-deeplink-handler-scan}
 * on DlProbe (guarded {@code safeLoad} + unguarded {@code unsafeLoad}) → count=1
 * (deeplink_handler/info only), highSeverityCount=0; the unguarded sink's high was silently dropped.
 *
 * <p><b>Fix.</b> Demote the guard check from class-scope to METHOD-scope (same family/fix as the
 * 103rd-dim {@code PathTraversalScanCommand} and 104th-dim {@code ExportedProviderScanCommand}): a
 * canonical guard suppresses a sink only if it appears in the SAME METHOD as the sink
 * ({@code methodGuardsPath} walks the decompiled method body enclosing the sink line). This avoids
 * both the FN (a guard in a different method no longer suppresses) and the FP a PER-LINE check would
 * introduce (jadx does NOT inline {@code File f = new File(...); if (!f.getCanonicalPath()...)} — the
 * sink and its guard land on separate lines within one method, so per-line would FP the common
 * guarded idiom; method-scope keeps the guarded method suppressed). Verified vs real
 * javac→d8→jadx: DlProbe (guard in {@code safeLoad} → that sink suppressed; unguarded {@code unsafeLoad}
 * → fires high at the unguarded sink line).
 */
class InsecureDeeplinkHandlerMethodScopedGuardFnTest {

	// Mirror execute()'s method-scoped decision.
	private static boolean fires(String code, String sinkLine) {
		boolean classHasSource = InsecureDeeplinkHandlerScanCommand.DEEPLINK_SOURCE.matcher(code).find();
		String[] lines = code.split("\n", -1);
		int sinkIdx = -1;
		for (int i = 0; i < lines.length; i++) {
			if (lines[i].equals(sinkLine)) {
				sinkIdx = i;
				break;
			}
		}
		boolean methodGuardsPath = sinkIdx >= 0
				&& InsecureDeeplinkHandlerScanCommand.methodGuardsPath(lines, sinkIdx);
		return InsecureDeeplinkHandlerScanCommand.deeplinkPathTraversalSignal(
				classHasSource, methodGuardsPath, sinkLine);
	}

	// === the FN: guard in a DIFFERENT method does NOT suppress (105th-dim fix) ===

	@Test
	void guardInDifferentMethodDoesNotSuppressUnguardedSink() {
		// Mirrors the real jadx-decompiled DlProbe form: safeLoad guards its File (getCanonicalPath same
		// method), unsafeLoad opens an unguarded File in a DIFFERENT method. The unguarded sink fires.
		String code = "public class DlProbe extends Activity {\n"
				+ "    public void safeLoad(Intent intent) throws IOException {\n"
				+ "        Uri data = intent.getData();\n"
				+ "        File file = new File(getFilesDir(), data.getLastPathSegment());\n"
				+ "        if (!file.getCanonicalPath().startsWith(getFilesDir().getCanonicalPath())) throw new SecurityException();\n"
				+ "        new FileInputStream(file);\n"
				+ "    }\n"
				+ "    public void unsafeLoad(Intent intent) throws IOException {\n"
				+ "        new FileInputStream(new File(getFilesDir(), intent.getData().getLastPathSegment()));\n"
				+ "    }\n"
				+ "}";
		assertTrue(fires(code, "        new FileInputStream(new File(getFilesDir(), intent.getData().getLastPathSegment()));"),
				"an unguarded sink in a method with NO canonical guard fires high — a guard in a "
						+ "DIFFERENT method does not protect it (the 105th-dim FN fix)");
		// The guarded method's own sink is suppressed (guard same method).
		assertFalse(fires(code, "        new FileInputStream(file);"),
				"the guarded sink in safeLoad (guard in the SAME method) is suppressed — no FP");
		assertFalse(fires(code, "        File file = new File(getFilesDir(), data.getLastPathSegment());"),
				"the File-construction sink in safeLoad (guard in the SAME method) is also suppressed — no FP");
	}

	// === guard in the SAME method suppresses (no FP on the common guarded idiom) ===

	@Test
	void guardSameMethodSplitLinesSuppresses() {
		// Mirrors the real jadx-decompiled safeLoad form: File sink on L3, getCanonicalPath guard on L4 —
		// jadx does NOT inline them. Method-scoped: the guard is in the sink's own method → suppressed.
		String code = "public class DlGuard extends Activity {\n"
				+ "    public void load(Intent intent) throws IOException {\n"
				+ "        Uri data = intent.getData();\n"
				+ "        File file = new File(getFilesDir(), data.getLastPathSegment());\n"
				+ "        if (!file.getCanonicalPath().startsWith(getFilesDir().getCanonicalPath())) throw new SecurityException();\n"
				+ "        new FileInputStream(file);\n"
				+ "    }\n"
				+ "}";
		assertFalse(fires(code, "        new FileInputStream(file);"),
				"a sink whose method has a getCanonicalPath guard (even on a separate line) is suppressed "
						+ "— no FP on the common guarded idiom (per-line would FP this; method-scope does not)");
	}

	// === no guard anywhere → fires (baseline, no regression) ===

	@Test
	void noGuardFires() {
		String code = "public class DlUnguarded extends Activity {\n"
				+ "    public void load(Intent intent) throws IOException {\n"
				+ "        Uri data = intent.getData();\n"
				+ "        new FileInputStream(new File(getFilesDir(), data.getLastPathSegment()));\n"
				+ "    }\n"
				+ "}";
		assertTrue(fires(code, "        new FileInputStream(new File(getFilesDir(), data.getLastPathSegment()));"),
				"a sink in a method/class with NO canonical guard fires high (no regression)");
	}

	// === methodGuardsPath returns false when no enclosing method decl ===

	@Test
	void methodGuardsPathNoMethodDeclReturnsFalse() {
		// A sink line with no enclosing method declaration (synthetic init / field init). Falls back to
		// false (no method-scoped guard credited) — conservative toward reporting (avoids FN).
		String[] lines = {
				"public class X extends Activity {",
				"    File f = new File(getFilesDir(), uri.getLastPathSegment());",
				"}"
		};
		assertFalse(InsecureDeeplinkHandlerScanCommand.methodGuardsPath(lines, 1),
				"a sink with no enclosing method decl → methodGuardsPath=false (no guard credited)");
	}
}
