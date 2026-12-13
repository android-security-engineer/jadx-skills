package jadx.ai.cli.commands;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Guards the 103rd audit dimension (all-or-nothing class-scope guard FN — the
 * {@code PathTraversalScanCommand} {@code hasGuard} whole-class suppress family):
 * {@link PathTraversalScanCommand} computed {@code hasGuard = CANONICAL_GUARD.matcher(code).find()}
 * (class-scope) and fed it to {@code untrustedPathSignal(classHasUntrusted, hasGuard, line)} — so a
 * class with a canonical guard in ONE method (e.g. {@code safeExtract} validates its File with
 * {@code getCanonicalPath()}) AND an UNGUARDED file sink in ANOTHER method (e.g. {@code unsafeLoad}
 * opens {@code new File(intent.getStringExtra("path"))} with no guard) suppressed the unguarded
 * sink's {@code path_traversal}/high. A canonical guard is a PER-SINK validation (it guards the File
 * it is called on), NOT a whole-class property — the whole-class suppress was a silent high FN.
 * Verified pre-fix: {@code path-traversal-scan} on PtProbe (guarded {@code safeExtract} + unguarded
 * {@code unsafeLoad}) → count=0; the unguarded sink's high was silently dropped.
 *
 * <p><b>Fix.</b> Demote the guard check from class-scope to METHOD-scope: a canonical guard
 * suppresses a sink only if it appears in the SAME METHOD as the sink ({@code methodGuardsPath} walks
 * the decompiled method body enclosing the sink line). This avoids both the FN (a guard in a
 * different method no longer suppresses) and the FP that a PER-LINE check would introduce (jadx does
 * NOT inline {@code File f = new File(...); if (!f.getCanonicalPath()...)} — the sink and its guard
 * land on separate lines within one method, so per-line would FP the common safe idiom; method-scope
 * keeps PtRealGuard suppressed). Verified vs real javac→d8→jadx: PtProbe (guard in another method →
 * fires high at the unguarded sink), PtRealGuard (guard same method, split lines → suppressed, no FP),
 * PtSafe (fully guarded → 0), PtProbe2 (guard same method on a DIFFERENT file → suppressed; an
 * accepted edge FP — a guard on one file does not protect another file's sink in the same method, but
 * that requires intra-method data-flow, out of scope).
 */
class PathTraversalMethodScopedGuardFnTest {

	// Mirror execute()'s method-scoped decision.
	private static boolean fires(String code, String sinkLine) {
		boolean classHasUntrusted = PathTraversalScanCommand.UNTRUSTED.matcher(code).find();
		String[] lines = code.split("\n", -1);
		int sinkIdx = -1;
		for (int i = 0; i < lines.length; i++) {
			if (lines[i].equals(sinkLine)) {
				sinkIdx = i;
				break;
			}
		}
		boolean methodGuardsPath = sinkIdx >= 0 && PathTraversalScanCommand.methodGuardsPath(lines, sinkIdx);
		return PathTraversalScanCommand.untrustedPathSignal(classHasUntrusted, methodGuardsPath, sinkLine);
	}

	// === the FN: guard in a DIFFERENT method does NOT suppress (103rd-dim fix) ===

	@Test
	void guardInDifferentMethodDoesNotSuppressUnguardedSink() {
		// Mirrors the real jadx-decompiled PtProbe form: safeExtract guards its File, unsafeLoad opens an
		// untrusted File with NO guard. The unguarded sink fires high.
		String code = "public class PtProbe extends Activity {\n"
				+ "    public void safeExtract(Intent intent, File baseDir) throws IOException {\n"
				+ "        File f = new File(baseDir, intent.getStringExtra(\"name\"));\n"
				+ "        if (!f.getCanonicalPath().startsWith(baseDir.getCanonicalPath())) throw new SecurityException();\n"
				+ "    }\n"
				+ "    public void unsafeLoad(Intent intent) {\n"
				+ "        new File(intent.getStringExtra(\"path\"));\n"
				+ "    }\n"
				+ "}";
		assertTrue(fires(code, "        new File(intent.getStringExtra(\"path\"));"),
				"an unguarded sink in a method with NO canonical guard fires high — a guard in a DIFFERENT "
						+ "method does not protect it (the 103rd-dim FN fix)");
		// The guarded method's own sink is suppressed (guard same method).
		assertFalse(fires(code, "        File f = new File(baseDir, intent.getStringExtra(\"name\"));"),
				"the guarded sink in safeExtract (guard in the SAME method) is suppressed — no FP");
	}

	// === guard in the SAME method suppresses (PtRealGuard — no FP on the common safe idiom) ===

	@Test
	void guardSameMethodSplitLinesSuppresses() {
		// Mirrors the real jadx-decompiled PtRealGuard form: File sink on L3, getCanonicalPath guard on
		// L4 — jadx does NOT inline them. Method-scoped: the guard is in the sink's own method → suppressed.
		String code = "public class PtRealGuard extends Activity {\n"
				+ "    public FileInputStream load(Intent intent) throws IOException {\n"
				+ "        File file = new File(intent.getStringExtra(\"file\"));\n"
				+ "        if (!file.getCanonicalPath().startsWith(\"/data/data/\")) throw new SecurityException();\n"
				+ "        return new FileInputStream(file);\n"
				+ "    }\n"
				+ "}";
		assertFalse(fires(code, "        File file = new File(intent.getStringExtra(\"file\"));"),
				"a sink whose method has a getCanonicalPath guard (even on a separate line) is suppressed "
						+ "— no FP on the common guarded idiom (per-line would FP this; method-scope does not)");
	}

	// === fully-guarded inlined form (PtSafe) suppresses ===

	@Test
	void inlinedGuardSameLineSuppresses() {
		// jadx inlines `new File(...).getCanonicalPath()` to one line when the guard is on the sink itself.
		String code = "public class PtSafe extends Activity {\n"
				+ "    public void load(Intent intent, File file) throws IOException {\n"
				+ "        if (!new File(file, intent.getStringExtra(\"name\")).getCanonicalPath().startsWith(file.getCanonicalPath())) {\n"
				+ "            throw new SecurityException();\n"
				+ "        }\n"
				+ "    }\n"
				+ "}";
		assertFalse(fires(code, "        if (!new File(file, intent.getStringExtra(\"name\")).getCanonicalPath().startsWith(file.getCanonicalPath())) {"),
				"an inlined sink+guard on one line is suppressed (guard same method, same line)");
	}

	// === no guard anywhere → fires (baseline, no regression) ===

	@Test
	void noGuardFires() {
		String code = "public class X extends Activity {\n"
				+ "    public void m(Intent intent) {\n"
				+ "        new File(intent.getStringExtra(\"path\"));\n"
				+ "    }\n"
				+ "}";
		assertTrue(fires(code, "        new File(intent.getStringExtra(\"path\"));"),
				"a sink in a method/class with NO canonical guard fires high (no regression)");
	}

	// === methodGuardsPath returns false when no enclosing method decl (static/init) ===

	@Test
	void methodGuardsPathNoMethodDeclReturnsFalse() {
		// A sink line with no enclosing method declaration (synthetic init / field init). Falls back to
		// false (no method-scoped guard credited) — conservative toward reporting (avoids FN).
		String[] lines = {
				"public class X {",
				"    File f = new File(intent.getStringExtra(\"path\"));",
				"}"
		};
		assertFalse(PathTraversalScanCommand.methodGuardsPath(lines, 1),
				"a sink with no enclosing method decl → methodGuardsPath=false (no guard credited)");
	}
}
