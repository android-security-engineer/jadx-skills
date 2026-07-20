package jadx.ai.cli.commands;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Guards the 49th audit dimension in {@link PathTraversalScanCommand}: the bare {@code .startsWith(}
 * arm in {@link PathTraversalScanCommand#CANONICAL_GUARD} that made {@code hasGuard=true} for any class
 * with an unrelated {@code str.startsWith(...)} call, suppressing {@code path_traversal}/high (and
 * {@code zip_slip}/high). Verified vs real javac&#8594;d8&#8594;jadx: {@code PtStartsWith} —
 * {@code new FileInputStream(new File(this.intent.getStringExtra("file")))} (the untrusted sink) plus
 * an unrelated {@code str.startsWith("default_channel")} on a routing line — decompiled with both
 * present; the scan reported count=0 because the {@code .startsWith(} arm matched the routing line,
 * so {@code hasGuard=true} and {@code untrustedPathSignal}'s {@code !classGuardsPath} suppressed the
 * HIGH finding. Same defect family as the 42nd-dim
 * {@code ExportedProviderScanCommand.CANONICAL_GUARD} {@code .startsWith(} removal: a
 * {@code .startsWith(} on an authority/host/string is routing logic, not path canonicalisation.
 *
 * <p>Fix: {@code CANONICAL_GUARD} now keeps only the real canonicalisation APIs
 * ({@code getCanonicalPath}/{@code getCanonicalFile}/{@code toRealPath}/{@code normalize()}). A real
 * canonical guard ({@code file.getCanonicalPath().startsWith("/data/data/")}) still matches via
 * {@code getCanonicalPath(} and suppresses correctly — no FP regression (verified: {@code PtRealGuard}
 * count=0).
 */
class PathTraversalStartsWithNotGuardTest {

	/**
	 * Mirrors execute()'s per-class decision for path_traversal (METHOD-SCOPED guard per the 103rd dim):
	 * the guard is credited only if it appears in the SAME METHOD as the sink line, NOT anywhere in the
	 * class. The {@code line} arg is the sink line; {@code code} is the full class body so the method
	 * enclosing the sink can be located. (Pre-103rd-dim this helper used a class-scope
	 * {@code CANONICAL_GUARD.matcher(code).find()} — now method-scoped to match the real execute() path.)
	 */
	private static boolean fires(String code, String line) {
		boolean classHasUntrusted = PathTraversalScanCommand.UNTRUSTED.matcher(code).find();
		String[] lines = code.split("\n", -1);
		int sinkIdx = -1;
		for (int i = 0; i < lines.length; i++) {
			if (lines[i].equals(line)) {
				sinkIdx = i;
				break;
			}
		}
		boolean methodGuardsPath = sinkIdx >= 0 && PathTraversalScanCommand.methodGuardsPath(lines, sinkIdx);
		return PathTraversalScanCommand.untrustedPathSignal(classHasUntrusted, methodGuardsPath, line);
	}

	// --- an UNRELATED .startsWith( is NOT a canonical guard → path_traversal MUST fire (49th dim) ---

	@Test
	void unrelatedStartsWithIsNotACanonicalGuardSoPathTraversalFires() {
		// Mirrors a real handler method: untrusted File sink + an unrelated str.startsWith("default_channel")
		// routing line (NOT a canonicalisation API). Method-scoped (103rd dim): the .startsWith does not
		// match CANONICAL_GUARD anyway, but even if it did, it's routing logic — path_traversal/high fires.
		String code = "public class PtStartsWith extends Activity {\n"
				+ "    public FileInputStream load(Intent intent) {\n"
				+ "        String path = intent.getStringExtra(\"file\");\n"
				+ "        return new FileInputStream(new File(path));\n"
				+ "        String channel = str.startsWith(\"default_channel\") ? \"a\" : \"b\";\n"
				+ "    }\n"
				+ "}";
		assertTrue(fires(code, "        return new FileInputStream(new File(path));"),
				"an unrelated str.startsWith(\"default_channel\") on a routing line is NOT a path "
						+ "canonicalisation guard — path_traversal/high must fire (was SILENTLY DROPPED by "
						+ "the old .startsWith( arm in CANONICAL_GUARD; verified vs real javac→d8→jadx on "
						+ "PtStartsWith: count was 0 for an untrusted path straight into new File)");
	}

	// --- a REAL canonical guard in the SAME METHOD still suppresses (no FP regression) ---

	@Test
	void realCanonicalGuardStillSuppressesAfterStartsWithRemoval() {
		// Mirrors the real jadx-decompiled PtRealGuard form: a method whose File sink is followed by a
		// getCanonicalPath() guard on the SAME File variable. Method-scoped (103rd dim): the guard is in
		// the sink's own method → suppressed (no FP on the common safe idiom).
		String code = "public class PtRealGuard extends Activity {\n"
				+ "    public FileInputStream load(Intent intent) throws IOException {\n"
				+ "        File file = new File(intent.getStringExtra(\"file\"));\n"
				+ "        if (!file.getCanonicalPath().startsWith(\"/data/data/\")) throw new SecurityException();\n"
				+ "        return new FileInputStream(file);\n"
				+ "    }\n"
				+ "}";
		assertFalse(fires(code, "        return new FileInputStream(file);"),
				"a sink in a method that calls getCanonicalPath() (a real canonicalisation guard) on the "
						+ "same File is suppressed — no FP on the common guarded idiom (verified: PtRealGuard "
						+ "count=0 post-103rd-dim method-scoped guard)");
	}

	// --- a REAL canonical guard in a DIFFERENT METHOD does NOT suppress (103rd dim, the FN fix) ---

	@Test
	void realCanonicalGuardInDifferentMethodDoesNotSuppress() {
		// Mirrors the real jadx-decompiled PtProbe form: method A guards its File, method B opens an
		// untrusted File with NO guard. Method-scoped: the guard in method A does NOT protect method B's
		// sink → path_traversal/high fires (was SILENTLY DROPPED by the old class-scope hasGuard).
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
				"a sink in a method with NO canonical guard fires high — a guard in a DIFFERENT method "
						+ "does not protect it (the 103rd-dim FN fix; verified: PtProbe count 0→1 at the "
						+ "unguarded sink line)");
	}

	// --- a class with NO guard and NO untrusted source does not fire (baseline) ---

	@Test
	void noGuardNoUntrustedDoesNotFire() {
		String code = "File f = new File(\"/data/static.txt\");\n"
				+ "return new FileInputStream(f);";
		assertFalse(fires(code, "return new FileInputStream(f);"),
				"a class that opens a static File with no untrusted source is not path traversal");
	}

	// --- .startsWith alone (no real canonical API) does NOT set hasGuard ---

	@Test
	void startsWithAloneDoesNotSetGuard() {
		// The CANONICAL_GUARD must NOT match a bare .startsWith( now (the arm was removed).
		assertFalse(PathTraversalScanCommand.CANONICAL_GUARD.matcher("str.startsWith(\"x\");").find(),
				"CANONICAL_GUARD must not match a bare .startsWith( — it is routing logic, not canonicalisation");
		assertTrue(PathTraversalScanCommand.CANONICAL_GUARD.matcher("f.getCanonicalPath();").find(),
				"CANONICAL_GUARD must still match getCanonicalPath() (a real canonicalisation guard)");
	}
}
