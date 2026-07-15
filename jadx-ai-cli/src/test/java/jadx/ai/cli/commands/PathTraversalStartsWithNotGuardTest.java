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

	/** Mirrors execute()'s per-class decision for path_traversal (same helper as the cross-line test). */
	private static boolean fires(String code, String line) {
		boolean classHasUntrusted = PathTraversalScanCommand.UNTRUSTED.matcher(code).find();
		boolean classGuardsPath = PathTraversalScanCommand.CANONICAL_GUARD.matcher(code).find();
		return PathTraversalScanCommand.untrustedPathSignal(classHasUntrusted, classGuardsPath, line);
	}

	// --- an UNRELATED .startsWith( is NOT a canonical guard → path_traversal MUST fire (49th dim) ---

	@Test
	void unrelatedStartsWithIsNotACanonicalGuardSoPathTraversalFires() {
		String code = "String path = this.intent.getStringExtra(\"file\");\n"
				+ "return new FileInputStream(new File(path));\n"
				+ "return str.startsWith(\"default_channel\");";
		assertTrue(fires(code, "return new FileInputStream(new File(path));"),
				"an unrelated str.startsWith(\"default_channel\") on a routing line is NOT a path "
						+ "canonicalisation guard — path_traversal/high must fire (was SILENTLY DROPPED by "
						+ "the old .startsWith( arm in CANONICAL_GUARD; verified vs real javac→d8→jadx on "
						+ "PtStartsWith: count was 0 for an untrusted path straight into new File)");
	}

	// --- a REAL canonical guard still suppresses (no FP regression) ---

	@Test
	void realCanonicalGuardStillSuppressesAfterStartsWithRemoval() {
		String code = "File f = new File(this.intent.getStringExtra(\"file\"));\n"
				+ "if (!f.getCanonicalPath().startsWith(\"/data/data/\")) throw new SecurityException();\n"
				+ "return new FileInputStream(f);";
		assertFalse(fires(code, "return new FileInputStream(f);"),
				"a class that calls getCanonicalPath() (a real canonicalisation guard) is still suppressed "
						+ "— the getCanonicalPath( arm in CANONICAL_GUARD still matches, so removing the "
						+ ".startsWith( arm introduced no FP (verified: PtRealGuard count=0)");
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
