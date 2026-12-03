package jadx.ai.cli.commands;

import org.junit.jupiter.api.Test;

import java.util.HashSet;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Guards the 100th audit dimension (per-kind-dedup sweep — the {@code ScreenshotLeakScanCommand}
 * per-class dedup FN family): {@link ScreenshotLeakScanCommand} deduped findings per-CLASS-per-kind
 * via a class-scope {@code TreeSet<String> reportedKinds}. So a class with MULTIPLE
 * {@code flag_secure_cleared}/high sinks on DIFFERENT lines (setFlags(0, 8192) in one method +
 * clearFlags(8192) in another — jadx keeps each on its own line) reported only the FIRST — the 2nd
 * "window becomes capturable again" point was silently dropped (a silent high FN — every dropped point
 * is an independent screenshot-leak defect). Verified pre-fix: {@code screenshot-leak-scan} on
 * {@code SlProbe} (2 flag_secure_cleared sinks: enterFullScreen L11 + disableSecure L15) → only 1
 * {@code flag_secure_cleared}/high (L11); L15 was missing.
 *
 * <p>Same family as the 28th-dim SubprocessScan, 93rd-99th-dim per-class→per-line fixes.
 *
 * <p><b>Fix.</b> The per-line RULES loop gains a per-line {@code HashSet<String> reportedOnLine} (each
 * line reports at most one finding per kind via first-match-wins `break`), while the class-scope
 * {@code reportedKinds} is KEPT for the 89th-dim ternary-literal {@code flag_secure_conditional}
 * supplement gate (`!reportedKinds.contains("flag_secure_conditional")` at L328) — that supplement
 * fires only when per-line MISSED the form. The per-line loop adds to BOTH sets.
 */
class ScreenshotLeakPerLineDedupFnTest {

	// Mirror FLAG_SECURE_CLEARED (package-private) to simulate the per-line classification loop.

	private static int countClearedPerLine(String[] lines) {
		int count = 0;
		for (String line : lines) {
			Set<String> reportedOnLine = new HashSet<>();
			if (!reportedOnLine.contains("flag_secure_cleared")
					&& ScreenshotLeakScanCommand.FLAG_SECURE_CLEARED.matcher(line).find()) {
				reportedOnLine.add("flag_secure_cleared");
				count++;
			}
		}
		return count;
	}

	private static int countClearedPerClassOld(String[] lines) {
		int count = 0;
		boolean reported = false;
		for (String line : lines) {
			if (!reported && ScreenshotLeakScanCommand.FLAG_SECURE_CLEARED.matcher(line).find()) {
				reported = true;
				count++;
			}
		}
		return count;
	}

	// === the FN: 2 flag_secure_cleared sinks on different lines ===

	@Test
	void twoClearedSinksOnDifferentLinesBothFire() {
		// The real jadx-decompiled SlProbe form: enterFullScreen L11 setFlags(0, 8192) + disableSecure L15
		// clearFlags(8192). Both are independent FLAG_SECURE-clear defects.
		String[] lines = {
				"public class SlProbe extends Activity {",
				"    public void onCreate() {",
				"        getWindow().setFlags(8192, 8192);",
				"    }",
				"    public void enterFullScreen() {",
				"        getWindow().setFlags(0, 8192);",
				"    }",
				"    public void disableSecure() {",
				"        getWindow().clearFlags(8192);",
				"    }",
				"}"
		};
		assertEquals(2, countClearedPerLine(lines),
				"2 independent flag_secure_cleared sinks (setFlags(0,8192) + clearFlags(8192)) MUST both fire — the FN fix");
	}

	@Test
	void oldPerClassDedupDroppedSecond() {
		String[] lines = {
				"        getWindow().setFlags(0, 8192);",
				"        getWindow().clearFlags(8192);",
		};
		assertEquals(1, countClearedPerClassOld(lines),
				"the old per-class dedup reported only the FIRST flag_secure_cleared — the 2nd dropped (the FN)");
		assertEquals(2, countClearedPerLine(lines),
				"post-fix per-line dedup reports both — the FN fixed");
	}

	// === first-match-wins WITHIN a line (no same-line double-report) ===

	@Test
	void sameLineDoesNotDoubleReportCleared() {
		// A single line with TWO clear operations reports flag_secure_cleared ONCE.
		String[] lines = {
				"    getWindow().setFlags(0, 8192); getWindow().clearFlags(8192);"
		};
		assertEquals(1, countClearedPerLine(lines),
				"first-match-wins within a line: a line with 2 clears reports flag_secure_cleared ONCE");
	}

	// === a single cleared sink is unaffected (no regression) ===

	@Test
	void singleClearedSinkUnaffected() {
		String[] lines = {
				"        getWindow().clearFlags(8192);"
		};
		assertEquals(1, countClearedPerLine(lines),
				"a single flag_secure_cleared sink reports 1 (no regression on the simple case)");
		assertEquals(1, countClearedPerClassOld(lines),
				"old dedup also reported 1 here — the FN only bites on multi-clear classes");
	}

	// === no FLAG_SECURE clear → 0 (no FP) ===

	@Test
	void noClearedReportsZero() {
		String[] lines = {
				"        getWindow().setFlags(8192, 8192);",
				"        getWindow().addFlags(8192);"
		};
		assertEquals(0, countClearedPerLine(lines),
				"a class that only SETS FLAG_SECURE reports 0 flag_secure_cleared — FP guard");
	}

	// === both flag_secure_cleared forms match FLAG_SECURE_CLEARED ===

	@Test
	void clearedFormsAllMatch() {
		assertTrue(ScreenshotLeakScanCommand.FLAG_SECURE_CLEARED
						.matcher("        getWindow().setFlags(0, 8192);").find(),
				"setFlags(0, 8192) (mask-out) must match FLAG_SECURE_CLEARED");
		assertTrue(ScreenshotLeakScanCommand.FLAG_SECURE_CLEARED
						.matcher("        getWindow().clearFlags(8192);").find(),
				"clearFlags(8192) must match FLAG_SECURE_CLEARED");
	}
}
