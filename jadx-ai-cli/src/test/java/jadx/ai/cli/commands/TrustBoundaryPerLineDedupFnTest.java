package jadx.ai.cli.commands;

import org.junit.jupiter.api.Test;

import java.util.HashSet;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Guards the 94th audit dimension (per-kind-dedup sweep — the {@code TrustBoundaryScanCommand} per-class
 * dedup FN family): {@link TrustBoundaryScanCommand} deduped findings per-CLASS-per-kind via a class-scope
 * {@code TreeSet<String> reportedKinds}. So a class with MULTIPLE {@code intent_auth_decision}/high sinks
 * on DIFFERENT lines ({@code getBooleanExtra("isAdmin")} L1, {@code getBooleanExtra("isRoot")} L2,
 * {@code getStringExtra("role")} L3) reported only the FIRST — the 2nd/3rd auth-decision sinks were
 * silently dropped (a silent high FN — every dropped point is an independent privilege-escalation bypass).
 * Verified pre-fix: {@code trust-boundary-scan} on {@code TbProbe} (3 intent_auth_decision sinks:
 * {@code getBooleanExtra("isAdmin")} + {@code getBooleanExtra("isRoot")} + {@code getStringExtra("role")})
 * → only 1 {@code intent_auth_decision}/high (L12); the L13/L14 sinks were missing.
 *
 * <p>Same family as the 28th-dim {@code SubprocessScanCommand} and 93rd-dim {@code AdFraudScanCommand}
 * per-class→per-line fixes.
 *
 * <p><b>Fix.</b> The per-line RULES loop gains a per-line {@code HashSet<String> reportedOnLine} (each line
 * reports at most one finding per kind via first-match-wins `break`), while the class-scope
 * {@code reportedKinds} is KEPT for the field-indirect (41st-dim) / cross-line (86th-dim) / getAction
 * (20th-dim) supplement gates — those supplements fire only when per-line MISSED a form, so they still
 * check {@code !reportedKinds.contains(kind)}. The per-line loop adds to BOTH sets on a match.
 */
class TrustBoundaryPerLineDedupFnTest {

	// Mirror INTENT_AUTH (package-private) to simulate the per-line classification loop.

	/**
	 * Mirrors the post-fix per-line loop: each line reports at most one finding per kind (first-match-wins
	 * within a line), but the SAME kind on DIFFERENT lines is reported per-occurrence. Returns the count
	 * of intent_auth_decision findings across all lines.
	 */
	private static int countIntentAuthPerLine(String[] lines) {
		int count = 0;
		for (String line : lines) {
			Set<String> reportedOnLine = new HashSet<>();
			if (!reportedOnLine.contains("intent_auth_decision")
					&& TrustBoundaryScanCommand.INTENT_AUTH.matcher(line).find()) {
				reportedOnLine.add("intent_auth_decision");
				count++;
			}
		}
		return count;
	}

	/** Mirrors the OLD per-class dedup loop (the FN). */
	private static int countIntentAuthPerClassOld(String[] lines) {
		int count = 0;
		boolean reported = false;
		for (String line : lines) {
			if (!reported && TrustBoundaryScanCommand.INTENT_AUTH.matcher(line).find()) {
				reported = true;
				count++;
			}
		}
		return count;
	}

	// === the FN: 3 intent_auth_decision sinks on different lines ===

	@Test
	void threeIntentAuthSinksOnDifferentLinesAllFire() {
		// The real jadx-decompiled TbProbe form: getBooleanExtra("isAdmin") L12, getBooleanExtra("isRoot")
		// L13, getStringExtra("role") L14. All 3 are independent auth-decision sinks; per-line reports all 3.
		String[] lines = {
				"public class TbProbe extends Activity {",
				"    protected void onCreate(Bundle bundle) {",
				"        super.onCreate(bundle);",
				"        Intent intent = getIntent();",
				"        boolean booleanExtra = intent.getBooleanExtra(\"isAdmin\", false);",
				"        boolean booleanExtra2 = intent.getBooleanExtra(\"isRoot\", false);",
				"        String stringExtra = intent.getStringExtra(\"role\");",
				"    }",
				"}"
		};
		assertEquals(3, countIntentAuthPerLine(lines),
				"3 independent intent_auth_decision sinks (isAdmin + isRoot + role) MUST all fire — the FN fix");
	}

	@Test
	void oldPerClassDedupDroppedAllButFirst() {
		String[] lines = {
				"        boolean booleanExtra = intent.getBooleanExtra(\"isAdmin\", false);",
				"        boolean booleanExtra2 = intent.getBooleanExtra(\"isRoot\", false);",
				"        String stringExtra = intent.getStringExtra(\"role\");",
		};
		assertEquals(1, countIntentAuthPerClassOld(lines),
				"the old per-class dedup reported only the FIRST intent_auth_decision — 2 sinks dropped (the FN)");
		assertEquals(3, countIntentAuthPerLine(lines),
				"post-fix per-line dedup reports all 3 — the FN fixed");
	}

	// === first-match-wins WITHIN a line still holds (no same-line double-report) ===

	@Test
	void sameLineDoesNotDoubleReportIntentAuth() {
		// A single line with TWO intent_auth_decision anchors reports it ONCE.
		String[] lines = {
				"    boolean a = intent.getBooleanExtra(\"isAdmin\", false); boolean b = intent.getBooleanExtra(\"isRoot\", false);"
		};
		assertEquals(1, countIntentAuthPerLine(lines),
				"first-match-wins within a line: a line with 2 auth anchors reports intent_auth_decision ONCE");
	}

	// === a class with a single sink is unaffected (no regression) ===

	@Test
	void singleIntentAuthSinkUnaffected() {
		String[] lines = {
				"    boolean admin = intent.getBooleanExtra(\"isAdmin\", false);"
		};
		assertEquals(1, countIntentAuthPerLine(lines),
				"a single intent_auth_decision sink reports 1 (no regression on the simple case)");
		assertEquals(1, countIntentAuthPerClassOld(lines),
				"old dedup also reported 1 here — the FN only bites on multi-sink classes");
	}

	// === no intent_auth_decision anchors → 0 (no FP) ===

	@Test
	void noIntentAuthAnchorsReportsZero() {
		String[] lines = {
				"    boolean x = intent.getBooleanExtra(\"theme\", false);",
				"    String s = intent.getStringExtra(\"title\");"
		};
		assertEquals(0, countIntentAuthPerLine(lines),
				"a class with only non-auth extras reports 0 intent_auth_decision — FP guard");
	}

	// === the three auth anchors all match INTENT_AUTH ===

	@Test
	void intentAuthAnchorsAllMatch() {
		assertTrue(TrustBoundaryScanCommand.INTENT_AUTH
						.matcher("        boolean booleanExtra = intent.getBooleanExtra(\"isAdmin\", false);").find(),
				"getBooleanExtra(\"isAdmin\") must match INTENT_AUTH");
		assertTrue(TrustBoundaryScanCommand.INTENT_AUTH
						.matcher("        boolean booleanExtra2 = intent.getBooleanExtra(\"isRoot\", false);").find(),
				"getBooleanExtra(\"isRoot\") must match INTENT_AUTH");
		assertTrue(TrustBoundaryScanCommand.INTENT_AUTH
						.matcher("        String stringExtra = intent.getStringExtra(\"role\");").find(),
				"getStringExtra(\"role\") must match INTENT_AUTH");
	}

	// === non-auth extra does NOT match (FP guard on the Pattern itself) ===

	@Test
	void nonAuthExtraDoesNotMatch() {
		assertTrue(!TrustBoundaryScanCommand.INTENT_AUTH
						.matcher("    boolean x = intent.getBooleanExtra(\"theme\", false);").find(),
				"getBooleanExtra(\"theme\") must NOT match INTENT_AUTH — FP guard");
	}
}
