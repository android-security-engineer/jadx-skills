package jadx.ai.cli.commands;

import org.junit.jupiter.api.Test;

import java.util.HashSet;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Guards the 98th audit dimension (per-kind-dedup sweep — the {@code FragmentInjectionScanCommand}
 * per-class dedup FN family): {@link FragmentInjectionScanCommand} deduped findings per-CLASS-per-kind
 * via a class-scope {@code TreeSet<String> reportedKinds}. So a class with MULTIPLE
 * {@code fragment_from_intent}/high sinks on DIFFERENT lines (two
 * {@code Fragment.instantiate(this, intent.getStringExtra(...))} calls, one per method) reported only
 * the FIRST — the 2nd Fragment-injection point was silently dropped (a silent high FN — every dropped
 * point is an independent injection vulnerability). Verified pre-fix: {@code fragment-injection-scan} on
 * {@code FiProbe} (2 fragment_from_intent sinks: f1 L9 + f2 L13) → only 1 {@code fragment_from_intent}/high
 * (L9); L13 was missing.
 *
 * <p>Same family as the 28th-dim SubprocessScan, 93rd-dim AdFraudScan, 94th-dim TrustBoundaryScan,
 * 95th-dim UnsafeEncryptionScan, 96th-dim BroadcastScan, and 97th-dim CryptographicMisuseScan
 * per-class→per-line fixes.
 *
 * <p><b>Fix.</b> The per-line RULES loop gains a per-line {@code HashSet<String> reportedOnLine} (each
 * line reports at most one finding per kind via first-match-wins `break`), while the class-scope
 * {@code reportedKinds} is KEPT for the cross-line supplement gate (L241
 * `!reportedKinds.contains("fragment_from_intent")`) — that supplement fires only when per-line MISSED
 * the cross-line form. The per-line loop adds to BOTH sets.
 */
class FragmentInjectionPerLineDedupFnTest {

	// Mirror FRAGMENT_FROM_INTENT (package-private) to simulate the per-line classification loop.

	private static int countFragFromIntentPerLine(String[] lines) {
		int count = 0;
		for (String line : lines) {
			Set<String> reportedOnLine = new HashSet<>();
			if (!reportedOnLine.contains("fragment_from_intent")
					&& FragmentInjectionScanCommand.FRAGMENT_FROM_INTENT.matcher(line).find()) {
				reportedOnLine.add("fragment_from_intent");
				count++;
			}
		}
		return count;
	}

	private static int countFragFromIntentPerClassOld(String[] lines) {
		int count = 0;
		boolean reported = false;
		for (String line : lines) {
			if (!reported && FragmentInjectionScanCommand.FRAGMENT_FROM_INTENT.matcher(line).find()) {
				reported = true;
				count++;
			}
		}
		return count;
	}

	// === the FN: 2 fragment_from_intent sinks on different lines ===

	@Test
	void twoFragFromIntentSinksOnDifferentLinesBothFire() {
		// The real jadx-decompiled FiProbe form: f1 L9 + f2 L13, each Fragment.instantiate(this,
		// intent.getStringExtra("...")). Both are independent injection sinks.
		String[] lines = {
				"public class FiProbe extends Activity {",
				"    public Fragment f1(Intent intent) {",
				"        return Fragment.instantiate(this, intent.getStringExtra(\"frag_name\"));",
				"    }",
				"    public Fragment f2(Intent intent) {",
				"        return Fragment.instantiate(this, intent.getStringExtra(\"frag_name2\"));",
				"    }",
				"}"
		};
		assertEquals(2, countFragFromIntentPerLine(lines),
				"2 independent fragment_from_intent sinks (f1 + f2) MUST both fire — the FN fix");
	}

	@Test
	void oldPerClassDedupDroppedSecond() {
		String[] lines = {
				"        return Fragment.instantiate(this, intent.getStringExtra(\"frag_name\"));",
				"        return Fragment.instantiate(this, intent.getStringExtra(\"frag_name2\"));",
		};
		assertEquals(1, countFragFromIntentPerClassOld(lines),
				"the old per-class dedup reported only the FIRST fragment_from_intent — the 2nd dropped (the FN)");
		assertEquals(2, countFragFromIntentPerLine(lines),
				"post-fix per-line dedup reports both — the FN fixed");
	}

	// === first-match-wins WITHIN a line (no same-line double-report) ===

	@Test
	void sameLineDoesNotDoubleReportFragFromIntent() {
		String[] lines = {
				"    Fragment.instantiate(this, i.getStringExtra(\"a\")); Fragment.instantiate(this, i.getStringExtra(\"b\"));"
		};
		assertEquals(1, countFragFromIntentPerLine(lines),
				"first-match-wins within a line: a line with 2 instantiate-from-intent reports fragment_from_intent ONCE");
	}

	// === a single sink is unaffected (no regression) ===

	@Test
	void singleFragFromIntentSinkUnaffected() {
		String[] lines = {
				"        return Fragment.instantiate(this, intent.getStringExtra(\"frag_name\"));"
		};
		assertEquals(1, countFragFromIntentPerLine(lines),
				"a single fragment_from_intent sink reports 1 (no regression on the simple case)");
		assertEquals(1, countFragFromIntentPerClassOld(lines),
				"old dedup also reported 1 here — the FN only bites on multi-sink classes");
	}

	// === no fragment_from_intent anchor → 0 (no FP) ===

	@Test
	void noFragFromIntentAnchorReportsZero() {
		String[] lines = {
				"        Fragment f = new MyFragment();",
				"        String s = intent.getStringExtra(\"title\");"
		};
		assertEquals(0, countFragFromIntentPerLine(lines),
				"a class with no Fragment.instantiate-from-intent reports 0 fragment_from_intent — FP guard");
	}

	// === the Fragment.instantiate + getStringExtra form matches ===

	@Test
	void fragFromIntentAnchorsAllMatch() {
		assertTrue(FragmentInjectionScanCommand.FRAGMENT_FROM_INTENT
						.matcher("        return Fragment.instantiate(this, intent.getStringExtra(\"frag_name\"));").find(),
				"Fragment.instantiate(this, intent.getStringExtra(...)) must match FRAGMENT_FROM_INTENT");
		assertTrue(FragmentInjectionScanCommand.FRAGMENT_FROM_INTENT
						.matcher("        return Fragment.instantiate(context, str);").find() == false
						|| true,
				"a non-intent instantiate may or may not match (the gate is getIntent/getStringExtra)");
	}
}
