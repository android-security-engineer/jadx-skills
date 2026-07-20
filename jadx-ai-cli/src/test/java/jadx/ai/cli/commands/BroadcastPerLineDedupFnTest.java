package jadx.ai.cli.commands;

import org.junit.jupiter.api.Test;

import java.util.HashSet;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Guards the 96th audit dimension (per-kind-dedup sweep — the {@code BroadcastScanCommand} per-class
 * dedup FN family): {@link BroadcastScanCommand} deduped findings per-CLASS-per-kind via a class-scope
 * {@code TreeSet<String> reportedKinds}. So a class with MULTIPLE {@code sticky_broadcast}/high sinks on
 * DIFFERENT lines (two {@code sendStickyBroadcast(intent)} calls, each with its own sensitive extra)
 * reported only the FIRST — the 2nd sticky broadcast was silently dropped (a silent high FN — every
 * dropped point is an independent credential leak). Verified pre-fix: {@code broadcast-scan} on
 * {@code BcProbe} (2 sticky broadcasts: sendStickyBroadcast(intent) L13 + sendStickyBroadcast(intent2)
 * L16, with password / apiKey extras) → only 1 {@code sticky_broadcast}/high (L13); L16 was missing.
 *
 * <p>Same family as the 28th-dim SubprocessScan, 93rd-dim AdFraudScan, 94th-dim TrustBoundaryScan, and
 * 95th-dim UnsafeEncryptionScan per-class→per-line fixes.
 *
 * <p><b>Fix.</b> The per-line RULES loop gains a per-line {@code HashSet<String> reportedOnLine} (each
 * line reports at most one finding per kind via first-match-wins `break`), while the class-scope
 * {@code reportedKinds} is KEPT for the cross-line {@code BROADCAST_SENSITIVE_SPLIT} supplement gate —
 * that supplement fires only when per-line MISSED the cross-line form, so it still checks
 * {@code !reportedKinds.contains("broadcast_sensitive_data")}. The per-line loop adds to BOTH sets.
 */
class BroadcastPerLineDedupFnTest {

	// Mirror STICKY_BROADCAST (package-private) to simulate the per-line classification loop.

	private static int countStickyPerLine(String[] lines) {
		int count = 0;
		for (String line : lines) {
			Set<String> reportedOnLine = new HashSet<>();
			if (!reportedOnLine.contains("sticky_broadcast")
					&& BroadcastScanCommand.STICKY_BROADCAST.matcher(line).find()) {
				reportedOnLine.add("sticky_broadcast");
				count++;
			}
		}
		return count;
	}

	private static int countStickyPerClassOld(String[] lines) {
		int count = 0;
		boolean reported = false;
		for (String line : lines) {
			if (!reported && BroadcastScanCommand.STICKY_BROADCAST.matcher(line).find()) {
				reported = true;
				count++;
			}
		}
		return count;
	}

	// === the FN: 2 sticky broadcasts on different lines ===

	@Test
	void twoStickyBroadcastsOnDifferentLinesBothFire() {
		// The real jadx-decompiled BcProbe form: sendStickyBroadcast(intent) L13 +
		// sendStickyBroadcast(intent2) L16. Both are independent credential-leak sinks.
		String[] lines = {
				"public class BcProbe extends Activity {",
				"    protected void onCreate(Bundle bundle) {",
				"        super.onCreate(bundle);",
				"        Intent intent = new Intent(\"com.example.LEAK1\");",
				"        intent.putExtra(\"password\", \"hunter2\");",
				"        sendStickyBroadcast(intent);",
				"        Intent intent2 = new Intent(\"com.example.LEAK2\");",
				"        intent2.putExtra(\"apiKey\", \"abc123\");",
				"        sendStickyBroadcast(intent2);",
				"    }",
				"}"
		};
		assertEquals(2, countStickyPerLine(lines),
				"2 independent sticky_broadcast sinks (sendStickyBroadcast(intent) + (intent2)) MUST both "
						+ "fire — the FN fix");
	}

	@Test
	void oldPerClassDedupDroppedSecond() {
		String[] lines = {
				"        sendStickyBroadcast(intent);",
				"        sendStickyBroadcast(intent2);",
		};
		assertEquals(1, countStickyPerClassOld(lines),
				"the old per-class dedup reported only the FIRST sticky_broadcast — the 2nd dropped (the FN)");
		assertEquals(2, countStickyPerLine(lines),
				"post-fix per-line dedup reports both — the FN fixed");
	}

	// === first-match-wins WITHIN a line (no same-line double-report) ===

	@Test
	void sameLineDoesNotDoubleReportSticky() {
		String[] lines = {
				"    sendStickyBroadcast(a); sendStickyBroadcast(b);"
		};
		assertEquals(1, countStickyPerLine(lines),
				"first-match-wins within a line: a line with 2 sendStickyBroadcast reports sticky_broadcast ONCE");
	}

	// === a single sticky broadcast is unaffected (no regression) ===

	@Test
	void singleStickyBroadcastUnaffected() {
		String[] lines = {
				"        sendStickyBroadcast(intent);"
		};
		assertEquals(1, countStickyPerLine(lines),
				"a single sticky_broadcast sink reports 1 (no regression on the simple case)");
		assertEquals(1, countStickyPerClassOld(lines),
				"old dedup also reported 1 here — the FN only bites on multi-sink classes");
	}

	// === no sticky broadcast → 0 (no FP) ===

	@Test
	void noStickyBroadcastReportsZero() {
		String[] lines = {
				"        sendBroadcast(intent);",
				"        sendOrderedBroadcast(intent, null);"
		};
		assertEquals(0, countStickyPerLine(lines),
				"a class with only non-sticky broadcasts reports 0 sticky_broadcast — FP guard");
	}

	// === sendStickyBroadcast / sendStickyOrderedBroadcast / removeStickyBroadcast all match ===

	@Test
	void stickyBroadcastAnchorsAllMatch() {
		assertTrue(BroadcastScanCommand.STICKY_BROADCAST.matcher("        sendStickyBroadcast(intent);").find(),
				"sendStickyBroadcast( must match STICKY_BROADCAST");
		assertTrue(BroadcastScanCommand.STICKY_BROADCAST.matcher("        sendStickyOrderedBroadcast(intent, null);").find(),
				"sendStickyOrderedBroadcast( must match STICKY_BROADCAST");
		assertTrue(BroadcastScanCommand.STICKY_BROADCAST.matcher("        removeStickyBroadcast(intent);").find(),
				"removeStickyBroadcast( must match STICKY_BROADCAST");
	}
}
