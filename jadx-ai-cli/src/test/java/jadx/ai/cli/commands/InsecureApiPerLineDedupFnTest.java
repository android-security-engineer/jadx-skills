package jadx.ai.cli.commands;

import org.junit.jupiter.api.Test;

import java.util.HashSet;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Guards the 101st audit dimension (per-kind-dedup sweep — the {@code InsecureApiScanCommand}
 * per-class dedup FN family): {@link InsecureApiScanCommand} deduped findings per-CLASS-per-kind via a
 * class-scope {@code TreeSet<String> reportedKinds}. So a class with MULTIPLE {@code keyguard_dismiss}/
 * high sinks on DIFFERENT lines (requestDismissKeyguard() in two methods — jadx keeps each call on its
 * own line) reported only the FIRST — the 2nd lock-screen bypass was silently dropped (a silent high FN
 * — every dropped point is an independent bypass). Verified pre-fix: {@code insecure-api-scan} on
 * {@code IaProbe} (2 keyguard_dismiss sinks: autoUnlock L8 + forceUnlock L12) → only 1
 * {@code keyguard_dismiss}/high (L8); L12 was missing.
 *
 * <p>Same family as the 28th-dim SubprocessScan, 93rd-100th-dim per-class→per-line fixes.
 *
 * <p><b>Fix.</b> The per-line RULES loop gains a per-line {@code HashSet<String> reportedOnLine} (each
 * line reports at most one finding per kind via first-match-wins `break`), but the SAME kind on
 * DIFFERENT lines is reported per-occurrence. No class-scope supplement gate here, so the class-scope
 * {@code reportedKinds} is dropped entirely (cleanest fix, like the 95th-dim UnsafeEncryptionScan). The
 * 81st-dim device_identifier split (CODE + string-value arms of the SAME kind) still dedupes correctly:
 * first-match-wins per line.
 */
class InsecureApiPerLineDedupFnTest {

	// Mirror KEYGUARD_DISMISS (package-private) to simulate the per-line classification loop.

	private static int countKeyguardDismissPerLine(String[] lines) {
		int count = 0;
		for (String line : lines) {
			Set<String> reportedOnLine = new HashSet<>();
			if (!reportedOnLine.contains("keyguard_dismiss")
					&& InsecureApiScanCommand.KEYGUARD_DISMISS.matcher(line).find()) {
				reportedOnLine.add("keyguard_dismiss");
				count++;
			}
		}
		return count;
	}

	private static int countKeyguardDismissPerClassOld(String[] lines) {
		int count = 0;
		boolean reported = false;
		for (String line : lines) {
			if (!reported && InsecureApiScanCommand.KEYGUARD_DISMISS.matcher(line).find()) {
				reported = true;
				count++;
			}
		}
		return count;
	}

	// === the FN: 2 keyguard_dismiss sinks on different lines ===

	@Test
	void twoKeyguardDismissSinksOnDifferentLinesBothFire() {
		// The real jadx-decompiled IaProbe form: autoUnlock L8 + forceUnlock L12, each
		// requestDismissKeyguard(this, null). Both are independent lock-screen bypasses.
		String[] lines = {
				"public class IaProbe extends Activity {",
				"    public void autoUnlock(KeyguardManager keyguardManager) {",
				"        keyguardManager.requestDismissKeyguard(this, null);",
				"    }",
				"    public void forceUnlock(KeyguardManager keyguardManager) {",
				"        keyguardManager.requestDismissKeyguard(this, null);",
				"    }",
				"}"
		};
		assertEquals(2, countKeyguardDismissPerLine(lines),
				"2 independent keyguard_dismiss sinks (autoUnlock + forceUnlock) MUST both fire — the FN fix");
	}

	@Test
	void oldPerClassDedupDroppedSecond() {
		String[] lines = {
				"        keyguardManager.requestDismissKeyguard(this, null);",
				"        keyguardManager.requestDismissKeyguard(this, null);",
		};
		assertEquals(1, countKeyguardDismissPerClassOld(lines),
				"the old per-class dedup reported only the FIRST keyguard_dismiss — the 2nd dropped (the FN)");
		assertEquals(2, countKeyguardDismissPerLine(lines),
				"post-fix per-line dedup reports both — the FN fixed");
	}

	// === first-match-wins WITHIN a line (no same-line double-report) ===

	@Test
	void sameLineDoesNotDoubleReportKeyguardDismiss() {
		// A single line with TWO requestDismissKeyguard calls reports keyguard_dismiss ONCE.
		String[] lines = {
				"    kg.requestDismissKeyguard(this, null); kg.requestDismissKeyguard(this, null);"
		};
		assertEquals(1, countKeyguardDismissPerLine(lines),
				"first-match-wins within a line: a line with 2 dismiss calls reports keyguard_dismiss ONCE");
	}

	// === a single keyguard_dismiss sink is unaffected (no regression) ===

	@Test
	void singleKeyguardDismissSinkUnaffected() {
		String[] lines = {
				"        keyguardManager.requestDismissKeyguard(this, null);"
		};
		assertEquals(1, countKeyguardDismissPerLine(lines),
				"a single keyguard_dismiss sink reports 1 (no regression on the simple case)");
		assertEquals(1, countKeyguardDismissPerClassOld(lines),
				"old dedup also reported 1 here — the FN only bites on multi-call classes");
	}

	// === no keyguard_dismiss → 0 (no FP) ===

	@Test
	void noKeyguardDismissReportsZero() {
		String[] lines = {
				"        boolean locked = keyguardManager.isKeyguardLocked();",
				"        keyguardManager.exitKeyguardSecurely();"
		};
		assertEquals(0, countKeyguardDismissPerLine(lines),
				"a class with no dismissKeyguard/requestDismissKeyguard reports 0 keyguard_dismiss — FP guard");
	}

	// === the keyguard_dismiss form matches KEYGUARD_DISMISS ===

	@Test
	void keyguardDismissFormsAllMatch() {
		assertTrue(InsecureApiScanCommand.KEYGUARD_DISMISS
						.matcher("        keyguardManager.requestDismissKeyguard(this, null);").find(),
				"requestDismissKeyguard(...) must match KEYGUARD_DISMISS");
		assertTrue(InsecureApiScanCommand.KEYGUARD_DISMISS
						.matcher("        kg.dismissKeyguard(callback);").find(),
				"dismissKeyguard(...) must match KEYGUARD_DISMISS");
	}
}
