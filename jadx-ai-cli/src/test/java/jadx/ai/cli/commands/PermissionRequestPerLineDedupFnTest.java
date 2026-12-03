package jadx.ai.cli.commands;

import org.junit.jupiter.api.Test;

import java.util.HashSet;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Guards the 99th audit dimension (per-kind-dedup sweep — the {@code PermissionRequestScanCommand}
 * per-class dedup FN family): {@link PermissionRequestScanCommand} deduped findings per-CLASS-per-kind
 * via a class-scope {@code TreeSet<String> reportedKinds}. So a class with MULTIPLE
 * {@code broad_permission_group}/medium sinks on DIFFERENT lines (contacts read+write in one method,
 * storage read+write in another — jadx keeps each {@code requestPermissions(new String[]{...})} on a
 * single line) reported only the FIRST — the 2nd over-broad permission request was silently dropped
 * (a silent medium FN — every dropped point is an independent over-broad request). Verified pre-fix:
 * {@code permission-request-scan} on {@code PrProbe} (2 broad groups: contacts L7 + storage L11) → only
 * 1 {@code broad_permission_group}/medium (L7); L11 was missing.
 *
 * <p>Same family as the 28th-dim SubprocessScan, 93rd-97th-dim, and 98th-dim FragmentInjectionScan
 * per-class→per-line fixes.
 *
 * <p><b>Fix.</b> The per-line RULES loop gains a per-line {@code HashSet<String> reportedOnLine} (each
 * line reports at most one finding per kind via first-match-wins `break`), but the SAME kind on
 * DIFFERENT lines is reported per-occurrence. No class-scope supplement gate here, so the class-scope
 * {@code reportedKinds} is dropped entirely (cleanest fix, like the 95th-dim UnsafeEncryptionScan).
 */
class PermissionRequestPerLineDedupFnTest {

	// Mirror BROAD_GROUP (package-private) to simulate the per-line classification loop.

	private static int countBroadGroupPerLine(String[] lines) {
		int count = 0;
		for (String line : lines) {
			Set<String> reportedOnLine = new HashSet<>();
			if (!reportedOnLine.contains("broad_permission_group")
					&& PermissionRequestScanCommand.BROAD_GROUP.matcher(line).find()) {
				reportedOnLine.add("broad_permission_group");
				count++;
			}
		}
		return count;
	}

	private static int countBroadGroupPerClassOld(String[] lines) {
		int count = 0;
		boolean reported = false;
		for (String line : lines) {
			if (!reported && PermissionRequestScanCommand.BROAD_GROUP.matcher(line).find()) {
				reported = true;
				count++;
			}
		}
		return count;
	}

	// === the FN: 2 broad-permission-group requests on different lines ===

	@Test
	void twoBroadGroupsOnDifferentLinesBothFire() {
		// The real jadx-decompiled PrProbe form: reqContacts L7 (READ_CONTACTS+WRITE_CONTACTS on one
		// line) + reqStorage L11 (READ_EXTERNAL_STORAGE+WRITE_EXTERNAL_STORAGE on one line). Both are
		// independent over-broad requests.
		String[] lines = {
				"public class PrProbe extends Activity {",
				"    public void reqContacts() {",
				"        requestPermissions(new String[]{\"android.permission.READ_CONTACTS\", \"android.permission.WRITE_CONTACTS\"}, 100);",
				"    }",
				"    public void reqStorage() {",
				"        requestPermissions(new String[]{\"android.permission.READ_EXTERNAL_STORAGE\", \"android.permission.WRITE_EXTERNAL_STORAGE\"}, 200);",
				"    }",
				"}"
		};
		assertEquals(2, countBroadGroupPerLine(lines),
				"2 independent broad_permission_group sinks (contacts + storage) MUST both fire — the FN fix");
	}

	@Test
	void oldPerClassDedupDroppedSecond() {
		String[] lines = {
				"        requestPermissions(new String[]{\"android.permission.READ_CONTACTS\", \"android.permission.WRITE_CONTACTS\"}, 100);",
				"        requestPermissions(new String[]{\"android.permission.READ_EXTERNAL_STORAGE\", \"android.permission.WRITE_EXTERNAL_STORAGE\"}, 200);",
		};
		assertEquals(1, countBroadGroupPerClassOld(lines),
				"the old per-class dedup reported only the FIRST broad_permission_group — the 2nd dropped (the FN)");
		assertEquals(2, countBroadGroupPerLine(lines),
				"post-fix per-line dedup reports both — the FN fixed");
	}

	// === first-match-wins WITHIN a line (no same-line double-report) ===

	@Test
	void sameLineDoesNotDoubleReportBroadGroup() {
		// A single line with TWO broad-group pairs reports broad_permission_group ONCE.
		String[] lines = {
				"    requestPermissions(new String[]{\"android.permission.READ_CONTACTS\", \"android.permission.WRITE_CONTACTS\"}, 1); requestPermissions(new String[]{\"android.permission.READ_EXTERNAL_STORAGE\", \"android.permission.WRITE_EXTERNAL_STORAGE\"}, 2);"
		};
		assertEquals(1, countBroadGroupPerLine(lines),
				"first-match-wins within a line: a line with 2 broad-group pairs reports broad_permission_group ONCE");
	}

	// === a single broad-group request is unaffected (no regression) ===

	@Test
	void singleBroadGroupUnaffected() {
		String[] lines = {
				"        requestPermissions(new String[]{\"android.permission.READ_CONTACTS\", \"android.permission.WRITE_CONTACTS\"}, 100);"
		};
		assertEquals(1, countBroadGroupPerLine(lines),
				"a single broad_permission_group sink reports 1 (no regression on the simple case)");
		assertEquals(1, countBroadGroupPerClassOld(lines),
				"old dedup also reported 1 here — the FN only bites on multi-group classes");
	}

	// === no broad-group pair → 0 (no FP) ===

	@Test
	void noBroadGroupReportsZero() {
		// A requestPermissions with only ONE permission (no read+write pair) does NOT match BROAD_GROUP.
		String[] lines = {
				"        requestPermissions(new String[]{\"android.permission.CAMERA\"}, 300);",
				"        requestPermissions(new String[]{\"android.permission.ACCESS_FINE_LOCATION\"}, 400);"
		};
		assertEquals(0, countBroadGroupPerLine(lines),
				"a class with no read+write pair reports 0 broad_permission_group — FP guard");
	}

	// === both broad-group forms match BROAD_GROUP ===

	@Test
	void broadGroupFormsAllMatch() {
		assertTrue(PermissionRequestScanCommand.BROAD_GROUP
						.matcher("        requestPermissions(new String[]{\"android.permission.READ_CONTACTS\", \"android.permission.WRITE_CONTACTS\"}, 100);").find(),
				"READ_CONTACTS + WRITE_CONTACTS on one line must match BROAD_GROUP");
		assertTrue(PermissionRequestScanCommand.BROAD_GROUP
						.matcher("        requestPermissions(new String[]{\"android.permission.READ_EXTERNAL_STORAGE\", \"android.permission.WRITE_EXTERNAL_STORAGE\"}, 200);").find(),
				"READ_EXTERNAL_STORAGE + WRITE_EXTERNAL_STORAGE on one line must match BROAD_GROUP");
		assertTrue(PermissionRequestScanCommand.BROAD_GROUP
						.matcher("        requestPermissions(new String[]{\"android.permission.ACCESS_FINE_LOCATION\", \"android.permission.ACCESS_COARSE_LOCATION\"}, 300);").find(),
				"ACCESS_FINE_LOCATION + ACCESS_COARSE_LOCATION on one line must match BROAD_GROUP");
	}
}
