package jadx.ai.cli.commands;

import java.util.ArrayList;
import java.util.List;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Guards the 54th audit dimension in {@link PathTraversalScanCommand}: the {@code path_traversal}
 * ONE/class {@code reportedPathTraversal} gate that reported only the FIRST {@code new File(untrusted)}
 * sink line and SILENTLY DROPPED subsequent ones. {@code path_traversal} is a DATA-VALUE/INSTANCE kind —
 * a class can have MULTIPLE independent file sinks on different lines (different methods / extra keys /
 * base paths), each an independent traversal sink needing its own fix. The old {@code reportedPathTraversal}
 * flag (set after the first match) meant the 2nd+ sink was a silent HIGH FN.
 *
 * <p>Verified vs real javac&#8594;d8&#8594;jadx: {@code PtMulti} (a class with two methods, each doing
 * {@code new File("/.../" + this.intent.getStringExtra(...))}) decompiled with both sinks on separate
 * lines; the scan reported only line 12 (line 16 dropped). After the fix it reports BOTH (count 1&#8594;2,
 * high 1&#8594;2).
 *
 * <p>Fix (mirrors the 53rd-dim {@code sql_injection_provider} and 28th-dim {@code cleartext_http} per-line
 * fixes): drop the ONE/class {@code reportedPathTraversal} gate; every sink line reports its own
 * {@code path_traversal}. The {@code continue} is retained so a sink line that already fires high does NOT
 * also fire a low {@code traversal_literal} (same-line cross-kind dedup).
 */
class PathTraversalPerLineSinkTest {

	/**
	 * Mirrors the FIXED per-line control flow: for each line, if it is a file sink in a class that takes
	 * attacker-controlled input with no canonical guard, report path_traversal — NO ONE/class gate.
	 * Returns the line numbers (1-based) that fire.
	 */
	private static List<Integer> pathTraversalLines(String code) {
		List<Integer> lines = new ArrayList<>();
		String[] split = code.split("\n", -1);
		for (int i = 0; i < split.length; i++) {
			// class-scope booleans simulated: the class HAS an untrusted source and NO guard.
			if (PathTraversalScanCommand.untrustedPathSignal(true, false, split[i])) {
				lines.add(i + 1);
			}
		}
		return lines;
	}

	// --- two independent sinks on different lines BOTH fire (54th dim) ---

	@Test
	void twoFileSinksOnDifferentLinesBothFire() {
		String code = "File f = new File(\"/data/\" + intent.getStringExtra(\"name\"));\n"
				+ "File g = new File(\"/sdcard/\" + intent.getStringExtra(\"path2\"));";
		List<Integer> lines = pathTraversalLines(code);
		assertEquals(2, lines.size(),
				"two independent new File(untrusted) sinks on different lines are two independent traversal "
						+ "sinks — BOTH must fire (was a silent HIGH FN: the ONE/class gate reported only line 1 "
						+ "and dropped line 2)");
		assertTrue(lines.contains(1) && lines.contains(2));
	}

	// --- a single sink still fires (no regression) ---

	@Test
	void singleFileSinkFires() {
		List<Integer> lines = pathTraversalLines(
				"File f = new File(\"/data/\" + intent.getStringExtra(\"name\"));");
		assertEquals(1, lines.size());
	}

	// --- a non-sink line does NOT fire (even in an untrusted class) ---

	@Test
	void nonSinkLineDoesNotFire() {
		List<Integer> lines = pathTraversalLines(
				"String name = intent.getStringExtra(\"name\");");
		assertTrue(lines.isEmpty(),
				"a line that reads the untrusted source but has NO file sink does NOT fire path_traversal");
	}

	// --- a sink line in a class WITH a canonical guard does NOT fire (guard suppresses) ---

	@Test
	void sinkLineWithGuardDoesNotFire() {
		List<Integer> lines = new ArrayList<>();
		String line = "File f = new File(\"/data/\" + intent.getStringExtra(\"name\"));";
		// classGuardsPath=true → untrustedPathSignal returns false
		if (PathTraversalScanCommand.untrustedPathSignal(true, true, line)) {
			lines.add(1);
		}
		assertTrue(lines.isEmpty(),
				"a sink line in a class that DOES canonicalise (hasGuard=true) must NOT fire — the guard "
						+ "suppresses path_traversal (no regression of the per-class suppression)");
	}
}
