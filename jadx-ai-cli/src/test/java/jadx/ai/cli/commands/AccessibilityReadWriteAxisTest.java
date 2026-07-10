package jadx.ai.cli.commands;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Guards the orthogonal read/write axes in {@link AccessibilityScanCommand}.
 *
 * <p>jadx collapses a banking-trojan's read-then-act chain onto a single line:
 * <pre>
 *   accessibilityNodeInfo.findAccessibilityNodeInfosByText("password").get(0).performAction(2097152);
 * </pre>
 * ({@code 2097152} = {@code AccessibilityNodeInfo.ACTION_SET_TEXT}, a {@code static final int} folded
 * to its literal by javac/d8). That single line carries BOTH the read primitive
 * ({@code findAccessibilityNodeInfosByText} → {@code screen_scrape}) AND the write primitive
 * ({@code performAction} → {@code node_action}). The old first-match-wins {@code break} loop let the
 * read rule preempt the write rule on that line, so {@code node_action} was silently dropped and the
 * {@code automatesUi} summary was under-set. The fix scans the read and write axes independently per
 * line, so a line carrying both surfaces both findings. Verified against actual javac&#8594;d8&#8594;jadx output.
 */
class AccessibilityReadWriteAxisTest {

	private static List<Map<String, Object>> scanLine(String line) {
		List<Map<String, Object>> findings = new ArrayList<>();
		AccessibilityScanCommand.matchFirst(AccessibilityScanCommand.READ_RULES, line, 1, "demo/X", findings);
		AccessibilityScanCommand.matchFirst(AccessibilityScanCommand.WRITE_RULES, line, 1, "demo/X", findings);
		return findings;
	}

	private static long countKind(List<Map<String, Object>> findings, String kind) {
		return findings.stream().filter(f -> kind.equals(f.get("kind"))).count();
	}

	@Test
	void readThenActChainOnOneLineSurfacesBothAxes() {
		// The real jadx-decompiled form of `node.findAccessibilityNodeInfosByText("password").get(0).performAction(ACTION_SET_TEXT)`.
		// ACTION_SET_TEXT (=2097152) is folded to its decimal literal; the performAction method name survives.
		String line = "accessibilityNodeInfo.findAccessibilityNodeInfosByText(\"password\").get(0).performAction(2097152);";
		List<Map<String, Object>> findings = scanLine(line);
		assertEquals(2, findings.size(), "a read+write line must surface BOTH findings (was 1 under old break)");
		assertEquals(1, countKind(findings, "screen_scrape"), "the read axis (screen_scrape) must fire");
		assertEquals(1, countKind(findings, "node_action"), "the write axis (node_action) must fire (was preempted)");
	}

	@Test
	void readAndUiAutomationOnSameLineBothFire() {
		// A gesture dispatched against a scraped root — read + ui_automation on one line.
		String line = "dispatchGesture(getRootInActiveWindow());";
		List<Map<String, Object>> findings = scanLine(line);
		assertTrue(findings.stream().anyMatch(f -> "ui_automation".equals(f.get("kind"))),
				"ui_automation (write) must fire");
		assertTrue(findings.stream().anyMatch(f -> "screen_scrape".equals(f.get("kind"))),
				"screen_scrape (read) must fire");
	}

	@Test
	void readOnlyLineDoesNotProduceWriteFinding() {
		// A pure read — no performAction / performGlobalAction / dispatchGesture on the line.
		String line = "AccessibilityNodeInfo root = getRootInActiveWindow();";
		List<Map<String, Object>> findings = scanLine(line);
		assertEquals(1, findings.size());
		assertEquals("screen_scrape", findings.get(0).get("kind"));
	}

	@Test
	void writeOnlyLineDoesNotProduceReadFinding() {
		// A pure write — performAction without a read primitive on the same line.
		String line = "node.performAction(2097152);";
		List<Map<String, Object>> findings = scanLine(line);
		assertEquals(1, findings.size());
		assertEquals("node_action", findings.get(0).get("kind"));
	}

	@Test
	void withinAxisFirstMatchWins() {
		// Two read primitives on one line — only one screen_scrape finding (no duplicate noise within an axis).
		String line = "getRootInActiveWindow(); findAccessibilityNodeInfosByText(\"x\");";
		List<Map<String, Object>> findings = scanLine(line);
		assertEquals(1, countKind(findings, "screen_scrape"),
				"within the read axis, first match wins — no duplicate screen_scrape");
	}

	@Test
	void actionClickLiteralStillFiresNodeAction() {
		// ACTION_CLICK (=4096) folded to literal; performAction method name survives.
		String line = "node.performAction(4096);";
		List<Map<String, Object>> findings = scanLine(line);
		assertTrue(findings.stream().anyMatch(f -> "node_action".equals(f.get("kind"))),
				"performAction(<ACTION_CLICK literal>) must fire node_action");
	}
}
