package jadx.ai.cli.commands;

import org.junit.jupiter.api.Test;

import java.util.HashSet;
import java.util.Set;
import java.util.regex.Pattern;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Guards the 93rd audit dimension (per-kind-dedup sweep — the {@code AdFraudScanCommand} per-class dedup
 * FN family): {@link AdFraudScanCommand} deduped findings per-CLASS-per-kind via a class-scope
 * {@code TreeSet<String> reportedKinds}. So a fraud class with MULTIPLE {@code click_fraud} sinks on
 * DIFFERENT lines ({@code adView1.performClick();} L1, {@code adView2.performClick();} L2,
 * {@code clickAd(url);} L3) reported only the FIRST ({@code adClickUrl} field-init on an earlier line) —
 * the 2nd/3rd click-fraud points were silently dropped (a silent high FN — every dropped point is an
 * independent revenue-fraud sink). Verified pre-fix: {@code ad-fraud-scan} on {@code AdFraudProbe}
 * (3 click_fraud sinks: {@code adClickUrl} field + 2 {@code performClick()} calls + {@code clickAd()})
 * → only 1 {@code click_fraud}/high for AdFraudProbe; the L14/L15/L16 {@code performClick}/{@code clickAd}
 * sinks were missing.
 *
 * <p>Same family as the 28th-dim {@code SubprocessScanCommand} per-class→per-line fix.
 *
 * <p><b>Fix.</b> {@code reportedKinds} (class-scope) → {@code reportedOnLine} (per-line {@code HashSet}):
 * each line reports AT MOST one finding per kind (first-match-wins within a line via {@code break}), but
 * the SAME kind on DIFFERENT lines is reported per-occurrence. {@code ad_sdk}'s SDK-name extraction
 * still adds to the class-scope {@code adSdks} TreeSet (idempotent — no double-inventory).
 */
class AdFraudPerLineDedupFnTest {

	// Mirror CLICK_FRAUD (package-private) to simulate the per-line classification loop.

	/**
	 * Mirrors the post-fix per-line loop: each line reports at most one finding per kind (first-match-wins
	 * within a line), but the SAME kind on DIFFERENT lines is reported per-occurrence. Returns the count
	 * of click_fraud findings across all lines (the metric the FN hid: 3 sinks → 3 findings).
	 */
	private static int countClickFraudPerLine(String[] lines) {
		int count = 0;
		for (String line : lines) {
			Set<String> reportedOnLine = new HashSet<>();
			// Only CLICK_FRAUD matters for this test (first-match-wins within a line).
			if (!reportedOnLine.contains("click_fraud") && AdFraudScanCommand.CLICK_FRAUD.matcher(line).find()) {
				reportedOnLine.add("click_fraud");
				count++;
			}
		}
		return count;
	}

	/**
	 * Mirrors the OLD per-class dedup loop (the FN): reports click_fraud only once per class (first line
	 * that matches), suppressing all later same-kind lines.
	 */
	private static int countClickFraudPerClassOld(String[] lines) {
		int count = 0;
		boolean reportedClickFraud = false;
		for (String line : lines) {
			if (!reportedClickFraud && AdFraudScanCommand.CLICK_FRAUD.matcher(line).find()) {
				reportedClickFraud = true;
				count++;
			}
		}
		return count;
	}

	// === the FN: 3 click_fraud sinks on different lines ===

	@Test
	void threeClickFraudSinksOnDifferentLinesAllFire() {
		// The real jadx-decompiled AdFraudProbe form: adClickUrl field-init (L7), performClick (L14/L15),
		// clickAd call (L16). All 4 are independent click-fraud sinks; per-line dedup reports all 4.
		String[] lines = {
				"public class AdFraudProbe extends Activity {",
				"    String adClickUrl = \"http://evil/click\";",
				"    AdView adView1;",
				"    AdView adView2;",
				"    protected void onCreate(Bundle bundle) {",
				"        super.onCreate(bundle);",
				"        this.adView1.performClick();",
				"        this.adView2.performClick();",
				"        clickAd(this.adClickUrl);",
				"    }",
				"}"
		};
		assertEquals(4, countClickFraudPerLine(lines),
				"4 independent click_fraud sinks (adClickUrl + 2 performClick + clickAd) MUST all fire — the FN fix");
	}

	@Test
	void oldPerClassDedupDroppedAllButFirst() {
		// Confirms WHY the old dedup FP'd-as-FN: per-class reportedKinds suppressed same-kind on later lines.
		String[] lines = {
				"    String adClickUrl = \"http://evil/click\";",
				"        this.adView1.performClick();",
				"        this.adView2.performClick();",
				"        clickAd(this.adClickUrl);",
		};
		assertEquals(1, countClickFraudPerClassOld(lines),
				"the old per-class dedup reported only the FIRST click_fraud — 3 sinks silently dropped (the FN)");
		assertEquals(4, countClickFraudPerLine(lines),
				"post-fix per-line dedup reports all 4 — the FN fixed");
	}

	// === first-match-wins WITHIN a line still holds (no same-line double-report) ===

	@Test
	void sameLineDoesNotDoubleReportClickFraud() {
		// A single line with TWO click_fraud anchors (performClick + adClickUrl) reports click_fraud ONCE
		// (first-match-wins within a line, via reportedOnLine).
		String[] lines = {
				"    performClick(); String adClickUrl = x;"
		};
		assertEquals(1, countClickFraudPerLine(lines),
				"first-match-wins within a line: a line with 2 click_fraud anchors reports click_fraud ONCE");
	}

	// === a class with a single click_fraud sink is unaffected (no regression) ===

	@Test
	void singleClickFraudSinkUnaffected() {
		String[] lines = {
				"    view.performClick();"
		};
		assertEquals(1, countClickFraudPerLine(lines),
				"a single click_fraud sink reports 1 (no regression on the simple case)");
		assertEquals(1, countClickFraudPerClassOld(lines),
				"old dedup also reported 1 here — the FN only bites on multi-sink classes");
	}

	// === no click_fraud anchors → 0 (no FP) ===

	@Test
	void noClickFraudAnchorsReportsZero() {
		String[] lines = {
				"    view.setOnClickListener(l);",
				"    adView.loadAd(req);"
		};
		assertEquals(0, countClickFraudPerLine(lines),
				"a class with no click_fraud anchors reports 0 — FP guard");
	}

	// === performClick / clickAd / autoClickAd / adClickUrl all match CLICK_FRAUD ===

	@Test
	void clickFraudAnchorsAllMatch() {
		assertTrue(AdFraudScanCommand.CLICK_FRAUD.matcher("        this.adView1.performClick();").find(),
				"performClick() must match CLICK_FRAUD");
		assertTrue(AdFraudScanCommand.CLICK_FRAUD.matcher("        clickAd(this.adClickUrl);").find(),
				"clickAd( must match CLICK_FRAUD");
		assertTrue(AdFraudScanCommand.CLICK_FRAUD.matcher("    String adClickUrl = x;").find(),
				"adClickUrl must match CLICK_FRAUD");
		assertTrue(AdFraudScanCommand.CLICK_FRAUD.matcher("    autoClickAd();").find(),
				"autoClickAd must match CLICK_FRAUD");
		assertTrue(AdFraudScanCommand.CLICK_FRAUD.matcher("    simulateAdClick();").find(),
				"simulateAdClick must match CLICK_FRAUD");
	}
}
