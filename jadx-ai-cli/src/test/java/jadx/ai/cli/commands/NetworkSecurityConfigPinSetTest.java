package jadx.ai.cli.commands;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Guards the 64th audit dimension in {@link NetworkSecurityConfigCommand}: TWO compounded defects in the
 * Network Security Config pin-set audit.
 *
 * <p><b>Defect 1 — top-level pin-set was never evaluated (silent FN, the root cause).</b> Android's
 * {@code <pin-set>} is a DIRECT child of {@code <network-security-config>} (the global pin-set), NOT inside
 * a {@code <domain-config>}/{@code <base-config>}. But {@code evalConfig()} only scanned pin-set WITHIN a
 * base/domain-config body, so a top-level pin-set (the common/global form) was never evaluated: no pinCount,
 * no {@code pin_set_expired}, no {@code pin_set_no_backup} — a pinned app looked unpinned (high-severity
 * silent FN on certificate-pinning posture). Verified vs real javac/aapt2/jadx: a probe APK with a top-level
 * pin-set decompiled to {@code <network-security-config><pin-set ...><pin .../></pin-set>...} and the scan
 * reported {@code configs: []} (empty — pin-set invisible). Fix: {@link #evaluateTopLevelPinSet} evaluates
 * each pin-set in the NSC text that is NOT inside a {@code <domain-config>} (domain-scoped pin-sets are still
 * handled by {@code evalConfig}), supporting jadx's self-closing {@code <pin-set .../>} (empty pin-set) and
 * block {@code <pin-set ...>...</pin-set>} forms.
 *
 * <p><b>Defect 2 — {@code pinCount} mis-counted {@code <pin-set>} as a {@code <pin>} (FP + FN).</b> The naive
 * {@code <pin\b} regex also matched {@code <pin-set} (the {@code n|−} boundary is a word boundary), so
 * {@code pinCount} was always +1 the true count: 0 real pins → 1 (false {@code pin_set_no_backup}), 1 real
 * pin → 2 (missed {@code pin_set_no_backup}). Fix: {@link #countPinElements} uses {@code <pin(?=[\s/>])},
 * requiring a whitespace, {@code >}, or {@code /} after {@code pin}, excluding {@code -set}.
 *
 * <p>Verified vs real javac/aapt2/jadx on probe APKs: 0-pin self-closing → pinCount 0 + pin_set_expired (no
 * no_backup FP); 1-pin → pinCount 1 + pin_set_expired + pin_set_no_backup; 2-pin future → pinCount 2, no
 * no_backup, no expired; mixed top-level + domain-config pin-set → both evaluated independently (no
 * double-report, scopes differ).
 */
class NetworkSecurityConfigPinSetTest {

	// --- countPinElements (Defect 2) ---

	@Test
	void emptySelfClosingPinSetCountsZeroPins() {
		// jadx's self-closing form for an empty pin-set: <pin-set expiration="2018-01-01"/>
		assertEquals(0, NetworkSecurityConfigCommand.countPinElements(
				"<pin-set expiration=\"2018-01-01\"/>"),
				"an empty self-closing pin-set has 0 <pin> children — must NOT count <pin-set> itself "
						+ "(was 1 with the old <pin\\b regex → false pin_set_no_backup)");
	}

	@Test
	void singlePinCountsOne() {
		assertEquals(1, NetworkSecurityConfigCommand.countPinElements(
				"<pin-set><pin digest=\"SHA-256\">abc=</pin></pin-set>"),
				"a pin-set with one <pin> must count 1 (was 2 with the old <pin\\b regex → missed pin_set_no_backup)");
	}

	@Test
	void twoPinsCountTwo() {
		assertEquals(2, NetworkSecurityConfigCommand.countPinElements(
				"<pin-set><pin digest=\"SHA-256\">a=</pin><pin digest=\"SHA-256\">b=</pin></pin-set>"),
				"a pin-set with two <pin> must count 2 (was 3 with the old <pin\\b regex)");
	}

	@Test
	void selfClosingPinElementCountsAsOne() {
		// jadx emits a self-closing <pin digest="..." digestValue="..."/> form too.
		assertEquals(1, NetworkSecurityConfigCommand.countPinElements(
				"<pin-set><pin digest=\"SHA-256\" digestValue=\"abc=\"/></pin-set>"),
				"a self-closing <pin .../> element must count 1");
	}

	// --- evaluateTopLevelPinSet (Defect 1) ---

	@Test
	void topLevelPinSetIsEvaluated() {
		// The root defect: a top-level pin-set (direct child of <network-security-config>) was never
		// evaluated because evalConfig only scans pin-set inside base/domain-config bodies.
		String nsc = "<network-security-config>"
				+ "<pin-set expiration=\"2099-01-01\"><pin digest=\"SHA-256\">a=</pin></pin-set>"
				+ "</network-security-config>";
		List<Map<String, Object>> configs = new ArrayList<>();
		List<Map<String, Object>> findings = new ArrayList<>();
		NetworkSecurityConfigCommand.evaluateTopLevelPinSet(nsc, configs, findings);
		assertEquals(1, configs.size(), "the top-level pin-set must produce a config entry (was 0 — silent FN)");
		Map<String, Object> cfg = configs.get(0);
		assertEquals("pin-set", cfg.get("type"));
		assertEquals(1, cfg.get("pinCount"), "one <pin> child → pinCount 1");
		assertTrue((Boolean) cfg.get("certificatePinning"), "a pin-set means certificate pinning is present");
	}

	@Test
	void topLevelSinglePinReportsNoBackup() {
		String nsc = "<network-security-config>"
				+ "<pin-set expiration=\"2099-01-01\"><pin digest=\"SHA-256\">a=</pin></pin-set>"
				+ "</network-security-config>";
		List<Map<String, Object>> configs = new ArrayList<>();
		List<Map<String, Object>> findings = new ArrayList<>();
		NetworkSecurityConfigCommand.evaluateTopLevelPinSet(nsc, configs, findings);
		boolean hasNoBackup = findings.stream()
				.anyMatch(f -> "pin_set_no_backup".equals(f.get("kind")));
		assertTrue(hasNoBackup, "a top-level pin-set with a single pin must report pin_set_no_backup "
				+ "(was a silent FN — the top-level pin-set was never evaluated)");
	}

	@Test
	void topLevelTwoPinsDoNotReportNoBackup() {
		String nsc = "<network-security-config>"
				+ "<pin-set expiration=\"2099-01-01\">"
				+ "<pin digest=\"SHA-256\">a=</pin><pin digest=\"SHA-256\">b=</pin>"
				+ "</pin-set></network-security-config>";
		List<Map<String, Object>> configs = new ArrayList<>();
		List<Map<String, Object>> findings = new ArrayList<>();
		NetworkSecurityConfigCommand.evaluateTopLevelPinSet(nsc, configs, findings);
		boolean hasNoBackup = findings.stream()
				.anyMatch(f -> "pin_set_no_backup".equals(f.get("kind")));
		assertFalse(hasNoBackup, "a top-level pin-set with TWO pins must NOT report pin_set_no_backup");
		assertEquals(2, configs.get(0).get("pinCount"));
	}

	@Test
	void emptySelfClosingTopLevelPinSetDoesNotReportNoBackup() {
		// jadx's self-closing form: <pin-set expiration="2018-01-01"/> — 0 pins. Must NOT report no_backup
		// (the old <pin\\b regex counted <pin-set> as a pin → pinCount 1 → false no_backup).
		String nsc = "<network-security-config>"
				+ "<pin-set expiration=\"2018-01-01\"/>"
				+ "</network-security-config>";
		List<Map<String, Object>> configs = new ArrayList<>();
		List<Map<String, Object>> findings = new ArrayList<>();
		NetworkSecurityConfigCommand.evaluateTopLevelPinSet(nsc, configs, findings);
		assertEquals(0, configs.get(0).get("pinCount"), "empty self-closing pin-set → pinCount 0");
		boolean hasNoBackup = findings.stream()
				.anyMatch(f -> "pin_set_no_backup".equals(f.get("kind")));
		assertFalse(hasNoBackup, "an empty pin-set (0 pins) must NOT report pin_set_no_backup (was a FP)");
	}

	@Test
	void expiredTopLevelPinSetReportsExpired() {
		String nsc = "<network-security-config>"
				+ "<pin-set expiration=\"2000-01-01\"><pin digest=\"SHA-256\">a=</pin></pin-set>"
				+ "</network-security-config>";
		List<Map<String, Object>> configs = new ArrayList<>();
		List<Map<String, Object>> findings = new ArrayList<>();
		NetworkSecurityConfigCommand.evaluateTopLevelPinSet(nsc, configs, findings);
		boolean hasExpired = findings.stream()
				.anyMatch(f -> "pin_set_expired".equals(f.get("kind")) && "high".equals(f.get("severity")));
		assertTrue(hasExpired, "a top-level pin-set with a past expiration must report pin_set_expired/high "
				+ "(was a silent FN — the top-level pin-set was never evaluated)");
	}

	@Test
	void domainConfigPinSetIsNotDoubleReported() {
		// A pin-set INSIDE a <domain-config> is handled by evalConfig; evaluateTopLevelPinSet must skip it
		// (no double-report). Only the top-level pin-set should produce a config here.
		String nsc = "<network-security-config>"
				+ "<pin-set expiration=\"2099-01-01\"><pin digest=\"SHA-256\">top=</pin></pin-set>"
				+ "<domain-config><domain>example.com</domain>"
				+ "<pin-set expiration=\"2099-01-01\"><pin digest=\"SHA-256\">dom=</pin></pin-set>"
				+ "</domain-config>"
				+ "</network-security-config>";
		List<Map<String, Object>> configs = new ArrayList<>();
		List<Map<String, Object>> findings = new ArrayList<>();
		NetworkSecurityConfigCommand.evaluateTopLevelPinSet(nsc, configs, findings);
		assertEquals(1, configs.size(), "only the top-level pin-set should be reported here — the "
				+ "domain-config pin-set is handled by evalConfig (no double-report)");
		assertEquals(1, configs.get(0).get("pinCount"), "top-level pin-set block has 1 pin (not the domain's pin)");
	}

	@Test
	void noPinSetProducesNoConfig() {
		String nsc = "<network-security-config>"
				+ "<base-config cleartextTrafficPermitted=\"false\"/>"
				+ "</network-security-config>";
		List<Map<String, Object>> configs = new ArrayList<>();
		List<Map<String, Object>> findings = new ArrayList<>();
		NetworkSecurityConfigCommand.evaluateTopLevelPinSet(nsc, configs, findings);
		assertTrue(configs.isEmpty(), "an NSC with no pin-set must produce no pin-set config");
		assertTrue(findings.isEmpty(), "an NSC with no pin-set must produce no pin-set findings");
	}
}
