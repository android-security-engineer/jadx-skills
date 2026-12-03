package jadx.ai.cli.commands;

import java.util.regex.Pattern;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Guards the 39th audit dimension in {@link InsecureDeeplinkHandlerScanCommand#AUTH_DECISION_SINK}:
 * the privilege literal and variable names are DEVELOPER-named, so their case is unpredictable.
 * A case-sensitive match missed {@code "Admin".equals(role)} / {@code "ROOT".equals(role)} /
 * {@code "Authenticated".equalsIgnoreCase(role)} entirely — a silent HIGH FN on a deep-link
 * privilege-escalation sink (verified: DeeplinkCaseProbe with {@code "Admin".equals(role)} reported
 * ZERO; after the fix it reports {@code deeplink_auth_decision high}). {@code (?i)} admits any case
 * variant; the literal arm is anchored to the FULL quoted privilege word ({@code "Admin"} ≠
 * {@code "AdminPanel"} — no substring FP, verified: DeeplinkFpProbe {@code "AdminPanel".equals(panel)}
 * does NOT fire). Verified against real javac&#8594;d8&#8594;jadx output.
 */
class DeeplinkAuthDecisionCaseInsensitiveTest {

	private static final Pattern SOURCE = InsecureDeeplinkHandlerScanCommand.DEEPLINK_SOURCE;
	private static final Pattern SINK = InsecureDeeplinkHandlerScanCommand.AUTH_DECISION_SINK;

	private static boolean injectable(String code) {
		boolean classHasSource = SOURCE.matcher(code).find();
		for (String line : code.split("\n", -1)) {
			if (InsecureDeeplinkHandlerScanCommand.deeplinkAuthDecisionSignal(classHasSource, line)) {
				return true;
			}
		}
		return false;
	}

	// --- case variants of the privilege literal MUST fire (39th dim) ---

	@Test
	void adminTitleCaseEqualsFires() {
		assertTrue(injectable("String role = uri.getQueryParameter(\"role\");\n"
				+ "if (\"Admin\".equals(role)) { grantAdmin(); }"),
				"\"Admin\".equals(role) — a title-case privilege literal — must fire (was a silent HIGH FN)");
	}

	@Test
	void rootScreamingEqualsFires() {
		assertTrue(injectable("Uri data = getIntent().getData();\n"
				+ "String r = data.getQueryParameter(\"r\");\n"
				+ "if (\"ROOT\".equals(r)) { elevate(); }"),
				"\"ROOT\".equals(...) — a SCREAMING privilege literal — must fire");
	}

	@Test
	void authenticatedPascalEqualsIgnoreCaseFires() {
		assertTrue(injectable("String s = uri.getQueryParameter(\"s\");\n"
				+ "if (\"Authenticated\".equalsIgnoreCase(s)) { enter(); }"),
				"\"Authenticated\".equalsIgnoreCase(...) must fire");
	}

	@Test
	void grantedMixedCaseEqualsFires() {
		assertTrue(injectable("String v = uri.getQueryParameter(\"v\");\n"
				+ "if (\"Granted\".equals(v)) { grant(); }"),
				"\"Granted\".equals(...) must fire");
	}

	// --- case variants of the variable-name / method arm MUST fire ---

	@Test
	void rolePascalCaseEqualsFires() {
		assertTrue(injectable("String Role = uri.getQueryParameter(\"role\");\n"
				+ "if (Role.equals(\"admin\")) { grantAdmin(); }"),
				"a PascalCase Role.equals(...) variable-name decision must fire");
	}

	@Test
	void grantAdminPascalCaseCallFires() {
		assertTrue(injectable("Uri u = getIntent().getData();\n"
				+ "String a = u.getQueryParameter(\"a\");\n"
				+ "if (\"1\".equals(a)) { GrantAdmin(a); }"),
				"a PascalCase GrantAdmin() call driven by a deep-link param must fire");
	}

	// --- FP guard: non-privilege literals / full-word anchoring MUST NOT fire ---

	@Test
	void adminPanelDoesNotFire() {
		assertFalse(injectable("String panel = uri.getQueryParameter(\"panel\");\n"
				+ "if (\"AdminPanel\".equals(panel)) { showPanel(); }"),
				"\"AdminPanel\" is a substring extension of \"admin\" but a DIFFERENT privilege word — "
						+ "full-quote anchoring must reject it (no substring FP from (?i))");
	}

	@Test
	void administratorFullWordDoesNotFire() {
		assertFalse(injectable("String r = uri.getQueryParameter(\"r\");\n"
				+ "if (\"Administrator\".equals(r)) { showAdmin(); }"),
				"\"Administrator\" ≠ \"admin\" — full-quote anchoring must reject it");
	}

	@Test
	void authSinkWithoutDeepLinkSourceDoesNotFire() {
		assertFalse(injectable("String role = localConfig.getRole();\n"
				+ "if (\"Admin\".equals(role)) { grantAdmin(); }"),
				"a case-variant auth decision with NO deep-link source must NOT fire — no untrusted input");
	}

	// --- lowercase canonical forms still fire (regression guard) ---

	@Test
	void adminLowerCaseEqualsStillFires() {
		assertTrue(injectable("String role = uri.getQueryParameter(\"role\");\n"
				+ "if (\"admin\".equals(role)) { grantAdmin(); }"),
				"the canonical lowercase \"admin\" form must still fire");
	}
}
