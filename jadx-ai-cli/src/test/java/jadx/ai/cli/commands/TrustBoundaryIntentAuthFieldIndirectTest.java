package jadx.ai.cli.commands;

import java.util.HashSet;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Guards the 41st audit dimension in {@link TrustBoundaryScanCommand}: the field-indirect
 * {@code intent_auth_decision} fallback. jadx does NOT inline a {@code static final String} constant
 * into an Intent-extra getter call site — it keeps the field reference
 * {@code getBooleanExtra(KEY_IS_ADMIN, false)} on the call line and the {@code "isAdmin"} literal on the
 * field declaration line (verified vs real javac&#8594;d8&#8594;jadx). The per-line {@link TrustBoundaryScanCommand#INTENT_AUTH}
 * arms (which need the sensitive keyword inside the quoted literal on the getter line) missed this form
 * entirely — a silent HIGH FN (a privilege-escalation extra whose key is externalized to a constant, a
 * production-code norm). Recovered by {@link TrustBoundaryScanCommand#INTENT_EXTRA_ARG} (captures the
 * getter argument name) paired with a check that the SAME name is assigned a sensitive keyword literal.
 * The name-binding preserves the FP guard (the literal must be the very key passed to the getter).
 */
class TrustBoundaryIntentAuthFieldIndirectTest {

	private static final Pattern EXTRA_ARG = TrustBoundaryScanCommand.INTENT_EXTRA_ARG;
	private static final Set<String> KEYWORDS = TrustBoundaryScanCommand.AUTH_EXTRA_KEYWORDS;

	/**
	 * Mirrors the field-indirect fallback in {@code execute}: capture the getter argument, then check
	 * whether that SAME name is assigned a sensitive keyword literal. Returns true iff a getter argument
	 * resolves to a sensitive auth keyword (the field-indirect intent_auth_decision signal).
	 */
	private static boolean fieldIndirectAuthDecision(String code) {
		Matcher em = EXTRA_ARG.matcher(code);
		while (em.find()) {
			String argName = em.group(1);
			Pattern argKeyLiteral = Pattern.compile(
					"\\b" + Pattern.quote(argName) + "\\s*=\\s*\"([^\"]+)\"");
			Matcher km = argKeyLiteral.matcher(code);
			if (km.find() && KEYWORDS.contains(km.group(1).toLowerCase())) {
				return true;
			}
		}
		return false;
	}

	// --- field-indirect auth extra MUST fire (41st dim) ---

	@Test
	void isAdminKeyFieldIndirectBooleanExtraFires() {
		assertTrue(fieldIndirectAuthDecision(
				"private static final String KEY_IS_ADMIN = \"isAdmin\";\n"
						+ "if (getIntent().getBooleanExtra(KEY_IS_ADMIN, false)) { enterAdmin(); }"),
				"getBooleanExtra(KEY_IS_ADMIN) where KEY_IS_ADMIN is an \"isAdmin\" literal — field-indirect "
						+ "auth decision must fire (was a silent HIGH FN: the getter line had no \"isAdmin\" literal)");
	}

	@Test
	void roleKeyFieldIndirectStringExtraFires() {
		assertTrue(fieldIndirectAuthDecision(
				"private static final String KEY = \"role\";\n"
						+ "String r = getIntent().getStringExtra(KEY);"),
				"getStringExtra(KEY) where KEY is a \"role\" literal must fire");
	}

	@Test
	void isRootFieldIndirectIntExtraFires() {
		assertTrue(fieldIndirectAuthDecision(
				"private static final String K = \"isRoot\";\n"
						+ "int v = getIntent().getIntExtra(K, 0);"),
				"getIntExtra(K) where K is an \"isRoot\" literal must fire");
	}

	@Test
	void permissionFieldIndirectBundleExtraFires() {
		assertTrue(fieldIndirectAuthDecision(
				"private static final String B = \"permission\";\n"
						+ "intent.getBundleExtra(B);"),
				"getBundleExtra(B) where B is a \"permission\" literal must fire");
	}

	// --- FP guard: non-auth extra + unrelated sensitive substring MUST NOT fire ---

	@Test
	void debugKeyFieldIndirectDoesNotFire() {
		assertFalse(fieldIndirectAuthDecision(
				"private static final String KEY_DEBUG = \"debug\";\n"
						+ "if (getIntent().getBooleanExtra(KEY_DEBUG, false)) { enableLogging(); }"),
				"a non-auth \"debug\" extra key externalized to a constant must NOT fire");
	}

	@Test
	void isAdminSubstringInUnrelatedFieldDoesNotFire() {
		assertFalse(fieldIndirectAuthDecision(
				"private static final String KEY_DEBUG = \"debug\";\n"
						+ "private static final String LOG_TAG = \"isAdminCheck\";\n"
						+ "if (getIntent().getBooleanExtra(KEY_DEBUG, false)) { enableLogging(); }\n"
						+ "System.out.println(LOG_TAG);"),
				"an UNRELATED \"isAdminCheck\" literal (not the getter arg's value) must NOT fire — "
						+ "the name-binding requires the sensitive literal to be the very value passed "
						+ "to the getter, and the keyword match is full-word exact (isAdminCheck ≠ isAdmin)");
	}

	@Test
	void isAdministratorFullWordDoesNotFire() {
		assertFalse(fieldIndirectAuthDecision(
				"private static final String K = \"isAdministrator\";\n"
						+ "getIntent().getBooleanExtra(K, false);"),
				"\"isAdministrator\" ≠ \"isAdmin\" — full-word keyword set match must reject it");
	}

	// --- inline form is NOT field-indirect (per-line arm handles it) ---

	@Test
	void inlineIsAdminLiteralIsNotFieldIndirect() {
		assertFalse(fieldIndirectAuthDecision(
				"if (getIntent().getBooleanExtra(\"isAdmin\", false)) { enterAdmin(); }"),
				"the inline-literal form is matched by the per-line INTENT_AUTH arm, not the field-indirect "
						+ "fallback (no identifier argument to capture)");
	}

	// --- regression: lowercase canonical field form still fires ---

	@Test
	void lowercaseIsAdminFieldStillFires() {
		assertTrue(fieldIndirectAuthDecision(
				"static final String k = \"isAdmin\";\n"
						+ "getIntent().getBooleanExtra(k, false);"),
				"a lowercase-named field holding \"isAdmin\" must fire");
	}
}
