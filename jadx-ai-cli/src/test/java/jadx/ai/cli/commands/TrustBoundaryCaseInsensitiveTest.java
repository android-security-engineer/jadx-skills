package jadx.ai.cli.commands;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Guards the 39th audit dimension in {@link TrustBoundaryScanCommand#INTENT_AUTH}: the Intent
 * extra-NAME literal is a DEVELOPER-named string, so its case is unpredictable. A case-sensitive
 * match missed {@code getBooleanExtra("IsAdmin", false)} / {@code "IS_ROOT"} / {@code "AUTH_LEVEL"}
 * entirely — a silent HIGH FN on a privilege-escalation sink (verified: TrustBoundaryCaseProbe with
 * only mixed-case keys reported ZERO). {@code (?i)} admits any case variant; the match is anchored to
 * the FULL quoted literal {@code "…keyword…"}, so {@code (?i)} matches case variants of the EXACT
 * keyword, not substrings ({@code "isAdministrator"} ≠ {@code "isAdmin"} — no FP). Verified against
 * real javac&#8594;d8&#8594;jadx output.
 */
class TrustBoundaryCaseInsensitiveTest {

	private static final java.util.regex.Pattern INTENT_AUTH = TrustBoundaryScanCommand.INTENT_AUTH;

	// --- case variants of auth extra names MUST fire (39th dim) ---

	@Test
	void isAdminPascalCaseBooleanExtraFires() {
		assertTrue(INTENT_AUTH.matcher(
				"if (getIntent().getBooleanExtra(\"IsAdmin\", false)) { enterAdmin(); }").find(),
				"getBooleanExtra(\"IsAdmin\", ...) — a PascalCase auth key — must fire (was a silent HIGH FN)");
	}

	@Test
	void isRootScreamingBooleanExtraFires() {
		assertTrue(INTENT_AUTH.matcher(
				"getIntent().getBooleanExtra(\"IS_ROOT\", false);").find(),
				"getBooleanExtra(\"IS_ROOT\", ...) must fire");
	}

	@Test
	void authLevelStringExtraFires() {
		assertTrue(INTENT_AUTH.matcher(
				"String lvl = getIntent().getStringExtra(\"AUTH_LEVEL\");").find(),
				"getStringExtra(\"AUTH_LEVEL\") must fire");
	}

	@Test
	void rolePascalCaseIntExtraFires() {
		assertTrue(INTENT_AUTH.matcher(
				"int r = getIntent().getIntExtra(\"Role\", 0);").find(),
				"getIntExtra(\"Role\", ...) must fire");
	}

	@Test
	void privilegeBundleExtraFires() {
		assertTrue(INTENT_AUTH.matcher(
				"intent.getBundleExtra(\"Privilege\");").find(),
				"getBundleExtra(\"Privilege\") must fire");
	}

	// --- FP guard: non-auth extra names MUST NOT fire, regardless of case ---

	@Test
	void debugTitleCaseDoesNotFire() {
		assertFalse(INTENT_AUTH.matcher(
				"getIntent().getBooleanExtra(\"Debug\", false);").find(),
				"a PascalCase non-auth \"Debug\" extra must NOT fire");
	}

	@Test
	void isAdministratorDoesNotFire() {
		assertFalse(INTENT_AUTH.matcher(
				"getIntent().getBooleanExtra(\"isAdministrator\", false);").find(),
				"\"isAdministrator\" is a substring extension of \"isAdmin\" but a DIFFERENT literal — "
						+ "full-quote anchoring must reject it (no substring FP from (?i))");
	}

	@Test
	void titleExtraDoesNotFire() {
		assertFalse(INTENT_AUTH.matcher(
				"getIntent().getStringExtra(\"TITLE\");").find(),
				"a SCREAMING non-auth \"TITLE\" extra must NOT fire");
	}

	@Test
	void administratorFullWordDoesNotFire() {
		assertFalse(INTENT_AUTH.matcher(
				"getIntent().getStringExtra(\"Administrator\");").find(),
				"\"Administrator\" ≠ \"admin\" — full-quote anchoring must reject it");
	}

	// --- lowercase canonical forms still fire (regression guard) ---

	@Test
	void isAdminLowerCaseStillFires() {
		assertTrue(INTENT_AUTH.matcher(
				"getIntent().getBooleanExtra(\"isAdmin\", false);").find(),
				"the canonical lowercase \"isAdmin\" form must still fire");
	}
}
