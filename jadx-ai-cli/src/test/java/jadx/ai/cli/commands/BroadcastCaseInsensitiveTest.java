package jadx.ai.cli.commands;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Guards the 39th audit dimension in {@link BroadcastScanCommand#BROADCAST_SENSITIVE} and
 * {@link BroadcastScanCommand#BROADCAST_SENSITIVE_SPLIT}: the credential extra-NAME literal is a
 * DEVELOPER-named string, so its case is unpredictable. A case-sensitive match missed
 * {@code putExtra("Password", ...)} / {@code "API_KEY"} / {@code "RefreshToken"} entirely — a silent
 * HIGH FN on a credential broadcast (verified: BroadcastCaseProbe2 with only mixed-case keys reported
 * NO {@code broadcast_sensitive_data}). {@code (?i)} admits any case variant; the FP guard is the
 * credential-NAME allowlist (password/apiKey/...), NOT case, so loosening case does not re-open the
 * {@code pref_key}/{@code authorize} FP (verified: BroadcastCaseProbe2 mixed-case + {@code pref_key}
 * still does not fire). Verified against real javac&#8594;d8&#8594;jadx output.
 */
class BroadcastCaseInsensitiveTest {

	private static final java.util.regex.Pattern SENSITIVE = BroadcastScanCommand.BROADCAST_SENSITIVE;
	private static final java.util.regex.Pattern SPLIT = BroadcastScanCommand.BROADCAST_SENSITIVE_SPLIT;

	// --- case variants of credential names MUST fire (39th dim) ---

	@Test
	void passwordTitleCaseCompactFires() {
		assertTrue(SENSITIVE.matcher(
				"sendBroadcast(new Intent(\"X\").putExtra(\"Password\", pwd));").find(),
				"putExtra(\"Password\", ...) — a title-case credential — must fire (was a silent HIGH FN)");
	}

	@Test
	void apiKeyScreamingSnakeSplitFires() {
		assertTrue(SENSITIVE.matcher(
				"i.putExtra(\"API_KEY\", k); ctx.sendBroadcast(i);").find(),
				"putExtra(\"API_KEY\", ...) on one line + sendBroadcast must fire");
	}

	@Test
	void refreshTokenPascalCaseCompactFires() {
		assertTrue(SENSITIVE.matcher(
				"sendBroadcast(intent.putExtra(\"RefreshToken\", tok));").find(),
				"putExtra(\"RefreshToken\", ...) must fire");
	}

	@Test
	void secretUpperCaseSplitFires() {
		assertTrue(SENSITIVE.matcher(
				"i.putExtra(\"SECRET\", s); ctx.sendBroadcast(i);").find(),
				"putExtra(\"SECRET\", ...) must fire");
	}

	// --- SPLIT cross-line form, case variants MUST fire (39th dim) ---

	@Test
	void passwordTitleCaseSplitAcrossLinesFires() {
		assertTrue(SPLIT.matcher(
				"i.putExtra(\"Password\", pwd);\nsendBroadcast(i);").find(),
				"cross-line putExtra(\"Password\") + sendBroadcast must fire");
	}

	@Test
	void apiKeyScreamingSnakeSplitAcrossLinesFires() {
		assertTrue(SPLIT.matcher(
				"intent.putExtra(\"API_KEY\", k);\nctx.sendBroadcast(intent);").find(),
				"cross-line putExtra(\"API_KEY\") + sendBroadcast must fire");
	}

	// --- FP guard: non-credential extra names MUST NOT fire, regardless of case ---

	@Test
	void prefKeyTitleCaseDoesNotFire() {
		assertFalse(SENSITIVE.matcher(
				"sendBroadcast(new Intent(\"X\").putExtra(\"Pref_Key\", v));").find(),
				"a mixed-case pref_key extra is NOT a credential — must NOT fire");
	}

	@Test
	void mapKeyScreamingDoesNotFire() {
		assertFalse(SENSITIVE.matcher(
				"i.putExtra(\"MAP_KEY\", k); ctx.sendBroadcast(i);").find(),
				"a SCREAMING_SNAKE map_key extra is NOT a credential — must NOT fire");
	}

	@Test
	void prefKeySplitTitleCaseDoesNotFire() {
		assertFalse(SPLIT.matcher(
				"i.putExtra(\"Pref_Key\", v);\nsendBroadcast(i);").find(),
				"cross-line pref_key (any case) must NOT fire");
	}

	// --- lowercase canonical forms still fire (regression guard) ---

	@Test
	void passwordLowerCaseCompactStillFires() {
		assertTrue(SENSITIVE.matcher(
				"sendBroadcast(new Intent(\"X\").putExtra(\"password\", pwd));").find(),
				"the canonical lowercase password form must still fire");
	}
}
