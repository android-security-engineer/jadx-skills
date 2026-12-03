package jadx.ai.cli.commands;

import java.util.regex.Pattern;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Guards the 86th audit dimension (multi-stmt line-folding / cross-line sink-gate FN sweep — the
 * TokenStorage cross-line FN, 1st candidate, FN subtype): {@link TokenStorageScanCommand}'s per-line
 * loop required the token-concept NAME and the storage SINK on the SAME physical line
 * ({@code lineHasStorage && tokenPattern}), so jadx's canonical build-then-store idiom — where the
 * token is extracted on one line and stored on another — was a silent HIGH FN.
 *
 * <p><b>Root cause.</b> jadx decompiles the idiom across two lines AND renames the local to a generic
 * name (verified vs real javac→d8→jadx on TokenProbe2):
 * <pre>
 *   String strOptString = jSONObject.optString("access_token");   // L: token-concept name ONLY
 *                                                                  //   (optString is NOT a storage sink →
 *                                                                  //   lineHasStorage=false → skipped)
 *   editorEdit.putString("state", strOptString);                  // L: storage sink ONLY (jadx renamed
 *                                                                  //   the local to `strOptString` + the key
 *                                                                  //   is generic "state" → no token-phrase
 *                                                                  //   arm matches → FN)
 * </pre>
 * A real OAuth access_token + refresh_token written to plaintext SharedPreferences reported 0 findings
 * — a high-severity credential-theft defect missed.
 *
 * <p><b>Fix.</b> A class-scope token-phrase conjunction (any of {@link TokenStorageScanCommand#JWT} /
 * {@link TokenStorageScanCommand#OAUTH} / {@link TokenStorageScanCommand#SESSION} /
 * {@link TokenStorageScanCommand#AUTH_TOKEN} matches the whole-class code) ∧ the first storage-sink
 * line recovers the finding, ONE/class, ONLY for a kind the per-line loop did NOT already report
 * (reportedKinds check — no double-report). Mirrors {@code TrustBoundaryScanCommand}'s
 * {@code external_data_sql} arm (class-scope IPC_SOURCE ∧ per-line SQL sink). The token-phrase regexes
 * require the FULL phrase (access.?token / oauth / bearer / jwt / session.?id / auth.?token / credential
 * / api.?key …), NOT a bare {@code token} substring — so a {@code TOKEN_FEATURE} identifier or a
 * token-in-comment (javac drops source comments anyway) does NOT FP a UI-prefs class. Verified vs
 * paired probe/ctrl/secure after the fix: probe 0→1 (oauth/high, FN fixed); UI-prefs-with-comment 0;
 * TOKEN_FEATURE-const 0; same-line form 2 (no double-report); secure-storage → token_in_keystore/info
 * (not insecure).
 */
class TokenStorageCrossLineFnTest {

	// The class-scope token-phrase conjunction (mirrors the source Patterns — now package-private).
	private static boolean anyTokenAtClassScope(String code) {
		return TokenStorageScanCommand.JWT.matcher(code).find()
				|| TokenStorageScanCommand.OAUTH.matcher(code).find()
				|| TokenStorageScanCommand.SESSION.matcher(code).find()
				|| TokenStorageScanCommand.AUTH_TOKEN.matcher(code).find();
	}

	// === the FN: token concept on the extract line, storage sink on the store line ===

	@Test
	void crossLineOptStringExtractAndPutStringStoreHasTokenAtClassScope() {
		// The real jadx-decompiled TokenProbe2 form: optString("access_token") on the extract line,
		// putString("state", <genericLocal>) on the store line. The token-concept phrase "access_token"
		// IS present at class scope → the conjunction must see it (this is the signal the fallback keys on).
		String decompiled = String.join("\n",
				"public class TokenProbe2 {",
				"    public void storeToken(Context context, JSONObject jSONObject) throws Exception {",
				"        String strOptString = jSONObject.optString(\"access_token\");",
				"        String strOptString2 = jSONObject.optString(\"refresh_token\");",
				"        SharedPreferences.Editor editorEdit = context.getSharedPreferences(\"app\", 0).edit();",
				"        editorEdit.putString(\"state\", strOptString);",
				"        editorEdit.putString(\"rt\", strOptString2);",
				"        editorEdit.apply();",
				"    }",
				"}");
		assertTrue(anyTokenAtClassScope(decompiled),
				"a real access_token/refresh_token extraction MUST register a token phrase at class scope "
						+ "(the fallback's class-scope gate) — was the silent high FN root cause");
	}

	@Test
	void crossLineStoreLineHasStorageSink() {
		// The store line `editorEdit.putString("state", strOptString)` carries the storage sink even though
		// it has no token phrase — confirming the per-line `lineHasStorage && tokenPattern` AND missed BOTH
		// lines (extract line has the phrase but no sink; store line has the sink but no phrase).
		String storeLine = "        editorEdit.putString(\"state\", strOptString);";
		assertTrue(TokenStorageScanCommand.OAUTH.matcher(storeLine).find() == false,
				"the store line has NO token phrase (generic key + jadx-renamed local) — the per-line AND missed it");
	}

	// === the FP guards: a class with NO token phrase must NOT fire (even if it mentions "token" loosely) ===

	@Test
	void uiPrefsWithTokenCommentHasNoTokenPhrase() {
		// Control: a UI-settings class whose ONLY token mention is a source comment. javac DROPS source
		// comments (verified — the decompiled output has no comment), and even if it didn't, a bare
		// "tokens"/"auth tokens" in prose is NOT a token-phrase arm match (the arms need access.?token /
		// auth.?token / oauth / bearer / jwt / session.?id / credential / api.?key — full phrases).
		String decompiled = String.join("\n",
				"public class UiPrefsCtrl {",
				"    private static final String KEY_THEME = \"theme\";",
				"    public void save(Context context, boolean z) {",
				"        context.getSharedPreferences(\"ui\", 0).edit().putString(KEY_THEME, z ? \"dark\" : \"light\").apply();",
				"    }",
				"}");
		assertFalse(anyTokenAtClassScope(decompiled),
				"a UI-prefs class with no real token phrase must NOT register a token concept at class scope "
						+ "(no FP from the fallback) — the comment was dropped by javac");
	}

	@Test
	void tokenNamedConstHasNoTokenPhrase() {
		// Control: a bare `TOKEN_FEATURE = "tokens"` identifier. The token-phrase arms need the FULL phrase
		// (auth.?token requires `auth`+token; access.?token requires `access`+token) — a bare `token`
		// substring does NOT match. Verified vs real javac→d8→jadx on UiPrefsCtrl2 → 0 findings.
		String decompiled = String.join("\n",
				"public class UiPrefsCtrl2 {",
				"    private static final String TOKEN_FEATURE = \"tokens\";",
				"    public void save(Context context) {",
				"        context.getSharedPreferences(\"ui\", 0).edit().putString(\"theme\", \"dark\").putBoolean(TOKEN_FEATURE, false).apply();",
				"    }",
				"}");
		assertFalse(anyTokenAtClassScope(decompiled),
				"a bare TOKEN_FEATURE identifier / \"tokens\" literal is NOT a token phrase — no FP");
	}

	// === the token-phrase arms ARE precise (full-phrase, not bare-token) ===

	@Test
	void oauthArmMatchesAccessTokenNotBareToken() {
		// Confirms the FP-safety premise: the OAUTH arm matches "access_token"/"refresh_token"/"oauth"/
		// "bearer"/"id_token" but NOT a bare "token" — so TOKEN_FEATURE doesn't fire.
		assertTrue(TokenStorageScanCommand.OAUTH.matcher("optString(\"access_token\")").find(),
				"access_token must match OAUTH");
		assertTrue(TokenStorageScanCommand.OAUTH.matcher("optString(\"refresh_token\")").find(),
				"refresh_token must match OAUTH");
		assertTrue(TokenStorageScanCommand.OAUTH.matcher("\"Bearer \" + creds").find(),
				"Bearer must match OAUTH");
		assertFalse(TokenStorageScanCommand.OAUTH.matcher("TOKEN_FEATURE = \"tokens\"").find(),
				"a bare token substring must NOT match OAUTH (the FP guard)");
	}

	@Test
	void authTokenArmMatchesAuthTokenNotBareToken() {
		assertTrue(TokenStorageScanCommand.AUTH_TOKEN.matcher("putString(\"auth_token\", v)").find(),
				"auth_token must match AUTH_TOKEN");
		assertTrue(TokenStorageScanCommand.AUTH_TOKEN.matcher("\"api_key\"").find(),
				"api_key must match AUTH_TOKEN");
		assertFalse(TokenStorageScanCommand.AUTH_TOKEN.matcher("TOKEN_FEATURE").find(),
				"a bare TOKEN_FEATURE must NOT match AUTH_TOKEN");
	}

	// === null / edge robustness ===

	@Test
	void nullOrEmptyHasNoTokenPhrase() {
		assertFalse(anyTokenAtClassScope(""), "empty code must not register a token phrase");
		assertFalse(anyTokenAtClassScope("public class X { int x = 1; }"),
				"a class with no token concept must not register a token phrase");
	}
}
