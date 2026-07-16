package jadx.ai.cli.commands;

import java.util.regex.Pattern;

import org.junit.jupiter.api.Test;

import jadx.ai.cli.util.CodeScanUtil;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Guards the 84th audit dimension (string-literal-FP family, 16th candidate, FP subtype, mixed-rule):
 * {@link FirebaseScanCommand}'s `firebase_product` rule used bare {@code r.pattern.matcher(line).find()},
 * so the product class-name identifiers ({@code FirebaseDatabase}/{@code FirebaseAuth}/
 * {@code FirebaseApp}/…) matched inside a STRING LITERAL — FP'ing a {@code firebase_product} finding AND
 * polluting the {@code products} inventory TreeSet where NO real Firebase product is used.
 *
 * <p><b>Root cause.</b> jadx preserves string-literal values (verified vs real javac→d8→jadx). A class with
 * NO real Firebase usage but doc strings like {@code "This helper wraps FirebaseDatabase calls"} /
 * {@code "replaced FirebaseFirestore with something"} / {@code "FirebaseApp should be initialized"} (each
 * preserved verbatim) satisfied the {@code firebase_product} arm (the class-name token matched inside the
 * string) → 5 {@code firebase_product} findings FP'd AND 5 spurious entries were added to {@code products}.
 * Verified vs paired probe/ctrl: identical class body (no real usage, but the {@code FIREBASE_MARKER} gate
 * admits it via the bare {@code Firebase} substring in a doc string), only the doc strings differed — the
 * probe (doc strings with product names) reported 5 FP + products=[5]; the ctrl (reworded doc strings) 0.
 *
 * <p><b>Fix.</b> The {@link FirebaseScanCommand.Rule} inner class gains a {@code boolean codeSink} flag +
 * {@code match(line)} helper routing codeSink=true rules through
 * {@link CodeScanUtil#sinkOutsideStringLiteral} (returning null if the only match is inside a string);
 * codeSink=false (default) keeps plain {@code .find()}. {@code firebase_product} → codeSink=true: a real
 * Firebase product is used via a CODE identifier (type ref / {@code new X()} / {@code X.getInstance()}),
 * NEVER via a string literal — the string-literal mention is always a doc/comment. The 4 VALUE rules
 * ({@code firebase_database} URL, {@code firebase_storage} gs:///*.appspot.com, {@code google_api_key}
 * AIza…, {@code firebase_app_id} 1:NN:android:HH) STAY codeSink=false: they key on a string-literal VALUE
 * (a real {@code String dbUrl = "https://x.firebaseio.com"} constant decompiles with the URL INSIDE the
 * string) — stripping strings would FN a real finding (same string-value trap as unsafe-encryption DES_USAGE
 * 80th / command-injection SHELL/SU 68th).
 */
class FirebaseProductStringLiteralFpTest {

	// The firebase_product CODE-form arm — exercised via its source regex (mirrors the Rule's Pattern).
	private static final Pattern FIREBASE_PRODUCT = Pattern.compile(
			"FirebaseDatabase|FirebaseFirestore|FirebaseStorage|FirebaseAuth|FirebaseMessaging|"
					+ "FirebaseRemoteConfig|FirebaseAnalytics|FirebaseCrashlytics|FirebaseFunctions|"
					+ "FirebaseInstanceId|FirebaseApp");

	// --- product class name in a doc string must NOT fire (FP fix) ---

	@Test
	void firebaseDatabaseInDocStringDoesNotFire() {
		assertFalse(CodeScanUtil.sinkOutsideStringLiteral(
				"private static final String DOC = \"This helper wraps FirebaseDatabase calls\";",
				FIREBASE_PRODUCT),
				"a doc-string FirebaseDatabase mention must NOT fire firebase_product (was an FP + spurious "
						+ "products inventory entry)");
	}

	@Test
	void firebaseFirestoreInDocStringDoesNotFire() {
		assertFalse(CodeScanUtil.sinkOutsideStringLiteral(
				"private static final String DOC = \"replaced FirebaseFirestore with something\";",
				FIREBASE_PRODUCT),
				"a doc-string FirebaseFirestore mention must NOT fire firebase_product");
	}

	@Test
	void firebaseAuthInDocStringDoesNotFire() {
		assertFalse(CodeScanUtil.sinkOutsideStringLiteral(
				"String note = \"FirebaseAuth is not used here\";", FIREBASE_PRODUCT),
				"a doc-string FirebaseAuth mention must NOT fire firebase_product");
	}

	@Test
	void firebaseCrashlyticsInDocStringDoesNotFire() {
		assertFalse(CodeScanUtil.sinkOutsideStringLiteral(
				"String note = \"see FirebaseCrashlytics docs\";", FIREBASE_PRODUCT),
				"a doc-string FirebaseCrashlytics mention must NOT fire firebase_product");
	}

	@Test
	void firebaseAppInDocStringDoesNotFire() {
		assertFalse(CodeScanUtil.sinkOutsideStringLiteral(
				"String note = \"FirebaseApp should be initialized\";", FIREBASE_PRODUCT),
				"a doc-string FirebaseApp mention must NOT fire firebase_product");
	}

	// --- a real product class name in CODE still fires (no regression) ---

	@Test
	void realNewFirebaseDatabaseFires() {
		assertTrue(CodeScanUtil.sinkOutsideStringLiteral(
				"return new FirebaseDatabase();", FIREBASE_PRODUCT),
				"a real `new FirebaseDatabase()` in code must fire firebase_product");
	}

	@Test
	void realReturnTypeFirebaseAuthFires() {
		assertTrue(CodeScanUtil.sinkOutsideStringLiteral(
				"public FirebaseAuth getAuth() {", FIREBASE_PRODUCT),
				"a real FirebaseAuth return type in code must fire firebase_product");
	}

	@Test
	void realFirebaseAppInitializeCallFires() {
		assertTrue(CodeScanUtil.sinkOutsideStringLiteral(
				"FirebaseApp.initializeApp(this);", FIREBASE_PRODUCT),
				"a real FirebaseApp.initializeApp() call in code must fire firebase_product");
	}

	@Test
	void realFirebaseDatabaseGetInstanceFires() {
		assertTrue(CodeScanUtil.sinkOutsideStringLiteral(
				"FirebaseDatabase db = FirebaseDatabase.getInstance();", FIREBASE_PRODUCT),
				"a real FirebaseDatabase.getInstance() call in code must fire firebase_product");
	}

	// --- a product name in a doc string AND a real code usage on the SAME line still fires (CODE span) ---

	@Test
	void realCodeUsageWithDocStringMentionSameLineFires() {
		// Even when the line ALSO mentions the token inside a string literal, a real code reference on the
		// same line must still fire — the CODE-span walker finds the code occurrence.
		assertTrue(CodeScanUtil.sinkOutsideStringLiteral(
				"FirebaseDatabase db = FirebaseDatabase.getInstance(\"uses FirebaseDatabase\");",
				FIREBASE_PRODUCT),
				"a real FirebaseDatabase code usage must fire even if the token also appears in a string on the "
						+ "same line");
	}

	// --- string-VALUE rules (firebase_database URL) MUST stay plain find (FN trap) ---

	@Test
	void firebaseDatabaseUrlStringRequiresPlainFind() {
		// A real String dbUrl = "https://x.firebaseio.com/" decompiles with the URL INSIDE the string literal.
		// The firebase_database rule (plain find) MUST match it; sinkOutsideStringLiteral would strip the
		// string and FN a real Realtime DB URL (the string-value trap from command-injection 68th /
		// unsafe-encryption 80th).
		Pattern firebaseDatabase = Pattern.compile(
				"(https?://[a-zA-Z0-9.\\-]+\\.(?:firebaseio\\.com|firebasedatabase\\.app)[^\\s\"'<>]*)");
		String decompiled = "String dbUrl = \"https://my-proj.firebaseio.com/\";";
		assertTrue(firebaseDatabase.matcher(decompiled).find(),
				"firebase_database (plain find) must match the URL inside the string literal of a real constant");
		assertFalse(CodeScanUtil.sinkOutsideStringLiteral(decompiled, firebaseDatabase),
				"if firebase_database were codeSink, stripping strings would FN a real DB URL — proving it "
						+ "MUST stay plain find");
	}

	@Test
	void googleApiKeyStringRequiresPlainFind() {
		Pattern googleApiKey = Pattern.compile("(AIza[0-9A-Za-z_\\-]{35})");
		String decompiled = "String key = \"AIzaSyB-1234567890abcdefghijklmnopqrstuv_-X\";";
		assertTrue(googleApiKey.matcher(decompiled).find(),
				"google_api_key (plain find) must match the AIza key inside the string literal of a real constant");
		assertFalse(CodeScanUtil.sinkOutsideStringLiteral(decompiled, googleApiKey),
				"if google_api_key were codeSink, stripping strings would FN a real API key — proving it MUST "
						+ "stay plain find");
	}

	// --- Null / edge robustness ---

	@Test
	void nullOrEmptyDoesNotFire() {
		assertFalse(CodeScanUtil.sinkOutsideStringLiteral(null, FIREBASE_PRODUCT),
				"null line must not fire (robustness)");
		assertFalse(CodeScanUtil.sinkOutsideStringLiteral("", FIREBASE_PRODUCT),
				"empty line must not fire");
		assertFalse(CodeScanUtil.sinkOutsideStringLiteral("int x = 1;", FIREBASE_PRODUCT),
				"a line with no Firebase product must not fire");
	}
}
