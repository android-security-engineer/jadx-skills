package jadx.ai.cli.commands;

import java.util.regex.Matcher;
import java.util.regex.Pattern;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;

/**
 * Guards the 40th audit dimension in {@link CryptographicMisuseScanCommand}: the field-indirect
 * MD5/SHA-1 fallback. jadx does NOT inline a {@code static final String ALGO = "MD5"} constant into
 * the {@code MessageDigest.getInstance(...)} call site — it keeps the field reference
 * {@code getInstance(ALGO)} on the call line and the {@code "MD5"} literal on the field declaration
 * line (verified vs real javac&#8594;d8&#8594;jadx:
 * {@code MessageDigest.getInstance(ALGO)} keeps the field reference, {@code "MD5"} stays on the field
 * line). The per-line {@code MD5_SECURITY}/{@code SHA1_SECURITY} arms (which need the algorithm
 * literal on the {@code getInstance} line) missed this form entirely — a silent HIGH FN (MD5/SHA-1
 * used for security via a constant). Recovered by {@link CryptographicMisuseScanCommand#MSGDIGEST_INSTANCE_ARG}
 * (captures the {@code getInstance(...)} argument name) paired with a check that the SAME name is
 * assigned a weak-algorithm literal. The name-binding means a class with an UNRELATED {@code "MD5"}
 * string (e.g. a log message) does NOT fire.
 */
class CryptographicMisuseWeakHashFieldIndirectTest {

	private static final Pattern INSTANCE_ARG = CryptographicMisuseScanCommand.MSGDIGEST_INSTANCE_ARG;

	/**
	 * Mirrors the field-indirect fallback in {@code execute}: capture the {@code getInstance(...)}
	 * argument, then check whether that SAME name is assigned a weak-algorithm literal. Returns the
	 * algorithm string ("MD5"/"SHA-1"/"SHA1") if the binding resolves to a weak algo, null otherwise.
	 */
	private static String fieldIndirectWeakHash(String code) {
		Matcher im = INSTANCE_ARG.matcher(code);
		while (im.find()) {
			String argName = im.group(1);
			Pattern argAlgoLiteral = Pattern.compile(
					"\\b" + Pattern.quote(argName) + "\\s*=\\s*\"(?:MD5|SHA-1|SHA1)\"");
			if (argAlgoLiteral.matcher(code).find()) {
				Pattern md5Field = Pattern.compile(
						"\\b" + Pattern.quote(argName) + "\\s*=\\s*\"MD5\"");
				return md5Field.matcher(code).find() ? "MD5" : "SHA-1";
			}
		}
		return null;
	}

	// --- field-indirect weak-hash MUST fire (40th dim) ---

	@Test
	void md5FieldIndirectFires() {
		assertEquals("MD5", fieldIndirectWeakHash(
				"private static final String ALGO = \"MD5\";\n"
						+ "MessageDigest md = MessageDigest.getInstance(ALGO);"),
				"getInstance(ALGO) where ALGO is an \"MD5\" literal — field-indirect MD5 must fire "
						+ "(was a silent HIGH FN: the getInstance line had no \"MD5\" literal)");
	}

	@Test
	void sha1FieldIndirectFires() {
		assertEquals("SHA-1", fieldIndirectWeakHash(
				"private static final String DIGEST_ALGO = \"SHA-1\";\n"
						+ "return MessageDigest.getInstance(DIGEST_ALGO).digest(input.getBytes());"),
				"getInstance(DIGEST_ALGO) where DIGEST_ALGO is a \"SHA-1\" literal must fire");
	}

	@Test
	void sha1NoDashFieldIndirectFires() {
		assertEquals("SHA-1", fieldIndirectWeakHash(
				"private static final String A = \"SHA1\";\n"
						+ "MessageDigest.getInstance(A);"),
				"getInstance(A) where A is a \"SHA1\" (no dash) literal must fire");
	}

	// --- FP guard: unrelated weak-algo strings MUST NOT fire ---

	@Test
	void unrelatedMd5LogMessageDoesNotFire() {
		assertNull(fieldIndirectWeakHash(
				"private static final String LOG_MSG = \"MD5 verify failed\";\n"
						+ "private static final String ALGO = \"SHA-256\";\n"
						+ "MessageDigest md = MessageDigest.getInstance(ALGO);\n"
						+ "System.out.println(LOG_MSG);"),
				"a class whose getInstance arg is SHA-256 but which has an UNRELATED \"MD5\" log message "
						+ "must NOT fire — the name-binding requires the weak literal to be the getInstance arg");
	}

	@Test
	void safeAlgoFieldDoesNotFire() {
		assertNull(fieldIndirectWeakHash(
				"private static final String ALGO = \"SHA-256\";\n"
						+ "MessageDigest.getInstance(ALGO);"),
				"a SHA-256 getInstance arg must NOT fire");
	}

	@Test
	void noGetInstanceCallDoesNotFire() {
		assertNull(fieldIndirectWeakHash(
				"private static final String ALGO = \"MD5\";\n"
						+ "System.out.println(ALGO);"),
				"an \"MD5\" literal with no MessageDigest.getInstance(...) call must NOT fire");
	}

	// --- inline form is NOT field-indirect (per-line arm handles it) ---

	@Test
	void inlineMd5LiteralIsNotFieldIndirect() {
		assertNull(fieldIndirectWeakHash(
				"MessageDigest.getInstance(\"MD5\");"),
				"the inline-literal form is matched by the per-line MD5_SECURITY arm, not the field-indirect "
						+ "fallback (no identifier argument to capture)");
	}
}
