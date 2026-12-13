package jadx.ai.cli.commands;

import java.util.regex.Pattern;

import org.junit.jupiter.api.Test;

import jadx.ai.cli.util.CodeScanUtil;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Guards the 81st audit dimension (string-literal-FP family, 14th candidate, FP subtype, mixed-rule split):
 * {@link InsecureApiScanCommand}'s {@code device_identifier} rule used bare {@code .matcher(line).find()} over
 * {@link InsecureApiScanCommand#DEVICE_ID_REGEX}, so the bare {@code ANDROID_ID} identifier arm matched inside
 * a STRING LITERAL — FP'ing a {@code device_identifier}/medium finding where NO real device-id read exists.
 *
 * <p><b>Root cause.</b> jadx preserves string-literal values (verified vs real javac→d8→jadx). A class with
 * NO real device-identifier API but carrying a note string {@code "avoid ANDROID_ID / getDeviceId for
 * tracking; use advertising id"} satisfied {@code DEVICE_ID_REGEX}'s bare {@code ANDROID_ID} arm (the token
 * matched inside the string) → {@code device_identifier}/medium FP'd on the string-literal line. Verified vs
 * paired probe/ctrl: identical class body (no real device-id read), only the doc string differed — the probe
 * (doc string with {@code ANDROID_ID}) reported {@code device_identifier}/medium (FP); the ctrl (clean doc)
 * reported nothing. Same FP shape as command-injection 68th / serialization 70th / unsafe-encryption 80th.
 *
 * <p><b>Subtlety (why the rule was SPLIT, not made codeSink wholesale).</b> {@code DEVICE_ID_REGEX} is a
 * MIXED rule: the {@code ANDROID_ID} identifier arm is CODE-form (should be codeSink), but the
 * {@code Settings\\.Secure\\.getString.*android_id} arm keys on the string-literal VALUE {@code "android_id"}
 * — real {@code Settings.Secure.ANDROID_ID} (a {@code static final String}) FOLDS to {@code "android_id"} in
 * the decompiled output (verified vs real javac→d8→jadx), so that arm MUST stay plain find or the folded
 * value is stripped and a real read FNs (same algorithm-string-value trap as unsafe-encryption DES_USAGE
 * 80th / command-injection SHELL/SU 68th). Fix: {@code device_identifier} is split into two same-kind rules
 * — {@link InsecureApiScanCommand#DEVICE_ID_CODE_REGEX} (codeSink=true) and
 * {@link InsecureApiScanCommand#DEVICE_ID_STRING_VALUE_REGEX} (codeSink=false); reportedKinds dedupes the kind.
 */
class InsecureApiDeviceIdStringLiteralFpTest {

	private static final Pattern DEVICE_ID_CODE = Pattern.compile(InsecureApiScanCommand.DEVICE_ID_CODE_REGEX);
	private static final Pattern DEVICE_ID_STRING_VALUE =
			Pattern.compile(InsecureApiScanCommand.DEVICE_ID_STRING_VALUE_REGEX);

	// --- CODE arm: bare ANDROID_ID / getDeviceId in a string literal must NOT fire (FP fix) ---

	@Test
	void androidIdInDocStringDoesNotFireCodeArm() {
		assertFalse(CodeScanUtil.sinkOutsideStringLiteral(
				"private static final String NOTE = \"avoid ANDROID_ID / getDeviceId for tracking\";",
				DEVICE_ID_CODE),
				"a doc-string ANDROID_ID mention must NOT fire device_identifier (was a medium FP)");
	}

	@Test
	void getDeviceIdInDocStringDoesNotFireCodeArm() {
		assertFalse(CodeScanUtil.sinkOutsideStringLiteral(
				"String note = \"call tm.getDeviceId() to get the imei\";", DEVICE_ID_CODE),
				"a doc-string getDeviceId mention must NOT fire device_identifier");
	}

	@Test
	void buildSerialInDocStringDoesNotFireCodeArm() {
		assertFalse(CodeScanUtil.sinkOutsideStringLiteral(
				"String note = \"Build.SERIAL is deprecated since API 26\";", DEVICE_ID_CODE),
				"a doc-string Build.SERIAL mention must NOT fire device_identifier");
	}

	// --- CODE arm: a real device-id call / identifier in CODE still fires (no regression) ---

	@Test
	void realGetDeviceIdCallFiresCodeArm() {
		assertTrue(CodeScanUtil.sinkOutsideStringLiteral("String id = telephonyManager.getDeviceId();",
				DEVICE_ID_CODE),
				"a real getDeviceId() call must fire device_identifier (in code)");
	}

	@Test
	void realGetImeiCallFiresCodeArm() {
		assertTrue(CodeScanUtil.sinkOutsideStringLiteral("String imei = tm.getImei();", DEVICE_ID_CODE),
				"a real getImei() call must fire device_identifier (in code)");
	}

	@Test
	void realBuildGetSerialCallFiresCodeArm() {
		assertTrue(CodeScanUtil.sinkOutsideStringLiteral("String serial = Build.getSerial();", DEVICE_ID_CODE),
				"a real Build.getSerial() call must fire device_identifier (in code)");
	}

	@Test
	void realMediaDrmWidevineFiresCodeArm() {
		assertTrue(CodeScanUtil.sinkOutsideStringLiteral(
				"byte[] id = mediaDrm.getWidevineDeviceId();", DEVICE_ID_CODE),
				"a real getWidevineDeviceId() call must fire device_identifier (in code)");
	}

	// --- string-VALUE arm: the folded "android_id" MUST stay plain find (FN trap) ---

	@Test
	void foldedAndroidIdStringRequiresPlainFind() {
		// Real Settings.Secure.ANDROID_ID decompiles as Settings.Secure.getString(cr, "android_id") — the
		// "android_id" is a string-literal VALUE. The string-value arm (plain find) MUST match it; a codeSink
		// arm would strip the string and FN it.
		String decompiled = "return Settings.Secure.getString(context.getContentResolver(), \"android_id\");";
		assertTrue(DEVICE_ID_STRING_VALUE.matcher(decompiled).find(),
				"the string-value arm (plain find) must match the folded \"android_id\"");
		assertFalse(CodeScanUtil.sinkOutsideStringLiteral(decompiled, DEVICE_ID_STRING_VALUE),
				"if the string-value arm were codeSink, stripping strings would FN a real ANDROID_ID read — "
						+ "proving it MUST stay plain find");
	}

	// --- A doc string mentioning "android_id" (lowercase, the value) does not FP via the CODE arm ---

	@Test
	void androidIdValueInDocStringDoesNotFireCodeArm() {
		// The CODE arm's bare ANDROID_ID (uppercase identifier) must NOT match the lowercase "android_id"
		// value in a doc string. (The string-value arm would match it via plain find, but only if the line
		// also has Settings.Secure.getString — a doc string alone won't.)
		assertFalse(CodeScanUtil.sinkOutsideStringLiteral(
				"String note = \"the android_id value identifies the device\";", DEVICE_ID_CODE),
				"a doc-string \"android_id\" value must NOT fire the CODE arm (bare ANDROID_ID is case-sensitive)");
	}

	// --- Null / edge robustness ---

	@Test
	void nullOrEmptyDoesNotFire() {
		assertFalse(CodeScanUtil.sinkOutsideStringLiteral(null, DEVICE_ID_CODE),
				"null line must not fire (robustness)");
		assertFalse(CodeScanUtil.sinkOutsideStringLiteral("", DEVICE_ID_CODE),
				"empty line must not fire");
		assertFalse(CodeScanUtil.sinkOutsideStringLiteral("int x = 1;", DEVICE_ID_CODE),
				"a line with no device-id API must not fire");
	}
}
