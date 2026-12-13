package jadx.ai.cli.commands;

import java.util.regex.Pattern;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Guards the 67th audit dimension in {@link NotificationListenerScanCommand}: the {@code notification_text_extract}
 * rule's {@code EXTRA_SUB_TEXT} identifier arm had NO matching literal arm, so the folded form
 * {@code "android.subText"} was a silent FN.
 *
 * <p><b>Root cause.</b> {@code Notification.EXTRA_*} are compile-time {@code static final String} constants whose
 * values DROP the {@code EXTRA_} prefix and fold to {@code "android.text"} / {@code "android.title"} /
 * {@code "android.bigText"} / {@code "android.subText"} / {@code "android.textLines"}. So
 * {@code extras.getCharSequence(Notification.EXTRA_SUB_TEXT)} decompiles to
 * {@code extras.getCharSequence("android.subText")} and the {@code EXTRA_SUB_TEXT} identifier never appears. The
 * rule carried the {@code EXTRA_SUB_TEXT} identifier arm but NO {@code "android\\.subText"} literal arm, and the
 * existing literal arms ({@code "android.text"}, {@code "android.title"}, {@code "android.bigText"}) do NOT appear
 * as substrings of {@code "android.subText"} → that line was a silent FN (the OTP/2FA exfiltration step on the
 * subText field went unreported). Verified vs real javac→d8→jadx: a probe {@code NListener} calling
 * {@code extras.getCharSequence(Notification.EXTRA_SUB_TEXT)} + {@code Notification.EXTRA_TEXT} decompiled to
 * {@code getCharSequence("android.subText")} + {@code getCharSequence("android.text")}; pre-fix the scan reported
 * {@code notification_text_extract} only on the {@code "android.text"} line (1 of 2 — the subText line was a FN);
 * post-fix both lines report.
 *
 * <p><b>Fix.</b> {@link NotificationListenerScanCommand#TEXT_EXTRACT_REGEX} gains the {@code "android\\.subText"}
 * arm (and an explicit {@code "android\\.textLines"} arm, which was previously only covered by a fragile
 * {@code "android\\.text"} prefix-substring match). These tests pin the regex against the folded literal forms.
 */
class NotificationListenerSubTextTest {

	private static final Pattern RE = Pattern.compile(NotificationListenerScanCommand.TEXT_EXTRACT_REGEX);

	@Test
	void matchesFoldedSubTextLiteral() {
		// The 67th-dim FN: "android.subText" (the folded value of Notification.EXTRA_SUB_TEXT) must now match.
		// A real decompiled line: bundle.getCharSequence("android.subText");
		assertTrue(RE.matcher("bundle.getCharSequence(\"android.subText\");").find(),
				"the folded \"android.subText\" literal must match (was a silent FN — the EXTRA_SUB_TEXT "
						+ "identifier disappears in the folded form and no literal arm covered it)");
	}

	@Test
	void matchesFoldedTextLinesLiteral() {
		// EXTRA_TEXT_LINES folds to "android.textLines"; added explicitly (was only a fragile substring of
		// "android.text").
		assertTrue(RE.matcher("extras.getCharSequence(\"android.textLines\");").find(),
				"the folded \"android.textLines\" literal must match explicitly (not just as a substring of "
						+ "\"android.text\")");
	}

	@Test
	void matchesAllFoldedLiteralArms() {
		// Every folded EXTRA_* literal value must match (EXTRA_TEXT/TITLE/BIG_TEXT/SUB_TEXT/TEXT_LINES).
		assertTrue(RE.matcher("getCharSequence(\"android.text\")").find(), "android.text (EXTRA_TEXT)");
		assertTrue(RE.matcher("getCharSequence(\"android.title\")").find(), "android.title (EXTRA_TITLE)");
		assertTrue(RE.matcher("getCharSequence(\"android.bigText\")").find(), "android.bigText (EXTRA_BIG_TEXT)");
		assertTrue(RE.matcher("getCharSequence(\"android.subText\")").find(), "android.subText (EXTRA_SUB_TEXT)");
		assertTrue(RE.matcher("getCharSequence(\"android.textLines\")").find(), "android.textLines (EXTRA_TEXT_LINES)");
	}

	@Test
	void matchesAllIdentifierArms() {
		// The source-form identifier arms must still match (no regression when the source isn't folded — e.g.
		// a non-constant String field, or a partial decompile).
		assertTrue(RE.matcher("extras.getCharSequence(Notification.EXTRA_SUB_TEXT)").find(),
				"the EXTRA_SUB_TEXT identifier arm must still match source form (no regression)");
		assertTrue(RE.matcher("EXTRA_BIG_TEXT").find(), "the EXTRA_BIG_TEXT identifier arm");
		assertTrue(RE.matcher("EXTRA_TEXT_LINES").find(), "the EXTRA_TEXT_LINES identifier arm");
	}

	@Test
	void doesNotMatchUnrelatedAndroidLiteral() {
		// An unrelated "android.xxx" literal must NOT match (no bare-"android." FP). subText is the specific
		// value of EXTRA_SUB_TEXT; a generic android-prefixed literal is not a notification-body extraction.
		assertFalse(RE.matcher("getCharSequence(\"android.somethingElse\")").find(),
				"a generic android.* literal must not match (subText/textLines/text/title/bigText are the only "
						+ "folded EXTRA_* body values)");
	}

	@Test
	void doesNotMatchSubstringFalsePositive() {
		// "myandroid.text" (no leading quote before android) must not match the literal arm — the literal arm
		// requires the opening quote before "android.". Guards against the old fragile-substring behaviour
		// leaking into the explicit arms.
		assertFalse(RE.matcher("foo_myandroid.text_bar").find(),
				"a non-quoted 'android.text' substring must not match (the literal arms require the quote)");
	}
}
