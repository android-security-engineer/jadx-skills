package jadx.ai.cli.commands;

import java.util.regex.Pattern;

import org.junit.jupiter.api.Test;

import jadx.ai.cli.util.CodeScanUtil;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Guards the 77th audit dimension (string-literal-FP family, 10th candidate, FN subtype):
 * {@link IntentScanCommand}'s mutable-{@code PendingIntent} classifier used two bare
 * {@code Pattern.find()} gates — {@code FLAG_IMMUTABLE.matcher(line).find()} and
 * {@code FLAG_MUTABLE.matcher(line).find()} — over the WHOLE line, so a FLAG token inside a STRING
 * LITERAL on the same line as a {@code PendingIntent.get*(} call was matched.
 *
 * <p><b>Root cause.</b> jadx preserves string-literal values and keeps a single statement on one
 * decompiled line (verified vs real javac→d8→jadx). A real mutable {@code PendingIntent.getActivity}
 * call whose inline {@code Intent} arg carries a string literal containing the {@code FLAG_IMMUTABLE}
 * substring — e.g. {@code new Intent("com.example.FLAG_IMMUTABLE_action")} — decompiles as
 * {@code return PendingIntent.getActivity(context, 0, new Intent("com.example.FLAG_IMMUTABLE_action"), 0);}
 * on ONE line. The bare {@code FLAG_IMMUTABLE.find()} matched the token inside the string literal →
 * {@code immutable=true} → {@code if (!immutable)} was false → the real {@code mutable_pending_intent}/high
 * finding was SWALLOWED (silent FN — a CVE-class mutable PendingIntent missed). Verified vs paired
 * probe/ctrl: identical {@code getActivity(ctx,0,new Intent(...),0)} call, only the action string
 * differed — the probe (action containing {@code FLAG_IMMUTABLE}) reported {@code mutable_pending_intent} 0
 * (FN); the ctrl (clean action {@code "com.example.MAIN_action"}) reported {@code mutable_pending_intent}/high
 * (correct). Same FN shape as cryptographic-misuse 71st / sensor 72nd / alarm-wakelock 73rd /
 * insecure-keystore 74th-FN-arm — a string-literal mention feeding a SUPPRESSION gate.
 *
 * <p><b>Fix.</b> Both gates route through {@link CodeScanUtil#sinkOutsideStringLiteral} — matched on CODE
 * spans only. A string-literal {@code FLAG_IMMUTABLE} substring no longer sets {@code immutable=true}; a
 * real {@code FLAG_IMMUTABLE} flag argument (in code) still does. Same for {@code FLAG_MUTABLE} (a
 * detection gate — string-literal mention previously misclassified high→medium).
 */
class IntentScanPendingIntentStringLiteralFnTest {

	private static final Pattern FLAG_IMMUTABLE = IntentScanCommand.FLAG_IMMUTABLE;
	private static final Pattern FLAG_MUTABLE = IntentScanCommand.FLAG_MUTABLE;

	// --- FLAG_IMMUTABLE in a string literal must NOT satisfy the immutable gate (FN fix) ---

	@Test
	void flagImmutableInStringLiteralDoesNotSatisfyImmutableGate() {
		// The probe shape: getActivity call with an inline Intent whose action string contains FLAG_IMMUTABLE.
		assertFalse(CodeScanUtil.sinkOutsideStringLiteral(
				"return PendingIntent.getActivity(ctx, 0, new Intent(\"com.example.FLAG_IMMUTABLE_action\"), 0);",
				FLAG_IMMUTABLE),
				"a FLAG_IMMUTABLE token inside a string literal must NOT satisfy the immutable gate (was a silent FN)");
	}

	@Test
	void flagImmutableInLogStringDoesNotSatisfyImmutableGate() {
		assertFalse(CodeScanUtil.sinkOutsideStringLiteral(
				"Log.w(\"tag\", \"remember to use FLAG_IMMUTABLE (67108864)\");", FLAG_IMMUTABLE),
				"a FLAG_IMMUTABLE mention in a log string must NOT satisfy the immutable gate");
	}

	@Test
	void rawImmutableIntInStringLiteralDoesNotSatisfyImmutableGate() {
		// The raw int 67108864 in a string literal must also not fire.
		assertFalse(CodeScanUtil.sinkOutsideStringLiteral(
				"String note = \"FLAG_IMMUTABLE value is 67108864\";", FLAG_IMMUTABLE),
				"the raw immutable int inside a string literal must NOT satisfy the immutable gate");
	}

	// --- A real FLAG_IMMUTABLE flag argument (in code) still satisfies the gate (no regression) ---

	@Test
	void realFlagImmutableArgumentSatisfiesImmutableGate() {
		assertTrue(CodeScanUtil.sinkOutsideStringLiteral(
				"PendingIntent.getActivity(ctx, 0, intent, PendingIntent.FLAG_IMMUTABLE);", FLAG_IMMUTABLE),
				"a real FLAG_IMMUTABLE flag argument must satisfy the immutable gate (in code)");
	}

	@Test
	void realRawImmutableIntSatisfiesImmutableGate() {
		assertTrue(CodeScanUtil.sinkOutsideStringLiteral(
				"PendingIntent.getActivity(ctx, 0, intent, 67108864);", FLAG_IMMUTABLE),
				"a real raw immutable int (67108864) in code must satisfy the immutable gate");
	}

	@Test
	void realFlagImmutableOrCombinedSatisfiesImmutableGate() {
		// A common idiom: FLAG_IMMUTABLE | FLAG_UPDATE_CURRENT.
		assertTrue(CodeScanUtil.sinkOutsideStringLiteral(
				"PendingIntent.getActivity(ctx, 0, intent, PendingIntent.FLAG_IMMUTABLE | 134217728);",
				FLAG_IMMUTABLE),
				"a real FLAG_IMMUTABLE OR-combined with another flag must satisfy the immutable gate");
	}

	// --- FLAG_MUTABLE in a string literal must NOT satisfy the mutable gate (FP-classification fix) ---

	@Test
	void flagMutableInStringLiteralDoesNotSatisfyMutableGate() {
		assertFalse(CodeScanUtil.sinkOutsideStringLiteral(
				"return PendingIntent.getActivity(ctx, 0, new Intent(\"com.example.FLAG_MUTABLE_action\"), 0);",
				FLAG_MUTABLE),
				"a FLAG_MUTABLE token inside a string literal must NOT satisfy the mutable gate (was a misclassification)");
	}

	@Test
	void realFlagMutableArgumentSatisfiesMutableGate() {
		assertTrue(CodeScanUtil.sinkOutsideStringLiteral(
				"PendingIntent.getActivity(ctx, 0, intent, PendingIntent.FLAG_MUTABLE);", FLAG_MUTABLE),
				"a real FLAG_MUTABLE flag argument must satisfy the mutable gate (in code)");
	}

	// --- Mixed: a real FLAG_IMMUTABLE in code alongside a string-literal mention ---

	@Test
	void realImmutableFlagNotSuppressedByNearbyStringMention() {
		// A line with BOTH a real FLAG_IMMUTABLE flag arg AND a string mentioning FLAG_MUTABLE:
		// immutable gate must fire (real flag in code), mutable gate must NOT (FLAG_MUTABLE only in string).
		String line = "PendingIntent.getActivity(ctx, 0, intent, PendingIntent.FLAG_IMMUTABLE); // \"not FLAG_MUTABLE\"";
		assertTrue(CodeScanUtil.sinkOutsideStringLiteral(line, FLAG_IMMUTABLE),
				"a real FLAG_IMMUTABLE in code must fire even with a FLAG_MUTABLE mention in a comment... ");
		// NOTE: CodeScanUtil strips string literals, NOT comments. A // comment is CODE span to the walker
		// (jadx drops source comments anyway). The real guard here is the FLAG_IMMUTABLE in code firing.
	}

	// --- Class scope (the real per-line gate input is one decompiled line) ---

	@Test
	void classWithInlineStringMentionStillReportsMutablePi() {
		// The probe: a class whose getActivity line has a string-literal FLAG_IMMUTABLE. The immutable gate
		// must be false on that line (string-only) → the mutable/high finding must NOT be suppressed.
		String code = "public class C {\n"
				+ "  public PendingIntent makePi(Context ctx) {\n"
				+ "    return PendingIntent.getActivity(ctx, 0, new Intent(\"com.example.FLAG_IMMUTABLE_action\"), 0);\n"
				+ "  }\n"
				+ "}";
		// The getActivity line (index 2) — verify the gate is false on THAT line.
		String piLine = code.split("\n", -1)[2];
		assertFalse(CodeScanUtil.sinkOutsideStringLiteral(piLine, FLAG_IMMUTABLE),
				"on the getActivity line, a string-literal-only FLAG_IMMUTABLE must NOT set immutable=true");
		assertFalse(CodeScanUtil.sinkOutsideStringLiteral(piLine, FLAG_MUTABLE),
				"on the getActivity line, there is no FLAG_MUTABLE at all");
	}

	// --- Null / edge robustness ---

	@Test
	void nullOrEmptyDoesNotSatisfyEitherGate() {
		assertFalse(CodeScanUtil.sinkOutsideStringLiteral(null, FLAG_IMMUTABLE),
				"null line must not satisfy the immutable gate (robustness)");
		assertFalse(CodeScanUtil.sinkOutsideStringLiteral("", FLAG_IMMUTABLE),
				"empty line must not satisfy the immutable gate");
		assertFalse(CodeScanUtil.sinkOutsideStringLiteral("int x = 1;", FLAG_IMMUTABLE),
				"a line with no flag must not satisfy the immutable gate");
		assertFalse(CodeScanUtil.sinkOutsideStringLiteral(null, FLAG_MUTABLE),
				"null line must not satisfy the mutable gate");
	}
}
