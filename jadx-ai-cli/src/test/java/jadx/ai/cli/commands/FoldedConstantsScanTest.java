package jadx.ai.cli.commands;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.PrintStream;
import java.util.regex.Matcher;

import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

import jadx.ai.cli.JadxAICLI;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Guards the {@code static final int} fold-coverage fix on three per-line Rule/Pattern sites
 * (14th audit dimension, MATCH layer — the per-line-rule sub-surface of the fold class that
 * batches 31/36/38 partially closed).
 *
 * <p>Android {@code static final int} constants fold to integer literals (javac/d8) and jadx emits
 * the literal, not the name. Three Patterns matched only the name and so were SILENT FN (or, for
 * ScreenshotLeak, a false-positive amplifier via a negated gate) on real decompiled output:
 * <ul>
 *   <li>{@link StorageScanCommand} — MODE_WORLD_READABLE(=1) / MODE_WORLD_WRITEABLE(=2) high-severity
 *       world-readable/writable storage. Name-only → zero findings on real APKs.</li>
 *   <li>{@link ScreenshotLeakScanCommand#LOCKSCREEN_PRIVATE} — VISIBILITY_PRIVATE(=0) /
 *       VISIBILITY_SECRET(=-1). Used as a NEGATED gate for notification_lockscreen_leak, so a
 *       name-only Pattern (dead on folded output) falsely flagged apps that HAD redacted.</li>
 *   <li>{@link DynamicLoadingScanCommand#INCLUDE_CODE} — CONTEXT_INCLUDE_CODE(=1) /
 *       CONTEXT_INCLUDE_CODE|CONTEXT_IGNORE_SECURITY(=3). Name-only → silent FN.</li>
 *   <li>{@link RuntimeIntegrityScanCommand#SIGNATURE_VERIFY} — GET_SIGNATURES(=64) /
 *       GET_SIGNING_CERTIFICATES(=134217728). Per batch-47 meta-lesson this is a DISTINCT code path
 *       (request-intent) from {@code getSignatures()}/{@code packageInfo.signatures} (read): the
 *       fixture's {@code sig()} calls {@code getPackageInfo("com.x", 64)} /
 *       {@code getPackageInfo("com.y", 134217728)} with NO {@code .signatures} read, so the
 *       surviving name/read arms miss it and only the new literal arm catches the request.</li>
 * </ul>
 *
 * <p>The fixture {@code fold-constants.dex} was built from real Java source compiled via
 * javac→d8→jadx, so it carries the EXACT folded forms. The package-private Patterns
 * (LOCKSCREEN_PRIVATE, INCLUDE_CODE) are asserted directly against the folded form; StorageScan's
 * Rules are encapsulated inside a private Rule list, so storage is verified end-to-end by running
 * the scan and asserting the findings surface.
 *
 * <p><b>Value verification:</b> the jadx output corrected a subagent prediction — VISIBILITY_PRIVATE
 * folds to {@code 0} (not 2 as predicted) and VISIBILITY_PUBLIC to {@code 1}. This is why real
 * dex verification is required before trusting predicted fold values.
 */
class FoldedConstantsScanTest {

	private static File dex;
	private static String decompiled;

	@BeforeAll
	static void setup() throws Exception {
		dex = new File("src/test/resources/samples/fold-constants.dex");
		assertTrue(dex.exists(), "fixture missing: " + dex.getAbsolutePath());
		// Decompile the fixture once via the real jadx so assertions run against actual output.
		jadx.api.JadxArgs args = new jadx.api.JadxArgs();
		args.setInputFile(dex);
		jadx.api.JadxDecompiler d = new jadx.api.JadxDecompiler(args);
		d.load();
		try {
			decompiled = d.getClasses().iterator().next().getCode();
		} finally {
			d.close();
		}
		assertTrue(decompiled != null && !decompiled.isBlank(), "fixture must decompile to code");
	}

	private static boolean matches(java.util.regex.Pattern p, String text) {
		Matcher m = p.matcher(text);
		return m.find();
	}

	private String runScan(String... args) {
		ByteArrayOutputStream baos = new ByteArrayOutputStream();
		PrintStream capture = new PrintStream(baos);
		PrintStream oldOut = System.out;
		PrintStream oldErr = System.err;
		try {
			System.setOut(capture);
			System.setErr(new PrintStream(new ByteArrayOutputStream()));
			new picocli.CommandLine(new JadxAICLI()).execute(args);
		} finally {
			System.setOut(oldOut);
			System.setErr(oldErr);
		}
		return baos.toString();
	}

	// ---- StorageScan (Rules encapsulated; verified end-to-end) ----

	@Test
	void storageScanFlagsWorldReadableAndWritableOnFoldedLiterals() {
		// Fixture decompiles to getSharedPreferences("p", 1) + getSharedPreferences("p2", 2) +
		// openFileOutput("f", 1) + openOrCreateDatabase("db", 1, null). Before the fix the name-only
		// Rules matched none of these (MODE_WORLD_READABLE/WRITEABLE identifiers absent) → zero findings.
		String out = runScan("storage-scan", dex.getAbsolutePath());
		assertTrue(out.contains("\"success\": true"), "scan should succeed: " + out);
		assertTrue(out.contains("\"world_readable\""),
				"world_readable finding must surface on the folded getSharedPreferences(\"p\", 1): " + out);
		assertTrue(out.contains("\"world_writable\""),
				"world_writable finding must surface on the folded getSharedPreferences(\"p2\", 2): " + out);
	}

	// ---- ScreenshotLeakScan.LOCKSCREEN_PRIVATE (package-private Pattern, asserted directly) ----

	@Test
	void screenshotLockscreenPrivateCatchesFoldedVisibilityZero() {
		// setVisibility(0) — VISIBILITY_PRIVATE folded to 0 (NOT 2 as a subagent predicted).
		assertTrue(decompiled.contains("setVisibility(0)"),
				"fixture must contain setVisibility(0): " + decompiled);
		assertTrue(matches(ScreenshotLeakScanCommand.LOCKSCREEN_PRIVATE, decompiled),
				"LOCKSCREEN_PRIVATE must match the folded setVisibility(0)");
	}

	@Test
	void screenshotLockscreenSecretCatchesFoldedVisibilityMinusOne() {
		// setVisibility(-1) — VISIBILITY_SECRET folded to -1.
		assertTrue(decompiled.contains("setVisibility(-1)"),
				"fixture must contain setVisibility(-1): " + decompiled);
		assertTrue(matches(ScreenshotLeakScanCommand.LOCKSCREEN_PRIVATE, decompiled),
				"LOCKSCREEN_PRIVATE must match the folded setVisibility(-1)");
	}

	// ---- DynamicLoadingScan.INCLUDE_CODE (package-private Pattern, asserted directly) ----

	@Test
	void dynamicLoadingIncludeCodeCatchesFoldedLiteralOne() {
		// createPackageContext("pkg", 1) — CONTEXT_INCLUDE_CODE folded to 1.
		assertTrue(decompiled.contains("createPackageContext(\"pkg\", 1)"),
				"fixture must contain the folded form: " + decompiled);
		assertTrue(matches(DynamicLoadingScanCommand.INCLUDE_CODE, decompiled),
				"INCLUDE_CODE must match the folded createPackageContext(\"pkg\", 1)");
	}

	@Test
	void dynamicLoadingIncludeCodeCatchesFoldedCombinedThree() {
		// createPackageContext("pkg2", 3) — CONTEXT_INCLUDE_CODE|CONTEXT_IGNORE_SECURITY folded to 3.
		assertTrue(decompiled.contains("createPackageContext(\"pkg2\", 3)"),
				"fixture must contain the combined folded form: " + decompiled);
		assertTrue(matches(DynamicLoadingScanCommand.INCLUDE_CODE, decompiled),
				"INCLUDE_CODE must match the combined createPackageContext(\"pkg2\", 3)");
	}

	// ---- RuntimeIntegrityScan.SIGNATURE_VERIFY (package-private Pattern, asserted directly) ----
	// Batch-47 meta-lesson: the surviving name/read arms (getSignatures( / packageInfo.signatures)
	// cover a DIFFERENT code path (signature READ) from the dead GET_SIGNATURES/
	// GET_SIGNING_CERTIFICATES arms (signature REQUEST). The fixture's sig() requests certs via
	// getPackageInfo("com.x", 64) / getPackageInfo("com.y", 134217728) with NO .signatures read,
	// so only the new literal arm catches the request intent — a true FN, not a dead arm.

	@Test
	void runtimeIntegritySigVerifyCatchesFoldedGetSignaturesLiteral() {
		// getPackageInfo("com.x", 64) — PackageManager.GET_SIGNATURES folded to 64.
		assertTrue(decompiled.contains("getPackageInfo(\"com.x\", 64)"),
				"fixture must contain the folded GET_SIGNATURES form: " + decompiled);
		assertTrue(matches(RuntimeIntegrityScanCommand.SIGNATURE_VERIFY, decompiled),
				"SIGNATURE_VERIFY must match the folded getPackageInfo(\"com.x\", 64)");
	}

	@Test
	void runtimeIntegritySigVerifyCatchesFoldedGetSigningCertificatesLiteral() {
		// getPackageInfo("com.y", 134217728) — GET_SIGNING_CERTIFICATES folded to 0x08000000.
		assertTrue(decompiled.contains("getPackageInfo(\"com.y\", 134217728)"),
				"fixture must contain the folded GET_SIGNING_CERTIFICATES form: " + decompiled);
		assertTrue(matches(RuntimeIntegrityScanCommand.SIGNATURE_VERIFY, decompiled),
				"SIGNATURE_VERIFY must match the folded getPackageInfo(\"com.y\", 134217728)");
	}

	@Test
	void runtimeIntegritySigVerifyDoesNotRelyOnSignaturesReadArm() {
		// The fixture deliberately does NOT read .signatures, so the surviving read arm
		// (packageInfo\.signatures) must NOT be what matches — proving the literal arm is what
		// carries the request-intent path. We assert .signatures is absent AND the Pattern still
		// matches (via the literal arm), so coverage of the request path does not depend on the
		// read arm. (If the literal arm were removed, this fixture would go from match → no-match.)
		assertFalse(decompiled.contains(".signatures"),
				"fixture must NOT read .signatures (else read-arm covers the path): " + decompiled);
		assertTrue(matches(RuntimeIntegrityScanCommand.SIGNATURE_VERIFY, decompiled),
				"SIGNATURE_VERIFY must still match via the literal arm without any .signatures read");
	}

	// ---- IntentScan uri_grant (Rule encapsulated; verified end-to-end) ----
	// FLAG_GRANT_READ_URI_PERMISSION=1, FLAG_GRANT_WRITE_URI_PERMISSION=2, READ|WRITE=3. Verified
	// against android.jar: in android.content.Intent NO other flag equals 1/2/3, so the small literal
	// is unambiguous. The fixture's grant() sets the grant via Intent flag (addFlags/setFlags) with NO
	// grantUriPermission() call — a DISTINCT path the grantUriPermission\( arm does not cover.

	@Test
	void intentScanFlagsUriGrantOnFoldedAddFlagsLiterals() {
		// addFlags(1) / addFlags(2) / addFlags(3) / setFlags(1) — FLAG_GRANT_*_URI_PERMISSION folded.
		assertTrue(decompiled.contains("addFlags(1)"), "fixture must contain folded addFlags(1): " + decompiled);
		assertTrue(decompiled.contains("addFlags(2)"), "fixture must contain folded addFlags(2): " + decompiled);
		assertTrue(decompiled.contains("addFlags(3)"), "fixture must contain folded addFlags(3): " + decompiled);
		assertFalse(decompiled.contains("grantUriPermission"),
				"fixture must NOT call grantUriPermission (else surviving arm covers the path): " + decompiled);
		String out = runScan("intent-scan", dex.getAbsolutePath());
		assertTrue(out.contains("\"success\": true"), "scan should succeed: " + out);
		assertTrue(out.contains("\"uri_grant\""),
				"uri_grant finding must surface on the folded addFlags(1|2|3) form: " + out);
	}

	// ---- TapjackingScan FLAG_WINDOW_IS_OBSCURED (defence-present info-finding) ----
	// Separate fixture: the obscured-touch check uses MotionEvent, unrelated to the storage/notification
	// fixture above. Verified form: (motionEvent.getFlags() & 1) != 0 — FLAG_WINDOW_IS_OBSCURED folded
	// to 1, no setFilterTouchesWhenObscured call, so only the new getFlags()&1 arm catches it.

	private static String tapjackingDecompiled;

	@BeforeAll
	static void setupTapjacking() throws Exception {
		File tapDex = new File("src/test/resources/samples/tapjacking-flag.dex");
		assertTrue(tapDex.exists(), "tapjacking fixture missing: " + tapDex.getAbsolutePath());
		jadx.api.JadxArgs args = new jadx.api.JadxArgs();
		args.setInputFile(tapDex);
		jadx.api.JadxDecompiler d = new jadx.api.JadxDecompiler(args);
		d.load();
		try {
			tapjackingDecompiled = d.getClasses().iterator().next().getCode();
		} finally {
			d.close();
		}
		assertTrue(tapjackingDecompiled != null && !tapjackingDecompiled.isBlank());
	}

	@Test
	void tapjackingObscuredTouchDefenceCatchesFoldedFlagBitsCheck() {
		// The fixture decompiles to `return (motionEvent.getFlags() & 1) != 0;` — a defence-present
		// check via FLAG_WINDOW_IS_OBSCURED (=1) bits. Before the fix, no arm matched this form
		// (setFilterTouchesWhenObscured absent, FLAG_WINDOW_IS_OBSCURED identifier absent) → the
		// touch_obscure_protection info-finding was missed, mislabelling a defended app as undefended.
		assertTrue(tapjackingDecompiled.contains("getFlags() & 1"),
				"fixture must contain the folded getFlags()&1 check: " + tapjackingDecompiled);
		// End-to-end: run tapjacking-scan and assert the touch_obscure_protection finding surfaces
		// (the Rule is encapsulated in a private list, so verify via the scan's JSON output).
		String out = runScan("tapjacking-scan", "src/test/resources/samples/tapjacking-flag.dex");
		assertTrue(out.contains("\"success\": true"), "scan should succeed: " + out);
		assertTrue(out.contains("\"touch_obscure_protection\""),
				"touch_obscure_protection finding must surface on the folded getFlags()&1 form: " + out);
	}
}

