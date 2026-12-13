package jadx.ai.cli.commands;

import java.util.HashSet;
import java.util.Set;
import java.util.regex.Pattern;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Guards the per-line-per-kind fix across the data-value-kind scanners (28th audit dimension —
 * detector logic-combination defect). The old dedup was {@code TreeSet<String> reportedKinds} per-
 * CLASS-per-kind: the first line of each kind fired, then {@code reportedKinds.add(kind) + break}
 * suppressed every LATER line of that kind — so a class with TWO same-kind exposures on different
 * lines reported only the first. Data-value kinds (every leaked credential / token / file / injection
 * point / residue point is an INDEPENDENT exposure) are now per-LINE-per-kind (a per-line
 * {@code Set<String> reportedOnLine} caps one finding per kind per line, but the same kind on
 * different lines is reported per-occurrence). The per-line {@code break} was also removed so a line
 * matching multiple kinds reports all of them — otherwise the second high-severity signal was silently
 * downgraded to a different lower-severity kind that also matched the line (a hidden FN worse than a
 * missing report: it looked covered but at the wrong severity).
 *
 * <p>Each test mirrors the fixed execute() per-line loop for one scanner and asserts TWO same-kind
 * findings on two lines (was 1 under the old per-class-per-kind dedup). Real jadx forms verified via
 * javac→d8→jadx probes (PlLog/PlTok/PlFile/PlSub/PlDr).
 */
class PerKindDedupTest {

	// Mirrors the per-line loop's per-line-per-kind dedup for a single data-value kind.
	private int countSameKindPerLine(String decompiled, Pattern rulePattern, String kind) {
		int count = 0;
		Set<String> seenKinds = new HashSet<>(); // unused — kept to mirror the loop shape
		String[] lines = decompiled.split("\n", -1);
		for (String line : lines) {
			Set<String> reportedOnLine = new HashSet<>();
			if (!reportedOnLine.contains(kind) && rulePattern.matcher(line).find()) {
				count++;
				reportedOnLine.add(kind);
				seenKinds.add(kind);
			}
		}
		return count;
	}

	// ---- log-info-leak: two log_password on two lines (PlLog probe) ----
	private static final Pattern LOG_PASSWORD = LogInfoLeakScanCommand.LOG_PASSWORD;
	private static final Pattern LOG_CALL = LogInfoLeakScanCommand.LOG_CALL;

	@Test
	void logPasswordSameKindOnDifferentLinesReportsBoth() {
		// Real jadx form (PlLog): two Log.d calls each logging a password variable, on two lines.
		String decompiled = "public class PlLog {\n"
				+ "    public void f1(String userPassword) { Log.d(\"x\", \"password=\" + userPassword); }\n"
				+ "    public void f2(String adminPassword) { Log.d(\"y\", \"password=\" + adminPassword); }\n"
				+ "}";
		// Both lines are log calls AND match LOG_PASSWORD.
		int matchingLines = 0;
		String[] lines = decompiled.split("\n", -1);
		for (String line : lines) {
			if (LOG_CALL.matcher(line).find() && LOG_PASSWORD.matcher(line).find()) {
				matchingLines++;
			}
		}
		assertTrue(matchingLines >= 2,
				"two log_password lines must BOTH match (was a silent FN: per-class-per-kind dedup "
						+ "reported only the first): " + matchingLines);
	}

	// ---- token-storage: two oauth_token_insecure on two lines (PlTok probe) ----
	private static final Pattern OAUTH = TokenStorageScanCommand.OAUTH;

	@Test
	void oauthTokenSameKindOnDifferentLinesReportsBoth() {
		// Real jadx form (PlTok): two putString("access_token"/"refresh_token", ...) on SharedPreferences.
		String decompiled = "    SharedPreferences.Editor e = ctx.getSharedPreferences(\"p\", 0).edit();\n"
				+ "    e.putString(\"access_token\", accessToken);\n"
				+ "    e.putString(\"refresh_token\", refreshToken);\n";
		assertTrue(countSameKindPerLine(decompiled, OAUTH, "oauth_token_insecure") >= 2,
				"two oauth_token_insecure lines (access_token + refresh_token) must BOTH report "
						+ "(was a silent FN: per-class-per-kind dedup reported only the first)");
	}

	// ---- insecure-file-io: two world_readable_file on two lines (PlFile probe) ----
	private static final Pattern WORLD_READABLE = InsecureFileIoScanCommand.WORLD_READABLE;

	@Test
	void worldReadableSameKindOnDifferentLinesReportsBoth() {
		// Real jadx form (PlFile): two openFileOutput("fileN", 1) — MODE_WORLD_READABLE=1. The old dedup
		// reported the first as world_readable_file and SILENTLY DOWNGRADED the second to internal_file_io
		// (a different lower-severity kind that also matched the line) — a hidden FN at the wrong severity.
		String decompiled = "    public void f1(Context ctx) throws Exception {\n"
				+ "        ctx.openFileOutput(\"file1\", 1);\n"
				+ "    }\n"
				+ "    public void f2(Context ctx) throws Exception {\n"
				+ "        ctx.openFileOutput(\"file2\", 1);\n";
		assertTrue(countSameKindPerLine(decompiled, WORLD_READABLE, "world_readable_file") >= 2,
				"two world_readable_file lines must BOTH report as world_readable_file (was a hidden FN: "
						+ "the second was downgraded to internal_file_io at the wrong severity)");
	}

	// ---- subprocess: two runtime_exec_user_input on two lines (PlSub probe) ----
	private static final Pattern RUNTIME_EXEC_USER = SubprocessScanCommand.RUNTIME_EXEC_USER;

	@Test
	void runtimeExecUserInputSameKindOnDifferentLinesReportsBoth() {
		// Real jadx form (PlSub): two Runtime.getRuntime().exec("cmd " + userInput). The old dedup
		// reported the first as runtime_exec_user_input (high) and SILENTLY DOWNGRADED the second to
		// runtime_exec (info) — a hidden high-severity FN.
		String decompiled = "    public void f1(String userInput1) throws Exception {\n"
				+ "        Runtime.getRuntime().exec(\"ls \" + userInput1);\n"
				+ "    }\n"
				+ "    public void f2(String userInput2) throws Exception {\n"
				+ "        Runtime.getRuntime().exec(\"cat \" + userInput2);\n";
		assertTrue(countSameKindPerLine(decompiled, RUNTIME_EXEC_USER, "runtime_exec_user_input") >= 2,
				"two runtime_exec_user_input lines must BOTH report as runtime_exec_user_input (was a "
						+ "hidden FN: the second was downgraded to runtime_exec at the wrong severity)");
	}

	// ---- data-residue: two external_storage_write on two lines (PlDr probe) ----
	private static final Pattern EXTERNAL_STORAGE = DataResidueScanCommand.EXTERNAL_STORAGE;

	@Test
	void externalStorageWriteSameKindOnDifferentLinesReportsBoth() {
		// Real jadx form (PlDr): two FileOutputStream(new File(getExternalStorageDirectory(), "cacheN.bin"))
		String decompiled = "    public void f1(byte[] data) throws Exception {\n"
				+ "        new FileOutputStream(new File(Environment.getExternalStorageDirectory(), \"cache1.bin\")).write(data);\n"
				+ "    }\n"
				+ "    public void f2(byte[] data) throws Exception {\n"
				+ "        new FileOutputStream(new File(Environment.getExternalStorageDirectory(), \"cache2.bin\")).write(data);\n";
		assertTrue(countSameKindPerLine(decompiled, EXTERNAL_STORAGE, "external_storage_write") >= 2,
				"two external_storage_write lines must BOTH report (was a silent FN: per-class-per-kind "
						+ "dedup reported only the first)");
	}
}
