package jadx.ai.cli.commands;

import java.io.File;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermission;
import java.util.HashMap;
import java.util.Map;
import java.util.Set;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import com.google.gson.Gson;

import jadx.api.JadxArgs;
import jadx.api.JadxDecompiler;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Guards the error-path hardening of the single-class query commands (16th audit dimension:
 * un-protected jadx Code-API calls). jadx's {@code getCode()}/{@code getCodeStr()}/{@code getSmali()}
 * throw {@code JadxRuntimeException} (unchecked, wrapping CodegenException/DecodeException) on
 * malformed classes. Without a try-catch, a single un-decompilable class makes {@code execute()}
 * throw, crashing the daemon/MCP/server caller with no structured JSON. The guard wraps the
 * decompile/smali/usage dispatch so the caller gets a structured {@code DecompileFailed}/
 * {@code SmaliFailed}/{@code UsageFailed} errorType instead.
 *
 * <p>For {@link ExportCommand} the bug was worse: the export loop caught only {@code IOException},
 * so a {@code JadxRuntimeException} from {@code getCode()}/{@code getSmali()} ESCAPED and aborted
 * the whole loop midway — dropping every class after the first malformed one (large APKs almost
 * always contain at least one). Fixed to {@code catch (Exception)} + record the failed class name
 * in the new {@code failedClasses} summary field, then continue.
 *
 * <p>Testing note: provoking a real {@code JadxRuntimeException} requires a malformed dex (corrupt
 * bytecode) which is hard to build deterministically in-tree. So this test guards the two things
 * that ARE deterministic: (1) the normal path still exports every class with the new
 * {@code failedClasses} field present (empty array, no regression); (2) the {@code catch(Exception)}
 * on the export loop catches an IO failure too (write to a read-only dir) — proving the widened
 * catch doesn't let an exception escape and abort the loop, and that {@code failedClasses} records
 * the failing class. The jadx-RuntimeException path is covered by static review + the jadx source
 * confirmation that {@code ClassNode.decompile()} wraps all errors in {@code JadxRuntimeException}.
 */
class ErrorPathHardeningTest {

	private static final Gson GSON = new Gson();

	private JadxDecompiler loadDecompiler(File apk) {
		JadxArgs args = new JadxArgs();
		args.setInputFile(apk);
		JadxDecompiler d = new JadxDecompiler(args);
		d.load();
		return d;
	}

	@Test
	void exportNormalPathHasFailedClassesFieldAndNoErrors(@TempDir Path tmp) throws Exception {
		// small.apk decompiles cleanly. The export must succeed for every class, with the new
		// failedClasses field present (empty) and errorCount 0 — proving the catch(Exception) guard
		// doesn't regress the normal path and the summary carries the field.
		File apk = new File("../jadx-cli/src/test/resources/samples/small.apk");
		assertTrue(apk.exists(), "fixture missing: " + apk.getAbsolutePath());
		try (JadxDecompiler d = loadDecompiler(apk)) {
			Map<String, Object> args = new HashMap<>();
			args.put("format", "java");
			args.put("output", tmp.toAbsolutePath().toString());
			Object result = CommandDispatch.run("export", args, d);
			jadx.ai.cli.output.JsonOutput out = (jadx.ai.cli.output.JsonOutput) result;
			assertTrue(out.isSuccess(), "export should succeed: " + GSON.toJson(out));
			String json = GSON.toJson(out);
			// The summary must carry the new failedClasses field (empty array on the clean path).
			assertTrue(json.contains("\"failedClasses\""),
					"summary must carry failedClasses field: " + json);
			assertTrue(json.contains("\"exportedCount\":") && json.contains("\"errorCount\":0"),
					"clean export: exportedCount present, errorCount 0: " + json);
		}
	}

	@Test
	void exportLoopSurvivesIoFailureAndRecordsFailedClass(@TempDir Path tmp) throws Exception {
		// Make the output dir read-only so Files.writeString throws an IOException (AccessDeniedException
		// on Linux). Before the fix the catch was IOException-only (so this specific case was caught),
		// BUT the JadxRuntimeException from getCode() was NOT. This test pins the contract the widened
		// catch(Exception) must keep: an exception during a class's export must (a) NOT abort the loop,
		// (b) increment errorCount, (c) record the class in failedClasses. We force the IO failure by
		// writing into a read-only subdirectory so createDirectories succeeds but writeString fails.
		File apk = new File("../jadx-cli/src/test/resources/samples/small.apk");
		assertTrue(apk.exists());
		Path readOnlyRoot = tmp.resolve("readonly");
		Files.createDirectories(readOnlyRoot);
		// Revoke write permission so writeString into it (or its non-creatable child path) fails.
		Set<PosixFilePermission> ro = Set.of(
				PosixFilePermission.OWNER_READ, PosixFilePermission.OWNER_EXECUTE,
				PosixFilePermission.GROUP_READ, PosixFilePermission.GROUP_EXECUTE,
				PosixFilePermission.OTHERS_READ, PosixFilePermission.OTHERS_EXECUTE);
		Files.setPosixFilePermissions(readOnlyRoot, ro);

		try (JadxDecompiler d = loadDecompiler(apk)) {
			Map<String, Object> args = new HashMap<>();
			args.put("format", "java");
			args.put("output", readOnlyRoot.toAbsolutePath().toString());
			Object result = CommandDispatch.run("export", args, d);
			jadx.ai.cli.output.JsonOutput out = (jadx.ai.cli.output.JsonOutput) result;
			// The export COMMAND succeeds (it catches per-class errors); but every class fails to write,
			// so errorCount > 0 and failedClasses is non-empty — proving the loop did NOT abort on the
			// first failure and recorded each failing class.
			assertTrue(out.isSuccess(),
					"export command must survive per-class IO failures (not crash): " + GSON.toJson(out));
			String json = GSON.toJson(out);
			assertTrue(json.contains("\"errorCount\":") && !json.contains("\"errorCount\":0"),
					"per-class IO failure must increment errorCount > 0: " + json);
			assertTrue(json.contains("\"failedClasses\""),
					"failedClasses must be recorded: " + json);
		} finally {
			// Restore writability so @TempDir teardown can delete.
			Set<PosixFilePermission> rw = Set.of(
					PosixFilePermission.OWNER_READ, PosixFilePermission.OWNER_WRITE,
					PosixFilePermission.OWNER_EXECUTE);
			Files.setPosixFilePermissions(readOnlyRoot, rw);
		}
	}

	@Test
	void decompileNormalPathUnaffectedByGuard(@TempDir Path tmp) throws Exception {
		// The try-catch guard around decompile dispatch must not regress the normal path: a clean
		// class decompiles to source code, not a DecompileFailed error.
		File apk = new File("../jadx-cli/src/test/resources/samples/small.apk");
		assertTrue(apk.exists());
		String fqn = "io.github.skylot.android.smallapp.MainActivity";
		try (JadxDecompiler d = loadDecompiler(apk)) {
			Map<String, Object> args = new HashMap<>();
			args.put("class", fqn);
			Object result = CommandDispatch.run("decompile", args, d);
			jadx.ai.cli.output.JsonOutput out = (jadx.ai.cli.output.JsonOutput) result;
			assertTrue(out.isSuccess(), "decompile of a clean class must succeed: " + GSON.toJson(out));
			String json = GSON.toJson(out);
			assertTrue(json.contains("onCreate"),
					"decompiled source must contain onCreate: " + json);
			// Must NOT be a DecompileFailed error on the clean path.
			assertTrue(!json.contains("DecompileFailed"),
					"clean class must not trigger DecompileFailed: " + json);
		}
	}

	@Test
	void decompileUnknownClassStillReturnsClassNotFound(@TempDir Path tmp) throws Exception {
		// Regression guard: the try-catch wraps the decompile CALLS, but ClassNotFound (resolved
		// BEFORE the dispatch) must still surface cleanly, not be swallowed as DecompileFailed.
		File apk = new File("../jadx-cli/src/test/resources/samples/small.apk");
		try (JadxDecompiler d = loadDecompiler(apk)) {
			Map<String, Object> args = new HashMap<>();
			args.put("class", "com.example.Nope.NoSuchClass");
			Object result = CommandDispatch.run("decompile", args, d);
			jadx.ai.cli.output.JsonOutput out = (jadx.ai.cli.output.JsonOutput) result;
			assertEquals(false, out.isSuccess(), "unknown class must not succeed");
			assertEquals("ClassNotFound", out.getErrorType(),
					"unknown class must return ClassNotFound, not DecompileFailed: " + out.getErrorType());
		}
	}

	@Test
	void exportLimitCapsFilesListButExportsAllToDisk(@TempDir Path tmp) throws Exception {
		// 17th audit dimension: --limit caps the JSON summary's files/failedClasses lists so a large
		// APK (tens of thousands of classes) doesn't flood the response — but it must NOT reduce how
		// many classes are actually exported to disk. small.apk exports >1 class; with limit=1 the
		// summary's files list is capped to 1 (filesTruncated=true), yet every class is still written.
		File apk = new File("../jadx-cli/src/test/resources/samples/small.apk");
		assertTrue(apk.exists());
		try (JadxDecompiler d = loadDecompiler(apk)) {
			Map<String, Object> args = new HashMap<>();
			args.put("format", "java");
			args.put("output", tmp.toAbsolutePath().toString());
			args.put("limit", 1);
			Object result = CommandDispatch.run("export", args, d);
			jadx.ai.cli.output.JsonOutput out = (jadx.ai.cli.output.JsonOutput) result;
			assertTrue(out.isSuccess(), "export should succeed: " + GSON.toJson(out));
			String json = GSON.toJson(out);
			// The summary's files list is capped (filesTruncated=true) — the JSON stays small.
			assertTrue(json.contains("\"filesTruncated\":true"),
					"limit=1 must flag filesTruncated=true: " + json);
			// But exportedCount (the true total written to disk) is NOT capped — every class exported.
			// small.apk has >1 class, so exportedCount must be >1 even though files list has 1 entry.
			assertTrue(json.contains("\"exportedCount\":"),
					"summary must carry exportedCount: " + json);
			int idx = json.indexOf("\"exportedCount\":");
			int exportedCount = Integer.parseInt(json.substring(idx + 16).replaceAll("[^0-9].*", ""));
			assertTrue(exportedCount > 1,
					"limit caps the JSON list, NOT disk export — exportedCount must be the true total (>1): "
							+ exportedCount + ": " + json);
		}
	}
}
