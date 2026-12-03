package jadx.ai.cli.commands;

import java.io.File;
import java.util.LinkedHashMap;
import java.util.Map;

import picocli.CommandLine.Command;
import picocli.CommandLine.Option;
import picocli.CommandLine.Parameters;

import jadx.ai.cli.diff.ApkDiff;
import jadx.ai.cli.output.JsonOutput;
import jadx.api.JadxArgs;
import jadx.api.JadxDecompiler;

/**
 * Semantic, version-aware diff between two builds of the same app.
 *
 * <p>Stock jadx has no notion of "the previous version": it decompiles one input and prints it.
 * Reviewing what shipped between two releases therefore means manually diffing exported sources,
 * which is useless as soon as the obfuscator reshuffles names — every class looks changed.
 *
 * <p>This command loads both builds in one process and compares the decompiled model directly:
 * classes added/removed, members added/removed within surviving classes, methods whose body
 * changed, and — separately and prominently — string constants that changed, because a swapped
 * hardcoded URL or key is usually the reason someone asked for a diff in the first place.
 *
 * <p>It takes two positional inputs, so it does not use {@code AbstractCommand}'s single
 * {@code inputFile}: that field would consume the first path.
 */
@Command(name = "apk-diff", description = "Semantic diff between two APK versions: classes, members, method bodies, changed constants")
public class ApkDiffCommand extends AbstractCommand {

	@Parameters(index = "0", arity = "1", description = "Old/previous input (APK, DEX, JAR)")
	protected File oldInput;

	@Parameters(index = "1", arity = "1", description = "New/current input (APK, DEX, JAR)")
	protected File newInput;

	@Option(names = { "--classes-only" }, description = "Only report class add/remove, skip member and body comparison")
	protected boolean classesOnly;

	@Option(names = { "--max-changes-per-class" }, description = "Cap on reported body/constant changes per class",
			defaultValue = "200")
	protected int maxChangesPerClass = 200;

	// --include-resources is inherited from AbstractCommand.

	/** Two-input command: the shared single-input pipeline must not run. */
	@Override
	public void run() {
		if (oldInput == null || newInput == null) {
			outputResult(JsonOutput.error("MissingInput",
					"Two inputs required: apk-diff <old> <new>"), System.err);
			return;
		}
		if (!oldInput.exists()) {
			outputResult(JsonOutput.error("FileNotFound", "Old input not found: " + oldInput), System.err);
			return;
		}
		if (!newInput.exists()) {
			outputResult(JsonOutput.error("FileNotFound", "New input not found: " + newInput), System.err);
			return;
		}

		try (JadxDecompiler oldD = load(oldInput); JadxDecompiler newD = load(newInput)) {
			ApkDiff.Result result = classesOnly
					? ApkDiff.compareClassPresence(oldD, newD, oldInput.getName(), newInput.getName())
					: ApkDiff.compare(oldD, newD, oldInput.getName(), newInput.getName(), maxChangesPerClass);
			outputResult(JsonOutput.ok(ApkDiff.toMap(result)), System.out);
		} catch (Exception e) {
			outputResult(JsonOutput.error(e.getClass().getSimpleName(), e.getMessage()), System.err);
		}
	}

	private JadxDecompiler load(File f) throws Exception {
		JadxArgs args = new JadxArgs();
		args.setInputFile(f);
		args.setSkipResources(!includeResources);
		args.setCommentsLevel(jadx.api.CommentsLevel.NONE);
		JadxDecompiler d = new JadxDecompiler(args);
		d.load();
		return d;
	}

	@Override
	protected Object execute(JadxDecompiler decompiler) {
		// Never reached: run() is overridden. Present to satisfy the abstract contract.
		return null;
	}

	@Override
	protected boolean requiresDecompiler() {
		return false;
	}
}
