package jadx.ai.cli.commands;

import java.io.File;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;

import picocli.CommandLine.Command;
import picocli.CommandLine.Option;

import jadx.ai.cli.output.JsonOutput;
import jadx.api.JadxDecompiler;
import jadx.api.JavaClass;

@Command(name = "export", description = "Export decompiled classes to files")
public class ExportCommand extends AbstractCommand {

	@Option(names = { "-o", "--output" }, description = "Output directory", required = true)
	protected File outputDir;

	@Option(names = { "-p", "--package" }, description = "Export only classes in this package")
	protected String packageFilter;

	@Option(names = { "-c", "--class" }, description = "Export only this class (full name)")
	protected String classFilter;

	@Option(names = { "--export-format" }, description = "Export format: java (default) or smali", defaultValue = "java")
	protected String exportFormat;

	@Option(names = { "--save-all" }, description = "Use JADX save() to export all sources and resources to output dir")
	protected boolean saveAll;

	@Option(names = { "--save-sources" }, description = "Use JADX saveSources() to export only sources to output dir")
	protected boolean saveSources;

	@Option(names = { "--save-resources" }, description = "Use JADX saveResources() to export only resources to output dir")
	protected boolean saveResources;

	@Option(names = { "--limit" }, description = "Maximum number of files/failedClasses entries reported in the JSON summary (0 = no limit). Does NOT cap how many classes are exported to disk — only the response payload size.", defaultValue = "1000")
	protected int limit = 1000;

	@Override
	protected java.util.Map<String, Object> buildDaemonArgs() {
		// Keys must match CommandDispatch.export(): output(String→File), package, class, format,
		// saveAll/saveSources/saveResources(bool), limit. Without this override the CLI→daemon path
		// drops --output (required) and all filters; daemon-side execute() hits outputDir=null and NPEs
		// before producing structured JSON. output is sent as a path String (matches dispatch's
		// `new File((String)args.get("output"))`), not the File object.
		java.util.Map<String, Object> args = new java.util.HashMap<>();
		if (outputDir != null) {
			args.put("output", outputDir.getAbsolutePath());
		}
		if (packageFilter != null) {
			args.put("package", packageFilter);
		}
		if (classFilter != null) {
			args.put("class", classFilter);
		}
		args.put("format", exportFormat);
		args.put("saveAll", saveAll);
		args.put("saveSources", saveSources);
		args.put("saveResources", saveResources);
		args.put("limit", limit);
		return args;
	}

	@Override
	protected Object execute(JadxDecompiler decompiler) throws Exception {
		if (!outputDir.exists() && !outputDir.mkdirs()) {
			return JsonOutput.error("OutputError",
					"Cannot create output directory: " + outputDir);
		}

		if (saveAll) {
			decompiler.getArgs().setOutDir(outputDir);
			decompiler.getArgs().setOutDirSrc(new File(outputDir, "sources"));
			decompiler.getArgs().setOutDirRes(new File(outputDir, "resources"));
			decompiler.save();
			ExportSummary summary = new ExportSummary();
			summary.exportedCount = decompiler.getClasses().size();
			summary.errorCount = 0;
			summary.outputDir = outputDir.getAbsolutePath();
			return JsonOutput.ok(summary);
		}

		List<ExportResult> exported = new ArrayList<>();
		int exportedTotal = 0;
		int errors = 0;
		List<String> failedClasses = new ArrayList<>();

		// NOTE: --limit caps only the JSON summary's files/failedClasses lists, NOT how many
		// classes are written to disk. Every matching class is still exported; exportedCount and
		// errorCount stay true totals so callers can tell how much the response dropped.
		for (JavaClass cls : decompiler.getClasses()) {
			if (packageFilter != null && !cls.getPackage().startsWith(packageFilter)) {
				continue;
			}
			if (classFilter != null && !cls.getFullName().equals(classFilter)) {
				continue;
			}

			try {
				String ext = "smali".equals(exportFormat) ? ".smali" : ".java";
				Path outputPath = outputDir.toPath()
						.resolve(cls.getFullName().replace('.', '/') + ext);
				Files.createDirectories(outputPath.getParent());

				String content = "smali".equals(exportFormat) ? cls.getSmali() : cls.getCode();
				Files.writeString(outputPath, content != null ? content : "");

				exportedTotal++;
				if (limit <= 0 || exported.size() < limit) {
					ExportResult r = new ExportResult();
					r.className = cls.getFullName();
					r.outputPath = outputPath.toString();
					exported.add(r);
				}
			} catch (Exception e) {
				// jadx getCode()/getSmali() throw JadxRuntimeException (unchecked, wrapping
				// CodegenException/DecodeException) on malformed classes — NOT IOException. A bare
				// catch(IOException) let these escape and abort the whole export loop midway,
				// dropping every class after the first malformed one. Catch Exception and continue.
				errors++;
				if (limit <= 0 || failedClasses.size() < limit) {
					failedClasses.add(cls.getFullName());
				}
			}
		}

		ExportSummary summary = new ExportSummary();
		summary.exportedCount = exportedTotal;
		summary.errorCount = errors;
		summary.outputDir = outputDir.getAbsolutePath();
		summary.files = exported;
		summary.failedClasses = failedClasses;
		summary.filesTruncated = limit > 0 && exportedTotal > exported.size();
		summary.failedClassesTruncated = limit > 0 && errors > failedClasses.size();
		return JsonOutput.ok(summary);
	}

	static class ExportResult {
		String className;
		String outputPath;
	}

	static class ExportSummary {
		int exportedCount;
		int errorCount;
		String outputDir;
		List<ExportResult> files;
		boolean filesTruncated;
		List<String> failedClasses;
		boolean failedClassesTruncated;
	}
}
