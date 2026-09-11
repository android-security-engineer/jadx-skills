package jadx.ai.cli.commands;

import picocli.CommandLine.Command;

import jadx.ai.cli.output.JsonOutput;
import jadx.api.JadxDecompiler;

import java.io.File;

@Command(name = "info", description = "Show APK/DEX file metadata and statistics")
public class InfoCommand extends AbstractCommand {

	@Override
	protected Object execute(JadxDecompiler decompiler) throws Exception {
		java.io.File srcFile = inputFile;
		if (srcFile == null && decompiler != null) {
			// Server/daemon mode: CommandDispatch constructs this command directly,
			// so the @Parameters inputFile field is never populated. Recover the
			// input file from the loaded decompiler instead.
			java.util.List<File> inputs = decompiler.getArgs().getInputFiles();
			if (inputs != null && !inputs.isEmpty()) {
				srcFile = inputs.get(0);
			}
		}
		if (srcFile == null) {
			throw new IllegalStateException("No input file available for 'info'");
		}
		ApkInfo info = new ApkInfo();
		info.fileName = srcFile.getName();
		info.filePath = srcFile.getAbsolutePath();
		info.fileSize = srcFile.length();
		info.totalClasses = decompiler.getClasses().size();
		info.totalPackages = decompiler.getPackages().size();
		info.totalResources = decompiler.getResources().size();
		info.errorsCount = decompiler.getErrorsCount();
		info.warnsCount = decompiler.getWarnsCount();
		info.version = jadx.api.JadxDecompiler.getVersion();

		int methodCount = 0;
		int fieldCount = 0;
		for (jadx.api.JavaClass cls : decompiler.getClasses()) {
			methodCount += cls.getMethods().size();
			fieldCount += cls.getFields().size();
		}
		info.totalMethods = methodCount;
		info.totalFields = fieldCount;

		java.io.ByteArrayOutputStream errBaos = new java.io.ByteArrayOutputStream();
		java.io.PrintStream errPs = new java.io.PrintStream(errBaos);
		java.io.PrintStream oldErr = System.err;
		try {
			System.setErr(errPs);
			decompiler.printErrorsReport();
		} finally {
			System.setErr(oldErr);
		}
		info.errorsReport = errBaos.toString();

		return JsonOutput.ok(info);
	}

	static class ApkInfo {
		String fileName;
		String filePath;
		long fileSize;
		int totalClasses;
		int totalPackages;
		int totalMethods;
		int totalFields;
		int totalResources;
		int errorsCount;
		int warnsCount;
		String version;
		String errorsReport;
	}
}
