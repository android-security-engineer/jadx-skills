package jadx.ai.cli.commands;

import java.util.ArrayList;
import java.util.List;
import java.util.stream.Collectors;

import picocli.CommandLine.Command;
import picocli.CommandLine.Option;

import jadx.ai.cli.output.JsonOutput;
import jadx.api.JadxDecompiler;
import jadx.api.JavaClass;
import jadx.api.JavaPackage;

@Command(name = "package-detail", description = "Get detailed package structure (sub-packages, classes, raw names)")
public class PackageDetailCommand extends AbstractCommand {

	@Option(names = { "-p", "--package" }, description = "Package name (full name)", required = true)
	protected String packageName;

	@Option(names = { "--limit" }, description = "Maximum number of classes/sub-packages returned (0 = no limit)", defaultValue = "500")
	protected int limit = 500;

	@Override
	protected java.util.Map<String, Object> buildDaemonArgs() {
		// Keys must match CommandDispatch.packageDetail(): args.get("package") + intArg("limit",500).
		// Without this override the CLI→daemon path inherits AbstractCommand's empty map, dropping the
		// --package arg entirely. Since --package is required, daemon-side execute() would then run
		// against packageName=null, yielding an empty/wrong result instead of the intended detail — a
		// silent failure (no error, just wrong data) indistinguishable from "package has no classes".
		java.util.Map<String, Object> args = new java.util.HashMap<>();
		if (packageName != null) {
			args.put("package", packageName);
		}
		args.put("limit", limit);
		return args;
	}

	@Override
	protected Object execute(JadxDecompiler decompiler) throws Exception {
		JavaPackage targetPkg = null;
		for (JavaPackage pkg : decompiler.getPackages()) {
			if (pkg.getFullName().equals(packageName)) {
				targetPkg = pkg;
				break;
			}
		}
		if (targetPkg == null) {
			List<String> suggestions = decompiler.getPackages()
					.stream()
					.map(JavaPackage::getFullName)
					.filter(n -> n.contains(packageName))
					.collect(Collectors.toList());
			return JsonOutput.error("PackageNotFound",
					"Package not found: " + packageName + ". Similar: " + suggestions);
		}

		PackageDetail detail = new PackageDetail();
		detail.name = targetPkg.getName();
		detail.fullName = targetPkg.getFullName();
		detail.rawName = targetPkg.getRawName();
		detail.rawFullName = targetPkg.getRawFullName();
		detail.isRoot = targetPkg.isRoot();
		detail.isLeaf = targetPkg.isLeaf();
		detail.isDefault = targetPkg.isDefault();

		detail.subPackages = new ArrayList<>();
		int subAdded = 0;
		for (JavaPackage sub : targetPkg.getSubPackages()) {
			if (limit > 0 && subAdded >= limit) {
				detail.subPackagesTruncated = true;
				break;
			}
			SubPackageInfo subInfo = new SubPackageInfo();
			subInfo.name = sub.getName();
			subInfo.fullName = sub.getFullName();
			subInfo.classCount = sub.getClasses().size();
			detail.subPackages.add(subInfo);
			subAdded++;
		}

		detail.classes = new ArrayList<>();
		int clsAdded = 0;
		for (JavaClass cls : targetPkg.getClasses()) {
			if (limit > 0 && clsAdded >= limit) {
				detail.classesTruncated = true;
				break;
			}
			ClassInfo clsInfo = new ClassInfo();
			clsInfo.fullName = cls.getFullName();
			clsInfo.simpleName = cls.getName();
			clsInfo.isInner = cls.isInner();
			clsInfo.accessStr = cls.getAccessInfo().toString();
			detail.classes.add(clsInfo);
			clsAdded++;
		}

		// classCount/classCountNoDup stay true totals (independent of --limit) so callers can tell
		// how much was dropped when classesTruncated/subPackagesTruncated is set.
		detail.classCount = targetPkg.getClasses().size();
		detail.classCountNoDup = targetPkg.getClassesNoDup().size();

		return JsonOutput.ok(detail);
	}

	static class PackageDetail {
		String name;
		String fullName;
		String rawName;
		String rawFullName;
		boolean isRoot;
		boolean isLeaf;
		boolean isDefault;
		List<SubPackageInfo> subPackages;
		boolean subPackagesTruncated;
		List<ClassInfo> classes;
		boolean classesTruncated;
		int classCount;
		int classCountNoDup;
	}

	static class SubPackageInfo {
		String name;
		String fullName;
		int classCount;
	}

	static class ClassInfo {
		String fullName;
		String simpleName;
		boolean isInner;
		String accessStr;
	}
}
