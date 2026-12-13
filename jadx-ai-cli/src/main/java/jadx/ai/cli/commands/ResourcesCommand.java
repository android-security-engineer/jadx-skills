package jadx.ai.cli.commands;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

import picocli.CommandLine.Command;
import picocli.CommandLine.Option;

import jadx.ai.cli.output.JsonOutput;
import jadx.api.JadxDecompiler;
import jadx.api.ResourceFile;
import jadx.api.ResourceType;

@Command(name = "resources", description = "List and read embedded resource files (AndroidManifest, XML, ARSC, etc.)")
public class ResourcesCommand extends AbstractCommand {

	@Option(
			names = { "-t", "--type" },
			description = "Filter by resource type: MANIFEST, XML, ARSC, IMG, FONT, JSON, TEXT, HTML, LIB, CODE, APK, ARCHIVE, VIDEOS, SOUNDS"
	)
	protected String resourceType;

	@Option(names = { "-n", "--name" }, description = "Filter by resource name (substring match)")
	protected String nameFilter;

	@Option(names = { "--content" }, description = "Include resource content (text resources only)")
	protected boolean includeContent;

	@Option(names = { "--limit" }, description = "Maximum number of resources returned (0 = no limit)", defaultValue = "200")
	protected int limit = 200;

	@Option(names = { "--max-chars" }, description = "Cap per-resource content length when --content is set (chars)", defaultValue = "50000")
	protected int maxChars = 50000;

	@Override
	protected void applyArgs(Map<String, Object> args) {
		this.resourceType = (String) args.get("type");
		this.nameFilter = (String) args.get("name");
		this.includeContent = Boolean.TRUE.equals(args.get("content"));
		if (args.containsKey("limit") && args.get("limit") != null) {
			this.limit = ((Number) args.get("limit")).intValue();
		}
		if (args.containsKey("max-chars") && args.get("max-chars") != null) {
			this.maxChars = ((Number) args.get("max-chars")).intValue();
		}
	}

	@Override
	protected Object execute(JadxDecompiler decompiler) throws Exception {
		List<ResourceInfo> results = new ArrayList<>();
		boolean truncated = false;
		for (ResourceFile res : decompiler.getResources()) {
			if (limit > 0 && results.size() >= limit) {
				truncated = true;
				break;
			}
			if (resourceType != null) {
				try {
					ResourceType filterType = ResourceType.valueOf(resourceType.toUpperCase());
					if (res.getType() != filterType) {
						continue;
					}
				} catch (IllegalArgumentException e) {
					return JsonOutput.error("InvalidResourceType",
							"Unknown resource type: " + resourceType);
				}
			}
			if (nameFilter != null && !res.getOriginalName().contains(nameFilter)) {
				continue;
			}
			ResourceInfo info = new ResourceInfo();
			info.name = res.getOriginalName();
			info.type = res.getType().name();
			info.deobfName = res.getDeobfName();
			if (includeContent) {
				try {
					var container = res.loadContent();
					if (container != null) {
						String text = container.getText().toString();
						info.content = truncate(text, maxChars);
						info.contentTruncated = text != null && text.length() > maxChars;
					}
				} catch (Exception e) {
					info.content = null;
				}
			}
			results.add(info);
		}
		// Wrap the list in a structured result so the `truncated` flag (list-level cap) survives
		// alongside the per-resource contentTruncated flags. JsonOutput.list drops top-level fields,
		// so emit an object whose `resources` is the (possibly capped) list.
		ResourcesResult result = new ResourcesResult();
		result.resources = results;
		result.truncated = truncated;
		result.count = results.size();
		return JsonOutput.ok(result);
	}

	private static String truncate(String s, int max) {
		if (s == null) {
			return null;
		}
		return s.length() <= max ? s : s.substring(0, max) + "\n... [truncated]";
	}

	@Override
	protected Map<String, Object> buildDaemonArgs() {
		Map<String, Object> args = new HashMap<>();
		if (resourceType != null) {
			args.put("type", resourceType);
		}
		if (nameFilter != null) {
			args.put("name", nameFilter);
		}
		args.put("content", includeContent);
		args.put("limit", limit);
		args.put("max-chars", maxChars);
		return args;
	}

	static class ResourcesResult {
		List<ResourceInfo> resources;
		int count;
		boolean truncated;
	}

	static class ResourceInfo {
		String name;
		String type;
		String deobfName;
		String content;
		boolean contentTruncated;
	}
}
