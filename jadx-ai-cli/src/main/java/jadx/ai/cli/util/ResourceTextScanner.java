package jadx.ai.cli.util;

import java.util.ArrayList;
import java.util.List;
import java.util.function.BiConsumer;

import jadx.api.JadxDecompiler;
import jadx.api.ResourceFile;
import jadx.core.xmlgen.ResContainer;

/**
 * Shared helpers for scanning the decoded text of <em>all</em> APK resources — including the
 * {@code res/values/strings.xml} entries that live INSIDE a {@code resources.arsc} resource table.
 *
 * <p><b>Why this exists.</b> jadx decodes a compiled APK's {@code resources.arsc} into a
 * {@link ResContainer} of type {@code RES_TABLE}. The table's own {@link ResContainer#getText()}
 * returns only the {@code public.xml} index ({@code <public type="string" name="..." id="0x..."/>}
 * — name + id, <b>no values</b>). The actual {@code <string name="x">value</string>} entries are
 * synthesized into <em>sub-files</em> ({@link ResContainer#getSubFiles()} — e.g.
 * {@code res/values/strings.xml}, {@code res/values/colors.xml}). Commands that scanned only
 * {@code container.getText()} therefore saw every string resource's NAME but never its VALUE — a
 * silent false-negative for apps that externalize secrets/URLs/Firebase config into
 * {@code strings.xml} (the standard {@code google-services.json} build does exactly this).
 *
 * <p>This is the 24th audit dimension (AndroidManifest / resource binary-XML decode). The fix is
 * structural: a single traversal that, for each resource, yields the text of the resource itself
 * (for {@code TEXT}/{@code MANIFEST}/{@code XML} types) PLUS the text of every sub-file (for
 * {@code RES_TABLE}). Callers receive {@code (name, text)} pairs and scan them with their existing
 * regex sets. Reference: {@code jadx-ai-gui} {@code ResourceRoutes} already walks
 * {@code getSubFiles()} this way.
 *
 * <p>Every loader call is guarded: a malformed resource (jadx may fail to decode one entry in a
 * large table) is skipped rather than aborting the whole scan.
 */
public final class ResourceTextScanner {

	private ResourceTextScanner() {
	}

	/**
	 * A decoded resource text unit: the resource/sub-file name and its decoded text. Names for ARSC
	 * sub-files are the synthesized paths (e.g. {@code res/values/strings.xml}); top-level resources
	 * use their original APK path.
	 */
	public static final class TextUnit {
		private final String name;
		private final String text;

		public TextUnit(String name, String text) {
			this.name = name;
			this.text = text;
		}

		public String getName() {
			return name;
		}

		public String getText() {
			return text;
		}
	}

	/**
	 * Collect the decoded text of every resource in the APK, expanding {@code resources.arsc} into its
	 * sub-files so {@code strings.xml} values are visible. The manifest, every XML resource, and every
	 * ARSC sub-file (strings/colors/etc.) each produce one {@link TextUnit}.
	 *
	 * @param decompiler the loaded decompiler
	 * @return a list of {@code (name, text)} units; resources that fail to decode are skipped
	 */
	public static List<TextUnit> collectAll(JadxDecompiler decompiler) {
		List<TextUnit> units = new ArrayList<>();
		walk(decompiler, (name, text) -> units.add(new TextUnit(name, text)));
		return units;
	}

	/**
	 * Walk every resource's decoded text and invoke {@code consumer} with {@code (name, text)} for each.
	 * Expands {@code resources.arsc} sub-files. Streaming variant of {@link #collectAll} for commands
	 * that want to scan without buffering all resource text at once.
	 */
	public static void walk(JadxDecompiler decompiler, BiConsumer<String, String> consumer) {
		for (ResourceFile res : decompiler.getResources()) {
			ResContainer container;
			try {
				container = res.loadContent();
			} catch (Exception e) {
				continue;
			}
			if (container == null) {
				continue;
			}
			walkContainer(res.getOriginalName(), container, consumer);
		}
	}

	/**
	 * Walk a single {@link ResContainer}: emit its own text, then recurse into its sub-files (the
	 * {@code res/values/strings.xml} entries inside a {@code RES_TABLE}). A sub-file's text may itself
	 * have sub-files (nested containers), so this recurses. Package-private for testing.
	 */
	static void walkContainer(String name, ResContainer container, BiConsumer<String, String> consumer) {
		String text = readText(container);
		if (text != null && !text.isEmpty()) {
			consumer.accept(name, text);
		}
		List<ResContainer> subFiles = container.getSubFiles();
		if (subFiles != null) {
			for (ResContainer sub : subFiles) {
				String subName = sub.getName();
				if (subName == null) {
					subName = name + "/<sub>";
				}
				walkContainer(subName, sub, consumer);
			}
		}
	}

	private static String readText(ResContainer container) {
		try {
			if (container.getText() != null) {
				return container.getText().toString();
			}
		} catch (Exception e) {
			// decodedData-only container (e.g. a raw image) has no text — skip
		}
		return null;
	}
}
