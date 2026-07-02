package jadx.ai.cli.util;

import java.util.ArrayList;
import java.util.List;

import org.junit.jupiter.api.Test;

import jadx.api.impl.SimpleCodeInfo;
import jadx.core.xmlgen.ResContainer;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Guards the 24th audit dimension: resource text scanning must descend into a {@code resources.arsc}
 * table's sub-files ({@code res/values/strings.xml}) — the table's own {@code getText()} is only the
 * {@code public.xml} index (name + id, no values), so the actual string-resource VALUES live in the
 * synthesized sub-files. Commands that scanned only {@code getText()} saw every string resource's NAME
 * but never its VALUE — a silent false-negative for apps that externalize secrets/URLs/Firebase config
 * into {@code strings.xml} (the standard {@code google-services.json} build).
 */
class ResourceTextScannerTest {

	/** A decoded resource carrying a fixed code string (the resource's decoded text). */
	private static SimpleCodeInfo codeInfo(String text) {
		return new SimpleCodeInfo(text);
	}

	@Test
	void walkContainerDescendsIntoResTableSubFiles() {
		// A resources.arsc table: root text is the public.xml INDEX (no values); the string VALUES are
		// in a sub-file res/values/strings.xml. The walker must yield BOTH the root text AND the sub-file
		// text, so a scanner sees the values.
		ResContainer stringsXml = ResContainer.textResource("res/values/strings.xml",
				codeInfo("<resources><string name=\"api_key\">AIzaSy...</string></resources>"));
		ResContainer table = ResContainer.resourceTable("resources.arsc",
				List.of(stringsXml),
				codeInfo("<resources><public type=\"string\" name=\"api_key\" id=\"0x7f010004\"/></resources>"));

		List<String> names = new ArrayList<>();
		List<String> texts = new ArrayList<>();
		ResourceTextScanner.walkContainer("resources.arsc", table, (name, text) -> {
			names.add(name);
			texts.add(text);
		});

		assertTrue(names.contains("resources.arsc"), "the table's own (public.xml) text must be yielded");
		assertTrue(names.contains("res/values/strings.xml"),
				"the strings.xml sub-file must be yielded — this is where the VALUES live (was a silent FN)");
		assertTrue(texts.stream().anyMatch(t -> t.contains("AIzaSy...")),
				"the string-resource VALUE must be visible to the scanner");
	}

	@Test
	void walkContainerYieldsTextResourceDirectly() {
		// A plain TEXT resource (e.g. a network_security_config.xml) has no sub-files — its own text is
		// yielded directly.
		ResContainer nsc = ResContainer.textResource("res/xml/network_security_config.xml",
				codeInfo("<network-security-config><domain-config>...</domain-config></network-security-config>"));
		List<String> names = new ArrayList<>();
		ResourceTextScanner.walkContainer("res/xml/network_security_config.xml", nsc, (name, text) -> names.add(name));
		assertEquals(1, names.size(), "a text resource with no sub-files yields exactly one unit");
		assertEquals("res/xml/network_security_config.xml", names.get(0));
	}

	@Test
	void walkContainerRecursesNestedSubFiles() {
		// A table whose sub-file itself has sub-files (jadx occasionally nests) — the walker recurses.
		ResContainer inner = ResContainer.textResource("res/values/inner.xml", codeInfo("inner-value"));
		ResContainer stringsXml = ResContainer.textResource("res/values/strings.xml",
				codeInfo("strings-value"));
		ResContainer table = ResContainer.resourceTable("resources.arsc",
				List.of(stringsXml, inner),
				codeInfo("public-index"));
		List<String> names = new ArrayList<>();
		ResourceTextScanner.walkContainer("resources.arsc", table, (name, text) -> names.add(name));
		assertTrue(names.contains("res/values/strings.xml"));
		assertTrue(names.contains("res/values/inner.xml"),
				"nested sub-files must be recursed into");
	}

	@Test
	void walkContainerSkipsNullTextSubFile() {
		// A decoded-data sub-file (e.g. an image) has no text — its sub-files (if any) are still walked,
		// but the null-text unit is skipped (no NPE).
		ResContainer stringsXml = ResContainer.textResource("res/values/strings.xml", codeInfo("value"));
		// decodedData containers have no getText content
		ResContainer image = ResContainer.decodedData("res/drawable/icon.png", new byte[] {1, 2, 3});
		ResContainer table = ResContainer.resourceTable("resources.arsc",
				List.of(image, stringsXml),
				codeInfo("public-index"));
		List<String> names = new ArrayList<>();
		ResourceTextScanner.walkContainer("resources.arsc", table, (name, text) -> names.add(name));
		assertTrue(names.contains("res/values/strings.xml"),
				"the strings.xml sub-file must still be yielded even when a sibling has no text");
	}
}
