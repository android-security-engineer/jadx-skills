package jadx.ai.cli.commands;

import java.util.List;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Guards the 65th audit dimension in {@link NfcScanCommand}: {@code nfcTechList} was ALWAYS EMPTY (silent FN
 * on the NFC attack-surface inventory).
 *
 * <p><b>Root cause.</b> Android's tech-list is a SEPARATE {@code res/xml/<name>.xml} resource (containing
 * {@code <tech-list><tech>android.nfc.tech.Ndef</tech>...</tech-list>}), referenced from the manifest via
 * {@code <meta-data android:name="android.nfc.action.TECH_DISCOVERED" android:resource="@xml/<name>"/>}. The
 * {@code <tech>} element NEVER appears in the manifest itself — but the old code scanned the MANIFEST text for
 * {@code <tech>}, so it found nothing and {@code nfcTechList} was always {@code []}. A pinned/NFC-aware app
 * reported an empty tech list (silent FN; the manifest filter was the only NFC signal).
 *
 * <p><b>Fix.</b> {@link NfcScanCommand#extractTechList} resolves the {@code @xml/<name>} reference from the
 * manifest's TECH_DISCOVERED meta-data ({@link #resolveTechListResourceName}), loads that resource text via
 * {@code ManifestUtil.loadResourceText}, and parses the {@code <tech>} entries
 * ({@link #parseTechEntries}). Verified vs a real aapt2-built probe APK ({@code nfc_probe.apk}) whose manifest
 * declared a TECH_DISCOVERED meta-data referencing {@code @xml/nfc_tech_list} and whose
 * {@code res/xml/nfc_tech_list.xml} listed {@code android.nfc.tech.Ndef} + {@code android.nfc.tech.NfcA}:
 * post-fix the scan reported {@code nfcTechList: ['android.nfc.tech.Ndef', 'android.nfc.tech.NfcA']} (was
 * {@code []}); a non-NFC APK ({@code nsc_0pin.apk}) reported {@code []} (no FP).
 *
 * <p>These tests exercise the two pure extraction helpers ({@code resolveTechListResourceName} and
 * {@code parseTechEntries}) directly — the manifest regex parsing and the tech-XML parsing are the core logic
 * of the fix, and being pure functions they need no {@code JadxDecompiler} fixture.
 */
class NfcTechListTest {

	// --- resolveTechListResourceName (manifest → @xml/<name> reference) ---

	@Test
	void resolvesResourceNameFromSingleLineMetaData() {
		// jadx may decode the meta-data onto a single line.
		String manifest = "<meta-data android:name=\"android.nfc.action.TECH_DISCOVERED\" "
				+ "android:resource=\"@xml/nfc_tech_list\"/>";
		assertEquals("nfc_tech_list", NfcScanCommand.resolveTechListResourceName(manifest),
				"must resolve the @xml/<name> resource referenced by the TECH_DISCOVERED meta-data");
	}

	@Test
	void resolvesResourceNameAcrossMultipleLines() {
		// jadx's manifest meta-data multi-line form: android:name and android:resource on separate lines.
		// The [^>]* between TECH_DISCOVERED" and android:resource must bridge the newline (aapt2 always emits
		// android:name before android:resource for a <meta-data>, but they may land on separate lines —
		// verified vs nfc_probe.apk, the real decoded form).
		String manifest = "<meta-data\n  android:name=\"android.nfc.action.TECH_DISCOVERED\"\n"
				+ "  android:resource=\"@xml/nfc_tech_list\"/>";
		assertEquals("nfc_tech_list", NfcScanCommand.resolveTechListResourceName(manifest),
				"must bridge the newline between android:name and android:resource (jadx multi-line form)");
	}

	@Test
	void resolvesResourceNameWithUnderscoresAndDigits() {
		// Real-world tech-list resource names use underscores/digits (e.g. nfc_tech_list_2).
		String manifest = "<meta-data android:name=\"android.nfc.action.TECH_DISCOVERED\" "
				+ "android:resource=\"@xml/nfc_tech_list_2\"/>";
		assertEquals("nfc_tech_list_2", NfcScanCommand.resolveTechListResourceName(manifest),
				"must capture resource names with underscores/digits");
	}

	@Test
	void returnsNullWhenNoTechDiscoveredMetaData() {
		// An app with an NDEF/TAG intent-filter but no TECH_DISCOVERED has no tech-list resource to resolve.
		String manifest = "<intent-filter><action android:name=\"android.nfc.action.NDEF_DISCOVERED\"/></intent-filter>";
		assertNull(NfcScanCommand.resolveTechListResourceName(manifest),
				"no TECH_DISCOVERED meta-data → null (no tech-list resource to load)");
	}

	@Test
	void returnsNullForEmptyManifest() {
		assertNull(NfcScanCommand.resolveTechListResourceName(null),
				"null manifest → null (no NPE)");
		assertNull(NfcScanCommand.resolveTechListResourceName(""),
				"empty manifest → null");
	}

	@Test
	void doesNotMatchTechDiscoveredAsValue() {
		// A <data> or <action> whose value contains "TECH_DISCOVERED" is not a tech-list resource reference —
		// only a meta-data android:resource="@xml/..." pointing at the TECH_DISCOVERED meta-data qualifies.
		// This manifest mentions TECH_DISCOVERED but has NO android:resource, so it must NOT resolve a name.
		String manifest = "<action android:name=\"android.nfc.action.TECH_DISCOVERED\"/>";
		assertNull(NfcScanCommand.resolveTechListResourceName(manifest),
				"a bare action with no @xml resource must not resolve a tech-list name "
						+ "(would otherwise mis-load an unrelated resource)");
	}

	// --- parseTechEntries (tech-list XML resource → tech class names) ---

	@Test
	void parsesSingleTechEntry() {
		String xml = "<tech-list><tech>android.nfc.tech.Ndef</tech></tech-list>";
		assertEquals(List.of("android.nfc.tech.Ndef"),
				NfcScanCommand.parseTechEntries(xml),
				"must parse a single <tech> class entry");
	}

	@Test
	void parsesMultipleTechEntriesInOrder() {
		String xml = "<tech-list>"
				+ "<tech>android.nfc.tech.Ndef</tech>"
				+ "<tech>android.nfc.tech.NfcA</tech>"
				+ "<tech>android.nfc.tech.NfcB</tech>"
				+ "</tech-list>";
		assertEquals(List.of("android.nfc.tech.Ndef", "android.nfc.tech.NfcA", "android.nfc.tech.NfcB"),
				NfcScanCommand.parseTechEntries(xml),
				"must parse all <tech> entries in document order");
	}

	@Test
	void parsesMultiLineTechEntry() {
		// jadx may emit the tech class on its own line, separated from the tags by whitespace/newlines.
		String xml = "<tech-list>\n  <tech>\n    android.nfc.tech.Ndef\n  </tech>\n</tech-list>";
		assertEquals(List.of("android.nfc.tech.Ndef"),
				NfcScanCommand.parseTechEntries(xml),
				"DOTALL + trim must tolerate the class name on a separate line from the tags");
	}

	@Test
	void parsesTechEntryWithAttributes() {
		// A <tech> element may carry attributes (rare, but the [^>]* must skip them).
		String xml = "<tech-list><tech class=\"nfc\">android.nfc.tech.NfcA</tech></tech-list>";
		assertEquals(List.of("android.nfc.tech.NfcA"),
				NfcScanCommand.parseTechEntries(xml),
				"must skip attributes on the <tech> element");
	}

	@Test
	void returnsEmptyForTechXmlWithNoTechEntries() {
		String xml = "<tech-list></tech-list>";
		assertTrue(NfcScanCommand.parseTechEntries(xml).isEmpty(),
				"a tech-list with no <tech> children → empty list (not null, not a crash)");
	}

	@Test
	void returnsEmptyForNullTechXml() {
		assertTrue(NfcScanCommand.parseTechEntries(null).isEmpty(),
				"null tech XML → empty list (no NPE)");
	}
}
