package jadx.ai.cli.commands;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;

/**
 * Guards the 66th audit dimension (manifest/resource form-mismatch family, final candidate):
 * {@code android:pathSuffix} was NEVER extracted by either deep-link scanner.
 *
 * <p>Both {@link DeeplinkScanCommand} and {@link DeepLinkAuditCommand} claim (class javadoc / inventory
 * shape) to surface {@code pathPrefix}/{@code pathPattern}/{@code pathSuffix} from a manifest
 * {@code <data>} element, but the code only read {@code android:path}/{@code pathPrefix}/
 * {@code pathPattern} — {@code android:pathSuffix} (a "URI ends with" matcher, e.g. {@code /v2}) was never
 * read, so a deep link declared ONLY via {@code pathSuffix} had {@code path=null}/{@code paths=[]}
 * (silent info FN on the deep-link surface inventory). Verified vs a real aapt2-built
 * {@code dl_probe.apk} whose only {@code <data>} carried {@code android:pathSuffix="/v2"}: pre-fix the
 * {@code deeplink-scan} finding reported {@code path: null}; post-fix {@code path: "/v2"}.
 *
 * <p>The extraction uses {@link java.util.regex.Pattern#quote} on the FULL attribute name, so
 * {@code android:path} does NOT match {@code android:pathSuffix} (the quote anchors the entire name before
 * {@code \s*=\s*"} — {@code Suffix} after {@code android:path} is not {@code =}/whitespace). These tests
 * pin that the {@code path}-vs-{@code pathSuffix} disambiguation holds in both commands' {@code attr}
 * helpers, and that {@link DeeplinkScanCommand#resolvePath}'s fallback chain reaches the suffix arm.
 */
class DeeplinkPathSuffixTest {

	// --- DeeplinkScanCommand: ATTR_PATH_SUFFIX extraction + path/pathSuffix disambiguation ---

	@Test
	void deeplinkScanExtractsPathSuffix() {
		// Real jadx decoded form (verified vs dl_probe.apk): <data android:scheme="myapp" android:host="open"
		// android:pathSuffix="/v2"/>. aapt2 may also split attributes across lines.
		String dataAttrs = "android:scheme=\"myapp\" android:host=\"open\" android:pathSuffix=\"/v2\"";
		assertEquals("/v2", DeeplinkScanCommand.attr(dataAttrs, DeeplinkScanCommand.ATTR_PATH_SUFFIX),
				"must extract the pathSuffix value (was never read — silent info FN on the surface inventory)");
	}

	@Test
	void deeplinkScanPathSuffixAcrossMultipleLines() {
		// jadx/aapt2 multi-line form: attributes on separate lines (the real dl_probe.apk form).
		String dataAttrs = "android:scheme=\"myapp\"\n  android:host=\"open\"\n  android:pathSuffix=\"/v2\"";
		assertEquals("/v2", DeeplinkScanCommand.attr(dataAttrs, DeeplinkScanCommand.ATTR_PATH_SUFFIX),
				"must extract pathSuffix across newlines (the real decoded multi-line form)");
	}

	@Test
	void deeplinkScanPathDoesNotMatchPathSuffix() {
		// The critical disambiguation: android:path must NOT match android:pathSuffix (the quote anchors the
		// full name). If it did, a pathSuffix-only <data> would have its value silently swallowed as a "path".
		String dataAttrs = "android:pathSuffix=\"/v2\"";
		assertNull(DeeplinkScanCommand.attr(dataAttrs, java.util.regex.Pattern.compile(
				java.util.regex.Pattern.quote("android:path") + "\\s*=\\s*\"([^\"]+)\"")),
				"android:path must NOT match android:pathSuffix (else pathSuffix value is mis-read as path)");
	}

	@Test
	void deeplinkScanPathSuffixDoesNotMatchPath() {
		// And the reverse: android:pathSuffix must NOT match a plain android:path.
		String dataAttrs = "android:path=\"/exact\"";
		assertNull(DeeplinkScanCommand.attr(dataAttrs, DeeplinkScanCommand.ATTR_PATH_SUFFIX),
				"android:pathSuffix must NOT match a plain android:path");
	}

	// --- resolvePath fallback chain (pathSuffix is the missing 4th arm) ---

	@Test
	void resolvePathReturnsPathWhenPresent() {
		assertEquals("/exact", DeeplinkScanCommand.resolvePath("/exact", "/pre", ".*", "/v2"),
				"exact path is the most specific → preferred");
	}

	@Test
	void resolvePathReturnsPathPrefixWhenNoPath() {
		assertEquals("/pre", DeeplinkScanCommand.resolvePath(null, "/pre", ".*", "/v2"),
				"pathPrefix preferred over pattern/suffix");
	}

	@Test
	void resolvePathReturnsPathPatternWhenNoPathOrPrefix() {
		assertEquals(".*", DeeplinkScanCommand.resolvePath(null, null, ".*", "/v2"),
				"pathPattern preferred over suffix");
	}

	@Test
	void resolvePathReturnsPathSuffixWhenOnlySuffixPresent() {
		// The 66th-dim fix: pathSuffix is the LAST arm. Before the fix, pathSuffix was never read, so a
		// pathSuffix-only <data> resolved to null (silent info FN).
		assertEquals("/v2", DeeplinkScanCommand.resolvePath(null, null, null, "/v2"),
				"pathSuffix is the fallback when path/prefix/pattern are absent (was null — silent FN)");
	}

	@Test
	void resolvePathReturnsNullWhenNoPathAttribute() {
		assertNull(DeeplinkScanCommand.resolvePath(null, null, null, null),
				"a <data> with no path attribute → null (no crash)");
	}

	// --- DeepLinkAuditCommand: attr path/pathSuffix disambiguation ---

	@Test
	void deepLinkAuditAttrExtractsPathSuffix() {
		String dataAttrs = "android:pathSuffix=\"/v2\"";
		assertEquals("/v2", DeepLinkAuditCommand.attr(dataAttrs, "android:pathSuffix"),
				"deep-link-audit must extract pathSuffix (was never read — paths list missed the suffix)");
	}

	@Test
	void deepLinkAuditAttrPathDoesNotMatchPathSuffix() {
		String dataAttrs = "android:pathSuffix=\"/v2\"";
		assertNull(DeepLinkAuditCommand.attr(dataAttrs, "android:path"),
				"deep-link-audit: android:path must NOT match android:pathSuffix");
	}

	@Test
	void deepLinkAuditAttrPathSuffixDoesNotMatchPath() {
		String dataAttrs = "android:path=\"/exact\"";
		assertNull(DeepLinkAuditCommand.attr(dataAttrs, "android:pathSuffix"),
				"deep-link-audit: android:pathSuffix must NOT match a plain android:path");
	}

	@Test
	void deepLinkAuditAttrExtractsExactPath() {
		// A <data> with a plain android:path must still resolve via the android:name name (no regression).
		String dataAttrs = "android:path=\"/exact\"";
		assertEquals("/exact", DeepLinkAuditCommand.attr(dataAttrs, "android:path"),
				"a plain android:path must still extract (no regression)");
	}
}
