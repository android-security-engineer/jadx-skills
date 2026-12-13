package jadx.ai.cli.commands;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Guards the 104th audit dimension (all-or-nothing class-scope guard FN — the
 * {@code ExportedProviderScanCommand} {@code classGuardsPath} whole-class suppress family):
 * {@link ExportedProviderScanCommand} computed {@code classGuardsPath = CANONICAL_GUARD.matcher(code).find()}
 * (class-scope) and fed it to {@code providerPathTraversalSignal(classHasOpenFile, classHasUriSource,
 * classGuardsPath, line)} — so a ContentProvider whose {@code openFile} override guards its File with
 * {@code getCanonicalPath()} (canonical guard in ONE method) AND whose {@code openAssetFile} override
 * opens an UNGUARDED {@code new File(uri.getLastPathSegment())} (a DIFFERENT method) suppressed the
 * unguarded override's {@code provider_path_traversal}/high. A canonical guard is a PER-SINK validation
 * (it guards the File it is called on), NOT a whole-class property — the whole-class suppress was a
 * silent high FN. Verified pre-fix: {@code exported-provider-scan} on EpProbe (guarded {@code openFile}
 * + unguarded {@code openAssetFile}) → count=2 (both {@code provider_uri_trusted}/info),
 * highSeverityCount=0; the unguarded override's high was silently dropped.
 *
 * <p><b>Fix.</b> Demote the guard check from class-scope to METHOD-scope (same family/fix as the
 * 103rd-dim {@code PathTraversalScanCommand}): a canonical guard suppresses a sink only if it appears
 * in the SAME METHOD as the sink ({@code methodGuardsPath} walks the decompiled method body enclosing
 * the sink line). This avoids both the FN (a guard in a different override no longer suppresses) and
 * the FP a PER-LINE check would introduce (jadx does NOT inline
 * {@code File f = new File(...); if (!f.getCanonicalPath()...)} — the sink and its guard land on
 * separate lines within one method, so per-line would FP the common guarded override; method-scope
 * keeps the guarded override suppressed). Verified vs real javac→d8→jadx: EpProbe (guard in the
 * {@code openFile} override → that sink suppressed; unguarded {@code openAssetFile} override → fires
 * high at the unguarded sink line).
 */
class ExportedProviderMethodScopedGuardFnTest {

	// Mirror execute()'s method-scoped decision. classHasOpenFile/classHasUriSource are computed as in
	// execute() (the OPENFILE_CTX/URI_SOURCE regexes are private, so mirror them by presence: every
	// fixture defines an openFile/openAssetFile method and a getLastPathSegment call).
	private static boolean fires(String code, String sinkLine) {
		boolean classHasOpenFile = code.contains("openFile(") || code.contains("openAssetFile(");
		boolean classHasUriSource = ExportedProviderScanCommand.URI_SOURCE.matcher(code).find();
		String[] lines = code.split("\n", -1);
		int sinkIdx = -1;
		for (int i = 0; i < lines.length; i++) {
			if (lines[i].equals(sinkLine)) {
				sinkIdx = i;
				break;
			}
		}
		boolean methodGuardsPath = sinkIdx >= 0
				&& ExportedProviderScanCommand.methodGuardsPath(lines, sinkIdx);
		return ExportedProviderScanCommand.providerPathTraversalSignal(
				classHasOpenFile, classHasUriSource, methodGuardsPath, sinkLine);
	}

	// === the FN: guard in a DIFFERENT override does NOT suppress (104th-dim fix) ===

	@Test
	void guardInDifferentOverrideDoesNotSuppressUnguardedSink() {
		// Mirrors the real jadx-decompiled EpProbe form: openFile guards its File (getCanonicalPath same
		// method), openAssetFile opens an unguarded File in a DIFFERENT method. The unguarded sink fires.
		String code = "public class EpProbe extends ContentProvider {\n"
				+ "    public ParcelFileDescriptor openFile(Uri uri, String str) throws FileNotFoundException {\n"
				+ "        File file = new File(getFilesDir(), uri.getLastPathSegment());\n"
				+ "        if (!file.getCanonicalPath().startsWith(getFilesDir().getCanonicalPath())) throw new SecurityException();\n"
				+ "        return ParcelFileDescriptor.open(file, 268435456);\n"
				+ "    }\n"
				+ "    public AssetFileDescriptor openAssetFile(Uri uri, String str) throws FileNotFoundException {\n"
				+ "        return new AssetFileDescriptor(ParcelFileDescriptor.open(new File(getFilesDir(), uri.getLastPathSegment()), 268435456), 0L, 0L);\n"
				+ "    }\n"
				+ "}";
		assertTrue(fires(code, "        return new AssetFileDescriptor(ParcelFileDescriptor.open(new File(getFilesDir(), uri.getLastPathSegment()), 268435456), 0L, 0L);"),
				"an unguarded sink in an override with NO canonical guard fires high — a guard in a "
						+ "DIFFERENT override does not protect it (the 104th-dim FN fix)");
		// The guarded override's own sink is suppressed (guard same method).
		assertFalse(fires(code, "        File file = new File(getFilesDir(), uri.getLastPathSegment());"),
				"the guarded sink in openFile (guard in the SAME method) is suppressed — no FP");
	}

	// === guard in the SAME method suppresses (no FP on the common guarded override) ===

	@Test
	void guardSameMethodSplitLinesSuppresses() {
		// Mirrors the real jadx-decompiled openFile form: File sink on L3, getCanonicalPath guard on L4 —
		// jadx does NOT inline them. Method-scoped: the guard is in the sink's own method → suppressed.
		String code = "public class EpGuard extends ContentProvider {\n"
				+ "    public ParcelFileDescriptor openFile(Uri uri, String str) throws IOException {\n"
				+ "        File file = new File(getFilesDir(), uri.getLastPathSegment());\n"
				+ "        if (!file.getCanonicalPath().startsWith(getFilesDir().getCanonicalPath())) throw new SecurityException();\n"
				+ "        return ParcelFileDescriptor.open(file, 268435456);\n"
				+ "    }\n"
				+ "}";
		assertFalse(fires(code, "        File file = new File(getFilesDir(), uri.getLastPathSegment());"),
				"a sink whose method has a getCanonicalPath guard (even on a separate line) is suppressed "
						+ "— no FP on the common guarded idiom (per-line would FP this; method-scope does not)");
	}

	// === no guard anywhere → fires (baseline, no regression) ===

	@Test
	void noGuardFires() {
		String code = "public class EpUnguarded extends ContentProvider {\n"
				+ "    public ParcelFileDescriptor openFile(Uri uri, String str) throws FileNotFoundException {\n"
				+ "        return ParcelFileDescriptor.open(new File(getFilesDir(), uri.getLastPathSegment()), 268435456);\n"
				+ "    }\n"
				+ "}";
		assertTrue(fires(code, "        return ParcelFileDescriptor.open(new File(getFilesDir(), uri.getLastPathSegment()), 268435456);"),
				"a sink in a method/override with NO canonical guard fires high (no regression)");
	}

	// === methodGuardsPath returns false when no enclosing method decl ===

	@Test
	void methodGuardsPathNoMethodDeclReturnsFalse() {
		// A sink line with no enclosing method declaration (synthetic init / field init). Falls back to
		// false (no method-scoped guard credited) — conservative toward reporting (avoids FN).
		String[] lines = {
				"public class X extends ContentProvider {",
				"    File f = new File(getFilesDir(), uri.getLastPathSegment());",
				"}"
		};
		assertFalse(ExportedProviderScanCommand.methodGuardsPath(lines, 1),
				"a sink with no enclosing method decl → methodGuardsPath=false (no guard credited)");
	}
}
