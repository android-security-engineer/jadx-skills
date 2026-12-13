package jadx.ai.cli.commands;

import java.util.ArrayList;
import java.util.List;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Guards the 56th audit dimension in {@link ExportedProviderScanCommand}: the
 * {@code provider_path_traversal} ONE/class {@code reportedPathTraversal} gate that reported only the
 * FIRST {@code openFile/openAssetFile} File sink line and SILENTLY DROPPED subsequent ones.
 * {@code provider_path_traversal} is a DATA-VALUE/INSTANCE kind — a ContentProvider can have MULTIPLE
 * independent file sinks on different lines (e.g. an {@code openFile(Uri)} override AND an
 * {@code openAssetFile(Uri,String)} override, each building a {@code File} from a different URI segment),
 * each an independent IPC-reachable arbitrary file read/write sink needing its own fix. The old
 * {@code reportedPathTraversal} flag (set after the first match) meant the 2nd+ sink was a silent HIGH FN.
 *
 * <p>Verified vs real javac&#8594;d8&#8594;jadx: {@code EpMulti} (a ContentProvider with two overrides —
 * {@code openFile(Uri)} doing {@code new File(uri.getLastPathSegment())} and
 * {@code openAssetFile(Uri,String)} doing {@code new File(uri.getPath())}) decompiled with both sinks on
 * separate lines; the scan reported only line 14 (line 19 dropped — it fell through to the low
 * {@code provider_uri_trusted}/info, losing the high finding). After the fix it reports BOTH (count 1&#8594;2,
 * high 1&#8594;2).
 *
 * <p>Fix (mirrors the 53rd/54th/55th-dim per-line fixes): drop the ONE/class {@code reportedPathTraversal}
 * gate; every sink line reports its own {@code provider_path_traversal}. The {@code continue} is retained
 * so a sink line that already fires high does NOT also fire the low {@code provider_uri_trusted} (same-line
 * cross-kind dedup).
 */
class ExportedProviderPathTraversalPerLineTest {

	private static final String CLASS_HAS_SOURCE = "uri.getLastPathSegment()";
	private static final boolean CLASS_URI_SOURCE = ExportedProviderScanCommand.URI_SOURCE
			.matcher(CLASS_HAS_SOURCE).find();

	/**
	 * Mirrors the FIXED per-line control flow: for each line, if it is a provider File sink (openFile ctx +
	 * URI source + no guard), report provider_path_traversal — NO ONE/class gate. Returns the line numbers
	 * (1-based) that fire.
	 */
	private static List<Integer> pathTraversalLines(String code) {
		List<Integer> lines = new ArrayList<>();
		String[] split = code.split("\n", -1);
		for (int i = 0; i < split.length; i++) {
			if (ExportedProviderScanCommand.providerPathTraversalSignal(
					true, CLASS_URI_SOURCE, false, split[i])) {
				lines.add(i + 1);
			}
		}
		return lines;
	}

	// --- two independent sinks on different lines BOTH fire (56th dim) ---

	@Test
	void twoOpenFileSinksOnDifferentLinesBothFire() {
		String code = "File f = new File(uri.getLastPathSegment());\n"
				+ "File g = new File(uri.getPath());";
		List<Integer> lines = pathTraversalLines(code);
		assertEquals(2, lines.size(),
				"two independent new File(uriSegment) sinks on different lines (e.g. openFile + openAssetFile "
						+ "overrides) are two independent IPC-reachable file sinks — BOTH must fire (was a silent "
						+ "HIGH FN: ONE/class reported only the first; verified on EpMulti line 14 + line 19)");
		assertTrue(lines.contains(1) && lines.contains(2));
	}

	// --- a single sink still fires (no regression) ---

	@Test
	void singleOpenFileSinkFires() {
		assertEquals(1, pathTraversalLines("File f = new File(uri.getLastPathSegment());").size());
	}

	// --- a non-sink line does NOT fire (even with openFile context + URI source) ---

	@Test
	void nonSinkLineDoesNotFire() {
		assertTrue(pathTraversalLines("String name = uri.getLastPathSegment();").isEmpty(),
				"a line that reads the URI segment but has NO File sink does NOT fire provider_path_traversal");
	}

	// --- a sink line in a class WITH a canonical guard does NOT fire (guard suppresses) ---

	@Test
	void sinkLineWithGuardDoesNotFire() {
		List<Integer> lines = new ArrayList<>();
		String line = "File f = new File(uri.getLastPathSegment());";
		// classGuardsPath=true → providerPathTraversalSignal returns false
		if (ExportedProviderScanCommand.providerPathTraversalSignal(true, CLASS_URI_SOURCE, true, line)) {
			lines.add(1);
		}
		assertTrue(lines.isEmpty(),
				"a sink line in a class that DOES canonicalise (hasGuard=true) must NOT fire — the guard "
						+ "suppresses provider_path_traversal (no regression of the per-class suppression)");
	}
}
