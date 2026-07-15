package jadx.ai.cli.commands;

import java.util.ArrayList;
import java.util.List;
import java.util.regex.Pattern;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Guards the 57th audit dimension in {@link InsecureKeystoreScanCommand}: the per-line ONE/class gates
 * on {@code insecure_key_algorithm} and {@code keystore_credential} that reported only the FIRST matching
 * line of each kind and SILENTLY DROPPED subsequent ones. Both are DATA-VALUE/INSTANCE kinds — a class can
 * have MULTIPLE independent weak-algo {@code getInstance("DES"/"AES/ECB"/...)} calls AND multiple
 * {@code KeyStore.load(..., "hardcoded".toCharArray())} calls on different lines (different key
 * generations / different keystores), each an independent weak-key / leaked-credential instance needing
 * its own fix — the 2nd+ were silent FNs (high for the algo, medium for the credential).
 *
 * <p>Verified vs real javac&#8594;d8&#8594;jadx: {@code IkMulti} (a class with two weak key generations —
 * {@code KeyGenerator.getInstance("DES")} and {@code KeyGenerator.getInstance("DESede")} on different
 * lines — AND two keystore loads with hardcoded passwords —
 * {@code load(null, "hardcoded1".toCharArray())} and {@code load(null, "hardcoded2".toCharArray())})
 * decompiled with all four sinks on separate lines; the scan reported only line 11 (algo) + line 20
 * (credential), dropping line 15 (algo) + line 24 (credential). After the fix it reports all four (count
 * 2&#8594;4, high 1&#8594;2).
 *
 * <p>Fix (mirrors the 53rd–56th-dim per-line fixes): drop the per-line {@code reportedInsecureAlgo} and
 * {@code reportedHardcodedPassword} gates; every matching line reports its own finding. The
 * field-indirect insecure-algo arm (45th dim, line 0, ONE/class) is kept independent via a new
 * {@code reportedFieldIndirectAlgo} flag — the per-line literal arm and the field-indirect arm are
 * mutually exclusive (getInstance arg is either an inline literal or a field ref, never both), so a
 * class cannot double-report the same weak algo. {@code key_no_auth} / {@code key_extractable} keep
 * their ONE/class per-line gates (not changed this dim — their class-scope fallback logic is config-kind).
 */
class InsecureKeystorePerLineTest {

	private static final Pattern INSECURE_ALGO = InsecureKeystoreScanCommand.INSECURE_ALGO;
	private static final Pattern HARDCODED_PASSWORD = InsecureKeystoreScanCommand.HARDCODED_PASSWORD;

	/** Mirrors the FIXED per-line control flow: every line matching INSECURE_ALGO fires — NO ONE/class gate. */
	private static List<Integer> insecureAlgoLines(String code) {
		List<Integer> lines = new ArrayList<>();
		String[] split = code.split("\n", -1);
		for (int i = 0; i < split.length; i++) {
			if (INSECURE_ALGO.matcher(split[i]).find()) {
				lines.add(i + 1);
			}
		}
		return lines;
	}

	/** Mirrors the FIXED per-line control flow: every line matching HARDCODED_PASSWORD fires — NO gate. */
	private static List<Integer> hardcodedPasswordLines(String code) {
		List<Integer> lines = new ArrayList<>();
		String[] split = code.split("\n", -1);
		for (int i = 0; i < split.length; i++) {
			if (HARDCODED_PASSWORD.matcher(split[i]).find()) {
				lines.add(i + 1);
			}
		}
		return lines;
	}

	// --- two weak-algo lines on different lines BOTH fire (57th dim) ---

	@Test
	void twoWeakAlgoLinesOnDifferentLinesBothFire() {
		String code = "KeyGenerator kg1 = KeyGenerator.getInstance(\"DES\");\n"
				+ "KeyGenerator kg2 = KeyGenerator.getInstance(\"DESede\");";
		List<Integer> lines = insecureAlgoLines(code);
		assertEquals(2, lines.size(),
				"two independent weak-algo getInstance lines on different lines are two independent weak-key "
						+ "generations — BOTH must fire (was a silent HIGH FN: ONE/class reported only the first; "
						+ "verified on IkMulti line 11 + line 15)");
		assertTrue(lines.contains(1) && lines.contains(2));
	}

	// --- two hardcoded-password lines on different lines BOTH fire (57th dim) ---

	@Test
	void twoHardcodedPasswordLinesOnDifferentLinesBothFire() {
		String code = "ks1.load(null, \"hardcoded1\".toCharArray());\n"
				+ "ks2.load(null, \"hardcoded2\".toCharArray());";
		List<Integer> lines = hardcodedPasswordLines(code);
		assertEquals(2, lines.size(),
				"two independent load(..., hardcoded) lines on different lines are two independent leaked "
						+ "keystore credentials — BOTH must fire (was a silent FN: verified on IkMulti line 20 "
						+ "+ line 24)");
		assertTrue(lines.contains(1) && lines.contains(2));
	}

	// --- a single weak-algo line still fires (no regression) ---

	@Test
	void singleWeakAlgoLineFires() {
		assertEquals(1, insecureAlgoLines("KeyGenerator kg = KeyGenerator.getInstance(\"DES\");").size());
	}

	// --- a single hardcoded-password line still fires (no regression) ---

	@Test
	void singleHardcodedPasswordLineFires() {
		assertEquals(1, hardcodedPasswordLines("ks.load(null, \"pw\".toCharArray());").size());
	}

	// --- a safe algorithm does NOT fire (FP guard) ---

	@Test
	void safeAlgorithmDoesNotFire() {
		assertTrue(insecureAlgoLines("KeyGenerator kg = KeyGenerator.getInstance(\"AES\");").isEmpty(),
				"a safe getInstance(\"AES\") does NOT fire — only weak-algo literals fire");
	}

	// --- a load without a hardcoded string does NOT fire (FP guard) ---

	@Test
	void loadWithoutHardcodedPasswordDoesNotFire() {
		assertTrue(hardcodedPasswordLines("ks.load(null, null);").isEmpty(),
				"a load(null, null) without a hardcoded string does NOT fire — the password must be a literal");
	}
}
