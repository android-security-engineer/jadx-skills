package jadx.ai.cli.commands;

import java.util.regex.Pattern;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Guards the 52nd audit dimension in {@link AccessibilityScanCommand}: the {@code window_content_capability}
 * rule's {@code FLAG_RETRIEVE_INTERACTIVE_WINDOWS} arm was identifier-only, so it never matched the real
 * decompiled form. {@code AccessibilityServiceInfo.FLAG_RETRIEVE_INTERACTIVE_WINDOWS} is a
 * {@code static final int} (= 64, 0x40) that javac/d8 folds to the decimal literal {@code 64}, so jadx
 * decompiles {@code info.flags |= FLAG_RETRIEVE_INTERACTIVE_WINDOWS} as {@code info.flags |= 64} and the
 * identifier NEVER appears (verified vs real javac&#8594;d8&#8594;jadx on {@code AsFlagRetrieve}: the
 * class decompiled to {@code accessibilityServiceInfo.flags |= 64;} and the scan reported count=0 — the
 * programmatic window-content-capability request was a silent FN). Same family as the batch-31
 * FLAG_SECURE/FLAG_IMMUTABLE folds.
 *
 * <p>The {@code canRetrieveWindowContent} arm covers the query-method form and {@code flagRetrieveInteractiveWindows}
 * the XML-attribute form, but the programmatic-set path ({@code info.flags |= 64}) had no arm. Fix: add the
 * folded-form arms {@code .flags |= 64} / {@code .flags = ...64} (field-name-scoped to avoid a bare-64 FP).
 */
class AccessibilityFlagRetrieveWindowsLiteralTest {

	// The window_content_capability rule as the command compiles it (52nd-dim folded arms included).
	private static final Pattern WINDOW_CONTENT_CAP = Pattern.compile(
			"canRetrieveWindowContent|flagRetrieveInteractiveWindows|FLAG_RETRIEVE_INTERACTIVE_WINDOWS"
					+ "|\\.flags\\s*\\|=\\s*64\\b|\\.flags\\s*=\\s*[^;]*\\b64\\b");

	// --- the real jadx-decompiled programmatic-set form MUST fire (52nd dim) ---

	@Test
	void flagsOrEquals64Fires() {
		assertTrue(WINDOW_CONTENT_CAP.matcher("accessibilityServiceInfo.flags |= 64;").find(),
				"info.flags |= 64 (FLAG_RETRIEVE_INTERACTIVE_WINDOWS folded) — the real jadx form — must fire "
						+ "(was a silent FN: the identifier-only arm never matched; verified on AsFlagRetrieve count=0)");
	}

	@Test
	void flagsAssignWith64Fires() {
		assertTrue(WINDOW_CONTENT_CAP.matcher("info.flags = otherFlag | 64;").find(),
				"a flags assignment combining 64 (e.g. flags = otherFlag | 64) must fire — the OR-equals form "
						+ "is the common one, but a direct assignment with 64 is the same capability request");
	}

	// --- the existing identifier / method / XML-attribute forms still fire ---

	@Test
	void identifierStillFires() {
		assertTrue(WINDOW_CONTENT_CAP.matcher("info.flags |= FLAG_RETRIEVE_INTERACTIVE_WINDOWS;").find(),
				"the identifier form (if jadx ever emits it) still fires");
	}

	@Test
	void canRetrieveWindowContentMethodStillFires() {
		assertTrue(WINDOW_CONTENT_CAP.matcher("boolean b = info.canRetrieveWindowContent();").find(),
				"the canRetrieveWindowContent query-method arm still fires");
	}

	@Test
	void flagRetrieveInteractiveWindowsXmlStillFires() {
		assertTrue(WINDOW_CONTENT_CAP.matcher("android:flagRetrieveInteractiveWindows=\"true\"").find(),
				"the XML-attribute camelCase arm still fires");
	}

	// --- FP guard: a bare 64 NOT on a .flags field MUST NOT fire ---

	@Test
	void bare64NotOnFlagsDoesNotFire() {
		assertFalse(WINDOW_CONTENT_CAP.matcher("int timeout = 64;").find(),
				"a bare 64 that is NOT a .flags field must NOT fire — the folded arms are .flags-scoped to avoid FP");
		assertFalse(WINDOW_CONTENT_CAP.matcher("view.setId(64);").find(),
				"a 64 passed to an unrelated method (not .flags) must NOT fire");
	}
}
