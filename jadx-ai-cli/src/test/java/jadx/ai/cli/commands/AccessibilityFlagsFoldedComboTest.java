package jadx.ai.cli.commands;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Guards the 61st audit dimension in {@link AccessibilityScanCommand}: the javac-folded OR-combined
 * accessibility {@code flags} value. {@code AccessibilityServiceInfo.FLAG_RETRIEVE_INTERACTIVE_WINDOWS}
 * is a {@code static final int} (= 64 = 0x40). The 52nd-dim fix added the single-value decimal arms
 * ({@code flags |= 64} / {@code flags = ...64}), but javac folds an OR-combination of two COMPILE-TIME
 * constants into a SINGLE NEW decimal whose value has the 0x40 bit set but is neither 64 nor the
 * identifier — e.g. {@code DEFAULT | FLAG_RETRIEVE_INTERACTIVE_WINDOWS} (1 | 64) folds to {@code 65},
 * so jadx emits {@code info.flags = 65}. The single-value arms ({@code \b64\b}) AND the identifier arm
 * ALL miss 65 (the token "64" does not appear in "65"), so {@code window_content_capability} was a silent
 * FN — the capability went unreported.
 *
 * <p>Verified vs real javac/d8/jadx: {@code AccFold}
 * ({@code info.flags = AccessibilityServiceInfo.DEFAULT | AccessibilityServiceInfo.FLAG_RETRIEVE_INTERACTIVE_WINDOWS})
 * decompiled to {@code accessibilityServiceInfo.flags = 65;}; the scan reported count=0 (FN — the
 * {@code window_content_capability} info finding was missing).
 *
 * <p>Fix (mirrors the 59th/60th-dim bit-test): test the bitmask bit directly via
 * {@link AccessibilityScanCommand#flagsAssignmentHasRetrieveBit} — an {@code info.flags = <literal>}
 * assignment whose folded decimal/hex value has the FLAG_RETRIEVE bit (0x40) set IS requesting
 * window-content retrieval. Covers every OR-combination (the bit survives any OR with non-overlapping
 * flags) without enumerating each combo. Applied as a per-class supplement in {@code execute} that fires
 * only when no per-line {@code window_content_capability} already fired for the class.
 */
class AccessibilityFlagsFoldedComboTest {

	// --- the folded-combo value (verified vs real javac/d8/jadx) must be recognised ---

	@Test
	void defaultRetrieveComboHasRetrieveBit() {
		// DEFAULT(1) | FLAG_RETRIEVE_INTERACTIVE_WINDOWS(64) = 65 — the common "default + retrieve" form.
		assertTrue(AccessibilityScanCommand.flagsAssignmentHasRetrieveBit("accessibilityServiceInfo.flags = 65;"),
				"flags = 65 (DEFAULT|FLAG_RETRIEVE_INTERACTIVE_WINDOWS) has the 0x40 bit set — must be recognised "
						+ "as requesting window-content retrieval (was a silent FN: window_content_capability missing)");
	}

	@Test
	void defaultRetrieveComboWithVarNamePrefix() {
		// jadx emits the full receiver: `this.accessibilityServiceInfo.flags = 65;` etc.
		assertTrue(AccessibilityScanCommand.flagsAssignmentHasRetrieveBit("this.accessibilityServiceInfo.flags = 65;"),
				"the folded combo on a qualified-receiver flags assignment must be recognised");
	}

	// --- the single-value form still works (no regression of the 52nd-dim fix) ---

	@Test
	void singleRetrieveValueHasBit() {
		assertTrue(AccessibilityScanCommand.flagsAssignmentHasRetrieveBit("accessibilityServiceInfo.flags = 64;"),
				"flags = 64 (FLAG_RETRIEVE alone) has the bit set — the 52nd-dim single-value form");
	}

	@Test
	void hexRetrieveValueHasBit() {
		// 0x40 = 64 — the hex literal form (jadx sometimes emits hex for flags).
		assertTrue(AccessibilityScanCommand.flagsAssignmentHasRetrieveBit("accessibilityServiceInfo.flags = 0x40;"),
				"flags = 0x40 (hex) has the bit set — must be recognised");
	}

	// --- non-retrieve flag values do NOT have the bit (FP guard / no FN regression) ---

	@Test
	void defaultAloneDoesNotHaveRetrieveBit() {
		// DEFAULT alone (1) has NO 0x40 bit — must NOT be recognised (an AccessibilityService with only
		// DEFAULT set is NOT requesting window-content retrieval, so it must stay unreported).
		assertFalse(AccessibilityScanCommand.flagsAssignmentHasRetrieveBit("accessibilityServiceInfo.flags = 1;"),
				"flags = 1 (DEFAULT alone) has NO 0x40 bit — must not be recognised");
	}

	@Test
	void zeroDoesNotHaveRetrieveBit() {
		assertFalse(AccessibilityScanCommand.flagsAssignmentHasRetrieveBit("accessibilityServiceInfo.flags = 0;"),
				"flags = 0 has no 0x40 bit — must not be recognised (capability not set)");
	}

	// --- a flags assignment with non-bit value does NOT fire ---

	@Test
	void nonRetrieveFlagsAssignmentDoesNotFire() {
		// A flags value like DEFAULT|FLAG_REQUEST_FILTER_KEY_EVENTS (1|32 = 33) has NO 0x40 bit — must
		// not fire (this AccessibilityService requests key-event filtering, not window-content retrieval).
		assertFalse(AccessibilityScanCommand.flagsAssignmentHasRetrieveBit("accessibilityServiceInfo.flags = 33;"),
				"a flags assignment whose value does NOT have the 0x40 bit must not fire — only a literal "
						+ "with the bit set fires");
	}

	@Test
	void noFlagsAssignmentDoesNotFire() {
		assertFalse(AccessibilityScanCommand.flagsAssignmentHasRetrieveBit("int x = 65;"),
				"an int assignment that is NOT a .flags assignment must not fire (only info.flags = <literal> counts)");
	}
}
