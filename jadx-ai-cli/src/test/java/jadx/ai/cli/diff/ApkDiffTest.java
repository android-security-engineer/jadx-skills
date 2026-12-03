package jadx.ai.cli.diff;

import java.io.File;
import java.util.Map;

import org.junit.jupiter.api.Test;

import jadx.api.JadxArgs;
import jadx.api.JadxDecompiler;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Pins the behaviour of {@link ApkDiff} against a real fixture pair.
 *
 * <p>Fixtures ({@code src/test/resources/diff/}): {@code v1.apk} and {@code v2.apk} differ by one
 * added class, one removed class, one added method, one removed method, a changed URL literal and
 * a changed numeric constant; {@code v1-renamed.apk} is {@code v1} with method names changed and
 * nothing else.
 *
 * <p>The two failures these tests exist for: comparing method bodies via jadx's instruction array
 * reported "unchanged" for every method (the array is empty before decompilation), and collapsing
 * all identifiers in the body hash made {@code return 10;} and {@code return 30;} identical.
 */
class ApkDiffTest {

	private static final String DIR = "../jadx-ai-cli/src/test/resources/diff/";

	private static JadxDecompiler open(String name) throws Exception {
		File f = new File(DIR + name);
		assertTrue(f.exists(), "missing fixture: " + f.getAbsolutePath());
		JadxArgs args = new JadxArgs();
		args.setInputFile(f);
		args.setSkipResources(true);
		JadxDecompiler d = new JadxDecompiler(args);
		d.load();
		return d;
	}

	@Test
	void detectsAddedAndRemovedClasses() throws Exception {
		try (JadxDecompiler oldD = open("v1.apk"); JadxDecompiler newD = open("v2.apk")) {
			ApkDiff.Result r = ApkDiff.compare(oldD, newD, "v1", "v2", 200);
			assertEquals(1, countClasses(r, "added"), "p.Added is new in v2");
			assertEquals(1, countClasses(r, "removed"), "p.Gone is gone in v2");
			assertTrue(containsClass(r, "added", "p.Added"));
			assertTrue(containsClass(r, "removed", "p.Gone"));
		}
	}

	@Test
	void detectsAddedAndRemovedMembersOnSurvivingClass() throws Exception {
		try (JadxDecompiler oldD = open("v1.apk"); JadxDecompiler newD = open("v2.apk")) {
			ApkDiff.Result r = ApkDiff.compare(oldD, newD, "v1", "v2", 200);
			assertTrue(r.members.stream().anyMatch(
					d -> d.kind.equals("added") && d.member.contains("addedInV2")));
			assertTrue(r.members.stream().anyMatch(
					d -> d.kind.equals("removed") && d.member.contains("removedInV2")));
		}
	}

	/** The interesting constant change: a hardcoded base URL swapped between builds. */
	@Test
	void reportsChangedStringConstant() throws Exception {
		try (JadxDecompiler oldD = open("v1.apk"); JadxDecompiler newD = open("v2.apk")) {
			ApkDiff.Result r = ApkDiff.compare(oldD, newD, "v1", "v2", 200);
			assertEquals(1, r.valueChanges.size());
			ApkDiff.ValueChange v = r.valueChanges.get(0);
			assertEquals("http://v1.example.com", v.before);
			assertEquals("https://v2.example.com", v.after);
		}
	}

	/**
	 * Numeric constants must register. A body fingerprint that folds every identifier to one
	 * marker also folds {@code 10} and {@code 30}, losing this change entirely.
	 */
	@Test
	void reportsChangedNumericConstant() throws Exception {
		try (JadxDecompiler oldD = open("v1.apk"); JadxDecompiler newD = open("v2.apk")) {
			ApkDiff.Result r = ApkDiff.compare(oldD, newD, "v1", "v2", 200);
			assertTrue(r.methodChanges.stream().anyMatch(c -> c.method.contains("timeout")),
					"timeout() returns 10 in v1 and 30 in v2, so its body must be reported changed");
		}
	}

	/** A rename must not be reported as a body change — otherwise deobfuscation floods the diff. */
	@Test
	void renameAloneIsNotABodyChange() throws Exception {
		try (JadxDecompiler oldD = open("v1.apk"); JadxDecompiler newD = open("v1-renamed.apk")) {
			ApkDiff.Result r = ApkDiff.compare(oldD, newD, "v1", "v1-renamed", 200);
			assertEquals(0, r.methodChanges.size(),
					"method names differ but bodies are identical; reporting them as changed "
							+ "would make every deobfuscated build look rewritten");
			assertEquals(0, r.valueChanges.size());
		}
	}

	/** Same build compared to itself must be clean; guards against spurious fingerprints. */
	@Test
	void identicalBuildsHaveNoChanges() throws Exception {
		try (JadxDecompiler a = open("v1.apk"); JadxDecompiler b = open("v1.apk")) {
			ApkDiff.Result r = ApkDiff.compare(a, b, "v1", "v1", 200);
			assertEquals(0, r.totalChanges());
			assertTrue(r.unchangedClassCount > 0);
		}
	}

	@Test
	void classPresenceModeSkipsMembers() throws Exception {
		try (JadxDecompiler oldD = open("v1.apk"); JadxDecompiler newD = open("v2.apk")) {
			ApkDiff.Result r = ApkDiff.compareClassPresence(oldD, newD, "v1", "v2");
			assertEquals(1, countClasses(r, "added"));
			assertEquals(1, countClasses(r, "removed"));
			assertEquals(0, r.members.size(), "presence mode must not walk members");
		}
	}

	@Test
	void serializedMapExposesClientFacingShape() throws Exception {
		try (JadxDecompiler oldD = open("v1.apk"); JadxDecompiler newD = open("v2.apk")) {
			Map<String, Object> m = ApkDiff.toMap(ApkDiff.compare(oldD, newD, "v1", "v2", 200));
			assertNotNull(m.get("summary"));
			assertEquals(Boolean.TRUE, m.get("changed"));
			assertTrue(((Number) m.get("totalChanges")).intValue() > 0);
			for (String key : new String[] { "classesAdded", "classesRemoved", "membersAdded",
					"membersRemoved", "methodsChanged", "constantsChanged" }) {
				assertTrue(m.containsKey(key), "missing key " + key);
			}
		}
	}

	@Test
	void unchangedPairReportsChangedFalse() throws Exception {
		try (JadxDecompiler a = open("v1.apk"); JadxDecompiler b = open("v1.apk")) {
			Map<String, Object> m = ApkDiff.toMap(ApkDiff.compare(a, b, "v1", "v1", 200));
			assertEquals(Boolean.FALSE, m.get("changed"));
			assertFalse(m.containsKey("truncated"));
		}
	}

	private static int countClasses(ApkDiff.Result r, String kind) {
		return (int) r.classes.stream().filter(d -> d.kind.equals(kind)).count();
	}

	private static boolean containsClass(ApkDiff.Result r, String kind, String name) {
		return r.classes.stream().anyMatch(d -> d.kind.equals(kind) && d.className.equals(name));
	}
}
