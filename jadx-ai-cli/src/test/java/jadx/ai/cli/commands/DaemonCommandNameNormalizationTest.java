package jadx.ai.cli.commands;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Guards the 18th audit dimension: daemon command-name normalization + param round-trip.
 *
 * <p>Part 1 — name normalization: the CLI sends a command to the daemon under the name returned by
 * {@link AbstractCommand#getDaemonCommandName()}; the daemon looks it up in
 * {@link CommandDispatch#isKnown(String)} / the {@code CommandDispatch.run} switch, whose keys are
 * the picocli {@code @Command(name=...)} values (kebab-case, e.g. "package-detail").
 *
 * <p>Before the fix {@code getDaemonCommandName()} derived the name from the class
 * ({@code PackageDetailCommand} → {@code "packageDetail"}, camelCase) — which
 * {@code CommandDispatch.isKnown()} rejected (the known set is kebab-case), so every multi-word
 * command returned "Unknown command" in daemon mode. The fix reads the {@code @Command} annotation
 * so the daemon name always matches the dispatch name.
 *
 * <p>Part 2 — param round-trip: once the name routes correctly, the CLI must also forward its
 * picocli {@code @Option} values via {@link AbstractCommand#buildDaemonArgs()}, else the daemon
 * side runs with default/empty fields (the param-drop bug). The four detail/export commands
 * (PackageDetail, ClassDetail, Export, LineMap) historically inherited the empty default map —
 * silently dropping required args like {@code --class}/{@code --package}/{@code --output}. Each
 * {@code buildDaemonArgs()} override's key set MUST cover every key the corresponding
 * {@code CommandDispatch.<cmd>()} reads, so a future dispatch change that adds a key can't quietly
 * desync from the daemon path. This test pins that contract by mirroring (not calling) the dispatch
 * key sets, so it fails the moment either side drifts.
 */
class DaemonCommandNameNormalizationTest {

	private static final Class<?>[] SAMPLE = {
			PackageDetailCommand.class,   // multi-word: package-detail
			ClassDetailCommand.class,     // class-detail
			LineMapCommand.class,         // line-map
			SecretsScanCommand.class,     // secrets-scan
			CryptoScanCommand.class,      // crypto-scan
			PermissionRiskMapCommand.class, // permission-risk-map
			ClassInventoryCommand.class,  // class-inventory
			IocExtractCommand.class,      // ioc-extract
			BypassHookCommand.class,      // bypass-hook
			// Single-word regression guards (annotation read must not break these):
			ListCommand.class,            // list
			GraphCommand.class,           // graph
			UsageCommand.class,           // usage
			DecompileCommand.class,       // decompile
	};

	@Test
	void everyCommandDaemonNameIsKnownToDispatch() throws Exception {
		List<String> failures = new ArrayList<>();
		for (Class<?> cls : SAMPLE) {
			AbstractCommand cmd = (AbstractCommand) cls.getDeclaredConstructor().newInstance();
			String daemonName = cmd.getDaemonCommandName();
			if (!CommandDispatch.isKnown(daemonName)) {
				failures.add(cls.getSimpleName() + " -> '" + daemonName + "' (isKnown=false)");
			}
		}
		assertTrue(failures.isEmpty(),
				"daemon names not known to CommandDispatch (would return 'Unknown command' in daemon "
						+ "mode): " + failures);
	}

	@Test
	void packageDetailDaemonNameMatchesDispatchKebabCase() throws Exception {
		// The original bug: PackageDetailCommand derived "packageDetail" (camelCase) but dispatch
		// uses "package-detail". Pin the exact name so a regression to the camelCase derivation
		// is caught directly, not just via isKnown().
		PackageDetailCommand pd = new PackageDetailCommand();
		assertEquals("package-detail", pd.getDaemonCommandName(),
				"daemon name must be the @Command kebab-case name, not the camelCase derivation");
	}

	// ---- Part 2: buildDaemonArgs() key-coverage contract ----

	/**
	 * The exact key sets {@code CommandDispatch.<cmd>()} reads for the four historically-broken
	 * commands. Mirrored here (NOT read from dispatch by reflection, to keep the test a true
	 * independent check) so a drift on EITHER side fails this test. If you add an arg to one of
	 * these commands' dispatch, add it here too — that's the point.
	 */
	private static final Map<Class<?>, Set<String>> DISPATCH_KEYS = new HashMap<>();
	static {
		DISPATCH_KEYS.put(PackageDetailCommand.class, setOf("package", "limit"));
		DISPATCH_KEYS.put(ClassDetailCommand.class, setOf("class", "methodShortId", "limit"));
		DISPATCH_KEYS.put(ExportCommand.class,
				setOf("output", "package", "class", "format", "saveAll", "saveSources", "saveResources", "limit"));
		DISPATCH_KEYS.put(LineMapCommand.class, setOf(
				"class", "annotations", "usageMap", "usePlaces",
				"sourceLine", "nodeAt", "closestNode", "enclosingNode", "annotationAt", "limit"));
	}

	private static Set<String> setOf(String... keys) {
		return new HashSet<>(Arrays.asList(keys));
	}

	@Test
	void buildDaemonArgsCoversAllDispatchKeys() throws Exception {
		// For each of the four commands, buildDaemonArgs() MUST emit every key dispatch reads —
		// a missing key means the CLI→daemon path silently drops that param (the original bug).
		// Extra keys are allowed (harmless), but a MISSING key is the failure mode we guard.
		//
		// We set EVERY picocli field first (the CLI always does, via picocli binding, before invoking
		// the daemon path): required args like --class/--package/--output are non-null in any real
		// invocation, so an empty-constructed command legitimately omits them (buildDaemonArgs skips
		// null optionals). Testing with all fields populated mirrors the real CLI→daemon flow and
		// catches a buildDaemonArgs that forgot a key entirely.
		List<String> failures = new ArrayList<>();
		for (Map.Entry<Class<?>, Set<String>> entry : DISPATCH_KEYS.entrySet()) {
			AbstractCommand cmd = (AbstractCommand) entry.getKey().getDeclaredConstructor().newInstance();
			populateAllFields(cmd);
			Map<String, Object> args = cmd.buildDaemonArgs();
			Set<String> emitted = args.keySet();
			Set<String> missing = new HashSet<>(entry.getValue());
			missing.removeAll(emitted);
			if (!missing.isEmpty()) {
				failures.add(entry.getKey().getSimpleName() + " missing keys " + missing
						+ " (emitted " + emitted + ")");
			}
		}
		assertTrue(failures.isEmpty(),
				"buildDaemonArgs() must emit every key the dispatch reads (else CLI→daemon drops it): "
						+ failures);
	}

	/** Populate every picocli @Option field on the four commands so buildDaemonArgs emits all keys. */
	private static void populateAllFields(AbstractCommand cmd) {
		if (cmd instanceof PackageDetailCommand) {
			PackageDetailCommand pd = (PackageDetailCommand) cmd;
			pd.packageName = "com.example";
			pd.limit = 7;
		} else if (cmd instanceof ClassDetailCommand) {
			ClassDetailCommand cd = (ClassDetailCommand) cmd;
			cd.className = "com.example.Foo";
			cd.methodShortId = "bar()V";
			cd.limit = 3;
		} else if (cmd instanceof ExportCommand) {
			ExportCommand ex = (ExportCommand) cmd;
			ex.outputDir = new java.io.File("/tmp/jadx-export-test");
			ex.packageFilter = "com.example";
			ex.classFilter = "com.example.Foo";
			ex.exportFormat = "smali";
			ex.saveAll = true;
			ex.saveSources = true;
			ex.saveResources = true;
			ex.limit = 9;
		} else if (cmd instanceof LineMapCommand) {
			LineMapCommand lm = (LineMapCommand) cmd;
			lm.className = "com.example.Foo";
			lm.includeAnnotations = true;
			lm.includeUsageMap = true;
			lm.usePlacesNode = "com.example.Foo.bar";
			lm.sourceLine = 1;
			lm.nodeAtPos = 2;
			lm.closestNodePos = 3;
			lm.enclosingNodePos = 4;
			lm.annotationAtPos = 5;
			lm.limit = 6;
		}
	}

	@Test
	void buildDaemonArgsForwardsValues() throws Exception {
		// Beyond key coverage, pin that the actual field VALUES are forwarded — a buildDaemonArgs
		// that emits the right keys but wrong/null values would still break the daemon path. This
		// also pins the inverse contract: null OPTIONAL args must be ABSENT (not present-as-null),
		// so dispatch's `args.get(x) != null` checks stay meaningful.
		PackageDetailCommand pd = new PackageDetailCommand();
		pd.packageName = "com.example";
		pd.limit = 7;
		Map<String, Object> pdArgs = pd.buildDaemonArgs();
		assertEquals("com.example", pdArgs.get("package"));
		assertEquals(7, pdArgs.get("limit"));

		ClassDetailCommand cd = new ClassDetailCommand();
		cd.className = "com.example.Foo";
		cd.methodShortId = "bar()V";
		cd.limit = 3;
		Map<String, Object> cdArgs = cd.buildDaemonArgs();
		assertEquals("com.example.Foo", cdArgs.get("class"));
		assertEquals("bar()V", cdArgs.get("methodShortId"));
		assertEquals(3, cdArgs.get("limit"));

		// methodShortId is OPTIONAL: when unset it must be absent (dispatch only acts on non-null).
		ClassDetailCommand cdBare = new ClassDetailCommand();
		cdBare.className = "com.example.Foo";
		Map<String, Object> cdBareArgs = cdBare.buildDaemonArgs();
		assertFalse(cdBareArgs.containsKey("methodShortId"),
				"null optional args must be absent so dispatch's null-check stays meaningful");

		LineMapCommand lm = new LineMapCommand();
		lm.className = "com.example.Foo";
		lm.includeAnnotations = true;
		lm.sourceLine = 42;
		lm.limit = 5;
		Map<String, Object> lmArgs = lm.buildDaemonArgs();
		assertEquals("com.example.Foo", lmArgs.get("class"));
		assertEquals(true, lmArgs.get("annotations"));
		assertEquals(42, lmArgs.get("sourceLine"));
		assertEquals(5, lmArgs.get("limit"));
		assertFalse(lmArgs.containsKey("usePlaces"),
				"null optional args must be absent so dispatch's null-check stays meaningful");

		ExportCommand ex = new ExportCommand();
		ex.outputDir = new java.io.File("/tmp/jadx-export-test");
		ex.exportFormat = "smali";
		ex.saveAll = true;
		ex.limit = 9;
		Map<String, Object> exArgs = ex.buildDaemonArgs();
		assertEquals("/tmp/jadx-export-test", exArgs.get("output"),
				"output must be the path String dispatch wraps in new File(...)");
		assertEquals("smali", exArgs.get("format"));
		assertEquals(true, exArgs.get("saveAll"));
		assertEquals(9, exArgs.get("limit"));
		// Optional filters unset → absent.
		assertFalse(exArgs.containsKey("package"));
		assertFalse(exArgs.containsKey("class"));
	}
}
