package jadx.ai.cli.commands;

import java.io.File;
import java.util.List;
import java.util.Map;

import org.junit.jupiter.api.Test;

import jadx.ai.cli.output.JsonOutput;
import jadx.api.JadxArgs;
import jadx.api.JadxDecompiler;

import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Reverse reachability against a real callback sample.
 *
 * <p>Fixtures: {@code callback.apk} has {@code App.useCallback()} constructing an anonymous
 * {@code Callback} and handing it to {@code Api}, which invokes {@code cb.onDone(...)}.
 * {@code fw.apk} has an Activity whose {@code onCreate}/{@code onClick} call {@code loadData}.
 *
 * <p>What this pins: the walk must climb the <b>polymorphic</b> edge from the interface call
 * ({@code Api.fetch}) back out to {@code useCallback}, and it must accept the anonymous class
 * under both its raw ({@code x.App$1}) and aliased ({@code x.App.1}) spelling.
 */
class ReachFromTest {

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

	private static Map<String, Object> run(JadxDecompiler d, String cls, String method) throws Exception {
		ReachFromCommand cmd = new ReachFromCommand();
		cmd.className = cls;
		cmd.methodName = method;
		Object out = cmd.execute(d);
		assertTrue(out instanceof JsonOutput);
		@SuppressWarnings("unchecked")
		Map<String, Object> data = (Map<String, Object>) ((JsonOutput) out).getData();
		assertNotNull(data);
		return data;
	}

	/** The callback implementation must be traced back to the method that wired it up. */
	@Test
	void callbackImplementationIsReachedFromItsWiringMethod() throws Exception {
		try (JadxDecompiler d = open("callback.apk")) {
			Map<String, Object> r = run(d, "x.App.1", "onDone");
			@SuppressWarnings("unchecked")
			List<String> entries = (List<String>) r.get("entryPoints");
			assertTrue(entries.stream().anyMatch(e -> e.contains("useCallback")),
					"onDone must trace back to useCallback via Api.fetch, got " + entries);
			assertTrue(entries.stream().anyMatch(e -> e.contains("Api.fetch")),
					"the polymorphic hop through Api.fetch must be present, got " + entries);
		}
	}

	/** Both spellings of the anonymous class must resolve. */
	@Test
	void anonymousClassResolvesByRawNameToo() throws Exception {
		try (JadxDecompiler d = open("callback.apk")) {
			Map<String, Object> r = run(d, "x.App$1", "onDone");
			String target = (String) r.get("target");
			assertTrue(target.startsWith("x.App.1.onDone"),
					"raw-name input must resolve the anonymous class, got " + target);
			assertTrue(target.contains("onDone("), "signature must be present: " + target);
		}
	}

	/** A method reached only from a lifecycle entry must report it rather than claim no callers. */
	@Test
	void lifecycleEntryIsReached() throws Exception {
		try (JadxDecompiler d = open("fw.apk")) {
			Map<String, Object> r = run(d, "y.Fw", "decrypt");
			@SuppressWarnings("unchecked")
			List<String> entries = (List<String>) r.get("entryPoints");
			assertTrue(entries.stream().anyMatch(e -> e.contains("onCreate")),
					"decrypt is reachable through onCreate -> loadData, got " + entries);
		}
	}

	/** The path must state where the chain stops, so the analyst knows what to do next. */
	@Test
	void pathsNameTheStoppingReason() throws Exception {
		try (JadxDecompiler d = open("fw.apk")) {
			Map<String, Object> r = run(d, "y.Fw", "decrypt");
			@SuppressWarnings("unchecked")
			List<Map<String, Object>> paths = (List<Map<String, Object>>) r.get("paths");
			assertTrue(paths.stream().anyMatch(p -> p.get("kind") != null),
					"each path end must classify how it terminates: " + paths);
		}
	}

	@Test
	void missingMethodReportsAnError() throws Exception {
		try (JadxDecompiler d = open("fw.apk")) {
			ReachFromCommand cmd = new ReachFromCommand();
			cmd.className = "y.Fw";
			cmd.methodName = "doesNotExist";
			Object out = cmd.execute(d);
			assertTrue(out instanceof JsonOutput);
			assertTrue(!((JsonOutput) out).isSuccess());
		}
	}
}
