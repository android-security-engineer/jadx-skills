package jadx.ai.cli.commands;

import java.io.File;
import java.util.List;
import java.util.Map;

import org.junit.jupiter.api.Test;

import jadx.api.JadxArgs;
import jadx.api.JadxDecompiler;
import jadx.staticanalysis.flow.DataflowEngine;
import jadx.staticanalysis.model.MethodRef;
import jadx.staticanalysis.model.ValueNode;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Pins the source-to-sink tracer, including the two defects that made it useless on a real app:
 *
 * <ol>
 *   <li>Only {@code passed-to} steps were considered. A real sink is a framework call
 *       ({@code SQLiteDatabase.rawQuery}), which jadx reports as an <b>unresolved</b> call,
 *       so the sink was never matched.</li>
 *   <li>Nested calls ({@code sink(db, pass(input))}) were not followed: the value was handed to
 *       the inner callee and the walk stopped there, never reaching the outer call.</li>
 * </ol>
 */
class TaintTraceTest {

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

	/** Direct call into a framework sink must be reported. */
	@Test
	void directFrameworkSinkIsMatched() throws Exception {
		try (JadxDecompiler d = open("taint.apk")) {
			Map<String, Object> run = trace(d, "q.Flow", "runQuery", 1);
			assertEquals(List.of("sql"), run.get("taintReachedSinks"),
					"parameter 1 goes straight into SQLiteDatabase.rawQuery");
		}
	}

	/** A parameter that never reaches a sink must report cleanly, not throw. */
	@Test
	void unmatchedParameterReportsNoSink() throws Exception {
		try (JadxDecompiler d = open("taint.apk")) {
			Map<String, Object> none = trace(d, "q.Flow", "safe", 1);
			assertEquals(List.of(), none.get("taintReachedSinks"));
		}
	}

	/**
	 * The chain that matters: {@code entry -> pass -> sink -> rawQuery}, where {@code pass}'s
	 * return value is synthesized into the {@code sink} call.
	 */
	@Test
	void nestedTransformChainReachesSink() throws Exception {
		try (JadxDecompiler d = open("chain.apk")) {
			Map<String, Object> run = trace(d, "q.Chain", "entry", 1);
			assertEquals(List.of("sql"), run.get("taintReachedSinks"),
					"entry(input) flows through pass() into sink() then rawQuery()");
		}
	}

	/** The database handle also flows to rawQuery; this checks it is not confused with the string. */
	@Test
	void databaseHandleIsAlsoFlowing() throws Exception {
		try (JadxDecompiler d = open("chain.apk")) {
			Map<String, Object> run = trace(d, "q.Chain", "entry", 0);
			assertTrue(((List<?>) run.get("taintReachedSinks")).contains("sql"));
		}
	}

	/** An unresolved framework callee must be reported as such, not silently dropped. */
	@Test
	void unresolvedCalleesAreRecorded() throws Exception {
		try (JadxDecompiler d = open("taint.apk")) {
			Map<String, Object> run = trace(d, "q.Flow", "runQuery", 1);
			@SuppressWarnings("unchecked")
			List<String> unresolved = (List<String>) run.get("unresolved");
			assertNotNull(unresolved);
			assertTrue(unresolved.stream().anyMatch(u -> u.contains("rawQuery")),
					"the framework sink is an unresolved callee and must be named: " + unresolved);
		}
	}

	/** Verify the engine-level contract the command depends on. */
	@Test
	void engineMatchesSinkOnUnresolvedStep() throws Exception {
		try (JadxDecompiler d = open("taint.apk")) {
			jadx.core.dex.nodes.MethodNode mth = null;
			for (jadx.api.JavaClass c : d.getClasses()) {
				if (!c.getRawName().equals("q.Flow")) {
					continue;
				}
				for (jadx.api.JavaMethod m : c.getMethods()) {
					if (m.getName().equals("runQuery")) {
						mth = m.getMethodNode();
					}
				}
			}
			assertNotNull(mth);
			DataflowEngine engine = new DataflowEngine(
					new jadx.staticanalysis.graph.CallGraphEngine(d.getRoot()));
			ValueNode start = ValueNode.builder(ValueNode.Kind.PARAM, MethodRef.of(mth).id(), 0)
					.paramIndex(1).build();
			DataflowEngine.TraceResult r = engine.sourceToSink(start, List.of(
					new DataflowEngine.SinkRule("sql", ref -> ref != null
							&& ref.id().contains("SQLiteDatabase.rawQuery"))),
					new jadx.staticanalysis.model.Budget(6, 20000, 20000, 20000));
			@SuppressWarnings("unchecked")
			List<String> reached = (List<String>) r.summary().get("sinksReached");
			assertTrue(reached.contains("sql"), "expected the unresolved framework call to match: " + reached);
		}
	}

	private static Map<String, Object> trace(JadxDecompiler d, String cls, String method, int paramIndex)
			throws Exception {
		TaintTraceCommand cmd = new TaintTraceCommand();
		cmd.className = cls;
		cmd.methodName = method;
		cmd.paramIndex = paramIndex;
		Object out = cmd.execute(d);
		assertTrue(out instanceof jadx.ai.cli.output.JsonOutput,
				"command must return a JsonOutput, got " + (out == null ? "null" : out.getClass()));
		@SuppressWarnings("unchecked")
		Map<String, Object> data = (Map<String, Object>)
				((jadx.ai.cli.output.JsonOutput) out).getData();
		assertNotNull(data);
		return data;
	}
}
