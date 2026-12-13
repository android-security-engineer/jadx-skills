package jadx.ai.cli.commands;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

import picocli.CommandLine.Command;
import picocli.CommandLine.Option;

import jadx.ai.cli.output.JsonOutput;
import jadx.api.JadxDecompiler;
import jadx.core.dex.nodes.MethodNode;
import jadx.staticanalysis.flow.DataflowEngine;
import jadx.staticanalysis.graph.CallGraphEngine;
import jadx.staticanalysis.model.Budget;
import jadx.staticanalysis.model.MethodRef;
import jadx.staticanalysis.model.Origin;
import jadx.staticanalysis.model.ValueNode;

/**
 * Source-to-sink taint tracing over the decompiled model.
 *
 * <p>This exposes {@link DataflowEngine#sourceToSink}, which existed in the analysis engine but
 * had no command in front of it — so the most direct security question an analyst asks
 * ("can attacker-controlled input reach a dangerous API?") could not be asked from the CLI, MCP,
 * or either HTTP transport.
 *
 * <p>Each run walks forward from a chosen entry method's parameter (or a chosen bytecode offset)
 * and reports which configured sinks the value reaches, with the hop that reached it. Sinks are
 * matched on resolved call targets, never on names: a name-only rule flags {@code Log.d}
 * wrappers and misses renamed sinks.
 *
 * <p>Evidence discipline is inherited from the engine: results carry {@code origin}, {@code
 * complete} and {@code unresolved}. A truncated walk is reported as truncated, never as "no
 * reachable sink".
 */
@Command(name = "taint-trace",
		description = "Trace whether a source method's input reaches dangerous sinks (SQL, exec, file, WebView, logging)")
public class TaintTraceCommand extends AbstractCommand {

	@Option(names = { "-c", "--class" }, description = "Entry class (full name)")
	protected String className;

	@Option(names = { "-m", "--method" }, description = "Entry method name")
	protected String methodName;

	@Option(names = { "--method-short-id" },
			description = "Disambiguate overloads, e.g. run(java.lang.String):void. Takes precedence over --method")
	protected String methodShortId;

	@Option(names = { "--param-index" }, description = "Which parameter carries the input (0-based)", defaultValue = "0")
	protected int paramIndex;

	@Option(names = { "--offset" }, description = "Trace a register value at this bytecode offset instead of a parameter",
			defaultValue = "-1")
	protected int offset = -1;

	@Option(names = { "-d", "--depth" }, description = "Max inter-procedural hops", defaultValue = "6")
	protected int depth = 6;

	@Option(names = { "--max-nodes" }, description = "Max visited nodes", defaultValue = "20000")
	protected int maxNodes = 20000;

	@Option(names = { "--timeout-ms" }, description = "Wall-clock budget in milliseconds", defaultValue = "20000")
	protected long timeoutMs = 20000;

	@Option(names = { "--sink-set" },
			description = "Sink rule set: android (default), crypto, network, all", defaultValue = "android")
	protected String sinkSet = "android";

	@Option(names = { "--sinks" }, description = "Extra sink keyword patterns (comma separated, matched against the call target id)")
	protected String extraSinks;

	@Override
	protected void applyArgs(Map<String, Object> args) {
		if (args.containsKey("class")) {
			this.className = (String) args.get("class");
		}
		if (args.containsKey("method")) {
			this.methodName = (String) args.get("method");
		}
		if (args.containsKey("methodShortId")) {
			this.methodShortId = (String) args.get("methodShortId");
		}
		if (args.containsKey("paramIndex")) {
			this.paramIndex = ((Number) args.get("paramIndex")).intValue();
		}
		if (args.containsKey("offset")) {
			this.offset = ((Number) args.get("offset")).intValue();
		}
		if (args.containsKey("depth")) {
			this.depth = ((Number) args.get("depth")).intValue();
		}
		if (args.containsKey("maxNodes")) {
			this.maxNodes = ((Number) args.get("maxNodes")).intValue();
		}
		if (args.containsKey("timeoutMs")) {
			this.timeoutMs = ((Number) args.get("timeoutMs")).longValue();
		}
		if (args.containsKey("sinkSet")) {
			this.sinkSet = (String) args.get("sinkSet");
		}
		if (args.containsKey("sinks")) {
			this.extraSinks = (String) args.get("sinks");
		}
	}

	/**
	 * Rebuild the daemon/MCP args map. The default {@code buildDaemonArgs()} returns an empty map,
	 * so a daemon running on the default port forwards the command with no parameters at all —
	 * every field then arrives null and the command reports "MissingParams" while looking like it
	 * ran. The analysis command worked locally only because no daemon was running.
	 */
	@Override
	protected Map<String, Object> buildDaemonArgs() {
		Map<String, Object> args = new java.util.HashMap<>();
		args.put("class", className);
		if (methodName != null) {
			args.put("method", methodName);
		}
		if (methodShortId != null) {
			args.put("methodShortId", methodShortId);
		}
		args.put("paramIndex", paramIndex);
		if (offset >= 0) {
			args.put("offset", offset);
		}
		args.put("depth", depth);
		args.put("maxNodes", maxNodes);
		args.put("timeoutMs", timeoutMs);
		if (sinkSet != null) {
			args.put("sinkSet", sinkSet);
		}
		if (extraSinks != null) {
			args.put("sinks", extraSinks);
		}
		return args;
	}

	@Override
	protected Object execute(JadxDecompiler decompiler) throws Exception {
		if (className == null) {
			return JsonOutput.error("MissingParams", "--class is required");
		}
		MethodNode mth = resolveEntry(decompiler);
		if (mth == null) {
			return JsonOutput.error("MethodNotFound",
					"Entry method not found: " + className + "." + (methodName == null ? "?" : methodName));
		}

		Budget budget = new Budget(depth, maxNodes, 20000, timeoutMs);
		DataflowEngine engine = new DataflowEngine(new CallGraphEngine(decompiler.getRoot()));

		ValueNode start;
		if (offset >= 0) {
			start = ValueNode.builder(ValueNode.Kind.REGISTER, MethodRef.of(mth).id(), offset)
					.register(paramIndex, null)
					.build();
		} else {
			start = ValueNode.builder(ValueNode.Kind.PARAM, MethodRef.of(mth).id(), 0)
					.paramIndex(paramIndex)
					.build();
		}

		List<DataflowEngine.SinkRule> sinks = sinkRules(sinkSet);

		// Reachability of the entry parameter itself is structural: we know which method we were
		// asked about without exploring anything. Everything below is static analysis.
		Map<String, Object> result = new LinkedHashMap<>();
		result.put("entry", MethodRef.of(mth).id());
		result.put("source", offset >= 0 ? ("register at offset " + offset) : ("parameter " + paramIndex));
		result.put("origin", Origin.STATIC_ANALYSIS.label());

		DataflowEngine.TraceResult trace = engine.sourceToSink(start, sinks, budget);
		Map<String, Object> traceMap = trace.toMap();
		result.put("taintReachedSinks", traceMap.get("sinksReached"));
		result.put("complete", traceMap.get("complete"));
		result.put("paths", traceMap.get("paths"));
		result.put("unresolved", traceMap.get("unresolved"));
		result.put("truncatedBy", traceMap.get("truncatedBy"));

		@SuppressWarnings("unchecked")
		List<String> reached = (List<String>) traceMap.get("sinksReached");
		boolean complete = Boolean.TRUE.equals(traceMap.get("complete"));
		result.put("verdict", verdict(reached, complete));
		if (!complete) {
			result.put("caveat", "The walk was truncated before finishing, so an empty sink list or "
					+ "a short one is NOT evidence that the input is safe.");
		}
		result.put("sinkRules", sinkLabels(sinks));
		return JsonOutput.ok(result);
	}

	private MethodNode resolveEntry(JadxDecompiler decompiler) {
		// An entry is very often an anonymous callback (`new Callback() { ... }` -> x.App$1).
		// Those are not in getClasses(); they only appear under getClassesWithInners(), and their
		// displayed name is the dotted alias. Accept every spelling an analyst might paste.
		jadx.core.dex.nodes.ClassNode cls =
				AnalyzeCommand.resolveClassFlexible(decompiler.getRoot(), className);
		if (cls != null) {
			for (MethodNode m : cls.getMethods()) {
				if (methodShortId != null && methodShortId.equals(m.getMethodInfo().getShortId())) {
					return m;
				}
				if (methodShortId == null && methodName != null
						&& (m.getMethodInfo().getName().equals(methodName)
								|| m.getMethodInfo().getName().equals(stripAlias(methodName)))) {
					return m;
				}
			}
		}
		// Last resort: scan visible classes (including inners) for a matching name.
		for (jadx.api.JavaClass c : decompiler.getClassesWithInners()) {
			if (!c.getFullName().equals(className) && !c.getRawName().equals(className)) {
				continue;
			}
			for (jadx.api.JavaMethod m : c.getMethods()) {
				if (methodShortId != null && methodShortId.equals(m.getShortId())) {
					return m.getMethodNode();
				}
				if (methodShortId == null && methodName != null && m.getName().equals(methodName)) {
					return m.getMethodNode();
				}
			}
		}
		return null;
	}

	private static String stripAlias(String name) {
		return name == null ? null : name.replace('$', '.');
	}

	/**
	 * Sink rules for Android's high-value dangerous operations.
	 *
	 * <p>Matched on the resolved call target id, so an obfuscated wrapper that forwards to
	 * {@code SQLiteDatabase.execSQL} is still found, while a method merely *named* {@code exec}
	 * is not.
	 */
	private List<DataflowEngine.SinkRule> sinkRules(String set) {
		List<DataflowEngine.SinkRule> rules = new ArrayList<>();
		boolean all = set == null || set.equalsIgnoreCase("all");
		boolean android = all || set.equalsIgnoreCase("android");
		boolean crypto = all || set.equalsIgnoreCase("crypto");
		boolean network = all || set.equalsIgnoreCase("network");

		if (android) {
			rules.add(rule("sql", "android.database.sqlite.SQLiteDatabase.execSQL"));
			rules.add(rule("sql", "android.database.sqlite.SQLiteDatabase.rawQuery"));
			rules.add(rule("exec", "java.lang.Runtime.exec"));
			rules.add(rule("exec", "java.lang.ProcessBuilder.start"));
			rules.add(rule("file", "java.io.FileOutputStream.write"));
			rules.add(rule("file", "java.io.FileWriter.write"));
			rules.add(rule("webview", "android.webkit.WebView.loadUrl"));
			rules.add(rule("webview", "android.webkit.WebView.evaluateJavascript"));
			rules.add(rule("log", "android.util.Log.d"));
			rules.add(rule("log", "android.util.Log.i"));
			rules.add(rule("log", "android.util.Log.e"));
			rules.add(rule("intent", "android.content.Intent.putExtra"));
		}
		if (crypto) {
			rules.add(rule("cipher", "javax.crypto.Cipher.doFinal"));
			rules.add(rule("cipher", "javax.crypto.Cipher.init"));
			rules.add(rule("mac", "javax.crypto.Mac.doFinal"));
		}
		if (network) {
			rules.add(rule("http", "java.net.HttpURLConnection.connect"));
			rules.add(rule("socket", "java.net.Socket.getOutputStream"));
			rules.add(rule("okhttp", "okhttp3.Request$Builder.url"));
		}
		if (extraSinks != null && !extraSinks.isBlank()) {
			for (String raw : extraSinks.split(",")) {
				String pattern = raw.trim();
				if (!pattern.isEmpty()) {
					rules.add(rule("custom:" + pattern, pattern));
				}
			}
		}
		return rules;
	}

	private static DataflowEngine.SinkRule rule(String label, String target) {
		String needle = target.toLowerCase(Locale.ROOT);
		return new DataflowEngine.SinkRule(label,
				ref -> ref != null && ref.id().toLowerCase(Locale.ROOT).contains(needle));
	}

	private static List<String> sinkLabels(List<DataflowEngine.SinkRule> rules) {
		Set<String> labels = new LinkedHashSet<>();
		rules.forEach(r -> labels.add(r.label()));
		return new ArrayList<>(labels);
	}

	private static String verdict(List<String> reached, boolean complete) {
		if (reached == null || reached.isEmpty()) {
			return complete
					? "No configured sink is reachable from this source on the fully explored paths."
					: "Inconclusive: the walk was truncated before any sink was reached.";
		}
		return "Reachable sink(s): " + String.join(", ", reached)
				+ ". Confirm dynamically before reporting it as exploitable.";
	}
}
