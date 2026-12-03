package jadx.staticanalysis.graph;

import java.io.File;
import java.util.List;

import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

import jadx.api.JadxArgs;
import jadx.api.JadxDecompiler;
import jadx.core.dex.nodes.ClassNode;
import jadx.core.dex.nodes.MethodNode;
import jadx.staticanalysis.model.CallEdge;

import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Poly-dispatch resolution against a real dex (not the hand-built {@code engine.dex} fixture).
 *
 * <p>Callback dispatch is the single most common wiring pattern in Android: an interface is
 * declared, an anonymous class implements it, and the caller invokes through the interface. The
 * engine used the alias-resolved class name (`x.App.Callback`) to look up the implementation
 * index, which is keyed on the raw binary name (`x.App$Callback`) — the lookup returned nothing,
 * so {@code Api.fetch}'s {@code cb.onDone()} edge pointed at the interface declaration and no
 * real implementation was ever reported. Every callback chain in every app was cut there.
 */
class CallbackDispatchTest {

	private static JadxDecompiler d;
	private static CallGraphEngine engine;

	@BeforeAll
	static void setup() throws Exception {
		File apk = new File("src/test/resources/samples/callback.apk");
		if (!apk.exists()) {
			apk = new File("../jadx-static-analysis/src/test/resources/samples/callback.apk");
		}
		if (!apk.exists()) {
			throw new IllegalStateException("fixture callback.apk missing at " + apk.getAbsolutePath());
		}
		JadxArgs args = new JadxArgs();
		args.setInputFile(apk);
		args.setSkipResources(true);
		d = new JadxDecompiler(args);
		d.load();
		engine = new CallGraphEngine(d.getRoot());
	}

	@AfterAll
	static void teardown() {
		if (d != null) {
			d.close();
		}
	}

	@Test
	void interfaceDispatchResolvesAnonymousImplementation() {
		MethodNode fetch = method("x.Api", "fetch");
		List<CallEdge> edges = engine.callees(fetch);

		boolean hasImplementation = false;
		for (CallEdge e : edges) {
			// The anonymous class implementing Callback is x.App$1; its name is aliased in the
			// model, so match on the method being an override target rather than the exact name.
			if (e.calleeId().contains("onDone") && e.calleeId().contains("x.App")
					&& !e.calleeId().contains("x.App.Callback.")) {
				hasImplementation = true;
				assertTrue(e.isInferred(), "an override target must be marked inferred");
			}
		}
		assertTrue(hasImplementation,
				"cb.onDone() must surface the anonymous implementation, not only the interface: " + edges);
	}

	@Test
	void interfaceDispatchStillNamesDeclaredMethod() {
		MethodNode fetch = method("x.Api", "fetch");
		List<CallEdge> edges = engine.callees(fetch);
		boolean namesDeclared = edges.stream()
				.anyMatch(e -> e.calleeId().contains("x.App.Callback.onDone"));
		assertTrue(namesDeclared, "the declared method the bytecode names must stay in the graph: " + edges);
	}

	private static MethodNode method(String clsRawName, String methodName) {
		for (ClassNode c : d.getRoot().getClasses()) {
			if (c.getRawName().equals(clsRawName)) {
				for (MethodNode m : c.getMethods()) {
					if (m.getName().equals(methodName)) {
						return m;
					}
				}
			}
		}
		throw new IllegalStateException("fixture method missing: " + clsRawName + "." + methodName);
	}
}
