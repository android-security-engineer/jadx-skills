package jadx.staticanalysis;

import java.io.File;

import jadx.api.JadxArgs;
import jadx.api.JadxDecompiler;
import jadx.core.dex.nodes.ClassNode;
import jadx.core.dex.nodes.MethodNode;

/**
 * Loads the real {@code engine.dex} fixture (javac → d8, source in {@code src/test/fixture-src}).
 *
 * <p>Every engine test runs against this compiled dex rather than synthetic strings, so a test can
 * only pass if the engine reads jadx's real IR. The fixture deliberately contains the constructs
 * the acceptance criteria name: overloads (same name, different signatures), an abstract class plus
 * an interface both dispatching {@code compute}, a branch merge, a counted loop, field and array
 * access, a three-deep call chain, and direct recursion.
 */
public final class EngineFixture {

	public static final String PKG = "com.example.eng";

	private EngineFixture() {
	}

	public static JadxDecompiler open() throws Exception {
		File dex = new File("src/test/resources/samples/engine.dex");
		if (!dex.exists()) {
			dex = new File("../jadx-static-analysis/src/test/resources/samples/engine.dex");
		}
		if (!dex.exists()) {
			throw new IllegalStateException("fixture engine.dex missing");
		}
		JadxArgs args = new JadxArgs();
		args.setInputFile(dex);
		args.setSkipResources(true);
		JadxDecompiler d = new JadxDecompiler(args);
		d.load();
		return d;
	}

	public static ClassNode cls(JadxDecompiler d, String simpleName) {
		ClassNode cls = d.getRoot().resolveClass(PKG + '.' + simpleName);
		if (cls == null) {
			throw new IllegalStateException("fixture class missing: " + simpleName);
		}
		return cls;
	}

	public static MethodNode mth(JadxDecompiler d, String simpleName, String shortId) {
		ClassNode cls = cls(d, simpleName);
		for (MethodNode m : cls.getMethods()) {
			if (m.getMethodInfo().getShortId().equals(shortId)) {
				return m;
			}
		}
		throw new IllegalStateException("fixture method missing: " + simpleName + "." + shortId);
	}

	/** Find a method by name only; fails if the name is overloaded (forces the test to be explicit). */
	public static MethodNode uniqueMth(JadxDecompiler d, String simpleName, String name) {
		ClassNode cls = cls(d, simpleName);
		MethodNode found = null;
		for (MethodNode m : cls.getMethods()) {
			if (m.getMethodInfo().getName().equals(name)) {
				if (found != null) {
					throw new IllegalStateException("method name is overloaded, use shortId: "
							+ simpleName + '.' + name);
				}
				found = m;
			}
		}
		if (found == null) {
			throw new IllegalStateException("fixture method missing: " + simpleName + '.' + name);
		}
		return found;
	}
}
