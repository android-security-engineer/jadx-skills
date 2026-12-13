package jadx.ai.cli.commands;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Guards the cross-line {@code deeplink_path_traversal} fix in {@link InsecureDeeplinkHandlerScanCommand}.
 *
 * <p>{@code PATH_TRAVERSAL} used a single-line {@code .*} AND ({@code getData.*File\(|getPath.*File\(|...}),
 * but jadx decompiles a real deep-link handler with the URI source ({@code getData()}/
 * {@code getQueryParameter()}/{@code getPath()}) and the file sink ({@code new File}/
 * {@code FileInputStream}) on different lines, so the high-severity finding was systematically missed.
 * Fixed with the {@link ExportedProviderScanCommand} pattern: class-scoped {@code DEEPLINK_SOURCE} ∧
 * per-line {@code FILE_SINK} anchor, suppressed by a canonical-path guard in the SAME METHOD as the sink
 * (METHOD-SCOPED guard, 105th dim — was class-scope; see {@link InsecureDeeplinkHandlerMethodScopedGuardFnTest}).
 */
class InsecureDeeplinkHandlerPathTraversalTest {

	/**
	 * Mirrors execute()'s per-line decision for deeplink_path_traversal (METHOD-SCOPED guard per the
	 * 105th dim): the guard is credited only if it appears in the SAME METHOD as the sink line, NOT
	 * anywhere in the class. The {@code line} arg is the sink line; {@code code} is the full class body
	 * so the method enclosing the sink can be located. (Pre-105th-dim this helper used a class-scope
	 * {@code DEEPLINK_CANONICAL_GUARD.matcher(code).find()} — now method-scoped to match the real
	 * execute() path.) Each fixture is wrapped in a method body so the method-scoped guard check has a
	 * real method boundary (mirrors real jadx-decompiled form).
	 */
	private static boolean fires(String code, String line) {
		boolean classHasSource = InsecureDeeplinkHandlerScanCommand.DEEPLINK_SOURCE.matcher(code).find();
		String[] lines = code.split("\n", -1);
		int sinkIdx = -1;
		for (int i = 0; i < lines.length; i++) {
			if (lines[i].equals(line)) {
				sinkIdx = i;
				break;
			}
		}
		boolean methodGuardsPath = sinkIdx >= 0
				&& InsecureDeeplinkHandlerScanCommand.methodGuardsPath(lines, sinkIdx);
		return InsecureDeeplinkHandlerScanCommand.deeplinkPathTraversalSignal(classHasSource, methodGuardsPath, line);
	}

	@Test
	void crossLineSourceAndSinkFires() {
		// The real jadx form: source on line N, file sink on line N+2 (wrapped in a method so the
		// 105th-dim method-scoped guard check has a method boundary; this method has NO guard).
		String code = "public class X {\n"
				+ "    public void m(Intent intent) {\n"
				+ "        Uri data = intent.getData();\n"
				+ "        String path = data.getPath();\n"
				+ "        FileInputStream fis = new FileInputStream(path);\n"
				+ "    }\n"
				+ "}";
		assertTrue(fires(code, "        FileInputStream fis = new FileInputStream(path);"),
				"a deep-link URI read on one line and a file opened on another must fire");
	}

	@Test
	void sameLineFormStillFires() {
		// Regression guard: the inlined same-line form must still fire.
		String code = "public class X {\n"
				+ "    public void m(Intent intent) {\n"
				+ "        FileInputStream fis = new FileInputStream(intent.getData().getPath());\n"
				+ "    }\n"
				+ "}";
		assertTrue(fires(code, "        FileInputStream fis = new FileInputStream(intent.getData().getPath());"),
				"the inlined same-line source+sink form must still fire");
	}

	@Test
	void getQueryParameterSourceFires() {
		String code = "public class X {\n"
				+ "    public void m(Uri uri) {\n"
				+ "        String name = uri.getQueryParameter(\"file\");\n"
				+ "        File f = new File(name);\n"
				+ "    }\n"
				+ "}";
		assertTrue(fires(code, "        File f = new File(name);"),
				"getQueryParameter as the deep-link source must also trigger on a cross-line file sink");
	}

	@Test
	void canonicalGuardSuppresses() {
		// Method-scoped (105th dim): the getCanonicalPath guard is in the SAME method as the sink → suppressed.
		String code = "public class X {\n"
				+ "    public void m(Intent intent) throws IOException {\n"
				+ "        Uri data = intent.getData();\n"
				+ "        String path = data.getPath();\n"
				+ "        String safe = new File(path).getCanonicalPath();\n"
				+ "        FileInputStream fis = new FileInputStream(safe);\n"
				+ "    }\n"
				+ "}";
		assertFalse(fires(code, "        FileInputStream fis = new FileInputStream(safe);"),
				"a method that canonicalizes paths defends against traversal — no finding");
	}

	@Test
	void noDeepLinkSourceDoesNotFire() {
		// A class that opens a static File but never reads a deep-link URI is not a deep-link traversal.
		String code = "public class X {\n"
				+ "    public void m() {\n"
				+ "        File f = new File(\"/data/local/tmp/const\");\n"
				+ "    }\n"
				+ "}";
		assertFalse(fires(code, "        File f = new File(\"/data/local/tmp/const\");"),
				"without a deep-link URI source, a static file open is not deeplink_path_traversal");
	}

	@Test
	void noFileSinkDoesNotFire() {
		String code = "public class X {\n"
				+ "    public void m(Intent intent) {\n"
				+ "        Uri data = intent.getData();\n"
				+ "        String host = data.getHost();\n"
				+ "    }\n"
				+ "}";
		assertFalse(fires(code, "        String host = data.getHost();"),
				"a deep-link source without a file sink is not path traversal");
	}

	@Test
	void openFileSinkFires() {
		String code = "public class X {\n"
				+ "    public void m(Intent intent) {\n"
				+ "        Uri data = intent.getData();\n"
				+ "        ParcelFileDescriptor pfd = openFile(data, \"r\");\n"
				+ "    }\n"
				+ "}";
		assertTrue(fires(code, "        ParcelFileDescriptor pfd = openFile(data, \"r\");"),
				"openFile() is a file sink — must fire with a deep-link source");
	}
}
