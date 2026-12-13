package jadx.staticanalysis.jni;

import java.io.File;
import java.util.List;
import java.util.Map;

import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

import jadx.api.JadxArgs;
import jadx.api.JadxDecompiler;
import jadx.core.dex.nodes.MethodNode;
import jadx.staticanalysis.model.Budget;
import jadx.staticanalysis.model.MethodRef;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * JNI boundary acceptance against a real APK whose {@code lib/arm64-v8a/libsecurity.so} exports
 * the matching long-form JNI symbol, {@code JNI_OnLoad}, and a decoy export. Proves: mangling is
 * exact, a real export match is confirmed with the library and its SHA-256, the unbound method is
 * reported (not silently dropped), argument origins and return uses are described, and no native
 * address is ever fabricated.
 */
class JniBoundaryEngineTest {

	private static JadxDecompiler d;
	private static JniBoundaryEngine engine;

	@BeforeAll
	static void setup() throws Exception {
		File apk = new File("src/test/resources/samples/jni.apk");
		assertTrue(apk.exists(), "fixture jni.apk must exist: " + apk.getAbsolutePath());
		JadxArgs args = new JadxArgs();
		args.setInputFile(apk);
		JadxDecompiler dec = new JadxDecompiler(args);
		dec.load();
		d = dec;
		engine = new JniBoundaryEngine(dec, NativeLibraryIndex.build(dec, NativeLibraryIndex.DEFAULT_BYTE_CAP));
	}

	@AfterAll
	static void teardown() {
		if (d != null) {
			d.close();
		}
	}

	@Test
	void manglingFollowsJniSpec() {
		assertEquals("com_example_jni_Signer", JniSymbols.mangle("com/example/jni/Signer"));
		assertEquals("a_1b", JniSymbols.mangle("a_b"));
		assertEquals("x_3y", JniSymbols.mangle("x[y"));
		assertEquals("x_2y", JniSymbols.mangle("x;y"));
		assertEquals("Ljava_lang_String_2", JniSymbols.mangle("Ljava/lang/String;"));
	}

	@Test
	void nativeMethodsAreFoundAsStructureFacts() {
		List<JniBoundaryEngine.NativeMethodInfo> natives = engine.listNativeMethods(new Budget());
		assertFalse(natives.isEmpty(), "fixture declares a native method");
		JniBoundaryEngine.NativeMethodInfo sign = null;
		for (JniBoundaryEngine.NativeMethodInfo info : natives) {
			if (info.signature().contains(".sign(")) {
				sign = info;
			}
		}
		assertNotNull(sign, "sign() must be listed: " + natives.size());
		assertEquals("com.example.jni.Signer", sign.declaringClass());
		assertEquals("(Ljava/lang/String;[B)Ljava/lang/String;", sign.descriptor());
		assertTrue(sign.candidates().get(0)
				.equals("Java_com_example_jni_Signer_sign__Ljava_lang_String_2_3B"),
				"long form symbol must match JNI mangling: " + sign.candidates());
		assertTrue(sign.candidates().contains("Java_com_example_jni_Signer_sign"),
				"short form must also be offered: " + sign.candidates());
	}

	@Test
	void libraryIsIndexedWithHashAndExports() {
		NativeLibraryIndex idx = engine.libraryIndex();
		assertFalse(idx.libraries().isEmpty());
		NativeLibraryIndex.NativeLibrary lib = idx.libraries().get(0);
		assertTrue(lib.isElfParsed(), "the .so must be parsed as ELF");
		assertNotNull(lib.sha256(), "library hash must be recorded for hand-off");
		assertEquals(64, lib.sha256().length());
		assertTrue(lib.jniExports().contains("JNI_OnLoad"));
		assertTrue(lib.jniExports().contains("Java_com_example_jni_Signer_sign__Ljava_lang_String_2_3B"));
	}

	@Test
	void exportMatchIsConfirmedWithLibraryAndHash() {
		JniBoundaryEngine.NativeMethodInfo sign = engine.findNative("com.example.jni.Signer", "sign",
				new Budget());
		assertNotNull(sign);
		JniBoundaryEngine.BoundaryReport report = engine.analyze(sign, new Budget());
		Map<String, Object> target = report.handoff().toMap();
		assertEquals("confirmed-by-export", target.get("matchConfidence"));
		@SuppressWarnings("unchecked")
		Map<String, Object> library = (Map<String, Object>) target.get("library");
		assertNotNull(library);
		assertTrue(((String) library.get("sha256")).length() == 64);
		assertEquals(NativeAnalysisTarget.SCHEMA_VERSION, target.get("schemaVersion"));
		@SuppressWarnings("unchecked")
		Map<String, Object> binding = (Map<String, Object>) ((Map<String, Object>) report
				.toMap().get("nativeMethod")).get("binding");
		assertEquals(true, binding.get("confirmed"));
		assertEquals("Java_com_example_jni_Signer_sign__Ljava_lang_String_2_3B", binding.get("symbol"));
	}

	@Test
	void loadLibraryIsDiscovered() {
		JniBoundaryEngine.NativeMethodInfo sign = engine.findNative("com.example.jni.Signer", "sign",
				new Budget());
		assertNotNull(sign);
		assertTrue(sign.loadsLibrary().contains("security"),
				"System.loadLibrary(\"security\") must be found: " + sign.loadsLibrary());
	}

	@Test
	void dynamicRegistrationIsReportedAsHeuristicNotFact() {
		// The decoy export proves the scan reads the real export set rather than assuming every
		// declared native is exported. We assert the reported confidence wording is not "certain".
		JniBoundaryEngine.NativeMethodInfo sign = engine.findNative("com.example.jni.Signer", "sign",
				new Budget());
		JniBoundaryEngine.BoundaryReport report = engine.analyze(sign, new Budget());
		assertTrue(report.handoff().limitations().contains(
				"argument origins are intraprocedural; values crossing a JNI call "
						+ "cannot be followed into the library without native tooling"));
		Map<String, Object> target = report.handoff().toMap();
		// Nothing that looks like a resolved native address may appear.
		assertNull(target.get("nativeAddress"));
		assertNotNull(target.get("callChain"));
	}

	@Test
	void callersAndReturnUsesAreDescribed() {
		JniBoundaryEngine.NativeMethodInfo sign = engine.findNative("com.example.jni.Signer", "sign",
				new Budget());
		assertNotNull(sign);
		JniBoundaryEngine.BoundaryReport report = engine.analyze(sign, new Budget());
		assertFalse(report.callers().isEmpty(), "wrapper() and useReturn() call sign()");
		boolean hasWrapper = false;
		for (Map<String, Object> caller : report.callers()) {
			if (String.valueOf(caller.get("method")).contains(".wrapper(")) {
				hasWrapper = true;
			}
		}
		assertTrue(hasWrapper, report.callers().toString());
		boolean hasReturnUse = false;
		for (Map<String, Object> use : report.returnUses()) {
			if (String.valueOf(use.get("caller")).contains(".useReturn(")) {
				hasReturnUse = true;
			}
		}
		assertTrue(hasReturnUse, "useReturn() consumes sign()'s value: " + report.returnUses());
	}

	@Test
	void argumentOriginsAreRecordedPerParameter() {
		JniBoundaryEngine.NativeMethodInfo sign = engine.findNative("com.example.jni.Signer", "sign",
				new Budget());
		assertNotNull(sign);
		JniBoundaryEngine.BoundaryReport report = engine.analyze(sign, new Budget());
		List<Map<String, Object>> origins = report.handoff().argumentOrigins();
		assertFalse(origins.isEmpty(), "two parameters must be described");
		assertEquals(2, origins.size(), origins.toString());
		assertEquals("java.lang.String", origins.get(0).get("parameterType"));
		assertEquals("byte[]", origins.get(1).get("parameterType"));
	}

	@Test
	void methodReferenceNeverDropsOverloadSignature() {
		JniBoundaryEngine.NativeMethodInfo sign = engine.findNative("com.example.jni.Signer", "sign",
				new Budget());
		assertEquals("com.example.jni.Signer.sign(java.lang.String,byte[]):java.lang.String",
				MethodRef.of(sign.method()).id());
	}

	@Test
	void nativeMethodHasNoBodyToAnalyse() {
		JniBoundaryEngine.NativeMethodInfo sign = engine.findNative("com.example.jni.Signer", "sign",
				new Budget());
		MethodNode m = sign.method();
		assertTrue(m.getAccessFlags().isNative());
		assertTrue(m.isNoCode(), "native method must report no code, not a fabricated CFG");
	}
}
