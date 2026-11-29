package jadx.staticanalysis.jni;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Versioned hand-off payload for an external native analysis system (unidbg, Ghidra, a tracer).
 *
 * <p>This class only <b>describes</b> the Java side of a JNI edge. It never claims a concrete
 * native address or function mapping: those require the native tooling and are deliberately left
 * as empty lists with a stated {@code confidence}. A consumer can therefore trust that every name
 * here came from the APK itself (declared {@code native} method, real ELF export, real file hash)
 * and that anything absent means "not statically provable", not "does not exist".
 */
public final class NativeAnalysisTarget {

	public static final String SCHEMA_VERSION = "1.0";

	private String apkPath;
	private String apkSha256;
	private String libraryName;
	private String librarySha256;
	private String javaClassName;
	private String javaMethodName;
	private String jniShortName;
	private String jniLongName;
	private String jniDescriptor;
	private final List<String> argumentTypes = new ArrayList<>();
	private final List<Map<String, Object>> argumentOrigins = new ArrayList<>();
	private final List<Map<String, Object>> callChain = new ArrayList<>();
	private final List<Map<String, Object>> evidence = new ArrayList<>();
	private final List<String> limitations = new ArrayList<>();
	private String matchConfidence = "unknown";
	private boolean dynamicRegistrationLikely;
	private final List<String> candidateLibraries = new ArrayList<>();

	public void setApk(String path, String sha256) {
		this.apkPath = path;
		this.apkSha256 = sha256;
	}

	public void setLibrary(String name, String sha256) {
		this.libraryName = name;
		this.librarySha256 = sha256;
	}

	public void setJava(String className, String methodName, String descriptor) {
		this.javaClassName = className;
		this.javaMethodName = methodName;
		this.jniDescriptor = descriptor;
	}

	public void setSymbols(String shortName, String longName) {
		this.jniShortName = shortName;
		this.jniLongName = longName;
	}

	public void setMatchConfidence(String confidence) {
		this.matchConfidence = confidence;
	}

	public void setDynamicRegistrationLikely(boolean value) {
		this.dynamicRegistrationLikely = value;
	}

	public List<String> argumentTypes() {
		return argumentTypes;
	}

	public List<Map<String, Object>> argumentOrigins() {
		return argumentOrigins;
	}

	public List<Map<String, Object>> callChain() {
		return callChain;
	}

	public List<Map<String, Object>> evidence() {
		return evidence;
	}

	public List<String> limitations() {
		return limitations;
	}

	public List<String> candidateLibraries() {
		return candidateLibraries;
	}

	public Map<String, Object> toMap() {
		Map<String, Object> m = new LinkedHashMap<>();
		m.put("schemaVersion", SCHEMA_VERSION);
		Map<String, Object> apk = new LinkedHashMap<>();
		apk.put("path", apkPath);
		if (apkSha256 != null) {
			apk.put("sha256", apkSha256);
		}
		m.put("apk", apk);

		Map<String, Object> library = new LinkedHashMap<>();
		if (libraryName != null) {
			library.put("name", libraryName);
		}
		if (librarySha256 != null) {
			library.put("sha256", librarySha256);
		}
		if (!candidateLibraries.isEmpty()) {
			library.put("candidateLibraries", candidateLibraries);
		}
		if (!library.isEmpty()) {
			m.put("library", library);
		}

		Map<String, Object> java = new LinkedHashMap<>();
		java.put("className", javaClassName);
		java.put("methodName", javaMethodName);
		java.put("descriptor", jniDescriptor);
		java.put("argumentTypes", argumentTypes);
		m.put("javaSide", java);
		Map<String, Object> symbol = new LinkedHashMap<>();
		symbol.put("short", jniShortName);
		symbol.put("long", jniLongName);
		m.put("jniSymbol", symbol);

		m.put("matchConfidence", matchConfidence);
		if (dynamicRegistrationLikely) {
			m.put("dynamicRegistrationLikely", true);
		}
		if (!argumentOrigins.isEmpty()) {
			m.put("argumentOrigins", argumentOrigins);
		}
		if (!callChain.isEmpty()) {
			m.put("callChain", callChain);
		}
		if (!evidence.isEmpty()) {
			m.put("evidence", evidence);
		}
		m.put("limitations", limitations);
		return m;
	}
}
