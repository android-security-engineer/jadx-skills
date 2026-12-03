package jadx.staticanalysis.jni;

import java.io.InputStream;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

import jadx.api.JadxDecompiler;
import jadx.api.ResourceFile;
import jadx.api.ResourceType;
import jadx.api.ResourcesLoader;

/**
 * Read-only index of the {@code .so} files inside an APK, with their symbol surface.
 *
 * <p>Reads each library's bytes and parses the dynamic symbol table that survives {@code strip},
 * so the JNI export set is real rather than a strings-scavenging guess. Bytes are capped so a
 * multi-hundred-megabyte library cannot exhaust memory; when the cap is hit the library is marked
 * {@code truncated} and its symbol set must be treated as partial.
 */
public final class NativeLibraryIndex {

	public static final int DEFAULT_BYTE_CAP = 96 * 1024 * 1024;

	public static final class NativeLibrary {
		private final String entryName;
		private final String abi;
		private String sha256;
		private int byteSize;
		private boolean truncated;
		private boolean elfParsed;
		private final List<String> jniExports = new ArrayList<>();
		private final List<String> javaLikeExports = new ArrayList<>();
		private final List<String> needed = new ArrayList<>();
		private String soname;

		NativeLibrary(String entryName) {
			this.entryName = entryName;
			int slash = entryName.lastIndexOf('/');
			int prev = entryName.lastIndexOf('/', Math.max(slash - 1, 0));
			this.abi = prev >= 0 && slash > prev ? entryName.substring(prev + 1, slash) : "unknown";
		}

		public String entryName() {
			return entryName;
		}

		public String abi() {
			return abi;
		}

		public String sha256() {
			return sha256;
		}

		public int byteSize() {
			return byteSize;
		}

		public boolean isTruncated() {
			return truncated;
		}

		public boolean isElfParsed() {
			return elfParsed;
		}

		public List<String> jniExports() {
			return jniExports;
		}

		public List<String> needed() {
			return needed;
		}

		public String soname() {
			return soname;
		}

		public Map<String, Object> toMap(int maxSymbols) {
			Map<String, Object> m = new LinkedHashMap<>();
			m.put("entry", entryName);
			m.put("abi", abi);
			m.put("sizeBytes", byteSize);
			if (sha256 != null) {
				m.put("sha256", sha256);
			}
			m.put("elfParsed", elfParsed);
			if (truncated) {
				m.put("truncated", true);
			}
			m.put("jniExportCount", jniExports.size());
			List<String> shown = maxSymbols <= 0 || jniExports.size() <= maxSymbols
					? jniExports
					: jniExports.subList(0, maxSymbols);
			m.put("jniExports", shown);
			if (shown.size() != jniExports.size()) {
				m.put("jniExportsTruncated", true);
			}
			if (!needed.isEmpty()) {
				m.put("needed", needed);
			}
			if (soname != null) {
				m.put("soname", soname);
			}
			return m;
		}
	}

	private final List<NativeLibrary> libraries = new ArrayList<>();

	public static NativeLibraryIndex build(JadxDecompiler decompiler, int byteCap) {
		NativeLibraryIndex index = new NativeLibraryIndex();
		for (ResourceFile res : decompiler.getResources()) {
			if (res.getType() != ResourceType.LIB) {
				continue;
			}
			String name = res.getOriginalName();
			if (name == null || !name.toLowerCase(Locale.ROOT).endsWith(".so")) {
				continue;
			}
			index.libraries.add(readLibrary(res, byteCap));
		}
		return index;
	}

	private static NativeLibrary readLibrary(ResourceFile res, int byteCap) {
		NativeLibrary lib = new NativeLibrary(res.getOriginalName());
		byte[] bytes;
		try {
			bytes = ResourcesLoader.decodeStream(res, (size, is) -> readUpTo(is, byteCap));
		} catch (Exception e) {
			return lib;
		}
		if (bytes == null) {
			return lib;
		}
		lib.byteSize = bytes.length;
		lib.truncated = bytes.length >= byteCap;
		lib.sha256 = sha256(bytes);
		if (lib.truncated) {
			// A cut-off ELF cannot be parsed reliably; report the hash of what we read and stop.
			return lib;
		}
		ElfSymbols syms = ElfSymbols.parse(bytes, 200_000);
		lib.elfParsed = syms.parsed;
		lib.jniExports.addAll(syms.jniExports);
		for (String exported : syms.exported) {
			if (looksLikeJavaSymbol(exported)) {
				lib.javaLikeExports.add(exported);
			}
		}
		ElfDynamicInfo dyn = ElfDynamicInfo.parse(bytes);
		if (dyn.parsed) {
			lib.needed.addAll(dyn.needed);
			lib.soname = dyn.soname;
		}
		return lib;
	}

	private static boolean looksLikeJavaSymbol(String name) {
		return name.startsWith("Java_") || name.equals("JNI_OnLoad") || name.equals("JNI_OnUnload");
	}

	private static byte[] readUpTo(InputStream is, int cap) throws java.io.IOException {
		byte[] buf = new byte[Math.min(cap, 1 << 20)];
		int total = 0;
		while (total < cap) {
			int want = Math.min(cap - total, buf.length - total);
			if (want == 0) {
				break;
			}
			int read = is.read(buf, total, want);
			if (read <= 0) {
				break;
			}
			total += read;
			if (total == buf.length && total < cap) {
				byte[] bigger = new byte[Math.min(cap, buf.length * 2)];
				System.arraycopy(buf, 0, bigger, 0, total);
				buf = bigger;
			}
		}
		byte[] out = new byte[total];
		System.arraycopy(buf, 0, out, 0, total);
		return out;
	}

	static String sha256(byte[] bytes) {
		try {
			MessageDigest md = MessageDigest.getInstance("SHA-256");
			byte[] digest = md.digest(bytes);
			StringBuilder sb = new StringBuilder(digest.length * 2);
			for (byte b : digest) {
				sb.append(Character.forDigit((b >> 4) & 0xF, 16)).append(Character.forDigit(b & 0xF, 16));
			}
			return sb.toString();
		} catch (Exception e) {
			return null;
		}
	}

	public List<NativeLibrary> libraries() {
		return libraries;
	}

	/** Every distinct JNI symbol exported anywhere in the APK, with the libraries defining it. */
	public Map<String, List<NativeLibrary>> jniSymbolIndex() {
		Map<String, List<NativeLibrary>> map = new LinkedHashMap<>();
		for (NativeLibrary lib : libraries) {
			for (String symbol : lib.jniExports) {
				map.computeIfAbsent(symbol, k -> new ArrayList<>()).add(lib);
			}
		}
		return map;
	}
}
