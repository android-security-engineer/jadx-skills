package jadx.ai.cli.util;

import java.util.regex.Pattern;

/**
 * Helpers for scanning jadx-decompiled Java source text — shared across the {@code *ScanCommand} scanners.
 */
public final class CodeScanUtil {

	private CodeScanUtil() {
	}

	/**
	 * True if {@code pattern} matches {@code line} at a position that is NOT inside a double-quoted string
	 * literal. Guards CODE-sink regexes (e.g. {@code .exec(}, {@code .loadUrl(}, {@code .readObject(}) against
	 * FALSE POSITIVES where the sink text appears only inside a string literal — e.g.
	 * {@code "Do not use Runtime.exec() here"} (an error message / doc string) would match {@code .exec(} and
	 * falsely report a sink. Verified vs real javac→d8→jadx: jadx PRESERVES string-literal values, so a sink
	 * token inside a string decompiles verbatim and a bare {@code .find()} FP's on it; a real call decompiles
	 * with the sink token in CODE (not a string), so it still matches.
	 *
	 * <p>The walker only tests CODE spans (the text between string literals); string-literal CONTENT is never
	 * tested. Toggles in-string state on unescaped {@code "} (handling {@code \"} escapes); char literals
	 * ({@code '"'}) are not tracked (rare for sink tokens, and a {@code '} inside a string is just data).
	 * Rules that key on string-literal VALUES (e.g. a shell-command name {@code "sh"}, {@code "su"}) must NOT
	 * use this — they should match the string content directly.
	 */
	public static boolean sinkOutsideStringLiteral(String line, Pattern pattern) {
		if (line == null || pattern == null) {
			return false;
		}
		java.util.regex.Matcher m = pattern.matcher(line);
		boolean inString = false;
		boolean escaped = false;
		// codeStart = start of the current CODE span (text not inside a string literal).
		int codeStart = 0;
		for (int i = 0; i < line.length(); i++) {
			char c = line.charAt(i);
			if (inString) {
				if (escaped) {
					escaped = false;
				} else if (c == '\\') {
					escaped = true;
				} else if (c == '"') {
					// Closing quote — the code resumes after it. (Do NOT test the string content.)
					inString = false;
					codeStart = i + 1;
				}
			} else if (c == '"') {
				// Opening quote — test the CODE span up to it, then enter the string.
				if (m.region(codeStart, i).find()) {
					return true;
				}
				inString = true;
				escaped = false;
			}
		}
		// Tail CODE span after the last string literal (or the whole line if no strings).
		if (!inString && m.region(codeStart, line.length()).find()) {
			return true;
		}
		return false;
	}

	/**
	 * Multi-line variant: true if {@code pattern} matches any line of {@code code} at a position NOT inside a
	 * double-quoted string literal. Splits on {@code \n} and delegates to {@link #sinkOutsideStringLiteral};
	 * a sink token never spans a newline (Java string literals don't span lines either), so per-line scanning
	 * is exact. Use this for CLASS-scope sink checks (e.g. "does this class call loadUrl(") that must ignore
	 * sink tokens mentioned only in string literals.
	 */
	public static boolean sinkOutsideStrings(String code, Pattern pattern) {
		if (code == null || code.isEmpty() || pattern == null) {
			return false;
		}
		for (String line : code.split("\n", -1)) {
			if (sinkOutsideStringLiteral(line, pattern)) {
				return true;
			}
		}
		return false;
	}

	/**
	 * Returns the text of every {@code pattern} match that falls at a position NOT inside a double-quoted string
	 * literal, across all lines of {@code code}. The boolean {@link #sinkOutsideStrings} answers "is there a
	 * code-span match"; this returns WHAT matched — for detectors that must EXTRACT structure from a code-span
	 * match (e.g. pull the integer literals out of a {@code setFlags(...)} call to bit-test the FLAG_SECURE bit),
	 * without being fooled by the same structure mentioned inside a string literal. String-literal content is
	 * never scanned (a doc string {@code "call setFlags(8192, 8192)"} yields no matches). Per-line, same walker
	 * as {@link #sinkOutsideStringLiteral}; a match never spans a newline.
	 */
	public static java.util.List<String> findOutsideStrings(String code, Pattern pattern) {
		java.util.List<String> hits = new java.util.ArrayList<>();
		if (code == null || code.isEmpty() || pattern == null) {
			return hits;
		}
		for (String line : code.split("\n", -1)) {
			if (line == null || line.isEmpty()) {
				continue;
			}
			java.util.regex.Matcher m = pattern.matcher(line);
			boolean inString = false;
			boolean escaped = false;
			int codeStart = 0;
			for (int i = 0; i < line.length(); i++) {
				char c = line.charAt(i);
				if (inString) {
					if (escaped) {
						escaped = false;
					} else if (c == '\\') {
						escaped = true;
					} else if (c == '"') {
						inString = false;
						codeStart = i + 1;
					}
				} else if (c == '"') {
					collectRegion(hits, m, codeStart, i);
					inString = true;
					escaped = false;
				}
			}
			if (!inString) {
				collectRegion(hits, m, codeStart, line.length());
			}
		}
		return hits;
	}

	private static void collectRegion(java.util.List<String> hits, java.util.regex.Matcher m, int start, int end) {
		if (start >= end) {
			return;
		}
		java.util.regex.Matcher region = m.region(start, end);
		while (region.find()) {
			hits.add(region.group());
		}
	}
}
