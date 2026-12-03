package jadx.ai.cli.util;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Guards the shared secret-pattern library — in particular {@link SecretPatterns#scanStrings},
 * the entry point {@code native-libs} uses to catch API keys / tokens / private keys that were
 * relocated into {@code .so} files to evade the Java-only {@code secrets-scan} view.
 */
class SecretPatternsTest {

	private static List<Map<String, Object>> kinds(List<String> strings) {
		return SecretPatterns.scanStrings(strings, "libtest.so", "native", 100);
	}

	// Synthetic fixtures assembled at runtime so no contiguous secret token appears in the source
	// (else GitHub push-protection / secret-scanning rejects the commit on its own detectors).
	private static final String FAKE_GOOGLE = "AIza" + "SyA1234567890abcdefghijklmnopqrstuv";
	private static final String FAKE_JWT = "eyJhbGciOiJIUzI1NiJ9" + "." + "eyJzdWIiOiIxMjM0NTY3ODkwIn0" + "." + "abcdefghijklmnop";
	private static final String FAKE_STRIPE = "sk_" + "live_" + "0123456789abcdef01234567";
	private static final String FAKE_STRIPE_RESTRICTED = "rk_" + "live_" + "0123456789abcdef01234567";
	private static final String FAKE_PEM = "-----BEGIN " + "RSA PRIVATE KEY-----";
	private static final String FAKE_GITHUB_PAT = "github_pat_" + repeat("0123456789abcdef", 6); // 96 chars ≥ 82
	private static final String FAKE_GOCSPX = "GOCSPX-" + "0123456789abcdefghijklmnopqrstuv"; // 30 chars ≥ 24
	private static final String FAKE_AZURE_KEY = "AccountKey=" + repeat("AbcdefghijKlmnopqrstuv", 4) + "=="; // 88 base64 + ==

	private static String repeat(String s, int n) {
		StringBuilder sb = new StringBuilder();
		for (int i = 0; i < n; i++) {
			sb.append(s);
		}
		return sb.toString();
	}

	@Test
	void detectsSecretsCarvedFromNativeStrings() {
		List<String> strings = List.of(
				"harmless_version_string",
				FAKE_GOOGLE,
				FAKE_JWT,
				FAKE_STRIPE,
				FAKE_PEM);
		List<Map<String, Object>> found = kinds(strings);
		List<String> foundKinds = new ArrayList<>();
		for (Map<String, Object> f : found) {
			foundKinds.add((String) f.get("kind"));
		}
		assertTrue(foundKinds.contains("google_api_key"), "should find AIza key: " + foundKinds);
		assertTrue(foundKinds.contains("jwt"), "should find JWT: " + foundKinds);
		assertTrue(foundKinds.contains("stripe_secret_key"), "should find Stripe key: " + foundKinds);
		assertTrue(foundKinds.contains("rsa_private_key"), "should find PEM header: " + foundKinds);
	}

	@Test
	void redactsTheMatchedValue() {
		List<Map<String, Object>> found = kinds(List.of(FAKE_GOOGLE));
		assertEquals(1, found.size());
		String match = (String) found.get(0).get("match");
		assertTrue(match.startsWith("AIza"), "keeps prefix: " + match);
		assertTrue(match.contains("****"), "masks middle: " + match);
		assertFalse(match.contains("567890abcdef"), "hides body: " + match);
		assertEquals("native", found.get(0).get("origin"));
		assertEquals("libtest.so", found.get(0).get("source"));
	}

	@Test
	void cleanStringsProduceNoFindings() {
		List<Map<String, Object>> found = kinds(List.of(
				"libc.so", "JNI_OnLoad", "Java_com_example_Foo_bar", "/proc/self/maps", "GCC: (GNU) 9.0"));
		assertTrue(found.isEmpty(), "benign native strings must not false-positive: " + found);
	}

	@Test
	void respectsTheLimit() {
		List<String> many = new ArrayList<>();
		for (int i = 0; i < 50; i++) {
			many.add(FAKE_GOOGLE);
		}
		assertEquals(5, SecretPatterns.scanStrings(many, "x", "native", 5).size(), "limit must cap findings");
	}

	@Test
	void detectsModernCloudAndPlatformSecrets() {
		// Tokens the original library missed: GitHub fine-grained PAT (github_pat_), Google OAuth
		// client secret (GOCSPX-), Stripe restricted key (rk_), Azure storage account key (AccountKey=).
		List<Map<String, Object>> found = kinds(List.of(
				FAKE_GITHUB_PAT, FAKE_GOCSPX, FAKE_STRIPE_RESTRICTED, FAKE_AZURE_KEY));
		List<String> foundKinds = new ArrayList<>();
		for (Map<String, Object> f : found) {
			foundKinds.add((String) f.get("kind"));
		}
		assertTrue(foundKinds.contains("github_fine_grained_pat"), "should find github_pat_: " + foundKinds);
		assertTrue(foundKinds.contains("google_oauth_client_secret"), "should find GOCSPX-: " + foundKinds);
		assertTrue(foundKinds.contains("stripe_secret_key"), "rk_ restricted Stripe key maps to stripe_secret_key: " + foundKinds);
		assertTrue(foundKinds.contains("azure_storage_account_key"), "should find Azure AccountKey: " + foundKinds);
	}

	// ---- looksRandom: single-character-class encoded tokens (27th audit dim) ----
	// The old looksRandom = hasUpper && hasLowerOrDigit filtered ALL-lowercase / ALL-uppercase high-entropy
	// tokens as non-random — a silent FN on the most common token shapes: hex (OAuth/bearer/API key, no
	// uppercase by encoding nature) and base32. A mixed-class token (AbCd..12) was always caught; the fix
	// adds hex/base32 single-class forms. FP guard: sequential-alpha / dictionary words / package names /
	// URLs (all entropy 3.6-4.3 but structured) must NOT fire.

	@Test
	void looksRandomCatchesAllLowercaseHexToken() {
		// A 32-char lowercase hex token (OAuth bearer / API key shape): entropy ~4.0 but hasUpper=false.
		// The old hasUpper && hasLowerOrDigit check filtered it — a silent FN on the most common token form.
		assertTrue(SecretPatterns.looksRandom("a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6"),
				"an all-lowercase hex token must be random-looking (was a silent FN)");
	}

	@Test
	void looksRandomCatchesAllUppercaseHexToken() {
		assertTrue(SecretPatterns.looksRandom("A1B2C3D4E5F6A7B8C9D0E1F2A3B4C5D6"),
				"an all-uppercase hex token must be random-looking");
	}

	@Test
	void looksRandomCatchesBase32TokenWithDigit() {
		// A base32 token [a-z2-7] containing a digit 2-7 (real base32 encoding uniformly distributes all
		// 32 symbols, so a 20+ char token almost always has one).
		assertTrue(SecretPatterns.looksRandom("mfqw2idalruxsz5pnkebjvo7hcgxse"),
				"a base32 token with a 2-7 digit must be random-looking");
	}

	@Test
	void looksRandomCatchesMixedClassToken() {
		// The original mixed-class path still works (regression guard).
		assertTrue(SecretPatterns.looksRandom("AbCdEfGhIjKlMnOpQrStUvWxYz12"),
				"a mixed-class token must be random-looking");
	}

	@Test
	void looksRandomRejectsSequentialAlpha() {
		// FP guard: a sequential-alphabet string (entropy ~4.3, high, but structured) must NOT fire.
		// It matches the base32 character class [a-z2-7] but has NO digit 2-7, so the base32 arm rejects it.
		assertFalse(SecretPatterns.looksRandom("abcdefghijklmnopqrst"),
				"a sequential-alphabet string must NOT be flagged random (FP guard)");
	}

	@Test
	void looksRandomRejectsDictionaryWordAndPackageAndUrl() {
		// FP guards: structured strings that happen to clear entropy ≥ 3.5 must NOT be random-looking.
		assertFalse(SecretPatterns.looksRandom("this_is_a_config_value_default"),
				"a dictionary-word config value must NOT be random-looking");
		assertFalse(SecretPatterns.looksRandom("com.example.myapplication"),
				"a package name must NOT be random-looking");
		assertFalse(SecretPatterns.looksRandom("https://api.example.com"),
				"a URL must NOT be random-looking");
	}
}
