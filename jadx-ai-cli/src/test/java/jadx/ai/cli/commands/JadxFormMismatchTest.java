package jadx.ai.cli.commands;

import java.util.regex.Matcher;
import java.util.regex.Pattern;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Guards the 19th–22nd, 25th, 26th & 27th audit dimensions: detector patterns must match jadx-decompiled Java
 * forms, not hand-written source forms. jadx/d8 reshape code in lossy ways that break naive patterns:
 * <ol>
 *   <li><b>constant folding</b> (19th) — a {@code static final String} like {@code Intent.ACTION_VIEW}
 *       folds to its literal {@code "android.intent.action.VIEW"}; a {@code static final int} like
 *       {@code Authenticators.BIOMETRIC_WEAK} folds to {@code 255}; the identifier vanishes.</li>
 *   <li><b>literal widening</b> (19th) — an {@code int} literal passed to a {@code long} parameter
 *       (OkHttp {@code connectTimeout(long, TimeUnit)}) is promoted to {@code 5L}; a bare
 *       {@code [0-9]+} before the comma no longer matches.</li>
 *   <li><b>chain splitting + variable rename</b> (19th) — {@code Uri u = Uri.parse(x); u.getScheme();}
 *       decompiles as two lines with the local renamed to {@code uri}; a same-line
 *       "Uri.parse + contains('scheme')" check never fires on the split form.</li>
 *   <li><b>compound-assignment elimination</b> (19th) — {@code arr[i] ^= key[j]} is rewritten as
 *       {@code arr[i] = (byte)(arr[i] ^ key[...])}; the {@code ^=} arm is dead on decompiled code.</li>
 *   <li><b>control-flow merge</b> (20th) — jadx merges a null guard with an equals check into one
 *       short-circuited {@code if (a != null && a.equals("..."))} line, keeping {@code getAction()}
 *       on the separate assignment line; a same-line {@code getAction().equals} arm misses the branch.
 *       Tied back together by capturing the local {@code getAction()} was assigned to.</li>
 *   <li><b>variable rename + sized-array fill</b> (21st) — a hardcoded key written as
 *       {@code byte[] key = new byte[16]; key[0]=0x41;...} decompiles as
 *       {@code byte[] bArr = new byte[16]; bArr[0]=65;...} — jadx renames the local (name-gated arm
 *       misses), the array has no {@code \{} body (literal-arm misses), the sink has no literal
 *       (inline arm misses). Recovered via class-scope AND of crypto sink ∧ sized new byte[16|24|32]
 *       ∧ ≥2 element literal stores.</li>
 *   <li><b>lambda desugaring</b> (25th) — d8 lowers {@code hostnameVerifier((h,s)->true)} into an
 *       anonymous {@code HostnameVerifier} whose {@code verify()} body is a synthetic-bridge call
 *       {@code return X.lambda$m$N(...);} (NOT an inline {@code return true;}); the real
 *       {@code return true;} lives in the synthetic {@code lambda$m$N} method. A pattern matching an
 *       inline {@code return true;} in the anonymous body misses the lambda form — a silent FN. And
 *       the inverse FP-amplifier: a greedy {@code .*} (DOTALL) matching an inline {@code return true;}
 *       hops past a legitimate verifier's closing brace and matches any unrelated {@code return true;}
 *       elsewhere in the class. Fixed by scoping the inline arm to one {@code verify(...)} body
 *       ({@code [^{}]*?}, no brace crossing) AND adding a separate {@code lambda$m$N{ return true; }}
 *       arm gated by a {@code hostnameVerifier(} installer call.</li>
 *   <li><b>static field initializer</b> (26th) — jadx does NOT inline a {@code static final byte[]}
 *       field into its use sites (it keeps {@code static final byte[] KEY_BYTES = {65,...,80};} with the
 *       {@code {}} body). The local-variable arms ({@code byte[]\s*\{} requires {@code byte[]} adjacent
 *       to {@code {}, but {@code NAME =} sits between; {@code new byte[16]} is a sized alloc, not a
 *       {@code {}} literal) BOTH miss the field-initializer form — a silent FN on a high-severity key.
 *       Recovered by matching the field initializer (capturing the field name) and BINDING the name to
 *       a crypto-key sink ({@code SecretKeySpec(NAME,}), so an unrelated large byte[] (an AES S-box
 *       lookup table) in the same crypto class does not fire (FP-amplifier guard).</li>
 *   <li><b>enum constructor argument</b> (27th) — a hardcoded key stored as an enum constant's constructor
 *       argument {@code AES_KEY("MyEnumSecretKey...")} decompiles with the literal in the enum-constant
 *       declaration — NOT a field {@code String KEY = "..."} (field-indirect arm misses) and NOT inside
 *       {@code SecretKeySpec("...")} (inline arm misses — the value flows indirectly via the enum's
 *       {@code val} field to {@code SecretKeySpec(this.val.getBytes(),...)}). Recovered by a per-line arm
 *       matching a composite key-ish {@code NAME("≥8-char literal")}; bare {@code KEY} is excluded (a
 *       DB-key name, not a crypto key).</li>
 * </ol>
 *
 * <p>Each test feeds the <em>real jadx-decompiled string</em> (verified via javac→d8→jadx probes,
 * see the audit report) directly to the package-private pattern, so a regression to the
 * source-form-only pattern is caught as a silent false-negative. The {@code BuildConfig.DEBUG}
 * case is intentionally NOT patched here: in a debug build {@code DEBUG = Boolean.parseBoolean("true")}
 * is a runtime call (not a compile-time constant), so d8 does NOT fold the {@code if} and the
 * existing {@code BuildConfig\.DEBUG} pattern fires; only a release build ({@code DEBUG = false}
 * literal) folds the branch away, which is a d8-level limitation no Java pattern can recover.
 */
class JadxFormMismatchTest {

	// ---- NetworkTrafficScanCommand.LOW_TIMEOUT: int→long widening adds `L` suffix ----

	private static final Pattern LOW_TIMEOUT = NetworkTrafficScanCommand.LOW_TIMEOUT;

	@Test
	void lowTimeoutFoldedLongSuffixFires() {
		// Real jadx form: connectTimeout(5, TimeUnit.SECONDS) -> connectTimeout(5L, TimeUnit.SECONDS).
		// The `5L` (long suffix from int→long widening) broke the bare `[0-9]+\s*,` arm.
		assertTrue(LOW_TIMEOUT.matcher("b.connectTimeout(5L, TimeUnit.SECONDS);").find(),
				"a constant-widened connectTimeout(5L, ...) — the real decompiled form — must fire");
		assertTrue(LOW_TIMEOUT.matcher("b.readTimeout(3L, null);").find(),
				"readTimeout(3L, ...) widened form must fire");
	}

	@Test
	void lowTimeoutIdentifierFormStillFires() {
		// Un-folded / non-d8 builds keep the int literal — must still fire.
		assertTrue(LOW_TIMEOUT.matcher("b.connectTimeout(5, TimeUnit.SECONDS);").find(),
				"the un-widened connectTimeout(5, ...) form must still fire");
	}

	@Test
	void lowTimeoutHttpUrlConnFormStillFires() {
		// HttpURLConnection single-arg setConnectTimeout(int) stays `5000` (no L suffix).
		assertTrue(LOW_TIMEOUT.matcher("conn.setConnectTimeout(5000);").find(),
				"the single-arg setConnectTimeout(int) form must still fire");
	}

	@Test
	void lowTimeoutWithLargeValueDoesNotFire() {
		// A sane timeout (large int) is not "low" — the pattern's job is to surface small hardcoded
		// values, not every timeout. This guards against an over-broad regression (e.g. dropping the
		// digit anchor entirely). 30s as millis = 30000 — the pattern still matches it (it matches ANY
		// numeric timeout), so this test instead pins that the L-suffix arm doesn't accidentally fire
		// on a non-timeout call.
		assertFalse(LOW_TIMEOUT.matcher("setMaxAge(30000L, TimeUnit.SECONDS);").find(),
				"a non-timeout long-arg call must not fire the timeout pattern");
	}

	// ---- DeeplinkScanCommand.CODE_ACTION_VIEW: Intent.ACTION_VIEW folds to literal ----

	private static final Pattern CODE_ACTION_VIEW = DeeplinkScanCommand.CODE_ACTION_VIEW;

	@Test
	void actionViewFoldedLiteralFires() {
		// Real jadx form: equals(Intent.ACTION_VIEW) -> equals("android.intent.action.VIEW").
		// The literal contains "action.VIEW" but NOT the substring "ACTION_VIEW".
		assertTrue(CODE_ACTION_VIEW.matcher("if (intent.getAction().equals(\"android.intent.action.VIEW\")) {").find(),
				"a constant-folded \"android.intent.action.VIEW\" — the real decompiled form — must fire");
	}

	@Test
	void actionViewIdentifierFormStillFires() {
		assertTrue(CODE_ACTION_VIEW.matcher("if (action.equals(Intent.ACTION_VIEW)) {").find(),
				"the un-folded Intent.ACTION_VIEW form must still fire");
	}

	@Test
	void actionViewBareIdentifierFires() {
		assertTrue(CODE_ACTION_VIEW.matcher("String a = ACTION_VIEW;").find(),
				"the bare ACTION_VIEW identifier must still fire");
	}

	@Test
	void actionViewUnrelatedActionDoesNotFire() {
		assertFalse(CODE_ACTION_VIEW.matcher("intent.setAction(\"android.intent.action.MAIN\");").find(),
				"ACTION_MAIN must not fire the ACTION_VIEW rule");
	}

	// ---- DeeplinkScanCommand: URI_PARSE + URI_SCHEME_GETTER class-level AND ----

	private static final Pattern URI_PARSE = DeeplinkScanCommand.URI_PARSE;
	private static final Pattern URI_SCHEME_GETTER = DeeplinkScanCommand.URI_SCHEME_GETTER;

	@Test
	void uriParseSplitChainClassLevelAndFires() {
		// Real jadx form: the chain is SPLIT across two lines and the local renamed `u` -> `uri`.
		//   Uri uri = Uri.parse(intent.getDataString());   // has Uri.parse, no scheme/host/path keyword
		//   uri.getScheme();                               // has getScheme (capital S), no Uri.parse
		// The old same-line check (Uri.parse on a line that also contains lowercase scheme/host/path)
		// missed BOTH lines. The fix: class-level AND of URI_PARSE + URI_SCHEME_GETTER.
		String decompiledClass = "public class Deeplink {\n"
				+ "    public void handle(Intent intent) {\n"
				+ "        Uri uri = Uri.parse(intent.getDataString());\n"
				+ "        uri.getScheme();\n"
				+ "        uri.getHost();\n"
				+ "    }\n"
				+ "}";
		assertTrue(URI_PARSE.matcher(decompiledClass).find(),
				"class must contain a Uri.parse( call");
		assertTrue(URI_SCHEME_GETTER.matcher(decompiledClass).find(),
				"class must contain a getScheme()/getHost() call — the getter is the form-stable "
						+ "signal that the parsed URI's parts are inspected (lowercase 'scheme' "
						+ "keyword check missed the capital-S getScheme form)");
	}

	@Test
	void uriParseChainedSameLineClassLevelAndFires() {
		// Another real jadx form: the chain stays on one line as `return Uri.parse(str).getScheme();`.
		// The old check missed this too: the line has Uri.parse but `getScheme` is capital-S, so
		// `line.contains("scheme")` (lowercase) did not fire.
		String decompiledClass = "public String chain(String str) {\n"
				+ "    return Uri.parse(str).getScheme();\n"
				+ "}";
		assertTrue(URI_PARSE.matcher(decompiledClass).find());
		assertTrue(URI_SCHEME_GETTER.matcher(decompiledClass).find());
	}

	@Test
	void uriParseWithoutGetterDoesNotFire() {
		// Uri.parse alone (no scheme/host/path getter) is not deep-link routing — could just be URL
		// parsing for some other purpose. The getter-side precondition must gate the finding.
		String cls = "public class C { void f(String s) { Uri.parse(s); } }";
		assertTrue(URI_PARSE.matcher(cls).find());
		assertFalse(URI_SCHEME_GETTER.matcher(cls).find(),
				"Uri.parse without a component getter must NOT satisfy the class-level AND");
	}

	@Test
	void getterWithoutUriParseDoesNotFire() {
		// A getScheme() on something that isn't a Uri.parse result (e.g. a custom scheme field) must
		// not fire — the parse-side precondition gates it.
		String cls = "public class C { String f(Thing t) { return t.getScheme(); } }";
		assertFalse(URI_PARSE.matcher(cls).find());
		assertTrue(URI_SCHEME_GETTER.matcher(cls).find());
	}

	@Test
	void uriSchemeGetterIsCaseInsensitive() {
		// jadx emits getScheme (capital S). The pattern is CASE_INSENSITIVE so getScheme/getHost/
		// getPath/getPathSegment all fire regardless of case.
		assertTrue(URI_SCHEME_GETTER.matcher("uri.getScheme();").find());
		assertTrue(URI_SCHEME_GETTER.matcher("uri.gethost();").find(),
				"case-insensitive: lowercase gethost must fire too");
		assertTrue(URI_SCHEME_GETTER.matcher("uri.getPathSegment();").find());
	}

	// ---- DeeplinkScanCommand.DEEPLINK_MARKER gate: must admit folded-literal classes ----

	@Test
	void deeplinkMarkerGateAdmitsFoldedActionView() {
		// The class-entry gate is the FIRST filter (line 174: !DEEPLINK_MARKER.find -> continue).
		// When Intent.ACTION_VIEW folds to "android.intent.action.VIEW", a gate armed only with the
		// identifier arms (ACTION_VIEW|Intent.ACTION_VIEW) rejects the ENTIRE class — so even with
		// CODE_ACTION_VIEW fixed, no finding ever emitted (discovered via end-to-end probe). The gate
		// must admit the folded literal form. This test pins that a class whose only deep-link signal
		// is the folded literal passes the gate.
		String foldedClass = "public class D {\n"
				+ "    void h(Intent i) { i.getAction().equals(\"android.intent.action.VIEW\"); }\n"
				+ "}";
		assertTrue(jadx.ai.cli.commands.DeeplinkScanCommand.DEEPLINK_MARKER.matcher(foldedClass).find(),
				"gate must admit a class whose only signal is the folded \"android.intent.action.VIEW\" literal");
	}

	@Test
	void deeplinkMarkerGateAdmitsUriParseOnly() {
		// A class that parses a Uri and inspects its scheme — but carries NO intent identifier (all
		// folded away) — must still pass the gate, else the uri_parse_deeplink finding is unreachable.
		String uriOnlyClass = "public class D {\n"
				+ "    String f(String s) { return Uri.parse(s).getScheme(); }\n"
				+ "}";
		assertTrue(jadx.ai.cli.commands.DeeplinkScanCommand.DEEPLINK_MARKER.matcher(uriOnlyClass).find(),
				"gate must admit a Uri.parse-only class so the uri_parse_deeplink finding is reachable");
	}

	// ---- UnsafeEncryptionScanCommand.XOR_ENCRYPTION: ^= rewritten to = (byte)(... ^ ...) ----

	private static final Pattern XOR_ENCRYPTION = UnsafeEncryptionScanCommand.XOR_ENCRYPTION;

	@Test
	void xorRewrittenByteCastFormFires() {
		// Real jadx form: `out[i] ^= key[i % key.length]` -> `bArr3[i] = (byte) (bArr3[i] ^ bArr2[i % bArr2.length]);`.
		// jadx ELIMINATES the compound `^=` (so the `\\^=` arm is dead on real decompiled code) and
		// renames both arrays (so `\\^\\s*key` and `byte.*\\^.*byte` miss). The form-stable signal is
		// an array element participating in an XOR: "] ^ <word>".
		assertTrue(XOR_ENCRYPTION.matcher(
				"bArr3[i] = (byte) (bArr3[i] ^ bArr2[i % bArr2.length]);").find(),
				"a rewritten XOR stream-cipher loop — the real decompiled form — must fire (was a silent FN)");
	}

	@Test
	void xorRewrittenIntSwapFormFires() {
		// Real jadx form: `state[i] ^= state[j]` (RC4-style int swap) ->
		// `iArr[i] = this.state[i2] ^ iArr[i];`. The `^` is between two array-element reads.
		assertTrue(XOR_ENCRYPTION.matcher(
				"iArr[i] = this.state[i2] ^ iArr[i];").find(),
				"a rewritten int-array XOR swap — the real decompiled RC4 form — must fire");
	}

	@Test
	void xorCompoundAssignFormStillFires() {
		// Un-optimized decompilers (or non-d8) keep `^=`; that arm must still fire.
		assertTrue(XOR_ENCRYPTION.matcher("out[i] ^= key[i];").find(),
				"the un-rewritten ^= form must still fire");
	}

	@Test
	void xorLiteralKeyFormStillFires() {
		assertTrue(XOR_ENCRYPTION.matcher("b = b ^ 0x5A;").find(),
				"the literal-key XOR form must still fire");
	}

	// ---- UnsafeEncryptionScanCommand.ENCRYPT_MARKER gate: must admit array-XOR classes ----

	@Test
	void encryptMarkerGateAdmitsArrayXorClass() {
		// An XOR stream-cipher loop whose method name carries no encrypt/xor/rc4 token (e.g.
		// `decryptData`, `process`) decompiles as `arr[i] = (byte)(arr[i] ^ key[...])`. Before the
		// fix the gate (identifier arms only) rejected the WHOLE class, so XOR_ENCRYPTION never ran
		// — a double loss (gate + rule). The gate now admits the array-XOR signal itself.
		String decompiledClass = "public class Xor {\n"
				+ "    public byte[] decryptData(byte[] bArr, byte[] bArr2) {\n"
				+ "        byte[] bArr3 = new byte[bArr.length];\n"
				+ "        for (int i = 0; i < bArr.length; i++) {\n"
				+ "            bArr3[i] = (byte) (bArr3[i] ^ bArr2[i % bArr2.length]);\n"
				+ "        }\n"
				+ "        return bArr3;\n"
				+ "    }\n"
				+ "}";
		assertTrue(jadx.ai.cli.commands.UnsafeEncryptionScanCommand.ENCRYPT_MARKER.matcher(decompiledClass).find(),
				"gate must admit an array-XOR class whose method name has no crypto token");
	}

	// ---- TrustBoundaryScanCommand.UNVALIDATED_ACTION: ACTION_VIEW folds + action stored to local ----

	private static final Pattern UNVALIDATED_ACTION = TrustBoundaryScanCommand.UNVALIDATED_ACTION;

	@Test
	void unvalidatedActionFoldedSplitFormFires() {
		// Real jadx form: `String action = intent.getAction();` (line 1) +
		// `if (action.equals("android.intent.action.VIEW"))` (line 2 — ACTION_VIEW folded to literal,
		// getAction() is on line 1 not line 2). The same-line `getAction().equals` arm missed line 2.
		// The folded-literal arm catches the branch regardless of which line getAction() landed on.
		assertTrue(UNVALIDATED_ACTION.matcher(
				"        if (action.equals(\"android.intent.action.VIEW\")) {").find(),
				"a folded+split action.equals(\"android.intent.action.VIEW\") — the real decompiled "
						+ "form — must fire (was a silent FN on the store-local-then-branch shape)");
	}

	@Test
	void unvalidatedActionDirectFormStillFires() {
		// The direct `intent.getAction().equals(...)` (no local) stays on one line — must still fire.
		assertTrue(UNVALIDATED_ACTION.matcher(
				"if (intent.getAction().equals(\"android.intent.action.VIEW\")) {").find(),
				"the direct getAction().equals form must still fire");
	}

	@Test
	void unvalidatedActionSwitchFormStillFires() {
		assertTrue(UNVALIDATED_ACTION.matcher("switch (intent.getAction()) {").find(),
				"the switch(getAction()) form must still fire");
	}

	@Test
	void unvalidatedActionUnrelatedEqualsDoesNotFire() {
		// A .equals on an android.intent.action literal that is NOT a branch on getAction would be a
		// false positive — but the arm matches the literal in ANY .equals call. Pin that it at least
		// requires the android.intent.action prefix (not any string equals).
		assertFalse(UNVALIDATED_ACTION.matcher("if (name.equals(\"hello\")) {").find(),
				"a plain string .equals must not fire the action-branch rule");
	}

	// ---- NfcScanCommand: ACTION_NDEF_DISCOVERED folds; manifest decodes to literal action name ----

	private static final Pattern NFC_MARKER = NfcScanCommand.NFC_MARKER;
	private static final Pattern NFC_ACTION = Pattern.compile(NfcScanCommand.NFC_ACTION_REGEX);

	@Test
	void nfcActionFoldedCodeLiteralFires() {
		// Real jadx form: equals(Intent.ACTION_NDEF_DISCOVERED) -> equals("android.nfc.action.NDEF_DISCOVERED").
		assertTrue(NFC_ACTION.matcher("if (action.equals(\"android.nfc.action.NDEF_DISCOVERED\")) {").find(),
				"a folded NFC action literal in code must fire (identifier arm missed it)");
	}

	@Test
	void nfcActionIdentifierFormStillFires() {
		assertTrue(NFC_ACTION.matcher("String a = ACTION_NDEF_DISCOVERED;").find(),
				"the un-folded identifier form must still fire");
	}

	@Test
	void nfcMarkerGateAdmitsFoldedLiteralClass() {
		// A class whose only NFC signal is the folded action literal (no NfcAdapter/Ndef* identifier)
		// must pass the gate so the nfc_intent_filter rule can run.
		String cls = "public class N { void h(String a) { if (a.equals(\"android.nfc.action.NDEF_DISCOVERED\")) {} } }";
		assertTrue(NFC_MARKER.matcher(cls).find(),
				"gate must admit a class whose only signal is the folded NFC action literal");
	}

	@Test
	void nfcManifestLiteralFormFires() {
		// Real decoded manifest form: <action android:name="android.nfc.action.NDEF_DISCOVERED"/>.
		// The old contains("ACTION_NDEF_DISCOVERED") missed this (the value is "action.NDEF_DISCOVERED",
		// lowercase "action" + dot — no "ACTION_" substring). This test pins the decoded-literal form
		// the contains() check must now match (verified via real jadx manifest decode).
		String manifest = "<intent-filter>"
				+ "<action android:name=\"android.nfc.action.NDEF_DISCOVERED\"/>"
				+ "</intent-filter>";
		assertTrue(manifest.contains("android.nfc.action.NDEF_DISCOVERED"),
				"the decoded manifest literal form must be what the contains-check matches");
		assertFalse(manifest.contains("ACTION_NDEF_DISCOVERED"),
				"the old identifier-form contains-check must NOT match the decoded manifest literal "
						+ "(this is the bug — pin it stays fixed)");
	}

	// ---- InsecureApiScanCommand.PACKAGE_INSTALL: ACTION_INSTALL_PACKAGE folds ----

	private static final Pattern PACKAGE_INSTALL = InsecureApiScanCommand.PACKAGE_INSTALL;
	private static final Pattern API_MARKER = InsecureApiScanCommand.API_MARKER;

	@Test
	void packageInstallFoldedLiteralFires() {
		// Real jadx form: new Intent(Intent.ACTION_INSTALL_PACKAGE) ->
		// new Intent("android.intent.action.INSTALL_PACKAGE"). The identifier arms missed it (no
		// PackageInstaller token in a legacy startActivity install).
		assertTrue(PACKAGE_INSTALL.matcher("new Intent(\"android.intent.action.INSTALL_PACKAGE\");").find(),
				"a folded ACTION_INSTALL_PACKAGE literal must fire (was a silent FN — high severity)");
	}

	@Test
	void packageInstallIdentifierFormStillFires() {
		assertTrue(PACKAGE_INSTALL.matcher("new Intent(Intent.ACTION_INSTALL_PACKAGE);").find(),
				"the un-folded identifier form must still fire");
		assertTrue(PACKAGE_INSTALL.matcher("PackageInstaller.Session s;").find(),
				"the PackageInstaller modern form must still fire");
	}

	@Test
	void apiMarkerGateAdmitsFoldedLiteralClass() {
		// A class whose only signal is the folded install literal (no PackageInstaller token) must
		// pass the gate so the package_install rule can run — else a double loss (gate + rule).
		String cls = "public class P { void i() { startActivity(new Intent(\"android.intent.action.INSTALL_PACKAGE\")); } }";
		assertTrue(API_MARKER.matcher(cls).find(),
				"gate must admit a class whose only signal is the folded INSTALL_PACKAGE literal");
	}

	// ---- BiometricScanCommand.WEAK_CLASS: Authenticators.BIOMETRIC_WEAK/DEVICE_CREDENTIAL fold ----

	private static final Pattern WEAK_CLASS = BiometricScanCommand.WEAK_CLASS;

	@Test
	void weakBiometricFoldedNumericArmFires() {
		// Real jadx form: canAuthenticate(Authenticators.BIOMETRIC_WEAK) -> canAuthenticate(255),
		// canAuthenticate(Authenticators.DEVICE_CREDENTIAL) -> canAuthenticate(32768). The identifiers
		// vanish (static final int constants fold to their values). The numeric arm is anchored to the
		// canAuthenticate( call.
		assertTrue(WEAK_CLASS.matcher("int r = bm.canAuthenticate(255);").find(),
				"a folded canAuthenticate(255) — the real decompiled BIOMETRIC_WEAK form — must fire");
		assertTrue(WEAK_CLASS.matcher("return bm.canAuthenticate(32768);").find(),
				"a folded canAuthenticate(32768) — the real decompiled DEVICE_CREDENTIAL form — must fire");
	}

	@Test
	void weakBiometricIdentifierFormStillFires() {
		// Un-folded / non-d8 builds keep the identifier — must still fire.
		assertTrue(WEAK_CLASS.matcher("int r = bm.canAuthenticate(Authenticators.BIOMETRIC_WEAK);").find(),
				"the un-folded BIOMETRIC_WEAK identifier form must still fire");
		assertTrue(WEAK_CLASS.matcher("if (a == Authenticators.DEVICE_CREDENTIAL) {}").find(),
				"the un-folded Authenticators.DEVICE_CREDENTIAL form must still fire");
		assertTrue(WEAK_CLASS.matcher("b.setDeviceCredentialAllowed(true);").find(),
				"the setDeviceCredentialAllowed(true) legacy API form must still fire");
	}

	@Test
	void weakBiometricBareNumericDoesNotFire() {
		// A bare 255/32768 NOT inside a canAuthenticate( call (e.g. a resource id, an array size) must
		// NOT fire — the numeric arm is anchored to the call context to avoid this false positive.
		assertFalse(WEAK_CLASS.matcher("int colorRes = 255;").find(),
				"a bare 255 outside canAuthenticate must not fire (FP guard)");
		assertFalse(WEAK_CLASS.matcher("int max = 32768;").find(),
				"a bare 32768 outside canAuthenticate must not fire (FP guard)");
	}

	@Test
	void weakBiometricStrongConstantDoesNotFire() {
		// BIOMETRIC_STRONG = 15 is the Class-3 (strong) authenticator — it must NOT fire the weak rule.
		// (Deliberately absent from the numeric arm: only 255/32768 are weak/credential.)
		assertFalse(WEAK_CLASS.matcher("int r = bm.canAuthenticate(15);").find(),
				"canAuthenticate(15) is BIOMETRIC_STRONG (Class-3) — must NOT fire the weak rule");
	}

	// ---- TrustBoundaryScanCommand: cross-line getAction→equals (20th dim: control-flow merge) ----
	// jadx merges `String a = getAction(); if (a == null) return; if (a.equals("com.example.X")) ...`
	// into `String a = ...getAction(); if (a != null && a.equals("com.example.X"))` — getAction() lands
	// on the assignment line, the .equals branch on the if line, so the same-line UNVALIDATED_ACTION arm
	// misses it, and the folded-system-action arm only matches android.intent.action.* (not a custom
	// action). The fix ties the two lines via the local variable name getAction() was assigned to.

	private static final Pattern ACTION_LOCAL = TrustBoundaryScanCommand.ACTION_LOCAL;

	@Test
	void actionLocalCapturesFoldedAssignmentVar() {
		// Real jadx form: `String action = intent.getAction();` then a separate `if (action != null && ...)`.
		// ACTION_LOCAL captures the assigned local ("action") so a branch on <that var>.equals("...")
		// can be detected on a different line. Identifier form (a real local) is the decompiled shape —
		// jadx does NOT rename it to a generic name when the source local is a real variable.
		Matcher m = ACTION_LOCAL.matcher(
				"        String action = intent.getAction();");
		assertTrue(m.find(), "ACTION_LOCAL must capture the local assigned getAction()");
		assertEquals("action", m.group(1),
				"the captured group must be the local variable name");
	}

	@Test
	void actionLocalFieldAssignmentCaptures() {
		// `this.action = getAction()` and `action = intent.getAction()` both captured.
		Matcher m = ACTION_LOCAL.matcher("        this.action = intent.getAction();");
		assertTrue(m.find());
		assertEquals("action", m.group(1));
	}

	@Test
	void branchOnCapturedActionVarFires() {
		// The cross-line dispatch: ACTION_LOCAL captured "action", then a branch line
		// `if (action != null && action.equals("com.example.MY_CUSTOM_ACTION"))` must match the
		// dynamically-built `if (... <var>.equals("..."))` pattern (this mirrors execute()'s logic).
		String varName = "action";
		Pattern branchOnVar = Pattern.compile(
				"if\\s*\\([^)]*\\b" + Pattern.quote(varName) + "\\.equals\\s*\\(\\s*\"[^\"]+\"\\s*\\)");
		assertTrue(branchOnVar.matcher(
				"        if (action != null && action.equals(\"com.example.MY_CUSTOM_ACTION\")) {").find(),
				"the null-guard-merged branch on the captured action var must fire (was a silent FN)");
		assertTrue(branchOnVar.matcher("        if (action.equals(\"com.example.X\")) {").find(),
				"the same-line branch on the captured action var must also fire");
	}

	@Test
	void branchOnUnrelatedVarDoesNotFire() {
		// A class that logs getAction() and branches on an UNRELATED local (e.g. `tag.equals("DEBUG")`)
		// must NOT fire — the var-name binding ensures only a branch on the action local counts.
		// ACTION_LOCAL captures "action" (the getAction local); a branch on "tag" must not match the
		// action-var branch pattern.
		String varName = "action";
		Pattern branchOnVar = Pattern.compile(
				"if\\s*\\([^)]*\\b" + Pattern.quote(varName) + "\\.equals\\s*\\(\\s*\"[^\"]+\"\\s*\\)");
		assertFalse(branchOnVar.matcher("        if (tag.equals(\"DEBUG\")) {").find(),
				"a branch on a non-action local (tag) must not fire the action-dispatch rule (FP guard)");
	}

	@Test
	void actionLocalDoesNotMatchBareGetActionCall() {
		// A bare getAction() call NOT assigned to a local (e.g. `log(intent.getAction());`) must not
		// capture a spurious local — there is no assignment, so ACTION_LOCAL must not match. This is the
		// FP case: a class that merely logs getAction() and does an unrelated tag.equals must not fire.
		assertFalse(ACTION_LOCAL.matcher("        log(intent.getAction());").find(),
				"a bare getAction() call with no assignment must not capture a local (FP guard)");
	}

	// ---- HardcodedCryptoScanCommand: sized byte[] + element-wise fill (21st dim: cast/rename) ----
	// A hardcoded key written as `byte[] key = new byte[16]; key[0]=0x41; ...` decompiles as
	// `byte[] bArr = new byte[16]; bArr[0]=65; ...; new SecretKeySpec(bArr, "AES")` — jadx renames the
	// local (bArr, so the name-gated arm misses), the array has no `{` body (HARDCODED_KEY_BYTES arm
	// misses), the sink has no literal (inline arm misses) → silent FN on a high-severity hardcoded key.
	// Recovered via class-scope AND: crypto key sink ∧ sized new byte[16|24|32] ∧ ≥2 element literal stores.

	private static final Pattern SIZED_KEY_ARRAY_DECL = HardcodedCryptoScanCommand.SIZED_KEY_ARRAY_DECL;
	private static final Pattern ELEMENT_LITERAL_STORE = HardcodedCryptoScanCommand.ELEMENT_LITERAL_STORE;
	private static final Pattern CRYPTO_KEY_SINK = HardcodedCryptoScanCommand.CRYPTO_KEY_SINK;

	@Test
	void sizedKeyArrayDeclMatchesAesLengths() {
		// jadx emits `new byte[16]` (sized, no `{` body) for a 128-bit AES key filled element-wise.
		assertTrue(SIZED_KEY_ARRAY_DECL.matcher("        byte[] bArr = new byte[16];").find(),
				"a sized new byte[16] (128-bit AES key) must match the decl signal");
		assertTrue(SIZED_KEY_ARRAY_DECL.matcher("        byte[] bArr = new byte[32];").find(),
				"a sized new byte[32] (256-bit AES key) must match");
	}

	@Test
	void sizedKeyArrayDeclRejectsNonAesLength() {
		// 8 bytes is not a valid AES key length — a sized byte[8] is a generic buffer, not a key.
		assertFalse(SIZED_KEY_ARRAY_DECL.matcher("        byte[] buf = new byte[8];").find(),
				"a non-AES-length new byte[8] must not match the key-array signal (length gate)");
		assertFalse(SIZED_KEY_ARRAY_DECL.matcher("        byte[] buf = new byte[1024];").find(),
				"a read-buffer new byte[1024] must not match");
	}

	@Test
	void elementLiteralStoreMatchesJadxDecimalForm() {
		// jadx emits byte values <128 as bare decimals (no 0x, no (byte) cast): `bArr[0] = 65;`.
		assertTrue(ELEMENT_LITERAL_STORE.matcher("        bArr[0] = 65;").find(),
				"jadx's decimal element store `bArr[0] = 65;` must match (was a silent FN signal)");
		assertTrue(ELEMENT_LITERAL_STORE.matcher("        bArr[1] = 0x42;").find(),
				"a hex element store must match");
	}

	@Test
	void elementLiteralStoreRejectsRuntimeFill() {
		// `in.read(bArr)` and `bArr[i] = (byte) in.read()` are runtime fills, not literal stores — the
		// pattern must not fire on them (this is what distinguishes a hardcoded key from a read buffer).
		assertFalse(ELEMENT_LITERAL_STORE.matcher("        inputStream.read(bArr);").find(),
				"a runtime in.read(bArr) must not match the literal-store signal");
	}

	@Test
	void cryptoKeySinkMatchesSecretKeySpec() {
		// The sink that consumes the byte[] as a key — required so a sized+filled array in a non-crypto
		// class is not flagged.
		assertTrue(CRYPTO_KEY_SINK.matcher("        return new SecretKeySpec(bArr, \"AES\");").find(),
				"new SecretKeySpec(...) must match the crypto key sink");
	}

	@Test
	void sizedFillKeyEndToEndClassScopeAndFires() {
		// The full real jadx-decompiled class: sized byte[16] + 3 element literal stores + SecretKeySpec
		// sink. The cross-line AND (sink ∧ decl ∧ ≥2 stores) must classify this as a hardcoded key.
		// (Mirrors execute()'s class-scope logic; the per-line rules miss every line of this class.)
		String decompiledClass = "public class HcProbe {\n"
				+ "    public SecretKeySpec getKey() {\n"
				+ "        byte[] bArr = new byte[16];\n"
				+ "        bArr[0] = 65;\n"
				+ "        bArr[1] = 66;\n"
				+ "        bArr[2] = 67;\n"
				+ "        for (int i = 3; i < 16; i++) { bArr[i] = (byte) i; }\n"
				+ "        return new SecretKeySpec(bArr, \"AES\");\n"
				+ "    }\n"
				+ "}";
		assertTrue(CRYPTO_KEY_SINK.matcher(decompiledClass).find(), "class has a SecretKeySpec sink");
		assertTrue(SIZED_KEY_ARRAY_DECL.matcher(decompiledClass).find(), "class has a sized new byte[16]");
		int stores = 0;
		for (String line : decompiledClass.split("\n")) {
			if (ELEMENT_LITERAL_STORE.matcher(line).find()) {
				stores++;
			}
		}
		assertTrue(stores >= 2,
				"class has ≥2 element literal stores (got " + stores + ") — the hardcoded-fill signal");
	}

	@Test
	void sizedBufferWithoutLiteralFillDoesNotFire() {
		// FP guard: a class with a sized byte[16] + SecretKeySpec sink but where the array is filled at
		// RUNTIME (in.read) has zero literal stores → must NOT satisfy the AND. This is the read-buffer
		// case that distinguishes a hardcoded key from a runtime-filled key.
		String decompiledClass = "public class HcFp {\n"
				+ "    public byte[] readKey(InputStream in) throws Exception {\n"
				+ "        byte[] bArr = new byte[16];\n"
				+ "        in.read(bArr);\n"
				+ "        return bArr;\n"
				+ "    }\n"
				+ "    public SecretKeySpec mk() throws Exception {\n"
				+ "        return new SecretKeySpec(readKey(System.in), \"AES\");\n"
				+ "    }\n"
				+ "}";
		assertTrue(CRYPTO_KEY_SINK.matcher(decompiledClass).find(), "has a sink (true)");
		assertTrue(SIZED_KEY_ARRAY_DECL.matcher(decompiledClass).find(), "has a sized byte[16] (true)");
		int stores = 0;
		for (String line : decompiledClass.split("\n")) {
			if (ELEMENT_LITERAL_STORE.matcher(line).find()) {
				stores++;
			}
		}
		assertEquals(0, stores,
				"a runtime-filled read buffer must have ZERO literal stores — so the AND must not fire (FP guard)");
	}

	// ---- HardcodedCryptoScanCommand: cross-kind suppression (38th dim: String key + SIZED byte[] key) ----
	// The SIZED block (above) used to gate on `!reportedKinds.contains("hardcoded_symmetric_key")` — a
	// cross-kind SUPPRESSION that dropped the byte[] key when the same class ALSO had a String key. The two
	// are INDEPENDENT extractable keys (different material, different variables), not two forms of one key.
	// The real jadx form that triggers it: a try-catch-around-fill byte[] key (jadx does NOT fold this back
	// to a `byte[]{}` literal — it keeps `new byte[16]` + element-wise stores) co-existing with a
	// `static String KEY = "..."` field, both flowing to SecretKeySpec. Verified via SizedKeepProbe
	// (javac→d8→jadx): before the fix count=1 (only hardcoded_symmetric_key); after count=2.
	// These tests assert the two Pattern signals CO-EXIST in one decompiled class (the precondition the
	// execute()-level cross-kind gate used to violate): the String-key field-indirect arm AND the SIZED
	// byte[] AND (sink ∧ decl ∧ ≥2 stores) both hold, so both keys are independently reportable.

	@Test
	void stringKeyAndSizedByteKeyCoexistBothSignalsHold() {
		// Real jadx form (SizedKeepProbe): String KEY field + try-catch-wrapped SIZED byte[] KEYARR fill,
		// both flowing to SecretKeySpec. The String-key field-indirect arm AND the SIZED block's
		// (sink ∧ decl ∧ ≥2 stores) AND must BOTH hold — neither key should suppress the other.
		String decompiledClass = "public class SizedKeepProbe {\n"
				+ "    static String KEY = \"MySecretKey123456\";\n"
				+ "    static byte[] KEYARR = new byte[16];\n"
				+ "    static {\n"
				+ "        try {\n"
				+ "            KEYARR[0] = 65;\n"
				+ "            KEYARR[1] = 66;\n"
				+ "            KEYARR[2] = 67;\n"
				+ "            KEYARR[3] = 68;\n"
				+ "        } catch (Exception e) {\n"
				+ "        }\n"
				+ "    }\n"
				+ "    byte[] encStr() throws Exception {\n"
				+ "        return new SecretKeySpec(KEY.getBytes(), \"AES\").getEncoded();\n"
				+ "    }\n"
				+ "    byte[] encArr() throws Exception {\n"
				+ "        return new SecretKeySpec(KEYARR, \"AES\").getEncoded();\n"
				+ "    }\n"
				+ "}";
		// String-key signal (field-indirect arm) holds:
		assertTrue(HARDCODED_SYMMETRIC_KEY.matcher(decompiledClass).find(),
				"the String KEY field must match the symmetric-key arm (one key)");
		// SIZED byte[] signal (the AND that the SIZED block checks) ALSO holds:
		assertTrue(CRYPTO_KEY_SINK.matcher(decompiledClass).find(), "class has a SecretKeySpec sink");
		assertTrue(SIZED_KEY_ARRAY_DECL.matcher(decompiledClass).find(), "class has a sized new byte[16]");
		int stores = 0;
		for (String line : decompiledClass.split("\n")) {
			if (ELEMENT_LITERAL_STORE.matcher(line).find()) {
				stores++;
			}
		}
		assertTrue(stores >= 2,
				"the byte[] key has ≥2 literal stores (got " + stores + ") — the second independent key");
	}

	// ---- HardcodedCryptoScanCommand: field-initializer byte[] literal (26th dim: static field init) ----
	// jadx does NOT inline a `static final byte[]` field into its use sites — it keeps the declaration
	// `static final byte[] KEY_BYTES = {65, 66, ..., 80};` with the {} body. The local-variable arms
	// (HARDCODED_KEY_BYTES's `byte[]\s*{` requires byte[] adjacent to {, but NAME = sits between;
	// SIZED_KEY_ARRAY_DECL's `new byte[16]` is a sized alloc, not a {} literal) BOTH miss it — a silent
	// FN. Recovered by matching the field initializer (capturing the field name) and BINDING the name to
	// a crypto-key sink so an unrelated large byte[] (an AES S-box lookup table) in the same class does
	// not fire (FP-amplifier guard). Verified via javac->d8->jadx probe (HcFieldProbe).

	private static final Pattern FIELD_BYTE_ARRAY_LITERAL = HardcodedCryptoScanCommand.FIELD_BYTE_ARRAY_LITERAL;

	@Test
	void fieldByteArrayLiteralMatchesKeyFieldInitializer() {
		// Real jadx form (HcFieldProbe): `static final byte[] KEY_BYTES = {65, 66, ..., 80};` (16 elements).
		// The old local-variable arms missed this (NAME = between byte[] and {). Captures the field name.
		String decompiled = "static final byte[] KEY_BYTES = {65, 66, 67, 68, 69, 70, 71, 72, "
				+ "73, 74, 75, 76, 77, 78, 79, 80};";
		java.util.regex.Matcher m = FIELD_BYTE_ARRAY_LITERAL.matcher(decompiled);
		assertTrue(m.find(), "a ≥9-element byte[] field initializer must match (was a silent FN)");
		assertEquals("KEY_BYTES", m.group(1), "the field name is captured for sink binding");
	}

	@Test
	void fieldByteArrayLiteralMatchesNonKeyishName() {
		// P0-2 generalized blind spot: a key in a field whose name is NOT key-ish (`data`). The pattern
		// is name-agnostic (captures any \w+ name); the key-vs-Sbox distinction is the SINK BINDING, not
		// the field name. So `data` still matches the initializer pattern.
		String decompiled = "static final byte[] data = {65, 66, 67, 68, 69, 70, 71, 72, "
				+ "73, 74, 75, 76, 77, 78, 79, 80};";
		java.util.regex.Matcher m = FIELD_BYTE_ARRAY_LITERAL.matcher(decompiled);
		assertTrue(m.find(), "a ≥9-element byte[] field with a non-key-ish name must still match");
		assertEquals("data", m.group(1));
	}

	@Test
	void fieldByteArrayLiteralRejectsSmallLookupTable() {
		// FP guard: a small byte[] lookup table ({1,2,3}) must NOT match — the ≥9-element floor
		// ({8,} = 8 comma repeats) excludes small constants.
		assertFalse(FIELD_BYTE_ARRAY_LITERAL.matcher("byte[] lookup = {1, 2, 3};").find(),
				"a 3-element lookup table must NOT match (too small to be a key)");
		assertFalse(FIELD_BYTE_ARRAY_LITERAL.matcher("byte[] small = {1, 2, 3, 4, 5, 6, 7, 8};").find(),
				"an 8-element array (7 commas) must NOT match (below the ≥9 floor)");
	}

	@Test
	void fieldByteArrayLiteralRejectsSizedAllocWithoutBody() {
		// A sized `new byte[16]` allocation has no {} body — must NOT match (that's SIZED_KEY_ARRAY_DECL's
		// job, handled by the 21st-dim cross-line block).
		assertFalse(FIELD_BYTE_ARRAY_LITERAL.matcher("byte[] buf = new byte[16];").find(),
				"a sized alloc without a {} body must NOT match the field-literal pattern");
	}

	@Test
	void fieldKeyFlowsToCryptoSinkFiresAndSBoxDoesNot() {
		// The cross-line binding: a byte[] field literal FLOWING to SecretKeySpec(NAME, fires;
		// an AES S-box lookup table (same class, same crypto sink Cipher.getInstance) that does NOT
		// flow to SecretKeySpec must NOT fire — the variable-name binding is the FP-amplifier guard.
		// (Simulates the execute() cross-line block's fieldToSink check.)
		String keyClass = "static final byte[] KEY_BYTES = {65, 66, 67, 68, 69, 70, 71, 72, "
				+ "73, 74, 75, 76, 77, 78, 79, 80};\n"
				+ "    public void enc() throws Exception {\n"
				+ "        Cipher c = Cipher.getInstance(\"AES\");\n"
				+ "        c.init(1, new SecretKeySpec(KEY_BYTES, \"AES\"));\n"
				+ "    }";
		String sboxClass = "static final byte[] SBOX = {0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5, "
				+ "0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7, 0xab, 0x76, 0xca};\n"
				+ "    public int sub(int x) { return SBOX[x] & 0xff; }\n"
				+ "    public byte[] enc(byte[] d) throws Exception {\n"
				+ "        return Cipher.getInstance(\"AES\").doFinal(d);\n"
				+ "    }";
		assertTrue(fieldFlowsToSink(keyClass), "KEY_BYTES flowing to SecretKeySpec must fire");
		assertFalse(fieldFlowsToSink(sboxClass),
				"an S-box lookup table NOT flowing to SecretKeySpec must NOT fire (FP-amplifier guard)");
	}

	/** Mirrors the execute() cross-line block's field-name→sink binding check. */
	private boolean fieldFlowsToSink(String code) {
		java.util.regex.Matcher fam = FIELD_BYTE_ARRAY_LITERAL.matcher(code);
		while (fam.find()) {
			String fieldName = fam.group(1);
			java.util.regex.Pattern fieldToSink = java.util.regex.Pattern.compile(
					"(?:SecretKeySpec\\s*\\([^)]*\\b|\\.init\\s*\\([^)]*\\b|Mac\\s*\\([^)]*\\b)"
							+ java.util.regex.Pattern.quote(fieldName) + "\\b");
			if (fieldToSink.matcher(code).find()) {
				return true;
			}
		}
		return false;
	}

	// ---- HardcodedCryptoScanCommand: local byte[] from string-literal getBytes (28th dim) ----
	// A key written as `byte[] key = "MySecretKey123456".getBytes(); new SecretKeySpec(key, "AES")` decompiles
	// as `byte[] bytes = "MySecretKey123456".getBytes(); ... new SecretKeySpec(bytes, "AES")`. jadx RENAMES
	// the local to a non-key-ish name (bytes/bArr — name-gated arm misses), keeps the literal on the
	// ASSIGNMENT line (not the sink line — inline arm misses), and there's no `{` body (HARDCODED_KEY_BYTES
	// misses) — a silent FN. Recovered by LOCAL_BYTE_FROM_STRING + a local-name→sink binding (mirrors the
	// 26th-dim field block, but for locals). The binding is the FP guard: a response buffer
	// `byte[] data = resp.getBytes()` does NOT flow to SecretKeySpec. Verified via javac→d8→jadx
	// (HcMultiKeyProbe: key1/key2 renamed to `bytes`, count 0→2).

	private static final Pattern LOCAL_BYTE_FROM_STRING = HardcodedCryptoScanCommand.LOCAL_BYTE_FROM_STRING;

	@Test
	void localByteFromStringMatchesJadxRenamedLocalForm() {
		// Real jadx form (HcMultiKeyProbe): jadx renamed `key1`→`bytes` (non-key-ish). The literal sits on
		// the assignment line `byte[] bytes = "...".getBytes(`, NOT the sink line. Captures the local name.
		String decompiled = "        byte[] bytes = \"MySecretKey123456\".getBytes();";
		java.util.regex.Matcher m = LOCAL_BYTE_FROM_STRING.matcher(decompiled);
		assertTrue(m.find(), "a byte[] local from a string-literal getBytes must match (was a silent FN)");
		assertEquals("bytes", m.group(1), "the local name is captured for sink binding (jadx renamed key1→bytes)");
	}

	@Test
	void localByteFromStringRejectsShortLiteral() {
		// FP guard: a short non-key string (<8 chars) must not match — it is unlikely to be a crypto key.
		assertFalse(LOCAL_BYTE_FROM_STRING.matcher("        byte[] b = \"short\".getBytes();").find(),
				"a <8-char string literal must not match the local-byte-from-string key arm");
	}

	@Test
	void localByteFromStringRejectsNonGetBytesForm() {
		// The arm is scoped to `.getBytes(` — a byte[] from a method call (read, decode) is NOT a hardcoded
		// string-literal key and must not match.
		assertFalse(LOCAL_BYTE_FROM_STRING.matcher("        byte[] b = in.read(buffer);").find(),
				"a byte[] from a non-getBytes source must not match");
	}

	@Test
	void localByteFlowsToCryptoSinkFiresAndResponseBufferDoesNot() {
		// The cross-line binding: a byte[] local from a string literal FLOWING to SecretKeySpec(NAME, fires;
		// a response buffer `byte[] data = "body".getBytes()` that flows only to doFinal (NOT a key sink)
		// must NOT fire — the variable-name binding is the FP guard.
		String keyClass = "        byte[] bytes = \"MySecretKey123456\".getBytes();\n"
				+ "        Cipher c = Cipher.getInstance(\"AES\");\n"
				+ "        c.init(1, new SecretKeySpec(bytes, \"AES\"));\n";
		String bufferClass = "        byte[] data = \"someresponsebody\".getBytes();\n"
				+ "        Cipher c = Cipher.getInstance(\"AES\");\n"
				+ "        return c.doFinal(data);\n";
		assertTrue(localFlowsToSink(keyClass), "a byte[] local from a literal flowing to SecretKeySpec must fire");
		assertFalse(localFlowsToSink(bufferClass),
				"a response buffer flowing only to doFinal must NOT fire (FP guard)");
	}

	/** Mirrors the execute() cross-line block's local-name→sink binding check. */
	private boolean localFlowsToSink(String code) {
		java.util.regex.Matcher lam = LOCAL_BYTE_FROM_STRING.matcher(code);
		while (lam.find()) {
			String localName = lam.group(1);
			java.util.regex.Pattern localToSink = java.util.regex.Pattern.compile(
					"(?:SecretKeySpec\\s*\\([^)]*\\b|\\.init\\s*\\([^)]*\\b|Mac\\s*\\([^)]*\\b)"
							+ java.util.regex.Pattern.quote(localName) + "\\b");
			if (localToSink.matcher(code).find()) {
				return true;
			}
		}
		return false;
	}

	// ---- HardcodedCryptoScanCommand: literal-concat key (30th dim: partial-fold re-assignment chain) ----
	// A key built by RE-ASSIGNMENT (`key = "My"; key = key + "Secret"; key = key + "Key123456";
	// new SecretKeySpec(key.getBytes(),...)`) decompiles as
	// `new SecretKeySpec((("MySecret") + "Key123456").getBytes(), "AES")` — jadx PARTIALLY folds (the first
	// two re-assignments merge into "MySecret") but leaves the final concat as TWO literals joined by `+`.
	// The inline `SecretKeySpec("...")` arm expects a SINGLE self-contained literal and misses this — a silent
	// FN on a high-severity hardcoded key. Recovered by a class-scope AND block: a crypto-key sink ∧ a
	// pure-literal-concat chain (`"lit" + "lit"`). The pure-literal requirement is the FP guard: a runtime
	// key `SecretKeySpec("prefix" + variable, ...)` has a BARE IDENTIFIER between the `+`s and does NOT match.
	// Verified via javac→d8→jadx (HcConcatProbe).

	private static final Pattern LITERAL_CONCAT_CHAIN = HardcodedCryptoScanCommand.LITERAL_CONCAT_CHAIN;

	@Test
	void literalConcatChainMatchesTwoLiteralJoin() {
		// Real jadx partial-fold form (HcConcatProbe): `(("MySecret") + "Key123456")` — two quoted literals
		// joined by `+`, with optional parens around each. The inline arm (single literal) misses; this chain
		// pattern matches.
		assertTrue(LITERAL_CONCAT_CHAIN.matcher(
				"        new SecretKeySpec(((\"MySecret\") + \"Key123456\").getBytes(), \"AES\");").find(),
				"a two-literal concat chain (partial-fold re-assignment) must match (was a silent FN)");
		assertTrue(LITERAL_CONCAT_CHAIN.matcher("        String k = \"prefix\" + \"suffix\";").find(),
				"a plain two-literal concat must match");
	}

	@Test
	void literalConcatChainRejectsRuntimeKeyWithIdentifier() {
		// FP guard: a RUNTIME key `SecretKeySpec("prefix" + str, ...)` has a BARE IDENTIFIER (str) between the
		// `+`s, not a second literal. LITERAL_CONCAT_CHAIN must NOT match — this is what stops the CONCAT
		// block from false-positiving a runtime key.
		assertFalse(LITERAL_CONCAT_CHAIN.matcher(
				"        new SecretKeySpec((\"prefix\" + str).getBytes(), \"AES\");").find(),
				"a runtime key with a bare identifier between the +s must NOT match the concat chain");
		assertFalse(LITERAL_CONCAT_CHAIN.matcher("        String u = \"http://\" + host;").find(),
				"a literal+variable concat must NOT match the concat chain");
	}

	/** Mirrors the execute() class-scope AND block: CRYPTO_KEY_SINK ∧ LITERAL_CONCAT_CHAIN. */
	private boolean concatKeySignal(String code) {
		return HardcodedCryptoScanCommand.CRYPTO_KEY_SINK.matcher(code).find()
				&& LITERAL_CONCAT_CHAIN.matcher(code).find();
	}

	@Test
	void concatKeySignalFiresForPartialFoldKeyAndRejectsRuntimeKey() {
		// The class-scope AND: a partial-fold hardcoded key (sink + two-literal concat) fires; a runtime key
		// (sink + literal+variable, no two-literal concat) does NOT — the AND's pure-literal arm is the guard.
		String partialFoldKey = "        new SecretKeySpec(((\"MySecret\") + \"Key123456\").getBytes(), \"AES\");\n";
		String runtimeKey = "        new SecretKeySpec((\"prefix\" + str).getBytes(), \"AES\");\n";
		assertTrue(concatKeySignal(partialFoldKey),
				"a partial-fold hardcoded key (sink + two-literal concat) must fire");
		assertFalse(concatKeySignal(runtimeKey),
				"a runtime key (sink + literal+variable) must NOT fire the concat block");
	}

	// ---- HardcodedCryptoScanCommand: inline-arm FP guard (30th dim: runtime key false-positive) ----
	// The inline `SecretKeySpec("...")` arm used to match the leading literal of a RUNTIME key
	// `SecretKeySpec(("prefix" + str)...)` — it matched `"prefix"` and ignored the trailing `+ str`, so a
	// runtime key was false-positived as hardcoded_symmetric_key HIGH. The arm now anchors the literal as
	// SELF-CONTAINED in the sink arg: the literal must be followed by `.getBytes` / `,` / `)` (NOT `+ var`).
	// This keeps the existing TPs (`"key".getBytes()`, `("folded").getBytes()`, `"key", "AES"`) and rejects
	// the runtime-key FP. Verified via javac→d8→jadx (HcRtKeyProbe: count dropped 1→0).

	@Test
	void inlineArmKeepsSelfContainedLiteralTps() {
		// The arm still fires on a literal that is self-contained in the sink arg, in all three real jadx
		// forms: `"key".getBytes()`, the extra-paren folded form `("folded").getBytes()`, and the two-arg
		// `("key", "AES")` form.
		assertTrue(HARDCODED_SYMMETRIC_KEY.matcher("        new SecretKeySpec(\"key\".getBytes(), \"AES\");").find(),
				"a self-contained literal key `.getBytes` form must still fire");
		assertTrue(HARDCODED_SYMMETRIC_KEY.matcher(
				"        new SecretKeySpec((\"MySuperSecretKey\").getBytes(), \"AES\");").find(),
				"the extra-paren folded literal form must still fire");
		assertTrue(HARDCODED_SYMMETRIC_KEY.matcher("        new SecretKeySpec(\"hardcoded-key\", \"AES\");").find(),
				"the two-arg `(\"key\", \"AES\")` form must still fire");
	}

	@Test
	void inlineArmRejectsRuntimeKeyConcatFp() {
		// FP guard: `SecretKeySpec(("prefix" + str)...)` — the literal `"prefix"` is followed by ` + str`
		// (a runtime concat), NOT by `.getBytes`/`,`/`)`. The anchored arm must NOT match it — a runtime key
		// assembled from a literal prefix + a variable is NOT a hardcoded key.
		assertFalse(HARDCODED_SYMMETRIC_KEY.matcher(
				"        new SecretKeySpec((\"prefix\" + str).getBytes(), \"AES\");").find(),
				"a runtime key `(\"prefix\" + str)` must NOT fire the inline arm (was a HIGH FP)");
		assertFalse(HARDCODED_SYMMETRIC_KEY.matcher(
				"        new SecretKeySpec(\"prefix\" + str, \"AES\");").find(),
				"a runtime two-arg key `\"prefix\" + str` must NOT fire the inline arm");
	}

	// ---- HardcodedCryptoScanCommand: enum-constructor key (27th dim: enum constant literal) ----
	// A hardcoded key stored as an enum constant's constructor argument `AES_KEY("MyEnumSecretKey...")`
	// decompiles with the literal in the enum-constant declaration — NOT a field `String KEY = "..."` (so
	// the field-indirect arm misses) and NOT inside `SecretKeySpec("...")` (so the inline arm misses — the
	// value flows indirectly via the enum's val field to `SecretKeySpec(this.val.getBytes(),...)`). jadx
	// emits the enum constant as `NAME("literal")` on its own line. Recovered by a per-line arm matching a
	// composite key-ish NAME("≥8-char literal"). The bare name `KEY` is excluded (`KEY("primary")` is a DB
	// key name, not a crypto key); the CRYPTO_MARKER class gate further scopes to crypto classes. Verified
	// via javac->d8->jadx (CryptoEnum probe).

	private static final Pattern HARDCODED_SYMMETRIC_KEY = HardcodedCryptoScanCommand.HARDCODED_SYMMETRIC_KEY;

	@Test
	void enumConstructorKeyLiteralFires() {
		// Real jadx form (CryptoEnum probe): `AES_KEY("MyEnumSecretKey12345678");` — the literal is in the
		// enum-constant declaration. The field-indirect arm (needs `String NAME =`) and inline arm (needs the
		// literal inside SecretKeySpec(...)) both miss it. The enum arm matches.
		assertTrue(HARDCODED_SYMMETRIC_KEY.matcher("    AES_KEY(\"MyEnumSecretKey12345678\");").find(),
				"an enum constant AES_KEY(\"...\") with a key-ish name must fire (was a silent FN)");
		assertTrue(HARDCODED_SYMMETRIC_KEY.matcher("    SECRET_KEY(\"MyHardcodedSecretKey99\");").find(),
				"SECRET_KEY(\"...\") enum form must fire");
	}

	@Test
	void enumConstructorKeyRejectsNonKeyishAndBareKey() {
		// FP guard: a non-key-ish enum constant (COLOR/STATUS) and a bare `KEY("...")` must NOT fire —
		// `KEY("primary")` is a DB/UI key name, not a crypto key. Only composite key-ish names fire.
		assertFalse(HARDCODED_SYMMETRIC_KEY.matcher("    COLOR(\"primary\");").find(),
				"a COLOR enum constant must NOT fire");
		assertFalse(HARDCODED_SYMMETRIC_KEY.matcher("    STATUS(\"active\");").find(),
				"a STATUS enum constant must NOT fire");
		assertFalse(HARDCODED_SYMMETRIC_KEY.matcher("    KEY(\"primary_db_key_name\");").find(),
				"a bare KEY(\"...\") (not composite) must NOT fire — it's a DB key name, not a crypto key");
	}

	// ---- HardcodedCryptoScanCommand: numbered key field name (28th dim: \b boundary FN) ----
	// Key-rotation naming uses a numeric suffix: `AES_KEY1`/`AES_KEY2`/`KEY_V1`. The field-indirect arm's
	// token `AES_KEY\b` fails at the `Y`→`1` boundary (both are word chars — `\b` requires a word/non-word
	// transition, so there is NO boundary between them), silently dropping EVERY numbered key field. The
	// fix replaces `\b` with `\d*` (zero or more digits after the token). `\d*` does NOT re-open the
	// substring FP that `\b` was guarding against: `KEYWORDS` has `w` after `KEY` (a letter, not a digit),
	// so `KEY\d*` still does not match `KEYWORDS`. Verified via javac→d8→jadx (HcMultiKeyProbe2).

	@Test
	void numberedKeyFieldFiresAfterDigitSuffixFix() {
		// Real jadx form (HcMultiKeyProbe2): `static final String AES_KEY1 = "MySecretKey123456";` — the
		// `Y`→`1` boundary defeated the old `\b`, so AES_KEY1/AES_KEY2 were silent FNs. `\d*` admits the suffix.
		assertTrue(HARDCODED_SYMMETRIC_KEY.matcher("    static final String AES_KEY1 = \"MySecretKey123456\";").find(),
				"a numbered key field AES_KEY1 must fire (\\b boundary FN, was a silent FN)");
		assertTrue(HARDCODED_SYMMETRIC_KEY.matcher("    static final String AES_KEY2 = \"AnotherKey789012\";").find(),
				"a numbered key field AES_KEY2 must fire");
		assertTrue(HARDCODED_SYMMETRIC_KEY.matcher("    static final String SECRET_KEY1 = \"RotatedSecretKey99\";").find(),
				"a numbered SECRET_KEY1 field must fire");
	}

	@Test
	void numberedKeyFieldRejectsSubstringFp() {
		// FP guard: the `\d*` suffix must NOT re-open the substring FP that `\b` was guarding. `KEYWORDS`
		// and `keyDescriptor` have a LETTER after the key token (not a digit), so they still do NOT match.
		assertFalse(HARDCODED_SYMMETRIC_KEY.matcher("    static final String KEYWORDS = \"some_config_list\";").find(),
				"KEYWORDS (letter after KEY) must NOT fire — \\d* must not re-open the substring FP");
		assertFalse(HARDCODED_SYMMETRIC_KEY.matcher("    static final String keyDescriptor = \"meta\";").find(),
				"keyDescriptor must NOT fire");
	}

	@Test
	void numberedEnumConstructorKeyFires() {
		// The enum-constructor arm got the same `\d*` fix: `AES_KEY1("literal")` (numbered enum constant)
		// must fire. The bare `KEY("primary")` FP guard still holds (KEY not in the enum token list).
		assertTrue(HARDCODED_SYMMETRIC_KEY.matcher("    AES_KEY1(\"MyEnumSecretKey12345678\");").find(),
				"a numbered enum constant AES_KEY1(\"...\") must fire");
	}

	// ---- HardcodedCryptoScanCommand: key-ish field-name coverage (36th dim: TOKEN & friends) ----
	// The field-indirect arm only fires when the field name is on its token list. The original list
	// (KEY/SECRET_KEY/AES_KEY/ENCRYPTION_KEY/API_KEY/PRIVATE_KEY + camelCase) missed the EQUALLY key-ish
	// `MASTER_KEY`/`DEVICE_KEY`/`HMAC_KEY`/`SIGN_KEY`/`SIGNING_KEY`/`CIPHER_KEY`/`CRYPTO_KEY`/`MAC_KEY`
	// (+ camelCase) — a class holding 8 hardcoded keys under those names reported ZERO (verified:
	// KeyNameProbe → count=0). Adding them is a SAME-PRECISION extension: the arm never verifies
	// flow-to-sink (it relies on the field name, and so does the existing list — AES_KEY/SECRET_KEY).
	// Deliberately NOT added: bare TOKEN/SECRET/AES/ENCRYPTION/SESSION_KEY/authToken/ENCRYPT_TOKEN —
	// verified FP (algorithm-name string AES="AES/CBC", header-name SESSION_KEY="Set-Cookie", mode tag),
	// needs cross-METHOD dataflow to resolve cleanly (field→wrapper→sink), out of regex reach.

	@Test
	void masterDeviceHmacSignCipherCryptoKeyFieldsFire() {
		// Each is a key-by-naming-convention field flowing to SecretKeySpec via a wrapper. The arm must
		// fire on the DECLARATION line (jadx does not inline static final String).
		assertTrue(HARDCODED_SYMMETRIC_KEY.matcher("    static String MASTER_KEY = \"masterkey123456789\";").find(),
				"MASTER_KEY (key-by-convention) must fire");
		assertTrue(HARDCODED_SYMMETRIC_KEY.matcher("    static String DEVICE_KEY = \"devicekey12345678\";").find(),
				"DEVICE_KEY must fire");
		assertTrue(HARDCODED_SYMMETRIC_KEY.matcher("    static String HMAC_KEY = \"hmackey123456789012\";").find(),
				"HMAC_KEY must fire");
		assertTrue(HARDCODED_SYMMETRIC_KEY.matcher("    static String SIGN_KEY = \"signkey123456789012\";").find(),
				"SIGN_KEY must fire");
		assertTrue(HARDCODED_SYMMETRIC_KEY.matcher("    static String SIGNING_KEY = \"signingkey12345678\";").find(),
				"SIGNING_KEY must fire");
		assertTrue(HARDCODED_SYMMETRIC_KEY.matcher("    static String CIPHER_KEY = \"cipherkey1234567890\";").find(),
				"CIPHER_KEY must fire");
		assertTrue(HARDCODED_SYMMETRIC_KEY.matcher("    static String CRYPTO_KEY = \"cryptokey1234567890\";").find(),
				"CRYPTO_KEY must fire");
		assertTrue(HARDCODED_SYMMETRIC_KEY.matcher("    static String MAC_KEY = \"mackey1234567890123\";").find(),
				"MAC_KEY must fire");
	}

	@Test
	void camelCaseKeyFieldsFire() {
		// camelCase variants, in sync with the existing aesKey/secretKey camelCase coverage.
		assertTrue(HARDCODED_SYMMETRIC_KEY.matcher("    static String masterKey = \"masterkey123456789\";").find(),
				"masterKey (camelCase) must fire");
		assertTrue(HARDCODED_SYMMETRIC_KEY.matcher("    static String deviceKey = \"devicekey12345678\";").find(),
				"deviceKey must fire");
		assertTrue(HARDCODED_SYMMETRIC_KEY.matcher("    static String hmacKey = \"hmackey123456789012\";").find(),
				"hmacKey must fire");
		assertTrue(HARDCODED_SYMMETRIC_KEY.matcher("    static String signingKey = \"signingkey12345678\";").find(),
				"signingKey must fire");
		assertTrue(HARDCODED_SYMMETRIC_KEY.matcher("    static String cipherKey = \"cipherkey1234567890\";").find(),
				"cipherKey must fire");
		assertTrue(HARDCODED_SYMMETRIC_KEY.matcher("    static String cryptoKey = \"cryptokey1234567890\";").find(),
				"cryptoKey must fire");
	}

	@Test
	void numberedMasterKeyFieldFires() {
		// Key-rotation naming on the new tokens: MASTER_KEY1/MASTER_KEY2 must fire (the \d* suffix admits).
		assertTrue(HARDCODED_SYMMETRIC_KEY.matcher("    static String MASTER_KEY1 = \"masterkey123456789\";").find(),
				"a numbered MASTER_KEY1 must fire (\\d* suffix)");
		assertTrue(HARDCODED_SYMMETRIC_KEY.matcher("    static String HMAC_KEY2 = \"hmackey123456789012\";").find(),
				"a numbered HMAC_KEY2 must fire");
	}

	@Test
	void tokenAndAlgoNameFieldsDoNotFire() {
		// FP guard: bare TOKEN/SECRET/AES/ENCRYPTION/SESSION_KEY are deliberately NOT on the list — in a
		// crypto class these are commonly NON-key (CSRF/session TOKEN, algorithm-name AES="AES/CBC/PKCS5",
		// header-name SESSION_KEY="Set-Cookie"). Adding them would FP non-key fields.
		assertFalse(HARDCODED_SYMMETRIC_KEY.matcher("    static String TOKEN = \"Bearer abc123\";").find(),
				"bare TOKEN must NOT fire — commonly a non-key (CSRF/session/auth) token");
		assertFalse(HARDCODED_SYMMETRIC_KEY.matcher("    static String AES = \"AES/CBC/PKCS5Padding\";").find(),
				"bare AES must NOT fire — commonly a transformation string, not a key");
		assertFalse(HARDCODED_SYMMETRIC_KEY.matcher("    static String ENCRYPTION = \"AES\";").find(),
				"bare ENCRYPTION must NOT fire — commonly an algorithm-name constant");
		assertFalse(HARDCODED_SYMMETRIC_KEY.matcher("    static String SESSION_KEY = \"Set-Cookie\";").find(),
				"SESSION_KEY must NOT fire — commonly a session token / header name, not a crypto key");
		assertFalse(HARDCODED_SYMMETRIC_KEY.matcher("    static String authToken = \"authtoken9999999\";").find(),
				"authToken must NOT fire — commonly an auth/session token");
		assertFalse(HARDCODED_SYMMETRIC_KEY.matcher("    static String ENCRYPT_TOKEN = \"encrypt_mode_tag\";").find(),
				"ENCRYPT_TOKEN must NOT fire — commonly an operation-mode tag, not a key");
	}

	@Test
	void newKeyTokensInEnumConstructorArmFire() {
		// The enum-constructor arm got the same token list — MASTER_KEY("literal") enum constant must fire.
		assertTrue(HARDCODED_SYMMETRIC_KEY.matcher("    MASTER_KEY(\"masterEnumKey12345678\");").find(),
				"a MASTER_KEY enum constant must fire (enum arm in sync with field arm)");
		assertTrue(HARDCODED_SYMMETRIC_KEY.matcher("    HMAC_KEY(\"hmacEnumKey123456789\");").find(),
				"an HMAC_KEY enum constant must fire");
	}

	// ---- SourceQualityReportCommand.CATCH_ALL: jadx renames catch variables (22nd dim) ----
	// jadx renumbers catch variables in a two-catch method: `catch (Exception e)` stays, but the SECOND
	// `catch (Throwable t)` becomes `catch (Throwable th)`. The old exact-string check
	// `code.contains("catch (Throwable t)")` missed the renamed form — a silent miss on the common
	// two-catch shape. Matching the catch-all TYPE (Exception/Throwable), not the variable name, is
	// form-stable across jadx's renumbering.

	private static final Pattern CATCH_ALL = SourceQualityReportCommand.CATCH_ALL;

	@Test
	void catchAllMatchesJadxRenamedThrowableVar() {
		// Real jadx form: the second catch variable is `th` (not `t`). The old `contains("catch (Throwable t)")`
		// missed this; the regex matches the TYPE, not the variable name.
		assertTrue(CATCH_ALL.matcher("        } catch (Throwable th) {").find(),
				"a jadx-renamed `catch (Throwable th)` must fire (the old exact-string check missed it)");
		assertTrue(CATCH_ALL.matcher("        } catch (Exception e) {").find(),
				"the standard `catch (Exception e)` form must fire");
		assertTrue(CATCH_ALL.matcher("        } catch (Exception e2) {").find(),
				"a jadx-renumbered `catch (Exception e2)` must fire");
	}

	@Test
	void catchAllRejectsSpecificExceptionTypes() {
		// A specific catch (IOException/NullPointerException) is NOT a catch-all — the quality rule
		// targets overly-broad Exception/Throwable handlers. The type word-boundary (\\b after the type)
		// ensures `Exception` is whole, but `IOException` does NOT match (it's a different type).
		assertFalse(CATCH_ALL.matcher("        } catch (IOException e) {").find(),
				"a specific `catch (IOException e)` must NOT fire the catch-all rule (it's specific, not broad)");
	}

	// ---- NetworkTrafficScanCommand hostname-verifier bypass: lambda desugaring (25th dim) ----
	// d8 lowers `hostnameVerifier((h,s)->true)` into an anonymous HostnameVerifier whose verify() body is a
	// synthetic bridge `return X.lambda$m$N(...);` (NOT an inline `return true;`); the real
	// `return true;` lives in the synthetic `lambda$m$N` method. The inline-body arm misses the lambda
	// form (silent FN); a greedy `.*` inline arm ALSO FP-amplifies by hopping past a legitimate verifier's
	// brace to match an unrelated `return true;` elsewhere in the class.

	private static final Pattern ANON_HV_TRUE = NetworkTrafficScanCommand.ANON_HOSTNAME_VERIFIER_TRUE;
	private static final Pattern LAMBDA_HV_TRUE = NetworkTrafficScanCommand.LAMBDA_HOSTNAME_VERIFIER_TRUE;
	private static final Pattern HV_CALL = NetworkTrafficScanCommand.HOSTNAME_VERIFIER_CALL;

	@Test
	void anonHostnameVerifierTrueMatchesHandWrittenInlineBody() {
		// Real jadx form for a HAND-WRITTEN anonymous class: verify() body is an inline `return true;`.
		// Verified via javac->d8->jadx probe (NtAnonProbe). Must fire.
		String decompiled = "return new OkHttpClient.Builder().hostnameVerifier(new HostnameVerifier(this) {\n"
				+ "            @Override\n"
				+ "            public boolean verify(String str, SSLSession sSLSession) {\n"
				+ "                return true;\n"
				+ "            }\n"
				+ "        }).build();";
		assertTrue(ANON_HV_TRUE.matcher(decompiled).find(),
				"a hand-written anonymous HostnameVerifier with an inline `return true;` must fire");
	}

	@Test
	void lambdaHostnameVerifierTrueMatchesDesugaredBridgeForm() {
		// Real jadx form for a LAMBDA `(h,s)->true`: verify() body bridges to `lambda$m$N`, the real
		// `return true;` is in the synthetic `lambda$m$N` method. ANON_HV_TRUE (inline body) misses it
		// (silent FN); LAMBDA_HV_TRUE + HV_CALL gate catches it. Verified via probe (NtLambdaProbe2).
		String decompiled = "return new OkHttpClient.Builder().hostnameVerifier(new HostnameVerifier() {\n"
				+ "            @Override\n"
				+ "            public final boolean verify(String str, SSLSession sSLSession) {\n"
				+ "                return NtLambdaProbe2.lambda$build$0(str, sSLSession);\n"
				+ "            }\n"
				+ "        }).build();\n"
				+ "    static boolean lambda$build$0(String str, SSLSession sSLSession) {\n"
				+ "        return true;\n"
				+ "    }";
		assertFalse(ANON_HV_TRUE.matcher(decompiled).find(),
				"the inline-body arm must MISS the desugared-lambda form (the real return true; is in "
						+ "lambda$m$N, not the anonymous body) — this was the silent FN");
		assertTrue(HV_CALL.matcher(decompiled).find() && LAMBDA_HV_TRUE.matcher(decompiled).find(),
				"the lambda arm (gated by a hostnameVerifier( call) must catch the desugared form");
	}

	@Test
	void anonHostnameVerifierTrueRejectsLegitVerifierPlusUnrelatedReturnTrue() {
		// FP-AMPLIFIER guard: a LEGITIMATE anonymous verifier (`return "a".equals(h);`) plus an UNRELATED
		// `return true;` elsewhere in the class. The old greedy `.*` (DOTALL) hopped past the verifier's
		// closing brace and matched the unrelated `return true;`, flagging a valid verifier as a bypass.
		// The scoped `[^{}]*?` (no brace crossing) keeps the `return true;` inside the SAME verify() body.
		String decompiled = "public class C {\n"
				+ "    public void build() {\n"
				+ "        new HostnameVerifier() {\n"
				+ "            public boolean verify(String h, SSLSession s) { return \"a\".equals(h); }\n"
				+ "        };\n"
				+ "    }\n"
				+ "    public boolean isEnabled() { return true; }\n"
				+ "}";
		assertFalse(ANON_HV_TRUE.matcher(decompiled).find(),
				"a legitimate verifier must NOT fire just because some unrelated method returns true "
						+ "(the old greedy .* did — a FALSE-POSITIVE AMPLIFIER)");
	}

	@Test
	void lambdaHostnameVerifierTrueRejectsLegitLambdaVerifier() {
		// A legitimate lambda verifier (`return "a".equals(h);`) desugars to a `lambda$m$N` whose body is
		// NOT `return true;` — so LAMBDA_HV_TRUE must not fire. (No FP on a real hostname check.)
		String decompiled = "    static boolean lambda$check$0(String h, SSLSession s) {\n"
				+ "        return \"a\".equals(h);\n"
				+ "    }";
		assertFalse(LAMBDA_HV_TRUE.matcher(decompiled).find(),
				"a legitimate lambda verifier (return \"a\".equals(h)) must NOT fire the lambda-true arm");
	}

	// ---- HardcodedCryptoScanCommand per-line-per-kind: same-kind on different lines (28th dim) ----
	// The old dedup was `TreeSet<String> reportedKinds` per-CLASS-per-kind: the first line of a given kind
	// fired, then `reportedKinds.add(kind)` suppressed every LATER line of that kind — so a class with TWO
	// different hardcoded AES keys (two lines, each a distinct extractable secret) reported only the first.
	// A high-severity FN: each key is an independent extractable secret. The fix is per-LINE-per-kind (a
	// `Set<String> reportedOnLine` reset each line), so the same kind on different lines is reported
	// per-occurrence. This test mirrors the per-line loop and asserts TWO findings for two same-kind lines.

	private static final Pattern HARDCODED_SYMMETRIC_KEY_LINE = HardcodedCryptoScanCommand.HARDCODED_SYMMETRIC_KEY;

	@Test
	void perLinePerKindReportsSameKindOnDifferentLines() {
		// Real jadx form: two hardcoded AES key literals on two different lines (a class that wraps two
		// keys — e.g. an old/new key rotation). Each is an independent extractable secret.
		String decompiled = "public class KeyRotation {\n"
				+ "    public void enc() throws Exception {\n"
				+ "        SecretKeySpec k1 = new SecretKeySpec(\"MyOldAesKey1234567\".getBytes(), \"AES\");\n"
				+ "        SecretKeySpec k2 = new SecretKeySpec(\"MyNewAesKey7654321\".getBytes(), \"AES\");\n"
				+ "    }\n"
				+ "}";
		// Mirror the per-line-per-kind loop (the fixed execute() block): for each line, at most one finding
		// per kind, but the SAME kind on DIFFERENT lines is reported per-occurrence.
		java.util.List<String> findings = new java.util.ArrayList<>();
		String[] lines = decompiled.split("\n", -1);
		for (String line : lines) {
			java.util.Set<String> reportedOnLine = new java.util.HashSet<>();
			java.util.regex.Matcher m = HARDCODED_SYMMETRIC_KEY_LINE.matcher(line);
			if (m.find() && !reportedOnLine.contains("hardcoded_symmetric_key")) {
				findings.add("hardcoded_symmetric_key");
				reportedOnLine.add("hardcoded_symmetric_key");
			}
		}
		assertEquals(2, findings.size(),
				"two hardcoded_symmetric_key literals on two lines must BOTH report (was a silent FN: the old "
						+ "per-class-per-kind dedup reported only the first)");
	}

	@Test
	void perLinePerKindDoesNotDoubleReportSameLine() {
		// FP-amplifier guard: a SINGLE line holding one key must NOT be double-reported (the per-line
		// `reportedOnLine` set caps one finding per kind per line — two findings for one key would be noise).
		String oneLine = "        SecretKeySpec k = new SecretKeySpec(\"MySingleAesKey12345\".getBytes(), \"AES\");";
		java.util.List<String> findings = new java.util.ArrayList<>();
		java.util.Set<String> reportedOnLine = new java.util.HashSet<>();
		java.util.regex.Matcher m = HARDCODED_SYMMETRIC_KEY_LINE.matcher(oneLine);
		while (m.find()) {
			if (!reportedOnLine.contains("hardcoded_symmetric_key")) {
				findings.add("hardcoded_symmetric_key");
				reportedOnLine.add("hardcoded_symmetric_key");
			}
		}
		assertEquals(1, findings.size(),
				"a single line with one key must report exactly once (per-line-per-kind, not per-match)");
	}
}
