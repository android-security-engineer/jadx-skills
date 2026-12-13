---
name: static-analysis-engine
description: Evidence-based static reverse engineering with jadx-ai's analysis engine — call graph, CFG, cross-method dataflow slicing, JNI boundary resolution, obfuscation patterns, and a persistent hypothesis/evidence session. Use when a question is about how code is wired (call chains, where a value comes from, which native method implements a feature, what an obfuscated method does) rather than a plain text search.
---

# Static Analysis Engine

This skill drives `jadx-ai analyze`. It exists because reading decompiled text is not enough: call
chains, data provenance and native bindings need program structure, and every conclusion must
carry evidence the next round can re-check.

## The one rule

**What can be proven gets cited; what cannot stays marked unknown.** Every engine result carries:

- `origin` — `structural` (read off jadx's model), `static_analysis` (derived by a stated rule),
  `heuristic` (pattern/inference, can be wrong), `unknown` (could not decide).
- `complete` + `truncatedBy` — whether the budget cut the answer short.
- `unresolved` / `inferred` — the gaps, named rather than dropped.

Never present `heuristic` as fact. Never treat an `inferred` call edge as the runtime target.
Never claim "no data flow" when the result says `complete:false`.

## Commands

All operations go through one command; CLI, MCP (`jadx_analyze`) and the daemon all see the same
results.

```bash
jadx-ai analyze <apk> --op call-graph  -c <class> -m <method> [--method-short-id <id>]
jadx-ai analyze <apk> --op call-paths  -c <class> -m <method> --to-class <cls> --to-method <m> -d 6
jadx-ai analyze <apk> --op reachable   -c <class> -m <method> -d 4
jadx-ai analyze <apk> --op cfg         -c <class> -m <method>
jadx-ai analyze <apk> --op def-use     -c <class> -m <method>
jadx-ai analyze <apk> --op dataflow    -c <class> -m <method> --direction forward|backward
                                        [--param-index N | --offset BYTECODE_OFFSET]
jadx-ai analyze <apk> --op native-list
jadx-ai analyze <apk> --op native-analyze -c <class> -m <nativeMethod> [--out target.json]
jadx-ai analyze <apk> --op obfuscation
jadx-ai analyze <apk> --op reflection
jadx-ai analyze <apk> --op renames      -c <class>
```

Session (the thing that makes multi-round analysis possible):

```bash
jadx-ai analyze <apk> --op session-create --session s.json --target "how sign is computed"
jadx-ai analyze <apk> --op session-hypothesis --session s.json --statement "a.b.c() signs requests"
jadx-ai analyze <apk> --op session-evidence   --session s.json --hypothesis-id H1 \
   --evidence-type call-graph-edge --class <cls> --method <m> --offset 42 \
   --observed "c() is called from the network layer"
jadx-ai analyze <apk> --op session-evaluate   --session s.json --hypothesis-id H1
jadx-ai analyze <apk> --op session-export     --session s.json --out report.json
```

Budget flags on every operation: `-d/--depth`, `--max-nodes`, `--max-paths`, `--timeout-ms`,
`--limit`.

## Method identity

Always full signatures, never bare names: `com.example.Security.sign(java.lang.String,byte[]):java.lang.String`.
Overloads share a name; a graph keyed on the name silently merges them. When a name is ambiguous
pass `--method-short-id` (jadx's own `sign(Ljava/lang/String;[B)Ljava/lang/String;`).

Get a short id from `jadx-ai class-detail -c <cls>`.

## Scenario A — how is the HTTP `sign` parameter built?

1. `search -t string -q "sign"` → find the field/key name.
2. `class-detail` on the builder class → pick the method that assembles the value.
3. `--op dataflow --direction backward --param-index <n>` on that method → walk where each
   argument came from. Follow the `passed-to` hops across methods; note any `caller-argument`
   that lands on a public entry (that is the true source).
4. `--op call-graph` up and down from the signing method to see the chain.
5. `--op native-list` / `native-analyze` if the chain reaches a `native` method — record
   `binding.confirmed` vs `dynamicRegistrationLikely`.
6. Record each hop as session evidence (class + method + bytecode offset), create the hypothesis,
   then `session-evaluate`. The report ends with what remains unproven (e.g. a key assembled at
   runtime, a native routine not statically linkable).

Do **not** conclude "it is HMAC" from a `Cipher`/`Mac` call alone — record it as an
`interpretation` hypothesis and mark `inconclusive` until data flow corroborates it.

## Scenario B — which native method implements request encryption?

1. `--op native-list` → declared natives, their JNI symbol candidates, and for each whether an
   exact export exists in a bundled `.so` (`binding.confirmed`), or whether only `JNI_OnLoad` is
   present (`dynamicRegistrationLikely` — a heuristic, not proof).
2. `--op call-graph` on each native's Java wrapper → find the caller chain from the network layer.
3. `--op dataflow --direction backward` on the wrapper → where the encrypted bytes originate.
4. `--op native-analyze --out native-target.json` → export the versioned `NativeAnalysisTarget`
   (APK + library SHA-256, descriptor, argument origins, call chain, limitations) for an external
   native tool. This project never invents an address or a mapping.

## Scenario C — what does obfuscated `a.b.c()` actually do?

1. `--op cfg` on `c()` → shape (loops? branches? straight-line?).
2. `--op call-graph` → callees and callers.
3. `--op def-use` → which fields/parameters/constants feed the result.
4. `--op reflection` → whether it resolves a target by name (constant target vs `unresolved`).
5. `--op obfuscation` → is it a string decryptor / wrapper / proxy? A `stringDecryptorCandidate`
   with a `recoveredValue` came from **pure static evaluation** (no code executed); a candidate
   without one means executing it would be required — say so instead of guessing.
6. `--op renames -c a.b` → suggestions only. Apply with the existing
   `jadx-ai rename --type method ...` so jadx's alias/undo stays authoritative; never bulk-rewrite.

## Honest-reporting checklist

Before writing a conclusion:

- [ ] every claim cites class + full method signature + bytecode offset (line numbers only as a hint)
- [ ] `origin` of each claim is stated; `heuristic` claims are labelled as such
- [ ] `complete:false` results are reported as partial, with the `truncatedBy` reason
- [ ] `unresolved` entries and `inferred` edges are listed as open questions, not filled in by guess
- [ ] what still needs dynamic verification is written down (native routine behaviour, runtime keys)

The engine's value is that it refuses to fabricate. A short, fully-evidenced chain beats a long
plausible one.

## Scenario D — does untrusted input reach a dangerous sink?

`jadx-ai taint-trace` runs source-to-sink over the decompiled model. It answers the question that
plain cross-referencing cannot: whether a value that enters a method actually arrives at
`SQLiteDatabase.rawQuery`, `Runtime.exec`, `FileOutputStream.write`, `WebView.loadUrl`,
`Log.d`, `Cipher.doFinal`, or a socket.

```bash
jadx-ai taint-trace -c com.app.Handler -m onReceive --param-index 1 -d 8 app.apk
jadx-ai taint-trace -c com.app.Handler -m onReceive --offset 42 --sink-set all app.apk
```

What it does that a naive grep does not:

- **Follows nested calls.** `sink(db, pass(input))` is traced through `pass` *and* on into `sink`;
  the inner transform's result is returned to the outer call instead of ending the walk.
- **Matches sinks on the resolved callee id**, so an obfuscated wrapper that forwards to
  `rawQuery` is found, while a method merely *named* `exec` is not.
- **Treats framework calls as sinks even though they are unresolved.** jadx cannot see
  `SQLiteDatabase` bytecode, so the walk terminates there; that terminal step is exactly the
  sink, not a dead end.

Read the answer carefully:

- `taintReachedSinks` non-empty → the value provably reaches that sink operation. Confirm
  dynamically before reporting it as exploitable; static reachability is not exploitability.
- `complete: false` → the walk was truncated (`truncatedBy` names the budget). An empty sink list
  in this state is **not** evidence of safety — say "inconclusive".
- `unresolved` names every framework callee the value passed through; that list is the audit
  trail for the claim.

## Scenario E — what changed between two builds?

`jadx-ai apk-diff <old.apk> <new.apk>` compares the decompiled model, not text. Obfuscation
reshuffles every name, so a textual diff of exported sources is useless; this compares classes,
members, method bodies (with identifier names collapsed) and — separately — string/number
constants, which are usually the reason someone asked for a diff.

```bash
jadx-ai apk-diff old.apk new.apk
jadx-ai apk-diff --classes-only old.apk new.apk     # fast: class presence only
```

Exit-relevant fields: `changed`, `totalChanges`, `summary`, then
`classesAdded`/`classesRemoved`/`membersAdded`/`membersRemoved`/`methodsChanged`/`constantsChanged`.
A pure rename does **not** register as a body change. This command needs two files, so it is
CLI-only — session transports (server/MCP-over-session) cannot supply the second input.

## Scenario F — which entry point / control leads to this behaviour?

`jadx-ai reach-from` answers the reverse of `call-graph`: you found the interesting method (a
decryptor, a licence check, a request signer) and need the trigger that reaches it.

```bash
jadx-ai reach-from -c com.app.LicenceChecker -m verify -d 10 app.apk
jadx-ai reach-from -c 'com.app.MainActivity$1' -m onClick app.apk     # anonymous callback
```

Why plain `usage --depth N` is not enough:

- **It stops at callers of the named method.** For a callback implementation (`cb.onDone`) the
  only caller is the interface declaration, so any implementation looks like dead code. This
  command climbs the *polymorphic* edge — from the implementation back to the interface method
  and out to whoever calls the interface.
- **It does not classify where the chain ends.** Each reported path says how the climb stopped:
  `framework-lifecycle-or-callback`, `static-initializer`, `framework`, or
  `root-or-dynamic-entry`. The last one is the actionable one: no in-app caller means either dead
  code or a reflection/JNI/scheduler entry the static graph cannot see.
- **Anonymous classes are accepted under both spellings** (`x.App$1` and the displayed `x.App.1`).

Read it as: `entryPoints` = every control that can reach it; `paths[].hops` = the chain from that
control down to the target. Confirm a promising chain dynamically before calling it a trigger.
