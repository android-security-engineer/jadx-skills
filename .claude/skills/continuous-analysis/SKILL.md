---
name: continuous-analysis
description: Persistent reverse analysis workflow that preserves context across invocations for continuous APK analysis. Uses a long-lived server session so renames and comments survive between commands, plus an on-disk notes file the agent appends to.
---

# Continuous APK Analysis Workflow

Keeping context across invocations is the whole point of this workflow: loading an APK costs
5–15 s, and an analysis spread over dozens of queries should not repay that cost each time, nor
forget what earlier rounds established.

## What actually persists (verified — do not assume more)

| State | Survives a new CLI invocation? | Mechanism |
|---|---|---|
| Decompiled classes, indexes | **Yes**, while a server/daemon is running | Server/daemon holds the `JadxDecompiler` in memory |
| `rename` aliases, `comment` edits | **Yes, in-process only** | Held in the live decompiler; lost when the process stops |
| Search results | — | Read-through cache with TTL, per session (see `cache-stats`) |
| Findings, hypotheses, next steps | **Yes, across process restarts** | A notes file **you** maintain (below) |

There is **no** `jadx-ai project` command — do not call `project init/summary/notes/bookmark`.
Branch, file and command names in this skill were verified against the built CLI; if a command
here fails, stop and run `jadx-ai --help` rather than inventing a flag.

## Two ways to hold state

### A. Long-lived server (preferred for multi-query work)

```bash
# TCP transport only by default (17540 for server). Start it in the background.
jadx-ai server start <apk> --background

# Confirm it is serving and what it loaded
jadx-ai server status              # status, memory, sessions
jadx-ai server session-list        # sessionId, inputPath, classCount
```

Every subsequent command against the same APK is now forwarded to that running decompiler, so
renames/comments persist between invocations **as long as the server runs**.

To also expose the HTTP/JSON API (needed for `curl` and non-JVM clients), pass `--http`:

```bash
jadx-ai server start <apk> --background --http 8666
```

or start the server yourself when you need to control the properties directly:

```bash
java -cp 'jadx-ai-cli/build/install/jadx-ai/lib/*' \
  -Djadx.server.port=17540 -Djadx.server.http=8666 \
  -Djadx.server.input=/abs/path/app.apk \
  jadx.ai.cli.server.JadxServer
# → GET /capabilities, GET /commands, GET /openapi.json, POST /execute
```

`POST /execute` takes `{"command": "...", "args": {...}}` and answers with a single envelope
(`ok`, `data`, `cached`, `duration_ms`). Multi-APK: `session-open` with `inputPath`, then pass
`sessionId` in `args` to address a specific session.

### B. Daemon (older, simpler, one APK)

```bash
jadx-ai daemon start <apk> --background
jadx-ai daemon status
```
`server` listens on 17540 and the daemon on 17530 (separate services, separate ports), so use
one or the other, not both.

### C. Notes file — the state that outlives the process

Nothing in the toolchain currently saves renames/comments to disk, so a restart loses them.
Carry the durable part yourself in a plain file next to the APK (Markdown is enough):

```bash
# Append a finding
cat >> analysis-notes.md <<'EOF'
## [high] com.target.app.LoginActivity.validateCredentials()
Hardcoded API key "AKIA..." passed to HMAC-SHA1. offset 0x2c.
Hook: jadx-ai hook -t frida -c com.target.app.LoginActivity -m validateCredentials
EOF

# Record where you stopped
cat >> analysis-notes.md <<'EOF'
## PHASE: crypto-analysis (next: trace key origin into native lib)
EOF
```

At the start of a new session, read that file first — it is the actual "resume context".

## The loop

```
1. Resume  : read analysis-notes.md; start the server; confirm session-list matches the APK
2. Triage  : jadx-ai info <apk>; jadx-ai navigate -t entry-points <apk>
3. Hunt    : targeted scan/search commands (below)
4. Confirm : decompile / usage / analyze on each candidate
5. Record  : append findings + PHASE line to analysis-notes.md
6. Stop    : servers keep repairs in memory; only the notes file survives a restart
```

## Phase 1 — Entry points

```bash
jadx-ai navigate -t entry-points <apk>
jadx-ai navigate -t main-activity <apk>
jadx-ai navigate -t application <apk>
jadx-ai manifest-audit <apk>          # exported components + permission gaps
```

Record the exported surface in the notes before going deeper.

## Phase 2 — Surface area

```bash
jadx-ai info <apk>
jadx-ai apk-signature <apk>           # signing cert, v1/v2/v3
jadx-ai list -t packages <apk>
jadx-ai class-inventory <apk>
jadx-ai sdk-inventory <apk>           # third-party SDKs
jadx-ai framework-detect <apk>        # Flutter / RN / Cordova / il2cpp presence
```

## Phase 3 — Security scans

Prefer the built-in scanners over freeform string grep; they already encode the FP/FN handling
(see the `apk-security-audit` skill for the full list and severity model).

```bash
jadx-ai secrets-scan <apk>
jadx-ai network-traffic-scan <apk>
jadx-ai crypto-scan <apk>
jadx-ai storage-scan <apk>
jadx-ai webview-scan <apk>
jadx-ai exported-provider-scan <apk>
jadx-ai dynamic-loading-scan <apk>
jadx-ai packer-detect <apk>
```

## Phase 4 — Deep dive — structural questions

```bash
jadx-ai decompile -c <class> <apk>
jadx-ai class-detail -c <class> <apk>
jadx-ai usage -c <class> [-m <method>] --depth 2 <apk>
jadx-ai analyze <apk> --op call-graph -c <class> -m <method>
jadx-ai analyze <apk> --op dataflow -c <class> -m <method> --direction backward --param-index 0
jadx-ai analyze <apk> --op native-list
```

The `analyze` ops answer "how is this wired?" with `origin`/`complete`/`unresolved` labels; the
`static-analysis-engine` skill defines how to cite them honestly.

## Persisting understanding as you go

```bash
# Rename obfuscated names — in-process, forwarded to the running server
jadx-ai rename -t class  -c com.target.a          -n LoginActivity <apk>
jadx-ai rename -t method -c com.target.LoginActivity -m a -n validateCredentials <apk>

# Annotate code (same lifetime as the renames — lost on restart)
# The operation is a -t flag, not a subcommand: -t add|list|search|update|delete
jadx-ai comment -t add -c <class> -m <method> \
  --comment-text "leaks key to logcat" --style JAVADOC <apk>
jadx-ai comment -t list -c <class> <apk>

# Export to make the work durable on disk
jadx-ai export -o ./analysis-output --save-all <apk>
```

Because renames vanish with the process, **export after any rename worth keeping** — the
exported sources are the durable artifact, not the in-memory alias.

## Phase 5 — Report

```bash
jadx-ai export -o ./analysis-output --save-all <apk>
# Then write the report from analysis-notes.md plus the exported sources.
```

## Multi-APK comparison

```bash
jadx-ai server start a.apk --background
jadx-ai server session-open /abs/path/b.apk
jadx-ai server session-list      # note the sessionId for each
# pass args={"sessionId": "<id>"} on /execute to address one session at a time
```

## AI agent integration

1. **Resume** — read `analysis-notes.md`; confirm the server's session list matches the target.
2. **Plan** — pick the next step from the notes' `PHASE` line, not from memory.
3. **Execute** — run scans/decompile/analyze against the live session.
4. **Record** — append every conclusion with class + full method signature + bytecode offset.
5. **Persist** — export sources if renames were applied; the notes file is the only cross-restart state.
6. **End** — write the final report; leave the server running or stop it explicitly.
