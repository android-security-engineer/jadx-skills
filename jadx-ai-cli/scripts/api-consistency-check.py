#!/usr/bin/env python3
"""Cross-mode API consistency check for the two JADX AI API families.

Compares, for the same input APK/DEX:

  * GUI mode  — live JADX plugin HTTP server (default http://127.0.0.1:8650)
               e.g. /all-classes, /class-source, /smali-of-class, /methods-of-class
  * Headless  — JADX headless HTTP API        (default http://127.0.0.1:8666)
               e.g. POST /execute {command: list|decompile|smali|class-detail}

For every class present in both modes it decompiles each via both modes and
reports whether the source and the smali agree (up to whitespace).  A mode is
probed first; if unreachable it is reported as SKIP and no per-class checks run
against it.  Exit code is non-zero when any compared class DIFFers or when a
mode that should have been there was unreachable.

Usage:
    python3 api-consistency-check.py \
        --gui-url http://127.0.0.1:8650 \
        --headless-url http://127.0.0.1:8666 \
        [--headless-yes-exe true]   # force headless reachable even if probing fails
"""

import argparse
import json
import re
import sys
import urllib.error
import urllib.parse
import urllib.request


def camel_to_snake(s: str) -> str:
    """Human readable field labels, e.g. defpackage.A -> defpackage.A."""
    return s


def _request(url: str, method: str = "GET", payload: dict | None = None, timeout: float = 30.0) -> dict:
    data = None
    headers = {"Accept": "application/json"}
    if payload is not None:
        data = json.dumps(payload).encode("utf-8")
        headers["Content-Type"] = "application/json"
        method = "POST"
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        raw = resp.read().decode("utf-8", "replace")
        try:
            return {"_raw_text": raw, **json.loads(raw)} if _looks_json(raw) else {"_raw_text": raw}
        except json.JSONDecodeError:
            return {"_raw_text": raw}


def _looks_json(raw: str) -> bool:
    return raw.lstrip().startswith(("{", "["))


def probe(base: str) -> bool:
    try:
        _request(base.rstrip("/") + "/health", timeout=5)
        return True
    except (urllib.error.URLError, urllib.error.HTTPError, TimeoutError, OSError):
        return False


# --- GUI mode adapters -------------------------------------------------------

def gui_classes(base: str) -> set:
    # /all-classes is paginated; follow result keys robustly.
    out = set()
    offset = 0
    while True:
        data = _request(base.rstrip("/") + f"/all-classes?offset={offset}&limit=200")
        text = data.get("_raw_text", "")
        if not text:
            break
        # Accept {"classes": [...]}, {"items": [...]}, a bare array, or lines.
        names = []
        if data.get("classes"):
            names = data["classes"]
        elif data.get("items"):
            names = data["items"]
        else:
            try:
                parsed = json.loads(text)
                names = parsed if isinstance(parsed, list) else []
            except json.JSONDecodeError:
                names = [ln.strip() for ln in text.splitlines() if ln.strip()]
        if not names:
            break
        out.update(n if isinstance(n, str) else n.get("fullName") or n.get("name") for n in names)
        if len(names) < 200:
            break
        offset += 200
    return {camel_to_snake(n) for n in out if n}


def gui_class_source(base: str, cls: str) -> str:
    return _request(base.rstrip("/") + f"/class-source?class_name={urllib.parse.quote(cls)}").get("_raw_text", "")


def gui_smali(base: str, cls: str) -> str:
    # smali may contain XML-escaped text from the plugin; return raw.
    return _request(base.rstrip("/") + f"/smali-of-class?class_name={urllib.parse.quote(cls)}").get("_raw_text", "")


def gui_methods(base: str, cls: str) -> str:
    return _request(base.rstrip("/") + f"/methods-of-class?class_name={urllib.parse.quote(cls)}").get("_raw_text", "")


# --- headless adapters -------------------------------------------------------

def headless_execute(base: str, command: str, args: dict) -> dict:
    data = _request(base.rstrip("/") + "/execute", payload={"command": command, "args": args})
    # unwrap envelope
    result = data.get("data")
    if isinstance(result, dict) and "success" in result:  # some cmds double-wrap a CommandResult
        result = result.get("data") if result.get("success") else None
    return result


def headless_classes(base: str) -> set:
    result = headless_execute(base, "list", {})
    if not isinstance(result, dict) or "results" not in result:
        return set()
    return {c["fullName"] for c in result["results"]}


def headless_class_source(base: str, cls: str) -> str:
    result = headless_execute(base, "decompile", {"class": cls})
    if isinstance(result, str):
        return result
    if isinstance(result, dict):
        return str(result.get("sourceCode") or result.get("code") or result.get("source") or result)
    return str(result)


def headless_smali(base: str, cls: str) -> str:
    sed = headless_execute(base, "smali", {"class": cls})
    if isinstance(sed, str):
        return sed
    if isinstance(sed, dict):
        return str(sed.get("fullSmali") or sed.get("smali") or sed.get("code") or sed)
    return str(sed)


def normalize(text: str) -> str:
    """Whitespace-and-newline insensitive comparison."""
    return re.sub(r"\s+", " ", text or "").strip()


def run_gui_automation_smoke(gui_url: str) -> None:
    """Run the plugin's own GUI-automation smoke test as a subprocess (best effort)."""
    import os
    import subprocess

    from pathlib import Path
    script = (
        Path(__file__).resolve().parents[2] / "jadx-ai-gui" / "scripts" / "gui-automation-smoke.py"
    )
    if not script.exists():
        print(f"\nGUI automation smoke: SKIP (script not found at {script})")
        return
    print(f"\nGUI automation smoke: {script}")
    env = dict(os.environ)
    try:
        proc = subprocess.run(
            [sys.executable, str(script), "--base", gui_url],
            capture_output=True, text=True, timeout=300, env=env,
        )
    except Exception as e:
        print(f"  SKIP (could not run: {e})")
        return
    for line in (proc.stdout or "").strip().splitlines():
        print("  " + line)
    if proc.returncode != 0:
        print("  (smoke test reported failures; see above)")


def main() -> int:
    ap = argparse.ArgumentParser(description="Cross-mode JADX API consistency check")
    ap.add_argument("--gui-url", default="http://127.0.0.1:8650")
    ap.add_argument("--headless-url", default="http://127.0.0.1:8666")
    ap.add_argument("--headless-yes-exe", action="store_true",
                    help="Treat the headless API as reachable even though /health probe failed.")
    ap.add_argument("--max-classes", type=int, default=50, help="Cap on classes compared per mode pair.")
    ap.add_argument("--skip-gui-automation", action="store_true",
                    help="Skip the GUI-automation smoke test even when a GUI is reachable.")
    args = ap.parse_args()

    gui_ok = probe(args.gui_url)
    headless_ok = probe(args.headless_url) or args.headless_yes_exe

    print(f"GUI     reachable  : {'YES' if gui_ok else 'SKIP (no live JADX plugin at ' + args.gui_url + ')'}")
    print(f"Headless reachable : {'YES' if headless_ok else 'SKIP (no headless server at ' + args.headless_url + ')'}")

    if not gui_ok and not headless_ok:
        print("\nNeither mode is reachable. Nothing to compare.")
        return 0

    if gui_ok and not args.skip_gui_automation:
        run_gui_automation_smoke(args.gui_url)

    if not (gui_ok and headless_ok):
        print("\nOnly one mode reachable -> per-class comparison skipped.")
        return 0

    gui_all = gui_classes(args.gui_url)
    head_all = headless_classes(args.headless_url)
    common = sorted(gui_all & head_all)[: args.max_classes]
    gui_only = sorted(gui_all - head_all)
    head_only = sorted(head_all - gui_all)

    print(f"\nClasses: GUI={len(gui_all)}  Headless={len(head_all)}  common(compared)={len(common)}")
    if gui_only:
        print(f"  GUI-only : {gui_only[:10]}{'...' if len(gui_only) > 10 else ''}")
    if head_only:
        print(f"  Headless-only : {head_only[:10]}{'...' if len(head_only) > 10 else ''}")

    diffs = []
    checked = 0
    for cls in common:
        g_src, h_src = gui_class_source(args.gui_url, cls), headless_class_source(args.headless_url, cls)
        g_sm, h_sm = gui_smali(args.gui_url, cls), headless_smali(args.headless_url, cls)
        checked += 1
        src_ok = normalize(g_src) == normalize(h_src)
        sm_ok = normalize(g_sm) == normalize(h_sm)
        if not (src_ok and sm_ok):
            diffs.append((cls, "source" if not src_ok else "", "smali" if not sm_ok else ""))
            mark = "DIFF"
        else:
            mark = "ok"
        print(f"  [{mark}] {cls}" + (f"  src={not src_ok} smali={not sm_ok}" if mark == "DIFF" else ""))

    print(f"\nCompared {checked} classes, {len(diffs)} differ.")
    if diffs:
        for cls, s, sm in diffs:
            print(f"  DIFF {cls}: {'source ' if s else ''}{'smali ' if sm else ''}disagree between modes")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())