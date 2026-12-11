#!/usr/bin/env python3
"""
Full GUI-automation smoke test against a running JADX GUI + jadx-ai-gui plugin.

Usage:
    python3 jadx-ai-gui/scripts/gui-automation-smoke.py \
        --base http://127.0.0.1:8650 \
        --class io.github.skylot.android.smallapp.MainActivity

Exits non-zero if any required endpoint fails. Each check prints PASS/FAIL with a
short reason, so a regression points straight at the broken capability.
"""

import argparse
import json
import sys
import urllib.error
import urllib.request

BASE = "http://127.0.0.1:8650"
CLS = "io.github.skylot.android.smallapp.MainActivity"

results = []


def check(name, ok, detail=""):
    results.append((name, ok, detail))
    print(("PASS " if ok else "FAIL ") + name + ("  " + detail if detail else ""))


def req(method, path, payload=None, expect_bytes=False):
    url = BASE + path
    data = None
    headers = {}
    if payload is not None:
        data = json.dumps(payload).encode()
        headers["Content-Type"] = "application/json"
    request = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(request, timeout=120) as resp:
            raw = resp.read()
            if expect_bytes:
                return resp.status, raw
            try:
                return resp.status, json.loads(raw)
            except Exception:
                return resp.status, raw.decode(errors="replace")
    except urllib.error.HTTPError as e:
        body = e.read().decode(errors="replace")
        try:
            return e.code, json.loads(body)
        except Exception:
            return e.code, body


def post(path, payload):
    return req("POST", path, payload)


def get(path):
    return req("GET", path)


def main():
    global BASE, CLS
    parser = argparse.ArgumentParser()
    parser.add_argument("--base", default=BASE)
    parser.add_argument("--class", dest="cls", default=CLS)
    args = parser.parse_args()
    BASE = args.base.rstrip("/")
    CLS = args.cls

    status, doc = get("/capabilities")
    check("capabilities", status == 200 and doc.get("mode") == "gui",
          f"caps={len(doc.get('capabilities', []))} actions={len(doc.get('gui_actions', []))}")

    status, project = get("/project")
    check("project", status == 200 and "input_files" in project, json.dumps(project.get("input_files")))

    status, st = get("/status")
    check("status", status == 200 and "loaded" in st)

    status, settings = get("/settings")
    check("settings", status == 200 and "laf_theme" in settings)

    status, logs = get("/logs?count=5")
    check("logs", status == 200 and isinstance(logs, list))

    status, png = req("GET", "/screenshot", expect_bytes=True)
    check("screenshot", status == 200 and png[:8] == b"\x89PNG\r\n\x1a\n", f"{len(png)} bytes")

    status, _ = post("/gui/action", {"action": "open_class", "class_name": CLS})
    check("gui_action.open_class", status == 200)

    status, r = post("/editor/action", {"action": "get_current_position"})
    check("editor.get_current_position", status == 200 and r.get("ok"))

    status, r = post("/tab/action", {"action": "list"})
    check("tab.list", status == 200 and isinstance(r.get("tabs"), list))

    status, r = post("/code/action", {"action": "copy_reference", "class_name": CLS})
    check("code.copy_reference", status == 200 and CLS in (r.get("text") or ""))

    status, r = post("/code/action", {"action": "copy_smali_reference", "class_name": CLS})
    check("code.copy_smali_reference", status == 200 and (r.get("text") or "").startswith("L"))

    status, r = post("/comment/action", {"action": "add", "class_name": CLS, "comment": "smoke"})
    check("comment.add", status == 200 and r.get("ok"))
    status, r = post("/comment/action", {"action": "list"})
    has = any(c.get("comment") == "smoke" for c in r.get("comments", []))
    check("comment.list", status == 200 and has)
    status, r = post("/comment/action", {"action": "remove", "class_name": CLS, "comment": "smoke"})
    check("comment.remove", status == 200 and r.get("ok"))

    status, r = post("/panel/action", {"action": "show_panel", "panel": "log"})
    shown = any(p["panel"] == "log" and p["shown"] for p in r.get("panels", []))
    check("panel.show_log", status == 200 and shown)
    status, r = post("/panel/action", {"action": "hide_panel", "panel": "log"})
    hidden = any(p["panel"] == "log" and not p["shown"] for p in r.get("panels", []))
    check("panel.hide_log", status == 200 and hidden)

    status, r = post("/settings/action", {"action": "set_ui_zoom", "value": 1.0})
    check("settings.set_ui_zoom", status == 200 and r.get("ok"))

    status, r = post("/navigation/action", {"action": "set_tree_filter", "text": ""})
    check("navigation.set_tree_filter", status == 200 and r.get("ok"))

    status, r = post("/breakpoint/action", {"action": "list", "class_name": CLS})
    check("breakpoint.list", status == 200 and isinstance(r.get("lines"), list))

    status, r = post("/menu/action", {"action": "main_activity"})
    check("menu.main_activity", status == 200 and r.get("ok"))

    status, r = get("/actions")
    acts = r.get("actions", []) if isinstance(r, dict) else []
    check("actions.list", status == 200 and len(acts) > 40, f"{len(acts)} actions")
    status, r = post("/action/run", {"id": "SYNC"})
    check("action.run SYNC", status == 200 and r.get("fired") is True)

    status, r = post("/search/run", {"query": "setContentView", "code": True, "limit": 5})
    found = isinstance(r, dict) and r.get("count", 0) >= 1
    check("search.run code", status == 200 and found, f"count={r.get('count') if isinstance(r, dict) else '?'}")

    # Expected-failure paths: the API must reject them with 400, not 500 or 200.
    status, r = post("/gui/action", {"action": "open_class", "class_name": "no.such.Cls"})
    check("reject unknown class", status == 400, str(r)[:80])
    status, r = post("/panel/action", {"action": "hide_panel", "panel": "editors"})
    check("reject hiding editors", status == 400, str(r)[:80])
    status, r = post("/code/action", {"action": "copy_frida"})
    check("reject missing class", status == 400, str(r)[:80])

    failed = [name for name, ok, _ in results if not ok]
    print()
    print(f"{len(results) - len(failed)}/{len(results)} passed")
    if failed:
        print("FAILED: " + ", ".join(failed))
        sys.exit(1)


if __name__ == "__main__":
    main()
