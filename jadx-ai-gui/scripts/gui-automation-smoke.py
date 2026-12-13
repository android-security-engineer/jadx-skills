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
import os
import sys
import tempfile
import time
import urllib.error
import urllib.request

BASE = "http://127.0.0.1:8650"
CLS = "io.github.skylot.android.smallapp.MainActivity"
APK_PATH = ""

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
    global BASE, CLS, APK_PATH
    parser = argparse.ArgumentParser()
    parser.add_argument("--base", default=BASE)
    parser.add_argument("--class", dest="cls", default=CLS)
    args = parser.parse_args()
    BASE = args.base.rstrip("/")
    CLS = args.cls
    # The chooser round-trip reopens an input; pick an existing loaded file if no path was given.
    status, project = get("/project")
    APK_PATH = project.get("input_files", [""])[0] if isinstance(project, dict) else ""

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

    # Headless command layer, served from the live GUI decompiler.
    status, r = get("/commands")
    names = r.get("commands", []) if isinstance(r, dict) else []
    check("commands.list", status == 200 and len(names) >= 120, f"{len(names)} commands")
    status, r = post("/execute", {"command": "decompile", "args": {"class": CLS}})
    ok = isinstance(r, dict) and r.get("ok") and r.get("mode") == "gui"
    check("execute.decompile", status == 200 and ok)
    status, r = post("/execute", {"command": "info", "args": {}})
    check("execute.info", status == 200 and isinstance(r, dict) and r.get("ok"))
    status, r = post("/execute", {"command": "no-such-command", "args": {}})
    check("execute.reject unknown", status == 200 and isinstance(r, dict) and not r.get("ok"), str(r)[:80])

    # Whole-UI widget control.
    status, r = get("/windows")
    wins = r.get("windows", []) if isinstance(r, dict) else []
    main = next((w for w in wins if w.get("path") == "main"), None)
    check("windows.list", status == 200 and main is not None, f"{len(wins)} windows")
    status, r = get("/widgets?window=main&names_only=true")
    comps = r.get("components", []) if isinstance(r, dict) else []
    check("widgets.main", status == 200 and len(comps) > 20, f"{len(comps)} components")

    # Type into the project-tree filter field, verify it, then clear it again. This is a
    # reversible write on a real widget: if the path resolution or dispatch is broken, the
    # read-back shows it.
    status, r = get("/widgets?window=main")
    fields = [c for c in r.get("components", [])
              if c.get("type") == "JTextField" and c.get("showing")] if isinstance(r, dict) else []
    check("widgets.find_filter_field", status == 200 and len(fields) >= 1, f"{len(fields)} text fields")
    if fields:
        path = fields[0]["path"]
        status, _ = post("/widget/action", {"action": "type", "path": path, "text": "zzz", "clear": True})
        status, r2 = get("/widgets?window=main")
        text = next((c.get("text") for c in r2.get("components", []) if c.get("path") == path), None)
        check("widget.type writes text", status == 200 and text == "zzz", f"field={text!r}")
        post("/widget/action", {"action": "type", "path": path, "text": "", "clear": True})
    status, r = post("/widget/action", {"action": "click", "path": "content.0.9.9.9"})
    check("widget.click unknown path reject", status in (400, 500), str(r)[:80])
    status, png = req("GET", "/window-screenshot?window=main&max_width=800", expect_bytes=True)
    check("window-screenshot", status == 200 and png[:8] == b"\x89PNG\r\n\x1a\n", f"{len(png)} bytes")
    status, r = get("/status")
    job = r.get("background_job") if isinstance(r, dict) else None
    check("status.background_job", status == 200 and isinstance(job, dict) and "busy" in job)

    # An open dialog (opened by a side effect) must be enumerable, screenshot-able, and closable.
    status, r = post("/usage-dialog", {"class_name": CLS})
    status, wins = get("/windows")
    dialogs = [w for w in wins.get("windows", [])
               if isinstance(w, dict) and w.get("path", "").startswith("dialog:") and w.get("showing")]
    # The usage dialog was just opened, so it is the most recently created open dialog.
    dialog = dialogs[-1] if dialogs else None
    check("dialog.enumerate", status == 200 and dialog is not None,
          dialog.get("path") if dialog else "no open dialog")
    if dialog:
        import urllib.parse
        quoted = urllib.parse.quote(dialog["path"])
        status, wd = get(f"/widgets?window={quoted}")
        check("dialog.widgets", status == 200 and wd.get("count", 0) > 0, f"{wd.get('count')} components")
        status, png = req("GET", f"/window-screenshot?window={quoted}&max_width=900", expect_bytes=True)
        check("dialog.screenshot", status == 200 and png[:8] == b"\x89PNG\r\n\x1a\n", f"{len(png)} bytes")
        status, r = post("/widget/action", {"action": "dismiss", "window": dialog["path"]})
        status, wins = get("/windows")
        still = any(isinstance(w, dict) and w.get("path") == dialog["path"] and w.get("showing")
                    for w in wins.get("windows", []))
        check("dialog.dismiss", status == 200 and not still)

    # Extra semantic actions: folding must succeed on a loaded class, tree expansion too.
    status, r = post("/gui/action", {"action": "fold_all", "class_name": CLS})
    check("gui.fold_all", status == 200 and r.get("ok"), str(r)[:80])
    status, r = post("/gui/action", {"action": "unfold_all", "class_name": CLS})
    check("gui.unfold_all", status == 200 and r.get("ok"), str(r)[:80])
    status, r = post("/gui/action", {"action": "collapse_all_tree"})
    collapsed_nodes = len(r.get("state", {}).get("expanded_tree_nodes", [])) if isinstance(r, dict) else -1
    status, r = post("/gui/action", {"action": "expand_all_tree", "max_nodes": 500})
    expanded_nodes = len(r.get("state", {}).get("expanded_tree_nodes", [])) if isinstance(r, dict) else -1
    # expand_all_tree must recurse, not just open the root: the root alone is 1 expanded path.
    check("gui.expand_all_tree recurses", status == 200 and r.get("ok") and expanded_nodes > 1,
          f"expanded {collapsed_nodes}->{expanded_nodes}")

    # Resources are readable over the API but could not be *shown* until /open-resource.
    status, r = post("/open-resource", {"name": "res/values/strings.xml"})
    check("open-resource strings", status == 200 and r.get("ok"), str(r)[:80])
    status, r = post("/open-resource", {"name": "AndroidManifest.xml"})
    check("open-resource manifest", status == 200 and r.get("ok"), str(r)[:80])
    status, r = post("/open-resource", {"name": "no/such/file.xml"})
    check("open-resource reject unknown", status == 400, str(r)[:80])

    # Export a whole package (tree popup's package export) to an explicit directory.
    export_dir = tempfile.mkdtemp(prefix="jadx-pkg-export-")
    status, r = post("/export-package", {"package": CLS.rsplit(".", 1)[0], "path": export_dir,
                                         "format": "java"})
    written = [f for _root, _dirs, files in os.walk(export_dir) for f in files]
    check("export-package writes files", status == 200 and len(written) >= 1, f"{len(written)} files")

    # The editor viewport can move without moving the caret, then with it. (Open a class first:
    # the editor actions act on the selected tab, and /open-resource above left a resource tab.)
    post("/gui/action", {"action": "open_class", "class_name": CLS})
    status, r = post("/editor/action", {"action": "viewport"})
    check("editor.viewport", status == 200 and "y" in (r or {}), str(r)[:80])
    status, r = post("/editor/action", {"action": "scroll_to", "line": 10})
    check("editor.scroll_to line", status == 200 and r.get("ok"), str(r)[:80])
    status, r = post("/editor/action", {"action": "scroll_to", "offset": 30, "caret": True})
    check("editor.scroll_to caret", status == 200 and r.get("ok"), str(r)[:80])

    # The project tree builds its context menu in a mouse listener; context_menu makes it
    # reachable, and the menu is enumerable by path afterwards.
    status, widgets = get("/widgets?window=main")
    trees = [w["path"] for w in widgets.get("components", [])
             if w.get("type") == "JTree" and w.get("showing")] if isinstance(widgets, dict) else []
    if trees:
        menu_rows = 0
        for row in range(0, 12):
            status, r = post("/widget/action", {"action": "context_menu", "path": trees[0], "row": row})
            if isinstance(r, dict) and r.get("entries", 0) >= 1:
                menu_rows += 1
                status, widgets = get("/widgets?window=main")
                if any("menu:" in w["path"] for w in widgets.get("components", [])):
                    break
        check("tree.context_menu reachable", menu_rows >= 1 and
              any("menu:" in w["path"] for w in widgets.get("components", [])), f"{menu_rows} rows")

    # Expected-failure paths: the API must reject them with 400, not 500 or 200.
    status, r = post("/gui/action", {"action": "open_class", "class_name": "no.such.Cls"})
    check("reject unknown class", status == 400, str(r)[:80])
    status, r = post("/panel/action", {"action": "hide_panel", "panel": "editors"})
    check("reject hiding editors", status == 400, str(r)[:80])
    status, r = post("/code/action", {"action": "copy_frida"})
    check("reject missing class", status == 400, str(r)[:80])

    # The file-chooser round-trip runs last: resolving a chooser can leave queued native
    # teardown on the EDT, and the earlier checks have already finished by this point.
    status, r = post("/dialog/action", {"action": "save_option", "value": "NEVER"})
    check("dialog.save_option", status == 200 and r.get("ok"))
    chooser_path = None
    try:
        import threading

        threading.Thread(target=lambda: post("/action/run", {"id": "OPEN"},), daemon=True).start()
        deadline = time.time() + 10
        while time.time() < deadline:
            status, wins = get("/windows")
            dialogs = [w for w in wins.get("windows", [])
                       if w.get("showing") and w.get("path", "").startswith("dialog:")]
            chooser_path = next((w["path"] for w in dialogs
                                 if "打开" in w["path"] or "Open" in w["path"]), None)
            if chooser_path:
                break
            time.sleep(0.25)
        check("dialog.file_chooser opens", chooser_path is not None, chooser_path or "no chooser")
        if chooser_path and APK_PATH:
            status, r = post("/dialog/action", {"action": "select_file", "window": chooser_path,
                                                "path": APK_PATH})
            check("dialog.select_file", status == 200 and r.get("ok"), str(r)[:80])
            status, r = post("/dialog/action", {"action": "close_all_file_choosers"})
            time.sleep(0.5)
            status, wins = get("/windows")
            still = any(w.get("showing") and w["path"] == chooser_path for w in wins.get("windows", []))
            check("dialog.file_chooser closed", status == 200 and not still)
    finally:
        post("/dialog/action", {"action": "close_all_file_choosers"})
        post("/dialog/action", {"action": "save_option", "value": "ASK"})

    failed = [name for name, ok, _ in results if not ok]
    print()
    print(f"{len(results) - len(failed)}/{len(results)} passed")
    if failed:
        print("FAILED: " + ", ".join(failed))
        sys.exit(1)


if __name__ == "__main__":
    main()
