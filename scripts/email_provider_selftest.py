#!/usr/bin/env python3
"""Offline selftest: the app no longer offers Google email via gws.

Owner decision 2026-10-24: gws was removed from Briglia CLI (setup-api
refuses provider "gws"). Plan: private-docs docs/UT_DROP_GWS_PLAN.md v2.1
(Codex-accepted). This suite pins the app side:

  1. qml/EmailProviderLogic.js under node — the exact file IdentityPage and
     SettingsPage import: selector index and kind for every reported value
     (including an older CLI still reporting "gws"), and the email_calendar
     request section, which is only ever {provider: "none"} or
     {provider: "agentmail", install_cli: true[, api_key]} — never a gws
     provider, a gws_* key or remove_credentials, whatever stale extra
     arguments a caller passes.
  2. Static wiring pins on IdentityPage/SettingsPage/README.
  3. An exact-allowlist sweep: no shipped code line mentions gws except the
     guidance and the retired-value detection (comment lines are not code
     and are skipped).
  4. The built click carries qml/EmailProviderLogic.js byte for byte.
  5. --self-break: deliberate mutations of scratch copies, each of which
     must turn this suite red.

Runs on any POSIX dev box: no device, no Qt, no network. Part 1 needs node
(prints SKIP otherwise, like chat_selftest.py; CI has node).
Usage: python3 scripts/email_provider_selftest.py [--self-break]
"""

import io
import json
import os
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)

PASSED = FAILED = 0


def check(label, ok, detail=""):
    global PASSED, FAILED
    print("%s %s%s" % ("PASS" if ok else "FAIL", label,
                       "" if ok or not detail else " — " + str(detail)[:400]))
    if ok:
        PASSED += 1
    else:
        FAILED += 1


def read(rel):
    with open(os.path.join(ROOT, rel), encoding="utf-8") as f:
        return f.read()


# ------------------------------------------------------------ 1. node logic
U = "__undefined__"
INDEX_KIND = [
    # reported provider -> selectedIndex, kind
    ["none", 0, "none"],
    ["agentmail", 1, "agentmail"],
    ["gws", 0, "removed_gws"],
    ["GWS", 0, "removed_gws"],
    ["", 0, "none"],
    [None, 0, "none"],
    [U, 0, "none"],
    ["imap", 0, "unsupported"],
    ["AgentMail", 0, "unsupported"],
    [42, 0, "unsupported"],
    [{"provider": "gws"}, 0, "unsupported"],
]
AGENTMAIL = {"provider": "agentmail", "install_cli": True}
NONE = {"provider": "none"}
# args to buildSection (any length: the extra ones model stale UI state a
# caller might still pass — a checked box, a backend marker, the current
# provider) -> section
SECTIONS = [
    [["agentmail", " am_key "], dict(AGENTMAIL, api_key="am_key")],
    [["agentmail", ""], AGENTMAIL],
    [["agentmail", "   "], AGENTMAIL],
    [["agentmail", U], AGENTMAIL],
    [["agentmail", None], AGENTMAIL],
    # a user key that happens to contain "gws" is passed through untouched
    [["agentmail", "am_gws_123"], dict(AGENTMAIL, api_key="am_gws_123")],
    [["none", ""], NONE],
    [["none", "am_key"], NONE],
    [["gws", "x"], NONE],
    [["GWS", ""], NONE],
    [[U, U], NONE],
    [["imap", "k"], NONE],
    # stale extra arguments never add deletion or anything else
    [["none", "", True], NONE],
    [["none", "", True, "agentmail"], NONE],
    [["none", "", False, True, "agentmail"], NONE],
    [["none", "", True, "old-cli", "gws"], NONE],
    [["none", "", True, "new-cli", "agentmail"], NONE],
    [["none", "", True, "unknown-cli", "agentmail"], NONE],
    [["agentmail", "k", True, "old-cli", "agentmail"], dict(AGENTMAIL, api_key="k")],
]

DRIVER = r"""
const fs = require('fs');
eval(fs.readFileSync(process.argv[2], 'utf8'));
const cases = JSON.parse(fs.readFileSync(process.argv[3], 'utf8'));
const u = v => (v === '__undefined__' ? undefined : v);
const out = {
  ids: providerIds(),
  index_kind: cases.index_kind.map(c => [selectedIndexFor(u(c[0])), currentKind(u(c[0]))]),
  section: cases.section.map(c => buildSection.apply(null, c[0].map(u))),
};
// Two calls give two fresh objects (a caller mutating one cannot leak).
const a = buildSection('none', ''); a.remove_credentials = true;
out.fresh = buildSection('none', '');
const copy = providerIds(); copy.push('gws');
out.ids_after_mutation = providerIds();
console.log(JSON.stringify(out));
"""


def generated_values(section):
    """Request keys and provider values — what the app generates, as opposed
    to user-typed key text."""
    out = list(section.keys())
    out.append(str(section.get("provider")))
    return out


def run_logic_tests(tmp):
    logic = os.path.join(ROOT, "qml", "EmailProviderLogic.js")
    if not shutil.which("node"):
        print("SKIP email-provider-logic (node missing)")
        return
    driver = os.path.join(tmp, "emaillogic_driver.js")
    with open(driver, "w") as f:
        f.write(DRIVER)
    cases_path = os.path.join(tmp, "emaillogic_cases.json")
    with open(cases_path, "w") as f:
        json.dump({"index_kind": INDEX_KIND, "section": SECTIONS}, f)
    r = subprocess.run(["node", driver, logic, cases_path],
                       capture_output=True, text=True, timeout=30)
    if r.returncode != 0:
        check("email-provider-logic runs", False, r.stderr.strip()[:300])
        return
    out = json.loads(r.stdout)
    check("logic: offered providers are exactly none, agentmail",
          out["ids"] == ["none", "agentmail"], out["ids"])
    check("logic: providerIds() hands out a copy",
          out["ids_after_mutation"] == ["none", "agentmail"], out["ids_after_mutation"])
    check("logic: buildSection returns a fresh object each call",
          out["fresh"] == NONE, out["fresh"])
    for case, got in zip(INDEX_KIND, out["index_kind"]):
        check("logic: reported %r → index %d, kind %s" % (case[0], case[1], case[2]),
              got == [case[1], case[2]], got)
    for case, got in zip(SECTIONS, out["section"]):
        check("logic: buildSection%r" % (tuple(case[0]),), got == case[1],
              "%s != %s" % (got, case[1]))
    for got in out["section"]:
        ok = (set(got) <= {"provider", "install_cli", "api_key"}
              and got.get("provider") in ("none", "agentmail")
              and not any("gws" in v.lower() for v in generated_values(got)))
        check("logic: section %r has only allowed keys/values" % (got,), ok)


# -------------------------------------------------------- 2. static pins
def strip_comments(src, python=False):
    """Remove comments but keep every executable character and the line
    structure (Codex impl round 1: `/* x */ code` must keep `code`).
    JS/QML: //… and /*…*/ outside '…', "…" and `…` strings (a block
    comment's newlines are kept). Python: # comments via tokenize."""
    if python:
        import tokenize
        lines = src.splitlines(True)
        out = [list(l) for l in lines]
        try:
            for tok in tokenize.generate_tokens(io.StringIO(src).readline):
                if tok.type == tokenize.COMMENT:
                    (r, c0), (_, c1) = tok.start, tok.end
                    for i in range(c0, c1):
                        out[r - 1][i] = ""
        except (tokenize.TokenError, IndentationError, SyntaxError):
            return src
        return "".join("".join(l) for l in out)
    out, i, n, quote = [], 0, len(src), None
    while i < n:
        ch = src[i]
        if quote:
            out.append(ch)
            if ch == "\\" and i + 1 < n:
                out.append(src[i + 1])
                i += 2
                continue
            if ch == quote or (ch == "\n" and quote != "`"):
                quote = None
            i += 1
        elif ch in "\"'`":
            quote = ch
            out.append(ch)
            i += 1
        elif src.startswith("//", i):
            j = src.find("\n", i)
            i = n if j < 0 else j
        elif src.startswith("/*", i):
            j = src.find("*/", i + 2)
            j = n if j < 0 else j + 2
            out.append("\n" * src.count("\n", i, j))
            i = j
        else:
            out.append(ch)
            i += 1
    return "".join(out)


def run_static_pins():
    ident_full = read("qml/pages/IdentityPage.qml")
    ident = strip_comments(ident_full)
    settings = read("qml/pages/SettingsPage.qml")
    check("IdentityPage imports EmailProviderLogic.js",
          'import "../EmailProviderLogic.js" as EmailLogic' in ident_full)
    check("SettingsPage imports EmailProviderLogic.js",
          'import "../EmailProviderLogic.js" as EmailLogic' in settings)
    for needle in ("gwsIdField", "gwsSecretField", "gws_client", "Google Workspace",
                   "gws auth login", "Google client", '"gws"', "removeCredentialsBox",
                   "remove_credentials =", "remove_credentials:", ".remove_credentials",
                   "CheckBox"):
        check("IdentityPage: no %r" % needle, needle not in ident)
    check("IdentityPage: provider ids come from the logic file",
          "property var providerIds: EmailLogic.providerIds()" in ident)
    check("IdentityPage: current provider/kind derived through the logic file",
          'readonly property var currentProvider: email ? email.provider : "none"' in ident
          and "readonly property string currentKind: EmailLogic.currentKind(currentProvider)" in ident)
    m = re.search(r"OptionSelector \{\s*id: providerSelector(.*?)\n            \}", ident, re.S)
    body = m.group(1) if m else ""
    mm = re.search(r"model: \[(.*?)\]", body, re.S)
    entries = re.findall(r'i18n\.tr\("([^"]*)"\)', mm.group(1)) if mm else []
    check("IdentityPage: selector shows exactly None / AgentMail (recommended)",
          entries == ["None", "AgentMail (recommended)"], entries)
    check("IdentityPage: selector index via selectedIndexFor(currentProvider)",
          "selectedIndex: EmailLogic.selectedIndexFor(page.currentProvider)" in body)
    m = re.search(r"\n    function saveEmail\(done\) \{\n(.*?)\n    \}\n\}\s*$", ident, re.S)
    save = m.group(1) if m else ""
    check("IdentityPage: saveEmail starts by building its section via buildSection",
          save.lstrip().startswith(
              "var section = EmailLogic.buildSection(providerId, agentmailKeyField.text);"))
    check("IdentityPage: saveEmail never changes the section afterwards",
          re.search(r"section\s*\.\s*\w+\s*=|section\s*\[", save) is None
          and len(re.findall(r"\bsection\s*=(?!=)", save)) == 1
          and save.count("var section") == 1, save[:200])
    check("IdentityPage: exactly two applies, both sending the built section",
          save.count("apiApply(") == 2 and ident.count("apiApply(") == 3
          and save.count("apiApply({email_calendar: section}, finish)") == 2)
    check("IdentityPage: AgentMail probe and scanned-key consumption kept",
          'app.apiProbe({kind: "agentmail", api_key: agentmailKeyField.text.trim()}' in save
          and 'page.app.consumeScannedKeys(["agentmail"]);' in save)
    check("IdentityPage: emailPending counts only an AgentMail key",
          re.search(r"readonly property bool emailPending:\s*\n\s*providerId === \"agentmail\" "
                    r"&& agentmailKeyField\.text\.trim\(\) !== \"\"\n", ident) is not None)
    check("IdentityPage: removed-gws guidance wired to the removed_gws kind",
          re.search(r'page\.currentKind === "removed_gws"\)\s*\n\s*line \+= "\\n" \+ i18n\.tr\('
                    r'"Google email via gws has been removed from Briglia\. To keep email and '
                    r'calendar, choose AgentMail here \(or set it up in `briglia menu`\)\."\);',
                    ident) is not None)
    check("IdentityPage: unsupported provider gets its own guidance, never the raw id",
          re.search(r'page\.currentKind === "unsupported"\)\s*\n\s*line \+= "\\n" \+ i18n\.tr\('
                    r'"Briglia reports an email provider this app does not support\.', ident) is not None
          and 'i18n.tr("Current: %1")' not in ident
          and "email.provider)" not in ident.replace("email ? email.provider", ""))
    check("IdentityPage: intro no longer mentions Google",
          "Google" not in ident.split("removed_gws")[0])
    check("SettingsPage: summary via currentKind, never the raw provider",
          "var kind = EmailLogic.currentKind(api && api.email_calendar ? api.email_calendar.provider : \"none\");"
          in settings
          and 'kind === "removed_gws" ? i18n.tr("gws (removed)")' in settings
          and 'kind === "unsupported" ? i18n.tr("unsupported")' in settings
          and '+ " · " + emailLabel,' in settings
          and "api.email_calendar.provider : \"none\")," not in settings)
    readme = " ".join(read("README.md").split())
    check("README: no gws auth login instruction; removal documented",
          "gws auth login" not in readme
          and "Google email via gws was removed from Briglia on 2026-10-24" in readme)


# ----------------------------------------------- 3. allowlisted gws sweep
# Exact code lines (stripped) allowed to mention gws/Google Workspace.
GWS_ALLOW = {
    "qml/EmailProviderLogic.js": {
        'if (typeof current === "string" && current.toLowerCase() === "gws")',
        'return "removed_gws";',
        '// "none" | "agentmail" | "removed_gws" | "unsupported"',
    },
    "qml/pages/IdentityPage.qml": {
        'else if (page.currentKind === "removed_gws")',
        'line += "\\n" + i18n.tr("Google email via gws has been removed from Briglia. '
        'To keep email and calendar, choose AgentMail here (or set it up in `briglia menu`).");',
    },
    "qml/pages/SettingsPage.qml": {
        ': kind === "removed_gws" ? i18n.tr("gws (removed)")',
    },
}
# Exact code lines (stripped) allowed to mention email_calendar: every
# request the app can send is built on one of these.
EMAIL_SECTION_ALLOW = {
    "qml/pages/SettingsPage.qml": {
        'var kind = EmailLogic.currentKind(api && api.email_calendar ? api.email_calendar.provider : "none");',
    },
    "qml/pages/IdentityPage.qml": {
        "readonly property var email: app.api && app.api.email_calendar ? app.api.email_calendar : null",
        "page.app.apiApply({email_calendar: section}, finish);",
        "app.apiApply({email_calendar: section}, finish);",
    },
    "qml/pages/QuickSetupPage.qml": {
        'email_calendar: "agentmail"})',
        'req.email_calendar = {provider: "agentmail", api_key: val("agentmail"), install_cli: true};',
        'else if (requested[i] === "email_calendar") page.app.consumeScannedKeys(["agentmail"]);',
    },
}
TEXT_EXT = (".qml", ".js", ".py", ".json", ".desktop", ".apparmor", ".svg", ".txt",
            ".md", ".sh", ".conf", ".service", ".xml", "")


def shipped_files():
    out = ["manifest.json"]
    for top in ("click", "qml", "py", "assets"):
        for dirpath, _dirs, files in os.walk(os.path.join(ROOT, top)):
            if "__pycache__" in dirpath:
                continue
            for name in files:
                if name.endswith(".pyc"):
                    continue
                out.append(os.path.relpath(os.path.join(dirpath, name), ROOT))
    return sorted(out)


def run_sweep():
    offenders, email_offenders, remove_offenders, scanned = [], [], [], 0
    for rel in shipped_files():
        if os.path.splitext(rel)[1].lower() not in TEXT_EXT:
            continue
        try:
            text = read(rel)
        except (UnicodeDecodeError, OSError):
            continue
        scanned += 1
        ext = os.path.splitext(rel)[1].lower()
        if ext in (".qml", ".js"):
            text = strip_comments(text)
        elif ext == ".py":
            text = strip_comments(text, python=True)
        allowed = GWS_ALLOW.get(rel, set())
        email_allowed = EMAIL_SECTION_ALLOW.get(rel, set())
        for ln, line in enumerate(text.splitlines(), 1):
            if re.search(r"gws|google\s*workspace", line, re.I) and line.strip() not in allowed:
                offenders.append("%s:%d %s" % (rel, ln, line.strip()[:120]))
            if "email_calendar" in line and line.strip() not in email_allowed:
                email_offenders.append("%s:%d %s" % (rel, ln, line.strip()[:120]))
            if "remove_credentials" in line:
                remove_offenders.append("%s:%d %s" % (rel, ln, line.strip()[:120]))
    check("sweep: scanned the shipped text files", scanned >= 20, scanned)
    check("sweep: shipped code mentions gws only on the allowlisted lines",
          not offenders, offenders)
    check("sweep: email_calendar appears in code only on the allowlisted lines",
          not email_offenders, email_offenders)
    check("sweep: no shipped code mentions remove_credentials", not remove_offenders,
          remove_offenders)
    logic = read("qml/EmailProviderLogic.js")
    check("sweep: the logic file offers exactly none and agentmail",
          re.search(r'^var PROVIDER_IDS = \["none", "agentmail"\];$', logic, re.M) is not None)


def run_stripper_checks():
    cases = [
        ('/* legacy */ if (x) y = "gws";', ' if (x) y = "gws";'),
        ('a = "http://x" // c', 'a = "http://x" '),
        ("b = '/* not */' /* yes */ + 1", "b = '/* not */'  + 1"),
        ("/* a\nb */c", "\nc"),
        ('s = "q\\"//" + t // c', 's = "q\\"//" + t '),
    ]
    for src, want in cases:
        got = strip_comments(src)
        check("stripper keeps code: %r" % src, got == want, repr(got))
    got = strip_comments('x = "#no"  # yes\n', python=True)
    check("stripper (python) keeps code", got.rstrip() == 'x = "#no"', repr(got))


# ------------------------------------------------------- 4. built click
def run_click_check(tmp):
    sys.path.insert(0, HERE)
    import click_selftest  # noqa: E402  (its ROOT follows its own file)
    blob = click_selftest.build(os.path.join(tmp, "click"))
    members = click_selftest.parse_ar(blob)
    with tarfile.open(fileobj=io.BytesIO(members["data.tar.gz"]), mode="r:gz") as tar:
        names = tar.getnames()
        payload = (tar.extractfile("./qml/EmailProviderLogic.js").read()
                   if "./qml/EmailProviderLogic.js" in names else None)
    with open(os.path.join(ROOT, "qml", "EmailProviderLogic.js"), "rb") as f:
        repo = f.read()
    check("click: qml/EmailProviderLogic.js ships byte for byte", payload == repo,
          "members: %s" % [n for n in names if "qml" in n][:20])


# ------------------------------------------------------- 5. self-breaks
BREAKS = [
    ("offer gws again", "qml/EmailProviderLogic.js",
     'var PROVIDER_IDS = ["none", "agentmail"];',
     'var PROVIDER_IDS = ["none", "agentmail", "gws"];'),
    ("buildSection honours a stale 3rd argument", "qml/EmailProviderLogic.js",
     '    return {provider: "none"};\n}',
     '    if (arguments[2] === true) return {provider: "none", remove_credentials: true};\n'
     '    return {provider: "none"};\n}'),
    ("buildSection passes an unoffered id through", "qml/EmailProviderLogic.js",
     '    return {provider: "none"};\n}',
     '    if (selectedId) return {provider: String(selectedId)};\n    return {provider: "none"};\n}'),
    ("buildSection adds a gws key", "qml/EmailProviderLogic.js",
     'var section = {provider: "agentmail", install_cli: true};',
     'var section = {provider: "agentmail", install_cli: true, gws_client_id: ""};'),
    ("gws no longer detected", "qml/EmailProviderLogic.js",
     'current.toLowerCase() === "gws"', 'current === "gws-old"'),
    ("raw provider in Settings summary", "qml/pages/SettingsPage.qml",
     '+ " · " + emailLabel,',
     '+ " · " + (api && api.email_calendar ? api.email_calendar.provider : "none"),'),
    ("gws field back in IdentityPage", "qml/pages/IdentityPage.qml",
     "            RowLayout {\n                Layout.fillWidth: true\n"
     "                visible: page.providerId === \"agentmail\"",
     "            TextField { id: gwsIdField }\n            RowLayout {\n"
     "                Layout.fillWidth: true\n                visible: page.providerId === \"agentmail\""),
    ("saveEmail assigns remove_credentials again", "qml/pages/IdentityPage.qml",
     "        var section = EmailLogic.buildSection(providerId, agentmailKeyField.text);\n",
     "        var section = EmailLogic.buildSection(providerId, agentmailKeyField.text);\n"
     "        if (!wizardMode) section.remove_credentials = true;\n"),
    ("saveEmail builds its own section", "qml/pages/IdentityPage.qml",
     "        var section = EmailLogic.buildSection(providerId, agentmailKeyField.text);\n",
     "        var section = {provider: providerId};\n"),
    ("raw Current line back", "qml/pages/IdentityPage.qml",
     '                    else if (page.currentKind === "unsupported")',
     '                    else if (page.currentProvider !== "none")\n'
     '                        line += "\\n" + i18n.tr("Current: %1").arg(page.currentProvider);\n'
     '                    else if (page.currentKind === "unsupported")'),
    ("Codex r1: section reassigned with a quoted deletion key", "qml/pages/IdentityPage.qml",
     "        var section = EmailLogic.buildSection(providerId, agentmailKeyField.text);\n",
     "        var section = EmailLogic.buildSection(providerId, agentmailKeyField.text);\n"
     '        section = {provider: "none", "remove_credentials": true};\n'),
    ("Codex r1: extra apply bypassing the builder", "qml/pages/IdentityPage.qml",
     "        } else {\n            app.apiApply({email_calendar: section}, finish);",
     "        } else {\n"
     '            app.apiApply({email_calendar: {provider: "none", "remove_credentials": true}}, finish);\n'
     "            app.apiApply({email_calendar: section}, finish);"),
    ("Codex r1: code after a block comment in QuickSetup", "qml/pages/QuickSetupPage.qml",
     "        return req;",
     '        /* legacy */ if (req.email_calendar) req.email_calendar.provider = "gws";\n        return req;'),
    ("extra apply with a builder-made section", "qml/pages/IdentityPage.qml",
     "        } else {\n            app.apiApply({email_calendar: section}, finish);",
     "        } else {\n            app.apiApply({email_calendar: section}, function() {});\n"
     "            app.apiApply({email_calendar: section}, finish);"),
    ("Google Workspace text in a bridge file", "py/briglia_bridge.py",
     '\nimport ', '\nPROVIDERS = ["Google Workspace"]\nimport '),
    ("logic file missing from the click", "scripts/build_click.py",
     "EXCLUDED_NAMES = {", 'EXCLUDED_NAMES = {"EmailProviderLogic.js", '),
]


def run_self_breaks():
    caught = setup_fail = 0
    for name, rel, old, new in BREAKS:
        tmp = tempfile.mkdtemp(prefix="briglia-ut-emailbreak-")
        try:
            for top in ("qml", "py", "click", "scripts", "assets"):
                shutil.copytree(os.path.join(ROOT, top), os.path.join(tmp, top),
                                ignore=shutil.ignore_patterns("__pycache__"))
            for f in ("manifest.json", "README.md", "LICENSE"):
                shutil.copy(os.path.join(ROOT, f), os.path.join(tmp, f))
            path = os.path.join(tmp, rel)
            with open(path, encoding="utf-8") as f:
                src = f.read()
            if src.count(old) < 1:
                print("BREAK-SETUP-FAIL %s: anchor not found" % name)
                setup_fail += 1
                continue
            src = src.replace(old, new, 1)
            with open(path, "w", encoding="utf-8") as f:
                f.write(src)
            r = subprocess.run([sys.executable,
                                os.path.join(tmp, "scripts", "email_provider_selftest.py")],
                               capture_output=True, text=True, timeout=300)
            red = r.returncode != 0
            first = next((ln for ln in r.stdout.splitlines() if ln.startswith("FAIL")), "")
            print("%s break: %s%s" % ("CAUGHT" if red else "MISSED", name,
                                      " (" + first[:110] + ")" if first else ""))
            caught += 1 if red else 0
        finally:
            shutil.rmtree(tmp, ignore_errors=True)
    print("\nself-breaks: %d/%d caught%s" % (
        caught, len(BREAKS), ", %d setup failures" % setup_fail if setup_fail else ""))
    return caught == len(BREAKS)


def main():
    if "--self-break" in sys.argv[1:]:
        sys.exit(0 if run_self_breaks() else 1)
    tmp = tempfile.mkdtemp(prefix="briglia-ut-email-")
    try:
        run_logic_tests(tmp)
        run_static_pins()
        run_stripper_checks()
        run_sweep()
        run_click_check(tmp)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    print("\nemail provider selftest: %d passed, %d failed" % (PASSED, FAILED))
    sys.exit(1 if FAILED else 0)


if __name__ == "__main__":
    main()
