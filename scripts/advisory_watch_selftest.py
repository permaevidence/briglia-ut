#!/usr/bin/env python3
"""Selftest for the release watcher's advisory-list liveness check
(release_watch.check_advisory_list; Briglia CLI security plan §9.5.11):
fresh, stale (37 h), future, undecodable, fetch failure on one vs two runs,
per-URL streak reset, off by default, bounded size. Deliberate breaks of a
temporary copy must each fail a check. No network.

Usage: advisory_watch_selftest.py
"""
import base64
import importlib.util
import json
import os
import shutil
import sys
import tempfile

sys.dont_write_bytecode = True
HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.join(HERE, "release_watch.py")
NOW = 1_792_800_000.0
passed = failed = 0


def check(label, ok, detail=""):
    global passed, failed
    if ok:
        passed += 1
        print("✔ " + label)
    else:
        failed += 1
        print("✖ " + label + (" — " + str(detail)[:300] if detail else ""))


def load(path, name):
    spec = importlib.util.spec_from_file_location(name, path)
    m = importlib.util.module_from_spec(spec)
    sys.modules[name] = m
    spec.loader.exec_module(m)
    return m


def envelope(published):
    payload = json.dumps({"schema": 1, "sequence": 1, "published": published}).encode()
    return json.dumps({"format": "briglia-advisory-envelope-v1", "domain": "d", "keyId": "k",
                       "payload": base64.b64encode(payload).decode(), "signature": "x"}).encode()


def iso(t):
    import datetime
    return datetime.datetime.fromtimestamp(t, datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


class FakeState:
    def __init__(self):
        self.data = {"active": {}}


def make_run(m):
    cfg = json.loads(json.dumps(m.DEFAULT_CONFIG))
    r = m.Run(cfg, FakeState())
    return cfg, r


def run_tests(m, only=None):
    res = {}

    def t(name, fn):
        if only and name not in only:
            return
        try:
            ok, detail = fn()
        except Exception as e:  # noqa: BLE001
            ok, detail = False, repr(e)
        res[name] = bool(ok)
        if not only:
            check(name, ok, detail)

    U = "https://briglia.dev/advisories/v1/local-tools.sig.json"

    def off_default():
        return m.DEFAULT_CONFIG.get("advisory_list_urls") == [], m.DEFAULT_CONFIG.get("advisory_list_urls")
    t("config: off by default (no URL until the target exists)", off_default)

    def fresh():
        cfg, r = make_run(m)
        cfg["advisory_list_urls"] = [U]
        m.check_advisory_list(cfg, r, NOW, fetcher=lambda u, **k: (200, {}, envelope(iso(NOW - 3600))))
        return not r.findings and "advisory-list/0/stale" in r.checked, r.findings
    t("fresh list (1 h old) → no finding, stale judged", fresh)

    def stale():
        cfg, r = make_run(m)
        cfg["advisory_list_urls"] = [U]
        m.check_advisory_list(cfg, r, NOW, fetcher=lambda u, **k: (200, {}, envelope(iso(NOW - 37 * 3600))))
        return "advisory-list/0/stale" in r.findings, r.findings
    t("a list published 37 h ago → stale alert", stale)

    def future():
        cfg, r = make_run(m)
        cfg["advisory_list_urls"] = [U]
        m.check_advisory_list(cfg, r, NOW, fetcher=lambda u, **k: (200, {}, envelope(iso(NOW + 3600))))
        return "advisory-list/0/future" in r.findings, r.findings
    t("a publication time 1 h in the future → alert", future)

    def streak():
        cfg, r = make_run(m)
        cfg["advisory_list_urls"] = [U]
        bad = lambda u, **k: (200, {}, b"{not json")  # noqa: E731
        m.check_advisory_list(cfg, r, NOW, fetcher=bad)
        first = "advisory-list/0/unreadable" not in r.findings
        cfg2, r2 = make_run(m)
        r2.state = r.state
        cfg2["advisory_list_urls"] = [U]
        m.check_advisory_list(cfg2, r2, NOW + 3600, fetcher=bad)
        second = "advisory-list/0/unreadable" in r2.findings
        _, r3 = make_run(m)
        r3.state = r.state
        m.check_advisory_list(cfg2, r3, NOW + 7200, fetcher=lambda u, **k: (200, {}, envelope(iso(NOW))))
        reset = r.state.data["advisory_list"][U]["failures"] == 0 and "advisory-list/0/unreadable" in r3.checked
        return first and second and reset, (r.findings, r2.findings, r.state.data)
    t("unreadable: silent on the first run, alert on the second, reset by a valid observation", streak)

    def per_url():
        cfg, r = make_run(m)
        V = "https://raw.githubusercontent.com/permaevidence/briglia-advisories/main/v1/local-tools.sig.json"
        cfg["advisory_list_urls"] = [U, V]
        r.state.data["advisory_list"] = {U: {"failures": 1}, V: {"failures": 0}}
        m.check_advisory_list(cfg, r, NOW, fetcher=lambda u, **k: (503, {}, b"") if u == U else (200, {}, envelope(iso(NOW))))
        return "advisory-list/0/unreadable" in r.findings and "advisory-list/1/unreadable" not in r.findings, r.findings
    t("failure streaks are per URL", per_url)

    def http_status():
        cfg, r = make_run(m)
        cfg["advisory_list_urls"] = [U]
        r.state.data["advisory_list"] = {U: {"failures": 1}}
        m.check_advisory_list(cfg, r, NOW, fetcher=lambda u, **k: (404, {}, envelope(iso(NOW))))
        return "advisory-list/0/unreadable" in r.findings, r.findings
    t("a non-200 answer with a valid-looking body counts as unreadable", http_status)

    def strict_time():
        bad = 0
        for p in ("2026-10-24T10:00:00+00:00", "2026-10-24 10:00:00Z", "", None, 5):
            try:
                m.advisory_published(envelope(p))
            except ValueError:
                bad += 1
        big = b"x" * (m.ADVISORY_MAX_ENVELOPE + 1)
        try:
            m.advisory_published(big)
        except ValueError:
            bad += 1
        return bad == 6, bad
    t("decode: only a strict UTC timestamp; oversized envelope refused", strict_time)

    def l1_caps():
        # Owner decision L1 (2026-10-24): the CLI's 2 MiB list; a full-size
        # envelope decodes, one byte more is refused.
        def env_of(size):
            payload = json.dumps({"published": "2026-10-24T10:00:00Z", "pad": ""}).encode()
            payload = payload[:-2] + b" " * (size - len(payload)) + payload[-2:]
            return json.dumps({"format": m.ADVISORY_FORMAT, "payload": base64.b64encode(payload).decode()}).encode()
        full = env_of(m.ADVISORY_MAX_PAYLOAD)
        ok = (m.ADVISORY_MAX_PAYLOAD, m.ADVISORY_MAX_ENVELOPE) == (2097152, 2949120) and len(full) <= m.ADVISORY_MAX_ENVELOPE
        try:
            ok = ok and m.advisory_published(full) is not None
        except ValueError:
            return False, "full-size refused"
        try:
            m.advisory_published(env_of(m.ADVISORY_MAX_PAYLOAD + 1))
            return False, "over-size accepted"
        except ValueError:
            return ok, None
    t("decode: a full 2 MiB list (L1) decodes; one byte more is refused", l1_caps)

    def null_published():
        cfg, r = make_run(m)
        cfg["advisory_list_urls"] = [U]
        r.state.data["advisory_list"] = {U: {"failures": 1}}
        m.check_advisory_list(cfg, r, NOW, fetcher=lambda u, **k: (200, {}, envelope(None)))
        return "advisory-list/0/unreadable" in r.findings and "advisory-list/watcher-error" not in r.findings, r.findings
    t("a null 'published' follows the two-failure unreadable policy (no watcher error)", null_published)

    def bad_config():
        cfg, r = make_run(m)
        cfg["advisory_list_urls"] = ["http://insecure.example/x"]
        m.check_advisory_list(cfg, r, NOW, fetcher=lambda u, **k: (200, {}, envelope(iso(NOW))))
        return "advisory-list/config-invalid" in r.findings, r.findings
    t("config: a non-https URL is a config finding", bad_config)
    return res


BREAKS = [
    ("decode: a full 2 MiB list (L1) decodes; one byte more is refused", "ADVISORY_MAX_PAYLOAD = 2097152", "ADVISORY_MAX_PAYLOAD = 262144"),
    ("config: off by default (no URL until the target exists)", '"advisory_list_urls": [],', '"advisory_list_urls": ["https://briglia.dev/x"],'),
    ("a list published 37 h ago → stale alert", "        if age > max_age:", "        if False:"),
    ("a publication time 1 h in the future → alert", "        if published - now > ADVISORY_FUTURE_SLACK:", "        if False:"),
    ("unreadable: silent on the first run, alert on the second, reset by a valid observation", '            if rec["failures"] >= 2:', '            if rec["failures"] >= 1:'),
    ("unreadable: silent on the first run, alert on the second, reset by a valid observation", '        rec["failures"] = 0\n', '\n'),
    ("a non-200 answer with a valid-looking body counts as unreadable", "            if status != 200:", "            if False:"),
    ("decode: only a strict UTC timestamp; oversized envelope refused", '_ADVISORY_TIME_RE = re.compile(r"([0-9]{4})-([0-9]{2})-([0-9]{2})T([0-9]{2}):([0-9]{2}):([0-9]{2})Z")',
     '_ADVISORY_TIME_RE = re.compile(r"([0-9]{4})-([0-9]{2})-([0-9]{2})[T ]([0-9]{2}):([0-9]{2}):([0-9]{2})Z?")'),
    ("a null 'published' follows the two-failure unreadable policy (no watcher error)",
     "    m = _ADVISORY_TIME_RE.fullmatch(published) if isinstance(published, str) else None", "    m = _ADVISORY_TIME_RE.fullmatch(published)"),
    ("config: a non-https URL is a config finding", 'u.startswith("https://") for u in urls', 'u.startswith("http") for u in urls'),
]


def main():
    run_tests(load(SRC, "release_watch_real"))
    tmp = tempfile.mkdtemp(prefix="advisory-watch-")
    caught = 0
    try:
        src = open(SRC).read()
        for i, (name, old, new) in enumerate(BREAKS):
            if old not in src:
                check("break anchor present: " + name, False, old)
                continue
            for f in os.listdir(HERE):
                if f.endswith(".py"):
                    shutil.copy(os.path.join(HERE, f), tmp)
            if os.path.isdir(os.path.join(os.path.dirname(HERE), "py")):
                shutil.copytree(os.path.join(os.path.dirname(HERE), "py"), os.path.join(tmp, "py"), dirs_exist_ok=True)
            p = os.path.join(tmp, "release_watch_b%d.py" % i)
            open(p, "w").write(src.replace(old, new, 1))
            try:
                ok = run_tests(load(p, "release_watch_b%d" % i), only={name}).get(name) is False
            except Exception:  # noqa: BLE001
                ok = True
            caught += ok
            check("deliberate break caught: " + name, ok)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    print("\n%d passed, %d failed (%d/%d deliberate breaks caught)" % (passed, failed, caught, len(BREAKS)))
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
