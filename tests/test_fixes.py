#!/usr/bin/env python3
"""Fix-verification suite for davpn2fa critical hardening + Supabase removal.

Proves, by execution:
  1. PAM: OLD config accepts wrong TOTP (RED/vulnerable, for contrast);
     NEW shipped stack rejects wrong TOTP, accepts correct TOTP, keeps
     cert-only users working, denies malformed usernames, fails closed
     on damaged state.
  2. Webapp boot-guard: refuses to boot in insecure configs, boots in
     safe ones (local admin creds; no external auth service).
  3. Login: local admin credentials work; wrong creds rejected;
     open-redirect on ?next= neutralized.
  4. API: static bearer token enforced (constant-time); garbage/missing
     tokens rejected; valid token accepted.
  5. Profile builder refuses to emit YOUR_SERVER_IP profiles.
  6. SQLite audit log records events in every mode; dashboard-shaped.

Run from anywhere. Exit 0 = all green.
"""
import os
import subprocess
import sys
import shutil
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(HERE)
PASS = FAIL = 0


def check(name, cond, detail=""):
    global PASS, FAIL
    if cond:
        PASS += 1
        print(f"  PASS  {name} {detail}")
    else:
        FAIL += 1
        print(f"  FAIL  {name} {detail}")


# ── 1. PAM red/green (live PAM stack, container-exact layout) ───────────────
print("[1] PAM 2FA enforcement (live PAM stack, non-system VPN users)")
import pam
import pyotp

DATA = "/etc/openvpn/data"
os.system(f"rm -rf {DATA} && mkdir -p {DATA}/users/vpn_alice")

secret = pyotp.random_base32()
ga = f"{DATA}/users/vpn_alice/.google_authenticator"
with open(ga, "w") as f:
    f.write(secret + "\n")
    f.write('" RATE_LIMIT 3 30\n')
    f.write('" WINDOW_SIZE 3\n')
    f.write('" DISALLOW_REUSE\n')
    f.write('" TOTP_AUTH\n')
os.system(f"chmod 600 {ga}")
# vpn_certonly: NO user dir (add_user invariant: dir only when TOTP enabled)

HELPER = "/usr/local/bin/vpn-pam-helper"
open(HELPER, "w").write(open(f"{REPO}/scripts/vpn-pam-helper.sh").read())
os.chmod(HELPER, 0o755)

NEW_STACK = (
    "auth [success=bad default=ignore] pam_exec.so quiet /usr/local/bin/vpn-pam-helper check-username\n"
    "auth [success=done default=ignore] pam_exec.so quiet /usr/local/bin/vpn-pam-helper has-secret\n"
    "auth required pam_google_authenticator.so "
    f"secret={DATA}/users/${{USER}}/.google_authenticator "
    "user=root no_strict_owner noskewadj no_increment_hotp\n"
    "account required pam_permit.so\n"
)
OLD_STACK = (  # as shipped at 16273b8 — for RED contrast
    "auth sufficient pam_google_authenticator.so "
    f"secret={DATA}/users/${{USER}}/.google_authenticator "
    "nullok noskewadj no_increment_hotp\n"
    "auth sufficient pam_permit.so\n"
    "account required pam_permit.so\n"
)
open("/etc/pam.d/davpn2fa_new", "w").write(NEW_STACK)
open("/etc/pam.d/davpn2fa_old", "w").write(OLD_STACK)

p = pam.pam()
good = pyotp.TOTP(secret).now()
bad = "000000" if good != "000000" else "111111"

r = p.authenticate("vpn_alice", bad, service="davpn2fa_old")
check("OLD shipped stack accepts WRONG TOTP (the vulnerability)", r, f"({p.code})")
r = p.authenticate("vpn_alice", bad, service="davpn2fa_new")
check("NEW stack REJECTS wrong TOTP", not r, f"({p.code})")
r = p.authenticate("vpn_alice", good, service="davpn2fa_new")
check("NEW stack ACCEPTS correct TOTP", r, f"({p.code})")
r = p.authenticate("vpn_certonly", "any", service="davpn2fa_new")
check("NEW stack keeps cert-only users working (no dir, no prompt)", r, f"({p.code})")
r = p.authenticate("../../etc/vpn_x", "any", service="davpn2fa_new")
check("NEW stack denies malformed/traversal usernames", not r, f"({p.code})")
r = p.authenticate("", "any", service="davpn2fa_new")
check("NEW stack denies empty usernames", not r, f"({p.code})")
os.remove(ga)
r = p.authenticate("vpn_alice", "any", service="davpn2fa_new")
check("NEW stack fails CLOSED on damaged state (dir present, secret gone)",
      not r, f"({p.code})")
os.system(f"rm -rf {DATA}")
for svc in ("davpn2fa_new", "davpn2fa_old"):
    os.remove(f"/etc/pam.d/{svc}")

# ── 2. Boot-guard matrix (local admin creds) ─────────────────────────────────
print("[2] Webapp boot-guard (fail-loud config validation)")
STRONG = "a" * 64
HASH = "scrypt:32768:8:1$salt$beef" * 1  # any non-empty hash string works for boot
TOKEN = "b" * 64

def try_boot(env, expect_boot, name):
    e = dict(os.environ)
    e.update({
        "FLASK_SECRET_KEY": "", "AUTH_DISABLED": "0",
        "ADMIN_EMAIL": "admin", "ADMIN_PASSWORD_HASH": "",
        "API_TOKEN": "", "OPENVPN_DATA_DIR": tempfile.mkdtemp(prefix="davpn2fa-boot-"),
        "MAX_VPN_USERS": "0",
    })
    e.update(env)
    code = (
        "import sys; sys.path.insert(0, 'webapp');"
        "import app as _a; print('BOOTED')"
    )
    r = subprocess.run([sys.executable, "-c", code], cwd=REPO, env=e,
                       capture_output=True, text=True, timeout=120)
    booted = "BOOTED" in r.stdout
    check(name, booted == expect_boot,
          f"(booted={booted}, exit={r.returncode})")
    return booted

try_boot({"AUTH_DISABLED": "0", "ADMIN_PASSWORD_HASH": "", "API_TOKEN": "",
          "FLASK_SECRET_KEY": STRONG},
         False, "auth ON + missing creds            -> refuses to boot")
try_boot({"AUTH_DISABLED": "0", "ADMIN_PASSWORD_HASH": "scrypt:32768:8:1", "API_TOKEN": TOKEN,
          "FLASK_SECRET_KEY": STRONG},
         False, "auth ON + '$'-mangled hash         -> refuses to boot (compose interpolation guard)")
try_boot({"AUTH_DISABLED": "0", "ADMIN_PASSWORD_HASH": HASH, "API_TOKEN": TOKEN,
          "FLASK_SECRET_KEY": "change-me-in-production"},
         False, "auth ON + known default secret     -> refuses to boot")
b_ok = try_boot({"AUTH_DISABLED": "0", "ADMIN_PASSWORD_HASH": HASH,
                 "API_TOKEN": TOKEN, "FLASK_SECRET_KEY": STRONG},
                True, "auth ON + full creds + strong key   -> boots")
try_boot({"AUTH_DISABLED": "1", "ADMIN_PASSWORD_HASH": "", "API_TOKEN": "",
          "FLASK_SECRET_KEY": ""},
         True, "auth OFF (trusted net) + no key    -> boots w/ ephemeral key")
try_boot({"AUTH_DISABLED": "0", "ADMIN_PASSWORD_HASH": HASH, "API_TOKEN": TOKEN,
          "FLASK_SECRET_KEY": STRONG, "MAX_VPN_USERS": "not-a-number"},
         False, "invalid MAX_VPN_USERS            -> refuses to boot")

# ── 3/4. Login + API with local auth (in-process test client) ────────────────
print("[3] Login flow and API bearer-token auth")
if b_ok:
    e = dict(os.environ)
    e.update({"AUTH_DISABLED": "0",
              "ADMIN_EMAIL": "admin@example.com",
              "ADMIN_PASSWORD_HASH": HASH,
              "API_TOKEN": TOKEN,
              "FLASK_SECRET_KEY": STRONG,
              "OPENVPN_DATA_DIR": tempfile.mkdtemp(prefix="davpn2fa-web-")})
    for m in [k for k in sys.modules if k in ("app", "api", "lib.vpn", "lib.audit")]:
        del sys.modules[m]
    os.environ.update({k: str(v) for k, v in e.items()})
    old_path = os.getcwd()
    os.chdir(f"{REPO}/webapp")
    sys.path.insert(0, os.getcwd())
    from werkzeug.security import generate_password_hash
    REAL_HASH = generate_password_hash("correct-horse")
    os.environ["ADMIN_PASSWORD_HASH"] = REAL_HASH

    for m in [k for k in sys.modules if k in ("app", "api", "lib.vpn", "lib.audit")]:
        del sys.modules[m]
    import app as appmod
    client = appmod.app.test_client()

    r = client.post("/login", data={"email": "admin@example.com",
                                    "password": "wrong-pass"},
                    follow_redirects=False)
    check("login with WRONG password rejected",
          r.status_code == 200 and "Invalid email or password" in r.get_data(as_text=True))

    r = client.post("/login", data={"email": "admin@example.com",
                                    "password": "correct-horse"},
                    follow_redirects=False)
    check("login with CORRECT creds -> dashboard redirect",
          r.headers.get("Location", "").endswith("/dashboard"),
          f"(Location={r.headers.get('Location')})")

    r = client.post("/login?next=https://evil.com",
                    data={"email": "admin@example.com",
                          "password": "correct-horse"},
                    follow_redirects=False)
    loc = r.headers.get("Location", "")
    check("open redirect neutralized (evil next -> dashboard)",
          "evil.com" not in loc and loc.endswith("/dashboard"), f"(Location={loc})")
    for evil_next in ("//evil.com", "//evil.com:8080/x", "/\\evil.com"):
        r = client.post(f"/login?next={evil_next}",
                        data={"email": "admin@example.com",
                              "password": "correct-horse"},
                        follow_redirects=False)
        loc = r.headers.get("Location", "")
        check(f"open redirect neutralized ({evil_next})",
              "evil.com" not in loc and loc.endswith("/dashboard"),
              f"(Location={loc})")

    # non-ASCII credentials must not 500 (compare_digest TypeError guard)
    # NOTE: fresh client — the probes above left this client logged in,
    # and login() short-circuits to a 302 for an authenticated session.
    fresh = appmod.app.test_client()
    r = fresh.post("/login", data={"email": "àdmin@example.com",
                                   "password": "correct-horse"},
                   follow_redirects=False)
    check("non-ASCII login handled without 500",
          r.status_code == 200, f"(status={r.status_code})")

    # CLI-invariant probe: add-user.sh --no-totp must NOT create the user dir
    print("[4b] CLI add-user --no-totp honors the PAM dir invariant")
    env = os.environ.copy()
    env["OPENVPN_DATA_DIR"] = tempfile.mkdtemp(prefix="davpn2fa-cli-")
    # simulate the script's guard without easyrsa: extract the mkdir block
    # by running the script in a dry-run mode (bash with stubbed easyrsa)
    stub_dir = tempfile.mkdtemp(prefix="davpn2fa-stub-")
    stub_easyrsa = os.path.join(stub_dir, "easyrsa")
    open(stub_easyrsa, "w").write("#!/bin/sh\nexit 0\n")
    os.chmod(stub_easyrsa, 0o755)
    data = env["OPENVPN_DATA_DIR"]
    os.makedirs(f"{data}/pki", exist_ok=True)
    open(f"{data}/pki/ca.crt", "w").write("x")
    open(f"{data}/pki/issued", "w").close() if False else None
    os.makedirs(f"{data}/pki/issued", exist_ok=True)
    open(f"{data}/pki/ta.key", "w").write("x")
    env["PATH"] = f"{stub_dir}:{env['PATH']}"
    env["OPENVPN_SERVER_IP"] = "1.2.3.4"
    # stub openssl/qrencode/google-authenticator/curl as needed
    for tool in ("openssl", "qrencode", "google-authenticator"):
        stub = os.path.join(stub_dir, tool)
        open(stub, "w").write("#!/bin/sh\nexit 0\n")
        os.chmod(stub, 0o755)

    r = subprocess.run(
        ["bash", f"{REPO}/scripts/add-user.sh", "cliuser", "--no-totp",
         "--server-ip", "1.2.3.4"],
        env=env, capture_output=True, text=True, timeout=60,
    )
    dir_absent = not os.path.exists(f"{data}/users/cliuser")
    check("add-user.sh --no-totp leaves NO user dir (PAM invariant)",
          dir_absent, f"(exit={r.returncode}, dir_absent={dir_absent})")

    # ── 4c. Official branding on the login page ──────────────────────────
    print("[4c] Login branding uses the official davpn2fa mark")
    brand_client = appmod.app.test_client()
    brand_body = brand_client.get("/login").get_data(as_text=True)
    check(
        "login renders the official logo image",
        '<img src="/static/logo.svg"' in brand_body
        and 'alt="davpn2fa"' in brand_body,
    )
    check(
        "login is branded davpn2fa, not the generic OpenVPN Manager",
        "davpn2fa" in brand_body and "OpenVPN Manager" not in brand_body,
    )

    # ── 4d. VPN user quota (valid + expired count, revoked is free) ──────
    print("[4d] VPN user quota across webapp and API")
    import importlib
    from unittest.mock import patch

    vpn = importlib.import_module("lib.vpn")
    quota_dir = tempfile.mkdtemp(prefix="davpn2fa-quota-")
    quota_pki = os.path.join(quota_dir, "pki")
    os.makedirs(os.path.join(quota_pki, "issued"), exist_ok=True)
    os.makedirs(os.path.join(quota_pki, "private"), exist_ok=True)
    open(f"{quota_pki}/ca.crt", "w").write("ca")
    open(f"{quota_pki}/ta.key", "w").write("ta")
    with open(f"{quota_pki}/index.txt", "w") as fh:
        for status, cn in (
            ("V", "alice"),
            ("E", "bob"),
            ("R", "carol"),
            ("V", "server"),
            ("V", "OpenVPN-CA"),
        ):
            fh.write(f"{status}\t260101000000Z\t\t01\tunknown\t/CN={cn}\n")

    old_data, old_pki = vpn.DATA_DIR, vpn.PKI_DIR
    vpn.DATA_DIR, vpn.PKI_DIR = quota_dir, quota_pki
    calls = []

    def fake_run(*args, **kwargs):
        calls.append(args)
        class Result:
            returncode = 0
            stdout = b""
            stderr = b""
        return Result()

    def quota_add(username="newuser"):
        with patch.object(vpn.subprocess, "run", side_effect=fake_run), \
             patch.object(vpn, "_build_client_profile", lambda *a, **k: None), \
             patch.object(vpn, "get_totp_uri", lambda *a, **k: None):
            return vpn.add_user(username, "1.2.3.4", require_totp=False)

    try:
        os.environ["MAX_VPN_USERS"] = "2"
        try:
            quota_add()
            blocked = False
        except Exception as exc:
            blocked = exc.__class__.__name__ == "UserLimitError"
        check("valid + expired users count toward the limit", blocked)

        os.environ["MAX_VPN_USERS"] = "3"
        try:
            quota_add()
            allowed = True
        except Exception:
            allowed = False
        check("revoked users do not count toward the limit", allowed)

        os.environ["MAX_VPN_USERS"] = "0"
        try:
            quota_add()
            unlimited = True
        except Exception:
            unlimited = False
        check("MAX_VPN_USERS=0 keeps the appliance unlimited", unlimited)

        quota = getattr(vpn, "user_quota", lambda: {})()
        check(
            "quota snapshot reports used and limit",
            quota.get("used") == 2 and quota.get("limit") == 0,
            f"(quota={quota})",
        )

        api_module = importlib.import_module("api")
        limit_exc = getattr(vpn, "UserLimitError", None)
        api_client = appmod.app.test_client()
        if limit_exc is None:
            check("API maps quota exhaustion to 409", False,
                  "(UserLimitError missing)")
        else:
            with patch.object(api_module, "pki_initialized", lambda: True), \
                 patch.object(api_module, "add_user",
                              side_effect=limit_exc("user limit reached")):
                r = api_client.post(
                    "/api/v1/users",
                    json={"username": "newuser"},
                    headers={"Authorization": f"Bearer {TOKEN}"},
                )
            check("API maps quota exhaustion to 409", r.status_code == 409,
                  f"(status={r.status_code})")
    finally:
        vpn.DATA_DIR, vpn.PKI_DIR = old_data, old_pki
        os.environ.pop("MAX_VPN_USERS", None)

    # CLI path must enforce the same limit before creating artifacts.
    cli_data = "/etc/openvpn/data"
    shutil.rmtree(cli_data, ignore_errors=True)
    os.makedirs(f"{cli_data}/pki/issued", exist_ok=True)
    open(f"{cli_data}/pki/ca.crt", "w").write("ca")
    with open(f"{cli_data}/pki/index.txt", "w") as fh:
        fh.write("V\t260101000000Z\t\t01\tunknown\t/CN=alice\n")
        fh.write("E\t260101000000Z\t\t02\tunknown\t/CN=bob\n")
    cli_env = os.environ.copy()
    cli_env["MAX_VPN_USERS"] = "2"
    cli_env["OPENVPN_DATA_DIR"] = cli_data
    r = subprocess.run(
        ["bash", f"{REPO}/scripts/add-user.sh", "cliuser", "--no-totp",
         "--server-ip", "1.2.3.4"],
        env=cli_env, capture_output=True, text=True, timeout=60,
    )
    cli_output = (r.stdout + r.stderr).lower()
    check(
        "add-user.sh refuses to exceed the user limit",
        r.returncode != 0 and "limit" in cli_output,
        f"(exit={r.returncode}, output={cli_output[-120:]})",
    )
    shutil.rmtree(cli_data, ignore_errors=True)

    # unauthenticated UI access redirected to login
    anon = appmod.app.test_client()
    r = anon.get("/users", follow_redirects=False)
    check("unauthenticated /users -> login redirect", r.status_code == 302)

    # API auth
    r = anon.get("/api/v1/status")
    check("API rejects missing token", r.status_code == 401, f"(status={r.status_code})")
    r = anon.get("/api/v1/status", headers={"Authorization": "Bearer garbage"})
    check("API rejects garbage token", r.status_code == 401, f"(status={r.status_code})")
    r = anon.get("/api/v1/status",
                 headers={"Authorization": "Bearer café-à-go-go"})
    check("API rejects non-ASCII token without 500",
          r.status_code == 401, f"(status={r.status_code})")
    r = anon.get("/api/v1/status", headers={"Authorization": f"Bearer {TOKEN}"})
    check("API accepts valid token", r.status_code == 200, f"(status={r.status_code})")

    # ── 6. Audit log (SQLite, all modes) ─────────────────────────────────────
    print("[6] SQLite audit log records events in every mode")
    from lib import audit as audit_mod
    audit_mod.log_event("user_added", target_user="vpn_alice",
                        details={"source": "test"}, admin_email="admin@example.com")
    events = audit_mod.recent_events(limit=50)
    newest = events[0] if events else {}
    check("audit event recorded and retrievable",
          newest.get("action") == "user_added"
          and newest.get("target_user") == "vpn_alice"
          and newest.get("admin_email") == "admin@example.com",
          f"(newest={newest.get('action')}, total={len(events)})")
    check("audit event shape matches dashboard template keys",
          all(k in events[0] for k in ("admin_email", "action", "target_user", "created_at")))
    check("created_at is an ISO string the template can slice",
          isinstance(events[0]["created_at"], str) and "T" in events[0]["created_at"])
    os.chdir(old_path)
else:
    check("booted app available for web tests", False)

# ── 5. Profile builder honesty ───────────────────────────────────────────────
print("[5] Client profile builder honesty")
os.environ["OPENVPN_DATA_DIR"] = tempfile.mkdtemp(prefix="davpn2fa-pkitest-")
sys.path.insert(0, f"{REPO}/webapp")
for m in [k for k in sys.modules if k.startswith("lib")]:
    del sys.modules[m]
import lib.vpn as vpn
try:
    vpn._build_client_profile("tester", None)  # no server_ip, no env var
    check("profile builder refuses YOUR_SERVER_IP fallback", False)
except ValueError as e:
    check("profile builder refuses YOUR_SERVER_IP fallback", True, f"({e})")



# ── 10. list-users --json (davpn2fa-fleet consumes this surface) ─────────────
print("[10] list-users --json for API consumers")
import json as _json
import subprocess as _sp
import tempfile as _tempfile

with _tempfile.TemporaryDirectory() as td:
    # replicate the container-exact layout: pki index + one TOTP user
    pki = os.path.join(td, "pki")
    os.makedirs(pki)
    idx = os.path.join(pki, "index.txt")
    # REAL easy-rsa order: status, expiry, revocation(empty), serial,
    # FILENAME("unknown"), subject — the server cert line MUST be
    # filtered out (live fleet regression: every row showed "unknown")
    with open(idx, "w") as fh:
        fh.write("V\t280308120000Z\t\t5B8A9C2E\tunknown\t/CN=server\n")
        fh.write("V\t260101000000Z\t\t5B8A9C2F\tunknown\t/CN=alice\n")
    users_dir = os.path.join(td, "users", "alice")
    os.makedirs(users_dir)
    with open(os.path.join(users_dir, ".google_authenticator"), "w") as fh:
        fh.write("SECRETSEED2345\n")

    # the script hardcodes /etc/openvpn/data — run it with the layout
    # bind-replicated through a PATH-stubbed wrapper that rewrites DATA_DIR
    wrapper = os.path.join(td, "list-users")
    with open(wrapper, "w") as fh:
        fh.write(
            "#!/bin/sh\n"
            f"sed 's|/etc/openvpn/data|{td}|g' "
            f"'{REPO}/scripts/list-users.sh' > {td}/lu.sh\n"
            f"bash {td}/lu.sh \"$@\"\n"
        )
    os.chmod(wrapper, 0o755)

    r = _sp.run(["bash", wrapper, "--json"], capture_output=True, text=True)
    try:
        rows = _json.loads(r.stdout)
    except _json.JSONDecodeError:
        check("list-users --json emits valid JSON", False, r.stdout[:120])
    else:
        check("list-users --json parses as array", isinstance(rows, list),
              f"{len(rows)} rows")
        check("list-users --json carries the TOTP user",
              bool(rows) and any(r.get("username") == "alice"
                                 and r.get("totp") == "configured"
                                 for r in rows), rows)
        check("list-users --json filters the server cert",
              all(r.get("username") not in ("server", "unknown", "")
                  for r in rows), rows)

    # human table still works (no flag)
    r2 = _sp.run(["bash", wrapper], capture_output=True, text=True)
    check("list-users human table unchanged", "USERNAME" in r2.stdout and
          "alice" in r2.stdout, r2.stdout[:80])


print(f"\n==== RESULT: {PASS} passed, {FAIL} failed ====")
sys.exit(1 if FAIL else 0)


# ── 10. list-users --json (davpn2fa-fleet consumes this surface) ─────────────
print("[10] list-users --json for API consumers")
import json as _json
import subprocess as _sp
import tempfile as _tempfile

with _tempfile.TemporaryDirectory() as td:
    # replicate the container-exact layout: pki index + one TOTP user
    pki = os.path.join(td, "pki")
    os.makedirs(pki)
    idx = os.path.join(pki, "index.txt")
    with open(idx, "w") as fh:
        fh.write("V\t260101000000Z\t\tunknown\t/CN=alice\n")
    users_dir = os.path.join(td, "users", "alice")
    os.makedirs(users_dir)
    with open(os.path.join(users_dir, ".google_authenticator"), "w") as fh:
        fh.write("SECRETSEED2345\n")

    # the script hardcodes /etc/openvpn/data — run it with the layout
    # bind-replicated through a PATH-stubbed wrapper that rewrites DATA_DIR
    wrapper = os.path.join(td, "list-users")
    with open(wrapper, "w") as fh:
        fh.write(
            "#!/bin/sh\n"
            f"sed 's|/etc/openvpn/data|{td}|g' "
            f"'{REPO}/scripts/list-users.sh' > {td}/lu.sh\n"
            f"bash {td}/lu.sh \"$@\"\n"
        )
    os.chmod(wrapper, 0o755)

    r = _sp.run(["bash", wrapper, "--json"], capture_output=True, text=True)
    try:
        rows = _json.loads(r.stdout)
    except _json.JSONDecodeError:
        check("list-users --json emits valid JSON", False, r.stdout[:120])
    else:
        check("list-users --json parses as array", isinstance(rows, list),
              f"{len(rows)} rows")
        check("list-users --json carries the TOTP user",
              bool(rows) and rows[0].get("username") == "alice"
              and rows[0].get("totp") == "configured", rows)

    # human table still works (no flag)
    r2 = _sp.run(["bash", wrapper], capture_output=True, text=True)
    check("list-users human table unchanged", "USERNAME" in r2.stdout and
          "alice" in r2.stdout, r2.stdout[:80])
