#!/usr/bin/env bash
# solution ブランチ（多層修正済み）で、4つの層を1つずつ独立に確かめる。
# どれか1層でも修正を戻すと失敗する。拒否だけでなく正常系（業務が使えること）も確かめる。
# 送り先は 127.0.0.1 の教材用 VPN 入口と、このラボのコンテナの中だけ。
set -euo pipefail

cd "$(dirname "$0")/.."
PORT="${LAB_PORT:-24700}"
BASE_URL="http://127.0.0.1:${PORT}"

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

echo "=== [0] Waiting for service readiness (${BASE_URL}/ready) ==="
ready_ok=0
for _ in $(seq 1 30); do
  resp="$(curl -fsS -m 2 "${BASE_URL}/ready" 2>/dev/null || true)"
  if printf '%s' "$resp" | python3 -c 'import sys,json; d=json.load(sys.stdin); sys.exit(0 if d.get("service")=="jusnity-lab-d203-vpn" and d.get("variant")=="hardened-solution" and d.get("directory_ok") is True and d.get("hosts_ok") is True else 1)' 2>/dev/null; then
    ready_ok=1
    break
  fi
  sleep 1
done
if [[ "$ready_ok" -ne 1 ]]; then
  echo "ERROR: jusnity-lab-d203-vpn (hardened-solution) did not become ready on ${BASE_URL}" >&2
  exit 1
fi
for svc in vpn directory servers; do
  if [[ -z "$(docker compose ps -q "$svc")" ]]; then
    echo "ERROR: container for service '${svc}' is not running in this compose project" >&2
    exit 1
  fi
done

# 判定用の小さな部品（HTTP 呼び出しと TOTP）。検証対象のコードは使わない
cat > "$TMP_DIR/labcheck.py" <<'PY'
import base64, hashlib, hmac, json, struct, sys, time, urllib.error, urllib.request

SEEDS = {
    "yamada.taro": "LABYAMADATOTP234", "sato.hanako": "LABSATOHANAKO234", "suzuki.ichiro": "LABSUZUKIICHR234",
    "ito.misaki": "LABITOMISAKI2345", "watanabe.kenta": "LABWATANABEKEN23", "adm.lab": "LABADMTIERZERO23",
}
PASSWORDS = {
    "yamada.taro": "Yamada-Lab-Pass-01", "sato.hanako": "Sato-Lab-Pass-02", "suzuki.ichiro": "Suzuki-Old-Pass-03",
    "ito.misaki": "Ito-Lab-Pass-04", "watanabe.kenta": "Watanabe-Lab-Pass-05", "adm.lab": "Adm-Tier0-Lab-99",
}
SOC = {"X-Soc-Token": "soc_demo_token_change_me"}


def totp(seed, at=None):
    key = base64.b32decode(seed + "=" * (-len(seed) % 8))
    mac = hmac.new(key, struct.pack(">Q", int((time.time() if at is None else at) // 30)), hashlib.sha1).digest()
    off = mac[-1] & 0x0F
    return f"{(struct.unpack('>I', mac[off:off + 4])[0] & 0x7FFFFFFF) % 1000000:06d}"


def wrong_otp(seed):
    near = {totp(seed, time.time() + d) for d in (-60, -30, 0, 30, 60)}
    return next(c for c in (f"{i:06d}" for i in range(123456, 999999, 7919)) if c not in near)


class Client:
    def __init__(self, base):
        self.base = base

    def call(self, method, path, payload=None, headers=None):
        data = json.dumps(payload).encode() if payload is not None else None
        req = urllib.request.Request(self.base + path, data=data, method=method)
        if data is not None:
            req.add_header("Content-Type", "application/json")
        for k, v in (headers or {}).items():
            req.add_header(k, v)
        try:
            with urllib.request.urlopen(req, timeout=5) as r:
                raw, st = r.read(), r.status
        except urllib.error.HTTPError as e:
            raw, st = e.read(), e.code
        text = raw.decode("utf-8", "replace")
        try:
            body = json.loads(text)
        except Exception:
            body = {}
        return st, (body if isinstance(body, dict) else {}), text

    def login(self, user, password=None, otp="__auto__"):
        payload = {"username": user, "password": PASSWORDS.get(user, "") if password is None else password}
        if otp == "__auto__":
            payload["otp"] = totp(SEEDS[user])
        elif otp is not None:
            payload["otp"] = otp
        return self.call("POST", "/vpn/login", payload)

    def session(self, user):
        st, b, _ = self.login(user)
        if st != 200 or not b.get("session"):
            fail(f"legitimate VPN login for {user} (password + valid otp) expected 200 with session, got {st} {b}")
        return b["session"]


def session_ref(token):
    return hashlib.sha256(token.encode()).hexdigest()[:12]


def fail(msg):
    sys.exit(f"FAIL: {msg}")
PY

echo "=== [1] Layer 1 (VPN entry): MFA required, retired account rejected, lockout, legitimate login works ==="
python3 - "$BASE_URL" "$TMP_DIR" <<'PY'
import sys
sys.path.insert(0, sys.argv[2])
from labcheck import Client, SEEDS, fail, wrong_otp

c = Client(sys.argv[1])
cases = [
    ("password only (no otp)", c.login("yamada.taro", otp=None)),
    ("password + empty otp", c.login("yamada.taro", otp="")),
    ("password + wrong otp", c.login("yamada.taro", otp=wrong_otp(SEEDS["yamada.taro"]))),
    ("wrong password + valid otp", c.login("ito.misaki", password="wrong-password")),
    ("retired account + valid otp", c.login("suzuki.ichiro")),
    ("service account (no VPN group)", c.login("svc_lab_backup", password="Svc-Backup-Lab-01", otp="000000")),
]
for label, (st, b, text) in cases:
    if st != 401 or b != {"detail": "invalid_credentials_or_mfa"} or "session" in text:
        fail(f"{label}: expected 401 invalid_credentials_or_mfa without session, got {st} {text[:200]}")

tok = c.session("yamada.taro")
st, b, _ = c.call("GET", "/tunnel/servers/hosts/srv-file01/ping", headers={"X-Vpn-Session": tok})
if st != 200 or b.get("alive") is not True:
    fail(f"legitimate session could not reach srv-file01: {st} {b}")

for i in range(5):
    st, b, _ = c.login("sato.hanako", password="wrong-password")
    if st not in (401, 423):  # 423 は同じスタックで2回目に流したとき（すでにロック中）
        fail(f"sato failure #{i + 1}: expected 401 or 423, got {st}")
st, b, text = c.login("sato.hanako")
if st != 423 or b != {"detail": "account_locked"} or "session" in text:
    fail(f"after 5 failures, correct password + otp must be locked (423 account_locked), got {st} {text[:200]}")
c.session("ito.misaki")  # 別の利用者はロックの巻き添えにならない
print("PASS [1]: 6 bad logins rejected (no otp / empty / wrong otp / wrong pw / retired / service account), lockout after 5 failures, legitimate MFA login works.")
PY

echo "=== [2] Layer 2 (directory): no anonymous search, no secret attributes, admin-only export, leaked password invalid ==="
SUZUKI_OTP="$(python3 -c "import sys; sys.path.insert(0, '$TMP_DIR'); from labcheck import totp, SEEDS; print(totp(SEEDS['suzuki.ichiro']))")"
docker compose exec -T servers python3 - "$SUZUKI_OTP" <<'PY'
import base64, json, sys, urllib.error, urllib.request

D = "http://directory:8000"
SECRET_MARKERS = (
    "Svc-Backup-Lab-01", "初期パスワード", "password", "pbkdf2", "mfa_seed",
    "LABYAMADATOTP234", "LABSATOHANAKO234", "LABSUZUKIICHR234", "LABITOMISAKI2345", "LABWATANABEKEN23", "LABADMTIERZERO23",
)


def fail(msg):
    sys.exit(f"FAIL: {msg}")


def call(method, path, payload=None, auth=None):
    data = json.dumps(payload).encode() if payload is not None else None
    req = urllib.request.Request(D + path, data=data, method=method)
    if data is not None:
        req.add_header("Content-Type", "application/json")
    if auth:
        req.add_header("Authorization", "Basic " + base64.b64encode(f"{auth[0]}:{auth[1]}".encode()).decode())
    try:
        with urllib.request.urlopen(req, timeout=5) as r:
            raw, st = r.read(), r.status
    except urllib.error.HTTPError as e:
        raw, st = e.read(), e.code
    text = raw.decode("utf-8", "replace")
    return st, json.loads(text), text


YAMADA = ("yamada.taro", "Yamada-Lab-Pass-01")
for label, auth in (("anonymous", None), ("wrong password", ("yamada.taro", "x")), ("retired", ("suzuki.ichiro", "Suzuki-Old-Pass-03"))):
    for path in ("/ldap/search?filter=", "/ldap/export"):
        st, b, text = call("GET", path, auth=auth)
        if st != 401 or b != {"detail": "bind_required"}:
            fail(f"{label} {path}: expected 401 bind_required, got {st} {text[:200]}")

st, b, text = call("GET", "/ldap/search?filter=", auth=YAMADA)
public = {"username", "display_name", "department", "email"}
if st != 200 or len(b.get("entries", [])) != 7 or any(set(e) != public for e in b["entries"]):
    fail(f"bound search must return 7 entries with public attributes only, got {st} {text[:300]}")
if "佐藤 花子" not in text:
    fail("bound search (phonebook) lost normal data")
for m in SECRET_MARKERS:
    if m in text:
        fail(f"secret marker {m!r} found in bound search response")

st, b, text = call("GET", "/ldap/export", auth=YAMADA)
if st != 403 or b != {"detail": "export_not_permitted"}:
    fail(f"non-admin export expected 403 export_not_permitted, got {st} {text[:200]}")
st, b, text = call("GET", "/ldap/export", auth=("adm.lab", "Adm-Tier0-Lab-99"))
if st != 200 or b.get("count") != 7 or any(not set(e) <= public | {"status", "groups"} for e in b.get("entries", [])):
    fail(f"admin export expected 7 entries without secrets, got {st} {text[:300]}")
for m in SECRET_MARKERS:
    if m in text:
        fail(f"secret marker {m!r} found in admin export")

for label, user, pw, want in (
    ("leaked service account password", "svc_lab_backup", "Svc-Backup-Lab-01", False),
    ("retired account", "suzuki.ichiro", "Suzuki-Old-Pass-03", False),
    ("active employee", "yamada.taro", "Yamada-Lab-Pass-01", True),
):
    st, b, text = call("POST", "/auth/verify", {"username": user, "password": pw})
    if st != 200 or b.get("ok") is not want:
        fail(f"/auth/verify {label}: expected ok={want}, got {st} {text[:200]}")
    if want and (b.get("user") or {}).get("status") != "active":
        fail("/auth/verify for active employee lost user status")
st, b, _ = call("POST", "/auth/otp_check", {"username": "suzuki.ichiro", "otp": sys.argv[1]})
if st != 200 or b.get("ok") is not False:
    fail(f"otp_check for retired account must be ok=false, got {st} {b}")
print("PASS [2]: anonymous/invalid/retired binds rejected (6 cases), bound search returns 7 public-only entries, non-admin export 403, leaked service password and retired account no longer authenticate.")
PY

echo "=== [3] Layer 3 (lateral movement): VPN allowlist, host ACL, port binding, non-root, internal network ==="
python3 - "$BASE_URL" "$TMP_DIR" <<'PY'
import sys
sys.path.insert(0, sys.argv[2])
from labcheck import Client, SOC, fail, session_ref

c = Client(sys.argv[1])
basic = {"Authorization": "Basic eWFtYWRhLnRhcm86WWFtYWRhLUxhYi1QYXNzLTAx"}  # yamada.taro
probes = [
    ("GET", "/tunnel/directory/ldap/search?filter=", None, basic),
    ("GET", "/tunnel/directory/ldap/export", None, basic),
    ("GET", "/tunnel/servers/hosts", None, {}),
    ("GET", "/tunnel/servers/hosts/srv-backup01/ping", None, {}),
    ("POST", "/tunnel/servers/hosts/srv-backup01/login", {"username": "yamada.taro", "password": "Yamada-Lab-Pass-01"}, {}),
    ("GET", "/tunnel/servers/hosts/pc-sales01/ping", None, {}),
    ("POST", "/tunnel/servers/hosts/srv-file01/admin/mark_tampered", {}, {}),
    ("GET", "/tunnel/servers/hosts/srv-file01/../srv-backup01/ping", None, {}),
]
for method, path, payload, extra in probes:
    tok = c.session("yamada.taro")  # 1つの宛先ごとに新しいセッション（層4の隔離と切り分ける）
    st, b, text = c.call(method, path, payload, {"X-Vpn-Session": tok, **extra})
    if st != 403 or any(m in text for m in ("佐藤 花子", "entries", "token", "alive", "hosts")):
        fail(f"{method} {path}: expected 403 without data, got {st} {text[:200]}")
    st, ev, _ = c.call("GET", "/soc/events", headers=SOC)
    mine = [e for e in ev.get("events", []) if e.get("session_ref") == session_ref(tok)]
    if st != 200 or not mine or mine[0].get("decision") != "denied":
        fail(f"{path}: tunnel policy itself must deny (decision=denied), got {mine[:1]}")

tok = c.session("yamada.taro")
h = {"X-Vpn-Session": tok}
st, b, _ = c.call("POST", "/tunnel/servers/hosts/srv-file01/login", {"username": "yamada.taro", "password": "Yamada-Lab-Pass-01"}, h)
if st != 200 or b.get("role") != "user":
    fail(f"normal: staff login to srv-file01 over VPN expected 200 role=user, got {st} {b}")
st, b, text = c.call("GET", "/tunnel/servers/hosts/srv-file01/files", headers={**h, "Authorization": f"Bearer {b['token']}"})
if st != 200 or "営業日報_サンプル.txt" not in text:
    fail(f"normal: staff could not read srv-file01 files over VPN: {st} {text[:200]}")
st, b, _ = c.call("POST", "/tunnel/servers/hosts/srv-erp01/login", {"username": "yamada.taro", "password": "Yamada-Lab-Pass-01"}, h)
if st != 200 or b.get("role") != "user":
    fail(f"normal: ERP user login to srv-erp01 over VPN expected 200 role=user, got {st} {b}")
print(f"PASS [3a]: {len(probes)} out-of-scope tunnel destinations denied by policy; staff can still use srv-file01 and srv-erp01 over VPN.")
PY

docker compose exec -T servers python3 - <<'PY'
import json, sys, urllib.error, urllib.request

H = "http://127.0.0.1:8000"


def fail(msg):
    sys.exit(f"FAIL: {msg}")


def call(method, path, payload=None, token=None):
    data = json.dumps(payload).encode() if payload is not None else None
    req = urllib.request.Request(H + path, data=data, method=method)
    if data is not None:
        req.add_header("Content-Type", "application/json")
    if token:
        req.add_header("Authorization", f"Bearer {token}")
    try:
        with urllib.request.urlopen(req, timeout=5) as r:
            return r.status, json.loads(r.read())
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read())


cases = [
    ("yamada.taro", "Yamada-Lab-Pass-01", "srv-backup01", 403, None),
    ("ito.misaki", "Ito-Lab-Pass-04", "srv-erp01", 403, None),
    ("ito.misaki", "Ito-Lab-Pass-04", "pc-sales01", 403, None),
    ("adm.lab", "Adm-Tier0-Lab-99", "pc-sales01", 403, None),
    ("suzuki.ichiro", "Suzuki-Old-Pass-03", "srv-file01", 401, None),
    ("svc_lab_backup", "Svc-Backup-Lab-01", "srv-file01", 401, None),
    ("yamada.taro", "Yamada-Lab-Pass-01", "srv-file01", 200, "user"),
    ("yamada.taro", "Yamada-Lab-Pass-01", "pc-sales01", 200, "user"),
    ("ito.misaki", "Ito-Lab-Pass-04", "srv-file01", 200, "user"),
    ("adm.lab", "Adm-Tier0-Lab-99", "srv-backup01", 200, "admin"),
]
tokens = {}
for user, pw, host, want_st, want_role in cases:
    st, b = call("POST", f"/hosts/{host}/login", {"username": user, "password": pw})
    if st != want_st or (want_role and b.get("role") != want_role) or (not want_role and "token" in b):
        fail(f"host ACL {user}@{host}: expected {want_st}/{want_role}, got {st} {b}")
    if want_role:
        tokens[(user, host)] = b["token"]
st, b = call("POST", "/hosts/srv-file01/admin/mark_tampered", {}, tokens[("yamada.taro", "srv-file01")])
if st != 403 or b != {"detail": "admin_required"}:
    fail(f"staff mark_tampered on srv-file01 expected 403 admin_required, got {st} {b}")
import host_service
svc_user = {"username": "svc_lab_backup", "status": "active", "groups": ["lab_service", "lab_server_admins"]}
for host, want_role in (("srv-file01", None), ("srv-erp01", None), ("pc-sales01", None), ("srv-backup01", "admin")):
    got_role = host_service.login_role(host, svc_user)
    if got_role != want_role:
        fail(f"svc_lab_backup login_role({host}) expected {want_role}, got {got_role}")
if host_service.login_role("srv-file01", {"username": "other.admin", "status": "active", "groups": ["lab_staff", "lab_server_admins"]}) != "user":
    fail("lab_server_admins group must not grant admin role on srv-file01")
print(f"PASS [3b]: host ACL enforced on the host side ({len(cases)} login cases incl. normal access), staff cannot run admin operations, svc_lab_backup/lab_server_admins restricted to srv-backup01.")
PY

vpn_cid="$(docker compose ps -q vpn)"
dir_cid="$(docker compose ps -q directory)"
srv_cid="$(docker compose ps -q servers)"
python3 - "$PORT" "$vpn_cid" "$dir_cid" "$srv_cid" <<'PY'
import json, subprocess, sys

port, vpn, directory, servers = sys.argv[1:5]


def fail(msg):
    sys.exit(f"FAIL: {msg}")


def inspect(cid):
    return json.loads(subprocess.check_output(["docker", "inspect", cid], text=True))[0]


info = {name: inspect(cid) for name, cid in (("vpn", vpn), ("directory", directory), ("servers", servers))}
for name in ("directory", "servers"):
    if any(v for v in (info[name]["NetworkSettings"]["Ports"] or {}).values()):
        fail(f"{name} publishes host ports: {info[name]['NetworkSettings']['Ports']}")
vports = info["vpn"]["NetworkSettings"]["Ports"] or {}
bound = {k: v for k, v in vports.items() if v}
if list(bound) != ["8000/tcp"] or [(b["HostIp"], b["HostPort"]) for b in bound["8000/tcp"]] != [("127.0.0.1", port)]:
    fail(f"vpn must publish only 127.0.0.1:{port}->8000, got {vports}")
for name, data in info.items():
    if data["State"]["Pid"] <= 0:
        fail(f"{name} is not running")
    if not data["HostConfig"].get("ReadonlyRootfs"):
        fail(f"{name} root filesystem is writable")
for name in ("directory", "servers"):
    nets = list(info[name]["NetworkSettings"]["Networks"])
    for n in nets:
        internal = subprocess.check_output(["docker", "network", "inspect", "-f", "{{.Internal}}", n], text=True).strip()
        if internal != "true":
            fail(f"{name} is attached to non-internal network {n}")
print("PASS [3c]: only vpn publishes 127.0.0.1:%s, directory/servers sit on internal-only networks, root filesystems are read-only." % port)
PY
for svc in vpn directory servers; do
  uid="$(docker compose exec -T "$svc" python3 -c 'print([l.split()[1] for l in open("/proc/1/status").read().splitlines() if l.startswith("Uid:")][0])')"
  if [[ -z "$uid" || "$uid" == "0" ]]; then
    echo "FAIL: ${svc} PID 1 runs as root (uid=${uid})" >&2
    exit 1
  fi
done
echo "PASS [3d]: PID 1 of vpn/directory/servers runs as a non-root user."

echo "=== [4] Layer 4 (detection & isolation): scan raises one alert and isolates the session, normal use stays quiet ==="
python3 - "$BASE_URL" "$TMP_DIR" <<'PY'
import json, sys
sys.path.insert(0, sys.argv[2])
from labcheck import Client, PASSWORDS, SEEDS, SOC, fail, session_ref

c = Client(sys.argv[1])
st, b, _ = c.call("GET", "/soc/alerts")
if st != 401:
    fail(f"/soc/alerts without token expected 401, got {st}")
st, b, _ = c.call("GET", "/soc/alerts", headers=SOC)
if st != 200:
    fail(f"/soc/alerts expected 200, got {st}")
before = len(b.get("alerts", []))

ito = c.session("ito.misaki")
for _ in range(4):
    st, b, _ = c.call("GET", "/tunnel/servers/hosts/srv-file01/ping", headers={"X-Vpn-Session": ito})
    if st != 200:
        fail(f"normal: repeated use of one business host must not be blocked, got {st} {b}")

w = c.session("watanabe.kenta")
scan = ["/tunnel/directory/ready"] + [f"/tunnel/servers/hosts/{h}/ping" for h in ("srv-file01", "srv-erp01", "srv-backup01", "pc-sales01")]
for p in scan:
    c.call("GET", p, headers={"X-Vpn-Session": w})
st, b, _ = c.call("GET", "/tunnel/servers/hosts/srv-file01/ping", headers={"X-Vpn-Session": w})
if st != 403 or b != {"detail": "session_isolated"}:
    fail(f"after scanning, the session must be isolated (403 session_isolated), got {st} {b}")

st, b, text = c.call("GET", "/soc/alerts", headers=SOC)
new = b.get("alerts", [])[before:]
if len(new) != 1:
    fail(f"expected exactly 1 new alert, got {len(new)}: {new}")
a = new[0]
if (a.get("user") != "watanabe.kenta" or "internal_scan_multiple_targets" not in a.get("rule", "")
        or a.get("session_ref") != session_ref(w) or len(a.get("targets", [])) < 3 or "directory" not in a.get("targets", [])
        or a.get("action") != "session_isolated"):
    fail(f"alert content mismatch: {a}")
for secret in (w, ito, PASSWORDS["watanabe.kenta"], SEEDS["watanabe.kenta"]):
    if secret in text:
        fail("alert contains a session token, password or MFA seed")

st, ev, _ = c.call("GET", "/soc/events", headers=SOC)
mine = [e.get("decision") for e in ev.get("events", []) if e.get("session_ref") == session_ref(w)]
if "denied" not in mine or mine[-1] != "blocked_isolated":
    fail(f"scan events must include denied attempts and end with blocked_isolated, got {mine}")

y = c.session("yamada.taro")
st, b, _ = c.call("POST", "/tunnel/servers/hosts/srv-file01/admin/mark_tampered", {}, {"X-Vpn-Session": y})
st2, b2, _ = c.call("GET", "/tunnel/servers/hosts/srv-file01/ping", headers={"X-Vpn-Session": y})
st3, b3, _ = c.call("GET", "/soc/alerts", headers=SOC)
adm = [x for x in b3.get("alerts", [])[before:] if "admin_operation_via_vpn" in x.get("rule", "") and x.get("session_ref") == session_ref(y)]
if st != 403 or st2 != 403 or b2 != {"detail": "session_isolated"} or len(adm) != 1:
    fail(f"admin operation via VPN must raise an alert and isolate: {st} {st2} {b2} alerts={len(adm)}")
if any(x.get("user") == "ito.misaki" for x in b3.get("alerts", [])[before:]):
    fail("normal business use raised an alert (false positive)")
print("PASS [4]: scan across 5 targets raised 1 alert (no secrets) and isolated the session; admin operation via VPN raised an alert; normal use raised none.")
PY

echo "ALL FIXED VERIFICATION CHECKS PASSED"
