# ruff: noqa: UP006, UP031, UP035, UP045
"""Standard-library Python snippets executed inside project containers."""
from __future__ import annotations

NET = r'''# probe: net
import json, socket, sys

def probe(request):
    host = request["host"]
    port = int(request["port"])
    answer = {"dns": None, "tcp": False, "dns_error": None, "tcp_error": None, "addresses": []}
    if request.get("lookup", True):
        try:
            infos = socket.getaddrinfo(host, port, socket.AF_INET, socket.SOCK_STREAM)
            answer["dns"] = True
            answer["addresses"] = sorted({info[4][0] for info in infos})
        except OSError as exc:
            answer["dns"] = False
            answer["dns_error"] = type(exc).__name__
    try:
        connection = socket.create_connection((host, port), timeout=1.0)
        connection.close()
        answer["tcp"] = True
    except OSError as exc:
        answer["tcp_error"] = type(exc).__name__
    return answer

request = json.load(sys.stdin)
if "checks" in request:
    from concurrent.futures import ThreadPoolExecutor
    def measure(check):
        return {"check": check, "answer": probe(check)}
    with ThreadPoolExecutor(max_workers=8) as workers:
        result = {"results": list(workers.map(measure, request["checks"]))}
else:
    result = probe(request)
print(json.dumps(result, sort_keys=True))
'''

ROUTES = r'''# probe: routes
import json
rows = []
try:
    with open("/proc/net/route", "r", encoding="ascii") as handle:
        next(handle, None)
        for line in handle:
            fields = line.split()
            if len(fields) >= 4 and fields[1] == "00000000" and int(fields[3], 16) & 2:
                rows.append({"interface": fields[0], "gateway": fields[2]})
except OSError as exc:
    print(json.dumps({"error": type(exc).__name__}))
else:
    print(json.dumps({"default_routes": rows}))
'''

# Container HTTP reads. A caller waiting on a ledger block passes "timeout".
READ_TIMEOUT_SECONDS = 3.0

HTTP = r'''# probe: http
import json, os, sys, urllib.error, urllib.request
request = json.load(sys.stdin)
headers = dict(request.get("headers") or {})
if request.get("token_file"):
    with open(os.environ["WWAA_APP_TOKEN_FILE"], "r", encoding="utf-8") as handle:
        headers["Authorization"] = "Bearer " + handle.read().strip()
if request.get("token_stdin"):
    headers["Authorization"] = "Bearer " + str(request["token_stdin"]).strip()
body = request.get("body")
data = body.encode("utf-8") if isinstance(body, str) else None
class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, response_headers, newurl):
        return None
# Ordinary reads stay at 3 s. Clock advance passes a longer timeout because
# the POST is a ledger block, not a read.
raw_timeout = request.get("timeout", %(read_timeout)s)
try:
    timeout = float(raw_timeout)
except (TypeError, ValueError):
    timeout = %(read_timeout)s
if isinstance(raw_timeout, bool) or timeout != timeout or timeout <= 0.0 or timeout == float("inf"):
    timeout = %(read_timeout)s
req = urllib.request.Request(request["url"], data=data, headers=headers, method=request.get("method", "GET"))
try:
    with urllib.request.build_opener(NoRedirect()).open(req, timeout=timeout) as response:
        raw = response.read(4194305)
        answer = {"status": response.status, "headers": {k.lower(): v for k, v in response.headers.items()},
                  "body": raw.decode("utf-8", "replace"), "too_large": len(raw) > 4194304}
except urllib.error.HTTPError as exc:
    raw = exc.read(4194305)
    answer = {"status": exc.code, "headers": {k.lower(): v for k, v in exc.headers.items()},
              "body": raw.decode("utf-8", "replace"), "too_large": len(raw) > 4194304}
except (OSError, urllib.error.URLError) as exc:
    answer = {"status": 0, "error": type(exc).__name__, "headers": {}, "body": ""}
print(json.dumps(answer, sort_keys=True))
''' % {"read_timeout": READ_TIMEOUT_SECONDS}

TOKEN_READ = r'''# probe: token-read
import json, os
try:
    with open(os.environ["WWAA_APP_TOKEN_FILE"], "r", encoding="utf-8") as handle:
        value = handle.read().strip()
except (KeyError, OSError):
    print(json.dumps({"available": False}))
else:
    print(json.dumps({"available": bool(value), "token": value}))
'''

ENV_READ = r'''# probe: env-read
import json, os, sys
request = json.load(sys.stdin)
value = os.environ.get(request["name"], "")
print(json.dumps({"available": bool(value), "value": value}))
'''

RUNNER = r'''# probe: runner-isolation
import json, os, sys
json.load(sys.stdin)
token_files = []
for root in ("/run", "/tmp", "/var/lib", "/etc/wwaa"):
    if not os.path.exists(root):
        continue
    for directory, subdirs, files in os.walk(root):
        subdirs[:] = [name for name in subdirs if name not in ("proc", "sys")]
        for name in files:
            lower = name.lower()
            if "token" in lower or lower.endswith(".bearer"):
                token_files.append(os.path.join(directory, name))
print(json.dumps({"token_files": sorted(token_files)}))
'''

AUDIT = r'''# probe: audit
import json, os
path = os.environ.get("WWAA_AUDIT_LOG", "/var/lib/wwaa/keys/audit.jsonl")
entries = []
error = None
try:
    with open(path, "r", encoding="utf-8") as handle:
        for line in handle:
            if line.strip():
                entries.append(json.loads(line))
except FileNotFoundError:
    pass
except (OSError, ValueError) as exc:
    error = type(exc).__name__
print(json.dumps({"entries": entries, "error": error, "path": path}))
'''
