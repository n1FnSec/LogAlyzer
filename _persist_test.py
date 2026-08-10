import subprocess, sys, os, time, json, http.client, tempfile, shutil

tmp = tempfile.mkdtemp(prefix="persist_")
log1 = os.path.join(tmp, "日志A.log")
log2 = os.path.join(tmp, "日志B.log")
open(log1, "w", encoding="utf-8").write(
    '192.168.1.10 - - [05/Aug/2026:08:00:01 +0800] "GET /a HTTP/1.1" 200 10 "-" "M"\n'
    '192.168.1.11 - - [05/Aug/2026:08:00:02 +0800] "GET /b HTTP/1.1" 404 10 "-" "M"\n')
open(log2, "w", encoding="utf-8").write(
    '10.0.0.9 - - [05/Aug/2026:09:00:01 +0800] "POST /x HTTP/1.1" 500 10 "-" "M"\n')
PORT = 12455
server = os.path.join(os.path.dirname(os.path.abspath(__file__)), "mcp_server.py")


def rpc(obj, sid=None, port=PORT):
    body = json.dumps(obj).encode()
    c = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
    h = {"Content-Type": "application/json",
         "Accept": "application/json, text/event-stream"}
    if sid:
        h["Mcp-Session-Id"] = sid
    c.request("POST", "/mcp", body=body, headers=h)
    r = c.getresponse()
    raw = r.read().decode()
    c.close()
    return r.getheader("Mcp-Session-Id"), raw


def parse(raw):
    raw = (raw or "").strip()
    if "data:" in raw:
        for blk in raw.split("\n\n"):
            for line in blk.split("\n"):
                if line.startswith("data:"):
                    try:
                        return json.loads(line[5:].strip())
                    except Exception:
                        pass
    try:
        return json.loads(raw)
    except Exception:
        return None


p = subprocess.Popen([sys.executable, server, "--port", str(PORT)],
                     stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
time.sleep(1.5)
sid, _ = rpc({"jsonrpc": "2.0", "id": 1, "method": "initialize",
              "params": {"protocolVersion": "2024-11-05", "capabilities": {},
                         "clientInfo": {"name": "t", "version": "1"}}})
rpc({"jsonrpc": "2.0", "method": "notifications/initialized", "params": {}}, sid=sid)
_, b = rpc({"jsonrpc": "2.0", "id": 2, "method": "tools/call",
            "params": {"name": "get_overview", "arguments": {}}}, sid=sid)
ev = parse(b)
print("[A] 启动无日志 -> get_overview isError:", ev["result"].get("isError"))

_, b = rpc({"jsonrpc": "2.0", "id": 3, "method": "tools/call",
            "params": {"name": "load_log", "arguments": {"path": log1}}}, sid=sid)
print("[B] push logA ->", parse(b)["result"]["content"][0]["text"].splitlines()[0])

p.terminate()
try:
    p.wait(timeout=5)
except Exception:
    p.kill()
time.sleep(1)

p2 = subprocess.Popen([sys.executable, server, "--port", str(PORT)],
                      stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
time.sleep(1.5)
sid2, _ = rpc({"jsonrpc": "2.0", "id": 1, "method": "initialize",
               "params": {"protocolVersion": "2024-11-05", "capabilities": {},
                          "clientInfo": {"name": "t", "version": "1"}}})
rpc({"jsonrpc": "2.0", "method": "notifications/initialized", "params": {}}, sid=sid2)
_, b2 = rpc({"jsonrpc": "2.0", "id": 4, "method": "tools/call",
             "params": {"name": "get_overview", "arguments": {}}}, sid=sid2)
ev2 = parse(b2)
ov = json.loads(ev2["result"]["content"][0]["text"])
print("[C] 重启后(无env)自动加载 -> source_file:",
      ov.get("source_file"), "| record_count:", ov.get("record_count"),
      "| total:", ov.get("total"))

p2.terminate()
try:
    p2.wait(timeout=5)
except Exception:
    p2.kill()
shutil.rmtree(tmp, ignore_errors=True)
print("DONE")
