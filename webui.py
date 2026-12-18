"""Web interface for the OSM agent. Runs scripts/qwen_agent.py unchanged, on 127.0.0.1 only."""
import io, json, os, queue, re, secrets, sys, threading, webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parent
sys.path[:0] = [str(ROOT / "scripts"), str(ROOT / "scrept")]
import qwen_agent as qa
from rich.console import Console

PORT = int(os.environ.get("OSM_WEB_PORT", "8765"))
TOKEN = secrets.token_urlsafe(24)
items, inbox, answers = [], queue.Queue(), queue.Queue()
S = {"busy": True, "live": "", "ask": None, "stop": False, "dead": False}

def add(kind, text):
    text = re.sub(r"\x1b\[[0-9;]*m|[\x01\x02]", "", text).strip()
    if text:
        items.append({"k": kind, "t": text})

class WebConsole:
    def print(self, *a, **kw):
        out = io.StringIO()
        Console(file=out, width=90, color_system=None, highlight=False).print(*a, **kw)
        add("log", out.getvalue())

def web_print(*a, **kw):
    add("log", " ".join(map(str, a)))

def web_input(prompt=""):
    if "execute?" in prompt:
        if S["stop"]:
            return "n"
        S["ask"] = re.sub(r"\x1b\[[0-9;]*m", "", prompt).split("execute?")[0].replace("[run]", "").strip()
        r = answers.get()
        S["ask"] = None
        add("log", ("✔ " if r == "y" else "✖ ") + prompt.split("execute?")[0])
        return r
    S.update(busy=False, stop=False)
    q = inbox.get()
    S["busy"] = True
    return q

def web_stream(pieces, on_stop):
    buf = ""
    for piece in pieces:
        if S["stop"]:
            on_stop()
            S["live"] = ""
            add("bot", buf)
            raise KeyboardInterrupt
        buf += piece
        S["live"] = buf
        if qa.looping(buf):
            on_stop()
            buf = buf[:800] + "\n[stopped: the model was repeating itself]"
            break
    S["live"] = ""
    add("bot", buf)
    return buf

qa.input, qa.print, qa.show_stream = web_input, web_print, web_stream
qa.console, qa.setup_readline = WebConsole(), lambda: False

class Handler(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def reply(self, body, kind="application/json", code=200):
        data = body.encode("utf-8", "replace")
        self.send_response(code)
        self.send_header("Content-Type", kind + "; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Frame-Options", "DENY")
        self.end_headers()
        self.wfile.write(data)

    def local(self):  # blocks DNS rebinding
        return self.headers.get("Host") in (f"127.0.0.1:{PORT}", f"localhost:{PORT}")

    def do_GET(self):
        if not self.local():
            return self.reply("{}", code=403)
        if self.path == "/":
            page = (ROOT / "web.html").read_text(encoding="utf-8").replace("__TOKEN__", TOKEN)
            return self.reply(page, "text/html")
        m = re.fullmatch(r"/state\?since=(\d+)", self.path)
        if not m or self.headers.get("X-Token") != TOKEN:
            return self.reply("{}", code=403)
        self.reply(json.dumps({**S, "items": items[int(m[1]):], "id": TOKEN[:8]}))

    def do_POST(self):  # the token stops other web pages from sending commands
        if not self.local() or self.headers.get("X-Token") != TOKEN:
            return self.reply("{}", code=403)
        d = json.loads(self.rfile.read(int(self.headers.get("Content-Length", 0))) or "{}")
        if self.path == "/send" and not S["busy"] and d.get("text", "").strip():
            text = d["text"].strip()
            add("user", text)
            S["busy"] = True
            inbox.put(text)
        elif self.path == "/answer" and S["ask"]:
            S["ask"] = None
            answers.put("y" if d.get("ok") is True else "n")
        elif self.path == "/stop" and S["busy"]:
            S["stop"] = True
            if S["ask"]:
                S["ask"] = None
                answers.put("n")
        self.reply("{}")

def agent():
    try:
        qa.main()
    except SystemExit as e:
        add("log", f"توقف الوكيل: {e}")
    except Exception as e:
        add("log", f"خطأ: {type(e).__name__}: {e}")
    S.update(dead=True, busy=False)

if __name__ == "__main__":
    server = ThreadingHTTPServer(("127.0.0.1", PORT), Handler)
    threading.Thread(target=agent, daemon=True).start()
    url = f"http://127.0.0.1:{PORT}/"
    sys.__stdout__.write(f"OSM web: {url}  (Ctrl-C to quit)\n")
    sys.__stdout__.flush()
    if not os.environ.get("OSM_NO_BROWSER"):
        webbrowser.open(url)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
