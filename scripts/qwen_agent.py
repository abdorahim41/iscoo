"""Tool-using chat: the model emits Qwen3 <tool_call>s, this script really executes them and feeds the output back.

  python scripts/qwen_agent.py [--model DIR] [--no-think] [--yes]
Tools (same schemas as scripts/toolcall_eval.py):
  run_shell / nmap_scan / smart_http_request / ffuf_scan / analyze_js -> run on this machine; read-only commands run at once,
  others ask y/N/a (a = always for this session) unless --yes. 
  lookup_cve / search_exploits          -> offline lookup in the RAG index (NVD, Exploit-DB, advisories)
In chat: /help lists the commands (/clear, /think, /auto, /ctf, /sh, /retry, /save, /stats, ...).
Every reply shows its speed: tokens/s, tokens generated, seconds, context size.
"""
import argparse
import json
import os
import re
import shlex
import shutil
import subprocess
import sys
import threading
import time
from pathlib import Path

from rich.console import Console, Group
from rich.live import Live
from rich.markdown import Markdown
from rich.markup import escape
from rich.panel import Panel
from rich.table import Table
from rich.text import Text
os.environ.setdefault("TRANSFORMERS_VERBOSITY", "error")
from transformers import AutoTokenizer

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "ctf"))
from osm.agent_tools import CTF_TOOLS, TOOLS, curl_cmd, fn

for _d in (ROOT / "tools", ROOT / "ctf" / "image"):
    if (_d / "xorbrute").exists():
        os.environ["PATH"] = os.environ.get("PATH", "") + os.pathsep + str(_d)
        break

TOOLS = TOOLS + [fn("search_kb", "Search the local red-team knowledge base (HackTricks, Impacket, NetExec, GTFOBins, "
                    "MITRE, exploits, NVD) for how to do something or the exact command syntax",
                    query="what to look up, e.g. 'nmap ftp anonymous login' or 'rpcclient null session enum users'")]

HAVE_SEMGREP = shutil.which("semgrep") is not None
TOOLS = TOOLS + [fn("semgrep_scan", "Static-analysis a source code path with semgrep's default ruleset (SQLi, XSS, "
                    "command injection, hardcoded secrets, path traversal, SSRF, insecure crypto, etc.) and return "
                    "the findings (rule, file, line, message). Use this once at the start on a source tree before "
                    "reading files by hand; then investigate each finding with run_shell to confirm it is real.",
                    path="file or directory to scan, e.g. . or src/app.py")]

WIN = os.name == "nt"
PATH_START = r"(?:[/~]|[A-Za-z]:[\\/])"

def is_path(w):
    return bool(re.match(PATH_START, w))

MAX_OUT = 4000

def cmd_limits():
    import resource
    resource.setrlimit(resource.RLIMIT_DATA, (4 << 30, 4 << 30))
    resource.setrlimit(resource.RLIMIT_FSIZE, (2 << 30, 2 << 30))

def win_bash(cmd):
    if not BASH:
        return None
    py = Path(sys.executable).as_posix()
    tools = next((d for d in (ROOT / "tools", ROOT / "ctf" / "image") if (d / "xorbrute").exists()), None)
    pre = f'python3() {{ "{py}" "$@"; }}; python() {{ "{py}" "$@"; }}; '
    pre += "".join(f'{t}() {{ "{py}" "{(tools / t).as_posix()}" "$@"; }}; ' for t in ("bf", "xorbrute", "t9", "morse")) if tools else ""
    return [str(BASH), "-c", pre + (cmd if isinstance(cmd, str) else shlex.join(cmd))]

def sh(cmd, timeout=600):
    if WIN:
        cmd = win_bash(cmd)
        if not cmd:
            return "(no bash on this PC: install Git for Windows from https://git-scm.com, or set OSM_BASH)"
        kw = {"creationflags": subprocess.CREATE_NEW_PROCESS_GROUP}
    else:
        kw = {"shell": isinstance(cmd, str), "start_new_session": True, "preexec_fn": cmd_limits}
    p = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, encoding="utf-8",
                         errors="replace", **kw)
    try:
        out = p.communicate(timeout=timeout)[0]
    except subprocess.TimeoutExpired:
        if WIN:
            subprocess.run(["taskkill", "/T", "/F", "/PID", str(p.pid)], capture_output=True)
        else:
            os.killpg(p.pid, 9)
        return p.communicate()[0].strip() + f"\n(command timed out after {timeout}s and was killed)"
    return out.strip() or f"(exit {p.returncode}, no output)"

def norm_cmd(cmd):
    cmd = re.sub(r"\s*2>\s*/dev/null|\s*\|\s*(head|tail)(\s+-n?\s*\d+)?\s*(?=$|[;|&])|\s*;\s*echo\s*$", "", cmd.strip())
    return re.sub(r"\s+", " ", cmd).strip()

def near_dup(c, done):
    if c.get("name") != "run_shell":
        return None
    n = norm_cmd(str((c.get("arguments") or {}).get("command", "")))
    if len(n) < 12:
        return None
    return next((d for d in done if d.get("name") == "run_shell"
                 and norm_cmd(str((d.get("arguments") or {}).get("command", ""))) == n), None)

def fix_missing_path(cmd, msgs):
    seen = " ".join(str(m.get("content", "")) for m in msgs)
    progs = set(re.findall(r"(?:^|[|;&]\s*)([\w.-]+)", cmd))
    for w in set(cmd.split()) - progs:
        if "/" in w or os.path.exists(w):
            continue
        for full in re.findall(r"(/[\w./-]*/" + re.escape(w) + r")(?![\w.-])", seen):
            if os.path.isfile(full):
                return re.sub(r"(?<![\w./-])" + re.escape(w) + r"(?![\w.-])", full, cmd)
    return None

READ_ONLY = {"ls", "cat", "head", "tail", "file", "strings", "xxd", "hexdump", "od", "base64", "base32", "grep", "wc",
             "find", "stat", "sha256sum", "md5sum", "sha1sum", "whoami", "id", "pwd", "uname", "zbarimg", "bf", "xorbrute", "t9", "morse",
             "cut", "tr", "rev", "echo", "printf", "fold", "nl", "zipinfo", "objdump", "readelf", "nm"}
LOCAL = re.compile(r"^(https?://)?(127\.0\.0\.1|localhost)(:\d+)?(/|$)")

def read_only(cmd):
    if "`" in cmd or "$(" in cmd or "\n" in cmd:
        return False
    cmd = re.sub(r"\s2>(/dev/null|&1)(?=\s|$|[|;&])", " ", cmd)
    try:
        lex = shlex.shlex(cmd, posix=True, punctuation_chars=True)
        lex.whitespace_split = True
        toks = list(lex)
    except ValueError:
        return False
    stages, cur = [], []
    for t in toks:
        if t in ("|", ";", "&&", "||"):
            stages.append(cur)
            cur = []
        elif t and set(t) <= set("();<>|&"):
            return False
        else:
            cur.append(t)
    stages.append(cur)
    return all(stage_read_only(w) for w in stages)

def stage_read_only(w):
    if not w:
        return False
    if w[0] == "find" and any(x in ("-exec", "-execdir", "-delete", "-ok", "-fprint") for x in w):
        return False
    if w[0] == "curl":
        flags = {"-s", "-S", "-i", "-I", "-L", "-k", "-v", "-sS", "-si", "-sI", "-sL", "-sk", "-siL", "-sSL",
                 "--silent", "--include", "--head", "--location", "--insecure", "-b", "-H", "-A", "-m", "--max-time", "-u"}
        args, i, urls = w[1:], 0, []
        while i < len(args):
            x = args[i]
            if x.startswith("-"):
                if x not in flags:
                    return False
                i += 2 if x in ("-b", "-H", "-A", "-m", "--max-time", "-u") else 1
                continue
            urls.append(x)
            i += 1
        return bool(urls) and all(LOCAL.match(u) for u in urls)
    return w[0] in READ_ONLY

CTF_HOME = Path.home() / ".osm_ctf_home"

def jail_works():
    try:
        return subprocess.run(["bwrap", "--ro-bind", "/", "/", "true"], capture_output=True, timeout=10).returncode == 0
    except (OSError, subprocess.TimeoutExpired):
        return False

def jailed(cmd, d):
    CTF_HOME.mkdir(exist_ok=True)
    return ["bwrap", "--ro-bind", "/", "/", "--dev", "/dev", "--proc", "/proc", "--tmpfs", "/tmp",
            "--bind", str(d), str(d), "--bind", str(CTF_HOME), str(CTF_HOME), "--setenv", "HOME", str(CTF_HOME),
            "--unsetenv", "DISPLAY", "--unsetenv", "WAYLAND_DISPLAY",
            "--chdir", str(d), "--unshare-pid", "--die-with-parent", "bash", "-c", cmd]

def load_kb():
    index = Path(os.environ.get("OSM_RAG_INDEX", ROOT / "rag_index"))
    if not (index / "passages.jsonl").exists():
        print("note: no knowledge base (rag_index) here: search_kb / lookup_cve / search_exploits answer 'not installed'")
        return None
    try:
        from osm.rag import Retriever
        try:
            return Retriever(index)
        except Exception:
            return Retriever(index, mode="lexical")
    except Exception as e:
        print(f"note: knowledge base could not load ({type(e).__name__}: {e}); continuing without it")
        return None

def doctor(a):
    import shutil
    rows = [("model folder", a.model if a.model and Path(a.model).is_dir() else None),
            ("GGUF file", a.gguf or (find_gguf(a.model, a.quant) if a.model and Path(a.model).is_dir() else None)),
            ("llama-server", a.server if a.server and Path(a.server).exists() else None),
            ("bash (Git for Windows)", BASH) if WIN else ("sandbox (bubblewrap)", "works" if jail_works() else None),
            ("knowledge base (optional)", ROOT / "rag_index" if (ROOT / "rag_index" / "passages.jsonl").exists() else None)]
    rows += [(f"tool {t}", shutil.which(t) or (WIN and first(ROOT / "tools" / t))) for t in ("bf", "xorbrute", "t9", "morse")]
    if WIN:
        found = lambda t: (lambda o: o if o.startswith("/") else None)(sh(f"command -v {t}", 10) if BASH else "")
    else:
        found = shutil.which
    rows += [(f"tool {t}", found(t)) for t in ("curl", "file", "strings", "nmap")]
    bad = 0
    for name, val in rows:
        ok = bool(val) and (name != "GGUF file" or Path(val).exists())
        bad += not ok and "optional" not in name and name not in ("tool nmap", "sandbox (bubblewrap)")
        print(f"  {'ok  ' if ok else '--  ' if 'optional' in name else 'MISS'}  {name:26} {val or ''}")
    print("ready" if not bad else f"{bad} required item(s) missing: run setup.sh")
    return 0 if not bad else 1

def make_tools(rag, state):
    def confirm(what, safe=False):
        if state["always"] or safe:
            print(f"\n\033[33m[run]\033[0m {what}" + ("" if state["always"] else "\033[2m   (read-only, auto)\033[0m"))
            return True
        r = input(f"\n\033[1;33m[run]\033[0m {what}\n      execute? [y]es / [N]o / [a]lways this session: ").strip().lower()
        if r == "a":
            state["always"] = True
        return r in ("y", "a")

    def kb(q, k):
        if rag is None:
            return ("The offline knowledge base is not installed on this machine, so there is nothing to look up. "
                    "Use run_shell or smart_http_request instead.")
        return "\n\n".join(p["text"][:1200] for p, _ in rag.retrieve(q, k=k)) or "no results"

    def run_shell(command):
        ro = read_only(command)
        if state.get("jail"):
            print(f"\n\033[33m[run]\033[0m {command}\033[2m   (jailed: writes only in {state['jail']})\033[0m")
            return sh(jailed(command, state["jail"]), timeout=60 if ro else 300)
        return sh(command, timeout=60 if ro else 600) if confirm(command, ro) else "user declined to run the command"

    def nmap_scan(target, ports=""):
        cmd = ["nmap", "-sV", "-Pn"] + (["-p", ports] if ports else []) + [target]
        return sh(cmd) if confirm(shlex.join(cmd)) else "user declined the scan"

    # --- الترقية رقم 1: أداة طلبات ذكية متجاوزة لجدران الحماية ---
    def smart_http_request(method, url, body="", custom_headers=""):
        """إرسال طلب HTTP مع رؤوس متقدمة لمحاكاة المتصفح ومحاولة تجاوز جدران الحماية الأساسية"""
        is_local = bool(LOCAL.match(url or ""))
        if not confirm(f"{method} {url} (Smart HTTP with WAF-evasion headers)", safe=is_local):
            return "user declined the request"
        
        browser_headers = (
            "-H 'User-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36' "
            "-H 'Accept: text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,*/*;q=0.8' "
            "-H 'Accept-Language: en-US,en;q=0.5' "
            "-H 'Connection: keep-alive' "
            "-H 'Upgrade-Insecure-Requests: 1'"
        )
        
        waf_bypass = (
            "-H 'X-Forwarded-For: 127.0.0.1' "
            "-H 'X-Original-URL: /' "
            "-H 'X-Rewrite-URL: /' "
            "-H 'X-Host: localhost'"
        )

        final_headers = f"{browser_headers} {waf_bypass} {custom_headers}"
        data_flag = f"-d '{body}'" if body else ""
        
        cmd = f"curl -s -i -k -X {method} {final_headers} {data_flag} '{url}'"
        return sh(cmd, timeout=60)

    # --- الترقية رقم 2: أدوات الاستطلاع السريع واستخراج الروابط ---
    def ffuf_scan(target_url, mode="dir"):
        """فحص سريع واكتشاف المسارات أو المعاملات المخفية باستخدام ffuf"""
        if mode == "dir":
            wordlist = "api,graphql,v1,v2,web,admin,login,register,upload,settings,account"
            cmd = f"ffuf -u {target_url}/FUZZ -w <(echo '{wordlist}' | tr ',' '\\n') -mc 200,201,301,302,403,405,500 -t 50 -H 'User-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64)'"
        else:
            cmd = f"ffuf -u {target_url}?FUZZ=test_value -w <(echo 'id,user_id,username,email,token,csrf,redirect,next,url' | tr ',' '\\n') -mc 200,302,403,500 -t 50"
        
        return sh(cmd, timeout=120) if confirm(f"ffuf scan on {target_url} (mode: {mode})", safe=True) else "user declined"

    def analyze_js(url):
        """استخراج الروابط، الـ APIs، والكلمات المفتاحية الحساسة من ملف JavaScript أو صفحة HTML"""
        cmd = f"curl -s -k '{url}' | grep -oE '(https?://[^\\s\"\\'<>]+|/api/[^\\s\"\\'<>]+|token|key|secret|password)' | sort -u | head -n 50"
        return sh(cmd, timeout=30) if confirm(f"Analyze JS/HTML content at {url}", safe=True) else "user declined"

    def semgrep_scan(path, **_ignored):
        if not HAVE_SEMGREP:
            return ("semgrep is not installed, so this tool cannot run. Tell the user to run: "
                    "pip install semgrep --break-system-packages  (then restart the agent). "
                    "Until then, use run_shell / read files by hand instead.")
        p = (Path(state["jail"]) / path) if state.get("jail") else Path(path)
        if not p.exists():
            return f"no such path: {path} (cwd: {os.getcwd()})"
        cmd = ["semgrep", "--config", "auto", "--quiet", "--json", "--disable-version-check",
               "--timeout", "120", str(p)]
        if not confirm(shlex.join(cmd), safe=True):
            return "user declined the scan"
        raw = sh(cmd, timeout=180)
        try:
            results = json.loads(raw if raw.lstrip().startswith("{") else raw[raw.index("{"):])["results"]
        except (ValueError, KeyError, json.JSONDecodeError):
            return f"semgrep did not return valid JSON (it may still be downloading rules the first time it runs):\n{raw[:800]}"
        if not results:
            return "no findings (semgrep's default ruleset found nothing suspicious; that does not prove the code is safe)"
        lines = [f"{len(results)} finding(s):"]
        for r in results[:40]:
            loc = f"{r.get('path')}:{r.get('start', {}).get('line')}"
            sev = r.get("extra", {}).get("severity", "?")
            msg = (r.get("extra", {}).get("message") or "").split("\n")[0][:160]
            lines.append(f"- [{sev}] {loc}  ({r.get('check_id', '?')}): {msg}")
        if len(results) > 40:
            lines.append(f"... and {len(results) - 40} more (narrow the path to see the rest)")
        return "\n".join(lines)

    return {"run_shell": run_shell, "nmap_scan": nmap_scan, 
            "http_request": smart_http_request, "smart_http_request": smart_http_request,
            "ffuf_scan": ffuf_scan, "analyze_js": analyze_js,
            "lookup_cve": lambda cve_id: kb(cve_id, 3),
            "search_exploits": lambda query: kb(f"exploit {query}", 5),
            "search_kb": lambda query: kb(query, 5),
            "semgrep_scan": semgrep_scan}

SERVER = re.compile(r"\b(http-server|http\.server|SimpleHTTPServer|live-server|php\s+-S|flask\s+run|"
                    r"(nc|ncat|netcat)\s+(-\w*\s+)*-\w*l|python3?\s+-m\s+http|serve\s+-|npm\s+start|node\s+server)")
FLAG_RE = re.compile(r"\b[A-Za-z0-9_]{1,20}\{[^\s{}]{3,100}\}")
FMT_RE = re.compile(r"\b([A-Za-z][A-Za-z0-9_]{0,19})\{[^\s{}]{0,40}\}")
DEFAULT_FMT = "the usual CTF format PREFIX{...}, e.g. flag{...} or EGCTF{...}"

def named_format(text):
    m = FMT_RE.search(text)
    if m:
        return m.group(1) + "{...}"
    return "EGCTF{...}" if re.search(r"\beg-?ctf", text, re.I) else None

GUESS_LINE = re.compile(r"^\s*key=\d+ .* -> .*$", re.M)

def seen_in(f, outs):
    if not f.startswith("FLAG{") and any(f in g for o in outs for g in GUESS_LINE.findall(o)):
        return True
    outs = [GUESS_LINE.sub("", o) for o in outs]
    inner = f[f.find("{") + 1:-1]
    return any(f in o or (len(inner) >= 8 and (inner in o or inner.replace("_", " ") in o)) for o in outs)

def as_printed(f, outs, named=False):
    if named or any(f in o for o in outs):
        return f
    inner = f[f.find("{"):]
    lines = (l for o in outs for l in o.splitlines() if not re.match(r"\s*key=\d+ ", l))
    return next((g for l in lines for g in FLAG_RE.findall(l) if g.endswith(inner)), f)

def unverified_flags(text, outs):
    ans = text.split("</think>")[-1]
    return sorted({f for f in FLAG_RE.findall(ans) if not seen_in(f, outs)})

FILE_TYPES = False
TARGET = re.compile(r"\b(https?://\S+|(?:\d{1,3}\.){3}\d{1,3}:\d+\S*|localhost:\d+\S*)")

BB_WORDS = re.compile(r"\b(bug\s*bounty|pentest|vuln(erab\w*)?|scope)\b|\bثغر(ة|ه|ات)\b|اختراق|فحص\s*أمني", re.I)
BB_NEG = re.compile(r"\b(no vulnerabilit\w*|not vulnerable|couldn.?t find|could not find|didn.?t find|"
                     r"found nothing|no (issues?|findings?) found)\b|لا\s*توجد|لم\s*(أ|ا)جد|ما\s*(لقيت|وجدت)", re.I)
BB_CLAIM = re.compile(r"\b(sql\s*injection|sqli|xss|cross-site scripting|idor|ssrf|\brce\b|remote code execution|"
                       r"\blfi\b|\brfi\b|command injection|csrf|xxe|open redirect|vulnerab\w*|exploit\w*)\b|"
                       r"ثغر(ة|ه|ات)", re.I)

# --- الترقية رقم 1 و 2: تحديث التوجيه المنهجي ---
def bb_prompt(q):
    m = TARGET.search(q)
    if not m or not BB_WORDS.search(q) or len(q) > 600:
        return q
    url = m.group(1).rstrip(".,)")
    notes = q.replace(m.group(1), " ").strip()
    return (f"ADVANCED BUG BOUNTY TASK. Target (in scope): {url}\n"
            f"Scope notes: {notes}\n\n"
            f"CRITICAL RULES FOR FORTIFIED TARGETS (e.g., Meta/Instagram):\n"
            f"1. DO NOT use 'nmap_scan' on the main domain. It is behind a CDN/WAF (proxygen-bolt) and will yield useless results.\n"
            f"2. DO NOT send basic GET requests to root paths (like '/' or '/username'). They will return 200/301 with heavy CSP headers and waste your context.\n"
            f"3. YOUR PRIMARY FOCUS MUST BE: API Endpoints (e.g., '/api/v1/', '/api/graphql/', '/web/graphql/'), Hidden Parameters, and HTTP Method Tampering.\n"
            f"3.5. USE 'ffuf_scan' (mode='dir' or 'param') to rapidly discover hidden paths or parameters before making blind requests.\n"
            f"3.6. USE 'analyze_js' on main pages or JS files to extract hidden endpoints and tokens.\n"
            f"4. Use 'smart_http_request' (or 'http_request') with POST method and JSON payloads to test authentication or data exposure endpoints.\n"
            f"5. Form a specific hypothesis (e.g., 'I will test for IDOR on /api/v1/users/ by manipulating the user_id parameter') and execute it using the tool.\n"
            f"6. Only report a vulnerability if the tool's output shows concrete evidence (error message, leaked data, changed status code). Quote the exact output.")

def unverified_bb_claim(text, outs, task):
    if not task.startswith("ADVANCED BUG BOUNTY TASK"):
        return None
    ans = text.split("</think>")[-1]
    if BB_NEG.search(ans) or not BB_CLAIM.search(ans):
        return None
    if outs:
        return None
    return ("you have not run a single tool yet (no nmap_scan / smart_http_request / run_shell output exists this "
            "session), so this is a guess, not a finding. Test the target for real before reporting anything.")

def challenge_dirs(q):
    path = next((w.strip("'\".,)") for w in q.split() if is_path(w)), None)
    if not path or not re.search(r"\b(solve|ctf|challeng\w*)\b", q, re.I):
        return []
    d = os.path.abspath(os.path.expanduser(path))
    if not os.path.isdir(d) or os.path.exists(os.path.join(d, "challenge.txt")):
        return []
    subs = sorted(os.path.join(d, x) for x in os.listdir(d) if os.path.isdir(os.path.join(d, x)) and not x.startswith("."))
    return subs if len(subs) > 1 and not any(os.path.isfile(os.path.join(d, x)) for x in os.listdir(d)) else []

FLAGS_FILE = Path(os.environ.get("OSM_FLAGS_FILE", Path.home() / ".osm_agent_flags.json"))

def load_flags():
    try:
        return json.loads(FLAGS_FILE.read_text())
    except (OSError, ValueError):
        return []

def remember_flag(challenge, flag):
    mem = load_flags()
    if any(m["challenge"] == challenge and m["flag"] == flag for m in mem):
        return False
    mem.append({"challenge": challenge, "flag": flag, "time": time.strftime("%Y-%m-%d %H:%M")})
    FLAGS_FILE.write_text(json.dumps(mem, indent=1, ensure_ascii=False))
    FLAGS_FILE.chmod(0o600)
    return True

def flags_table(mem):
    t = Table(title=f"flags found ({len(mem)}, from {FLAGS_FILE}; check them: python -I ctf/check_flags.py)",
              title_justify="left")
    for col in ("challenge", "flag", "found", "CTFd check"):
        t.add_column(col)
    for m in mem:
        ok = m.get("correct")
        t.add_row(m["challenge"], m["flag"], m["time"],
                  "[dim]not checked[/]" if ok is None else "[green]correct[/]" if ok else "[red]wrong[/]")
    return t

def print_board(board):
    t = Table(title="batch results (a flag counts only if a tool printed it; check it in CTFd)", title_justify="left")
    t.add_column("challenge")
    t.add_column("flag found")
    for name, flag in board:
        t.add_row(name, flag or "[dim]-[/]")
    console.print(t)
    note(f"{sum(1 for _, f in board if f)}/{len(board)} challenges gave a flag", "bold green")

def ctf_prompt(q):
    m = TARGET.search(q)
    if q.startswith("CTF challenge"):
        return q
    path = next((w.strip("'\".,)") for w in q.split() if is_path(w)
                 and os.path.exists(os.path.expanduser(w.strip("'\".,)")))), None)
    if path and re.search(r"\b(solve|ctf|flag|challeng\w*|pwn|hack|crack|decode)\b", q, re.I) and len(q) <= 600:
        path = os.path.abspath(os.path.expanduser(path))
        d = path if os.path.isdir(path) else os.path.dirname(path)
        os.chdir(d)
        info = os.path.join(d, "challenge.txt")
        names = [f for f in sorted(os.listdir(d))[:20] if f != "challenge.txt"]
        if FILE_TYPES:
            names = [f"{f} [{sh(['file', '-b', '--', os.path.join(d, f)], timeout=10)[:60]}]" for f in names]
        files = ", ".join(names) or "no files"
        fmt = named_format(q) or DEFAULT_FMT
        cat = "misc"
        if os.path.isfile(info):
            lines = [l for l in open(info, errors="replace").read().splitlines()
                     if l.strip() and not l.startswith(("*", "Files:"))]
            text = " ".join(lines)
            if re.search(r"\b(127\.0\.0\.1|localhost):\d+", text):
                return ctf_prompt("solve this ctf challenge " + text[:500])
            mc = re.match(r"(.+?)\s+\((\w+), \d+ points?\)$", lines[0]) if lines else None
            if mc:
                cat, lines[0] = mc.group(2).lower(), mc.group(1) + ":"
            desc = " ".join(lines)[:1500]
            fmt = named_format(q) or named_format(open(info, errors="replace").read()) or DEFAULT_FMT
        else:
            desc = re.sub(r"\s+", " ", q.replace(path, " ")).strip(" .,:-") + ": " + (
                os.path.basename(path) if d != path else "see the files") + "."
        return (f"CTF challenge ({cat}): {desc} "
                f"Challenge files are in {d}, your shell's working directory ({files}). The flag looks like {fmt}. "
                "Use the tools to solve it, then reply with the flag.")
    if not m or not re.search(r"\b(solve|ctf|flag|challenge|pwn|hack)\b", q, re.I) or len(q) > 600:
        return q
    url = m.group(1).rstrip(".,)")
    url = url if url.startswith("http") else "http://" + url
    fmt = named_format(q) or DEFAULT_FMT
    q = re.sub(r"(flag format:?\s*)?" + FMT_RE.pattern, " ", q, flags=re.I)
    desc = re.sub(r"\b(please|can you|could you|solve|this|one|the|ctf|challenge|at|on)\b", " ", TARGET.sub(" ", q), flags=re.I)
    desc = re.sub(r"\s+", " ", desc).strip(" .,:-")
    desc = (desc[0].upper() + desc[1:] + ". ") if len(desc) > 8 else ""
    return (f"CTF challenge (web): A web app is running at {url} (reachable from your shell). {desc}Find the flag. "
            f"The flag looks like {fmt}. Use the tools to solve it, then reply "
            "with the flag.")

XML_CALL = re.compile(r"<function=([^>\n]+)>(.*?)</function>", re.S)
XML_PARAM = re.compile(r"<parameter=([^>\n]+)>\n?(.*?)\n?</parameter>", re.S)

def calls(text):
    out = []
    for m in re.finditer(r"<tool_call>\s*(.*?)\s*</tool_call>", text, re.S):
        body = m.group(1)
        x = XML_CALL.fullmatch(body.strip())
        if x:
            out.append({"name": x.group(1).strip(), "arguments": {k.strip(): v for k, v in XML_PARAM.findall(x.group(2))}})
            continue
        try:
            c = json.loads(body)
            out.append(c if isinstance(c, dict) else {"name": "?", "arguments": {}, "error": "tool call is not an object"})
        except ValueError:
            out.append({"name": "?", "arguments": {}, "error": "invalid tool call (neither JSON nor <function=...>)"})
    return out

def qwen4_messages(msgs):
    out = []
    for m in msgs:
        if m["role"] != "assistant":
            out.append(m)
            continue
        t = m["content"]
        think = ""
        if "</think>" in t:
            think, t = t.split("</think>", 1)
            think = think.replace("<think>", "").strip()
        cs = [c for c in calls(t) if "error" not in c and isinstance(c.get("arguments", {}), dict)]
        msg = {"role": "assistant", "reasoning_content": think,
               "content": re.sub(r"<tool_call>.*?</tool_call>", "", t, flags=re.S).strip()}
        if cs:
            msg["tool_calls"] = [{"type": "function", "function": {"name": c["name"], "arguments": c.get("arguments") or {}}}
                                 for c in cs]
        out.append(msg)
    return out

def chat_prompt(tok, msgs, tools, think):
    if "<function=" in (tok.chat_template or ""):
        return tok.apply_chat_template(qwen4_messages(msgs), tools=tools, tokenize=False, add_generation_prompt=True,
                                       reasoning_effort="high" if think else "off")
    return tok.apply_chat_template(msgs, tools=tools, tokenize=False, add_generation_prompt=True, enable_thinking=think)

HELP = """commands:
  /help                 this list
  /clear, /reset        forget the conversation (/clear also clears the screen)
  /think [on|off]       thinking mode (default: toggle)
  /auto [on|off]        run every command without asking (default: show)
  /steps N              max tool calls per question (now {steps})
  /ctf URL [notes]      treat as a CTF web task even without the words solve/flag
  /bb URL [scope]       bug-bounty hunt on URL: must test with tools before claiming any finding
  /sh CMD               run CMD yourself and give its output to the model as context
  /retry                answer the last question again
  /history              short view of the conversation
  /save [FILE]          save the conversation as markdown (default ./agent-YYYYmmdd-HHMMSS.md)
  /ctx                  how much of the context window the conversation uses
  /stats                tokens, speed and tool calls this session
  /flags [clear]        flags found so far (kept across sessions in ~/.osm_agent_flags.json); or just ask
                        "what flags did you find?"
  /tools                tools the model can call
  /exit, /quit          leave (Ctrl-C stops the current answer, Ctrl-D exits)"""
console = Console(highlight=False)
TOOL_BLOCK = re.compile(r"<tool_call>\s*(.*?)\s*(</tool_call>|$)", re.S)

def note(msg, style="yellow"):
    console.print(Text(msg, style=style))

def render(text, final=True):
    think, ans = "", text
    if "<think>" in text:
        rest = text.split("<think>", 1)[1]
        think, ans = rest.split("</think>", 1) if "</think>" in rest else (rest, "")

    def pretty(m):
        try:
            body = json.dumps(json.loads(m.group(1)), indent=2, ensure_ascii=False)
        except ValueError:
            body = m.group(1)
        return f"\n**→ tool call**\n```json\n{body}\n```\n"
    ans = TOOL_BLOCK.sub(pretty, ans).strip()
    think = think.strip()
    if not final:
        h = max(console.height - 6, 8)
        think = "\n".join(think.splitlines()[-(4 if ans else h):])
        ans = "\n".join(ans.splitlines()[-h:])
    parts = []
    if think:
        parts.append(Panel(Text(think, style="italic grey58"), title="thinking", title_align="left",
                           border_style="grey35"))
    if ans:
        try:
            parts.append(Markdown(ans, code_theme="monokai"))
        except Exception:
            parts.append(Text(ans))
    return Group(*parts)

REPLY_ROOM = 2048

def fit(msgs, render_prompt, count, limit):
    trimmed = 0
    p = render_prompt(msgs)
    n = count(p)
    for i, m in enumerate(msgs[:-1]):
        if n <= limit - REPLY_ROOM:
            break
        if m["role"] == "tool" and len(m["content"]) > 200:
            msgs[i] = {**m, "content": m["content"][:200] + "\n[older output trimmed to fit the context window]"}
            trimmed += 1
            p = render_prompt(msgs)
            n = count(p)
    while n > limit - REPLY_ROOM and len(msgs) > 1:
        del msgs[0]
        while msgs and msgs[0]["role"] != "user" and len(msgs) > 1:
            del msgs[0]
        trimmed += 1
        p = render_prompt(msgs)
        n = count(p)
    return p, n, trimmed

def looping(buf):
    import zlib
    return len(buf) > 800 and len(zlib.compress(buf[-600:].encode())) < 60

def show_stream(pieces, on_stop):
    buf = ""
    try:
        with Live(render("", False), console=console, transient=True, refresh_per_second=12) as live:
            for piece in pieces:
                buf += piece
                live.update(render(buf, False))
                if looping(buf):
                    on_stop()
                    buf = buf[:800] + "\n[stopped: the model was repeating itself]"
                    break
    except KeyboardInterrupt:
        on_stop()
        raise
    console.print(render(buf))
    return buf

class HF:
    def __init__(self, path, tok):
        try:
            import torch
            from transformers import AutoModelForCausalLM
        except ImportError:
            sys.exit("the hf backend needs PyTorch: pip install torch  (or install llama-server and use the GGUF)")
        self.torch, self.tok = torch, tok
        dev = "cuda" if torch.cuda.is_available() else "cpu"
        self.model = AutoModelForCausalLM.from_pretrained(path, dtype=torch.bfloat16 if dev == "cuda" else torch.float32,
                                                          device_map=dev)

    def generate(self, prompt, samp, prefix=""):
        with self.torch.no_grad():
            return self._generate(prompt, samp, prefix)

    def _generate(self, prompt, samp, prefix=""):
        from transformers import StoppingCriteria, StoppingCriteriaList, TextIteratorStreamer
        ids = self.tok(prompt, return_tensors="pt").to(self.model.device)
        streamer = TextIteratorStreamer(self.tok, skip_prompt=True, skip_special_tokens=True)
        stop = threading.Event()

        class Stop(StoppingCriteria):
            def __call__(self, *_a, **_k):
                return stop.is_set()
        out = {}
        th = threading.Thread(target=lambda: out.update(o=self.model.generate(
            **ids, max_new_tokens=2048, do_sample=True, streamer=streamer,
            stopping_criteria=StoppingCriteriaList([Stop()]), **samp)))
        th.start()

        def on_stop():
            stop.set()
            for _ in streamer:
                pass
            th.join()
        text = show_stream((p for s in ([prefix], streamer) for p in s), on_stop)
        th.join()
        n_prompt = ids.input_ids.shape[1]
        return text, out["o"].shape[1] - n_prompt, out["o"].shape[1]

def first(*paths):
    return next((Path(p).expanduser() for p in paths if p and Path(p).expanduser().exists()), None)

LLAMA_SERVER = first(os.environ.get("OSM_LLAMA_SERVER"), __import__("shutil").which("llama-server"),
                     ROOT / "bin" / "llama-server", next(ROOT.glob("bin/llama/**/llama-server.exe"), None),
                     Path.home() / "llama.cpp/build/bin/llama-server")
_git = __import__("shutil").which("git")
BASH = WIN and first(os.environ.get("OSM_BASH"), _git and Path(_git).resolve().parents[1] / "bin" / "bash.exe",
                     r"C:\Program Files\Git\bin\bash.exe")
GGUF_DIR = first(os.environ.get("OSM_GGUF_DIR"), "/media/limbo/Gaming/OSM/gguf") or ROOT / "models" / "gguf"
DEFAULT_MODEL = first(os.environ.get("OSM_MODEL"), ROOT / "models" / "osm", "/media/limbo/Gaming/OSM/osm-qwen-final")
LOG_DIR = Path(os.environ.get("XDG_CACHE_HOME", Path.home() / ".cache")) / "osm-agent"

def find_gguf(model, quant):
    ggufs = sorted(Path(model).glob("*.gguf"))
    for q in (quant, "q8_0", "q6_k"):
        hit = next((g for g in ggufs if q.lower() in g.name.lower()), None)
        if hit:
            return hit
    return ggufs[0] if ggufs else GGUF_DIR / f"{Path(model).resolve().name}-{quant}.gguf"

class Llama:
    def __init__(self, path, ctx=16384, quant="q8_0", gguf=None, server=LLAMA_SERVER, extra=""):
        real = Path(path).resolve()
        gguf = Path(gguf) if gguf else find_gguf(real, quant)
        if not gguf.exists() and real.name == "tokenizer-compat":
            sys.exit("give the model file with --gguf (this --model is only a tokenizer)")
        if quant != "q8_0" and not gguf.exists():
            sys.exit(f"no {gguf}: build it with  bash ctf/quantize.sh {real}")
        if not gguf.exists():
            conv = first(Path(server).resolve().parents[2] / "convert_hf_to_gguf.py",
                         Path.home() / "llama.cpp/convert_hf_to_gguf.py")
            if not conv or not list(real.glob("*.safetensors")):
                sys.exit(f"no GGUF model file found in {real}. Run setup.sh (it downloads one), or pass --gguf FILE.")
            note(f"[converting {real.name} to {gguf.name} for llama.cpp, once]", "dim")
            GGUF_DIR.mkdir(parents=True, exist_ok=True)
            subprocess.run([sys.executable, str(conv), str(real), "--outtype", "q8_0", "--outfile", str(gguf)],
                           check=True, capture_output=True)
        import requests
        self.rq = requests
        LOG_DIR.mkdir(parents=True, exist_ok=True)
        for gpu in (["-ngl", "99"], ["-ngl", "0", "--device", "none"]):
            if self._start(server, gguf, ctx, gpu, extra):
                return
            if "none" in gpu or "-ngl" in extra or "--n-gpu-layers" in extra or "-dev" in extra:
                break
            note("[the model did not fit on the GPU (or there is none): running on the CPU, slower]", "yellow")
        sys.exit(f"llama-server could not load the model; see {LOG_DIR / 'llama-server.log'}")

    def _start(self, server, gguf, ctx, gpu, extra):
        import atexit
        import socket
        with socket.socket() as so:
            so.bind(("127.0.0.1", 0))
            port = so.getsockname()[1]
        self.url = f"http://127.0.0.1:{port}"
        log = open(LOG_DIR / "llama-server.log", "w")
        self.proc = subprocess.Popen([str(server), "-m", str(gguf), *gpu, "-c", str(ctx),
                                      "--host", "127.0.0.1", "--port", str(port), "--no-webui"] + shlex.split(extra),
                                     stdout=log, stderr=log)
        atexit.register(self.proc.terminate)
        for _ in range(480):
            if self.proc.poll() is not None:
                return False
            try:
                if self.rq.get(self.url + "/health", timeout=1).ok:
                    return True
            except self.rq.RequestException:
                pass
            time.sleep(0.25)
        self.proc.terminate()
        return False

    def generate(self, prompt, samp, prefix=""):
        r = self.rq.post(self.url + "/completion", stream=True, json={
            "prompt": prompt, "n_predict": 2048, "stream": True, "cache_prompt": True, "min_p": 0, **samp})
        r.raise_for_status()
        meta = {}

        def pieces():
            yield prefix
            for line in r.iter_lines():
                if line.startswith(b"data: "):
                    d = json.loads(line[6:])
                    if d.get("stop"):
                        meta.update(d)
                    yield d.get("content", "")
        text = show_stream(pieces(), r.close)
        n = meta.get("tokens_predicted", 0)
        return text, n, meta.get("tokens_evaluated", 0) + n

def setup_readline():
    try:
        import atexit
        import readline
    except ImportError:
        return False
    hist = os.path.expanduser("~/.osm_agent_history")
    try:
        readline.read_history_file(hist)
    except OSError:
        pass
    readline.set_history_length(1000)
    atexit.register(readline.write_history_file, hist)
    return True

def to_markdown(msgs):
    out = []
    for m in msgs:
        role = {"user": "## You", "assistant": "## OSM", "tool": "### tool output"}[m["role"]]
        body = m["content"] if m["role"] != "tool" else "```\n" + m["content"] + "\n```"
        out.append(f"{role}\n\n{body}\n")
    return "\n".join(out)

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--model", default=str(DEFAULT_MODEL or ""),
                    help="model folder (tokenizer + GGUF, or full weights); default: $OSM_MODEL, ./models/osm")
    ap.add_argument("--no-think", action="store_true")
    ap.add_argument("--quant", default="q8_0", help="GGUF quant for the llama backend: q8_0 (auto-built) or q4_k_m (ctf/quantize.sh)")
    ap.add_argument("--yes", action="store_true", help="run tool calls without asking")
    ap.add_argument("--max-steps", type=int, default=10)
    ap.add_argument("--ctx", type=int, default=16384,
                    help="context window in tokens (model max 40960; trained on <=4096-token texts, so longer is "
                         "possible but less reliable)")
    ap.add_argument("--attempts", type=int, default=3,
                    help="CTF task: fresh attempts when one ends without a flag (each attempt samples differently)")
    ap.add_argument("--ctfd", action="store_true",
                    help="check final flags against the local CTFd (like submitting): a wrong one is answered "
                         "'incorrect' and the model keeps going or retries; the model never sees the real flags")
    ap.add_argument("--block-repeats", action="store_true", help="don't run a call that nearly repeats an earlier one this turn")
    ap.add_argument("--file-types", action="store_true", help="CTF task: list each file with its `file` type")
    ap.add_argument("--gguf", help="llama backend: this GGUF file (first shard of a split one) instead of the "
                    "auto-built one; e.g. Qwen4 with --model .../qwen4-meta/tokenizer-compat")
    ap.add_argument("--server", default=str(LLAMA_SERVER or ""), help="llama-server binary (default: $OSM_LLAMA_SERVER, PATH, ./bin)")
    ap.add_argument("--server-args", default="", help="extra llama-server flags, e.g. '--n-cpu-moe 10' for a big MoE")
    ap.add_argument("--check", action="store_true", help="print what was found (model, GGUF, llama-server, sandbox, tools) and exit")
    ap.add_argument("--backend", choices=["llama", "hf"], default="llama" if LLAMA_SERVER else "hf",
                    help="llama: llama.cpp Q8_0, ~360 tok/s (default when built); hf: transformers, ~100 tok/s")
    a = ap.parse_args()
    global FILE_TYPES
    FILE_TYPES = a.file_types
    if a.check:
        sys.exit(doctor(a))
    if not a.model or not Path(a.model).is_dir():
        sys.exit(f"model folder not found: {a.model or '(none)'}\nRun setup.sh to download it, or set OSM_MODEL / pass --model DIR.")
    if a.backend == "llama" and not (a.server and Path(a.server).exists()):
        sys.exit("llama-server not found. Run setup.sh (it downloads one), set OSM_LLAMA_SERVER, or use --backend hf.")
    tok = AutoTokenizer.from_pretrained(a.model)
    qwen4 = "<function=" in (tok.chat_template or "")
    if a.ctx > 40960 and not qwen4:
        print(f"--ctx {a.ctx} is above the model's maximum of 40960; using 40960")
        a.ctx = 40960

    state = {"always": a.yes, "jail": None}
    can_jail = jail_works()
    if not can_jail:
        print("note: the bubblewrap sandbox is not available, so CTF commands are not confined and ask first "
              "(install: sudo apt install bubblewrap; Ubuntu 24.04 also needs: sudo sysctl kernel.apparmor_restrict_unprivileged_userns=0)")
    tools = make_tools(load_kb(), state)
    ctfd = None
    if a.ctfd:
        try:
            from check_flags import real_flags
            ctfd = set(real_flags())
        except Exception as e:
            print(f"note: --ctfd needs the local CTFd with its admin password ({type(e).__name__}); continuing without it")
    llm = Llama(a.model, a.ctx, a.quant, a.gguf, a.server, a.server_args) if a.backend == "llama" else HF(a.model, tok)
    has_rl = setup_readline()
    think = not a.no_think
    msgs, schema = [], TOOLS
    stats = {"turns": 0, "gen_tokens": 0, "gen_s": 0.0, "tool_calls": 0}
    console.print(f"[bold green]OSM agent[/] [dim]{escape(a.model)} · {a.backend}[/]\n[dim]tools: {', '.join(tools)} · thinking "
                  f"{'on' if think else 'off'} · /help for commands[/]")
    pending = None
    queue, board = [], None
    attempt = 1
    while True:
        if pending is None and queue:
            pending = queue.pop(0)
            note(f"\n[batch] challenge {len(board) + 1}/{len(board) + len(queue) + 1}: {pending.split('/')[-1]}", "bold magenta")
        if pending is None:
            try:
                q = input("\n\001\033[1;32m\002>>>\001\033[0m\002 " if has_rl else "\n>>> ").strip()
            except (EOFError, KeyboardInterrupt):
                break
        else:
            q, pending = pending, None
        if not q:
            continue
        if q.startswith("/"):
            cmd, _, arg = q.partition(" ")
            arg = arg.strip()
            if cmd in ("/exit", "/quit"):
                break
            elif cmd == "/help":
                note(HELP.format(steps=a.max_steps), "cyan")
            elif cmd in ("/reset", "/clear"):
                msgs, schema = [], TOOLS
                if cmd == "/clear":
                    print("\033[2J\033[H", end="")
                note("[conversation cleared]", "dim")
            elif cmd == "/think":
                think = {"on": True, "off": False}.get(arg, not think)
                note(f"[thinking {'on' if think else 'off'}]", "dim")
            elif cmd == "/auto":
                if arg in ("on", "off"):
                    state["always"] = arg == "on"
                note(f"[auto-run every command: {'ON (nothing asks first!)' if state['always'] else 'off'}]",
                     "bold red" if state["always"] else "dim")
            elif cmd == "/steps":
                if arg.isdigit() and int(arg) > 0:
                    a.max_steps = int(arg)
                note(f"[max tool calls per question: {a.max_steps}]", "dim")
            elif cmd == "/ctf":
                if not arg:
                    print("usage: /ctf URL [notes about the challenge]")
                else:
                    pending = "solve ctf " + arg
            elif cmd == "/bb":
                if not arg:
                    print("usage: /bb URL [scope / notes]")
                else:
                    pending = "bug bounty " + arg
            elif cmd == "/sh":
                if not arg:
                    print("usage: /sh CMD")
                else:
                    out = sh(arg, timeout=300)[:MAX_OUT]
                    console.print(Panel(Text(out), title=f"$ {escape(arg)}", title_align="left", border_style="cyan"))
                    msgs.append({"role": "user", "content": f"I ran `{arg}` myself. Output:\n```\n{out}\n```"})
                    note("[output added to the conversation]", "dim")
            elif cmd == "/retry":
                last = next((i for i in range(len(msgs) - 1, -1, -1)
                             if msgs[i]["role"] == "user" and not msgs[i]["content"].startswith(("Check: ", "I ran `"))), None)
                if last is None:
                    print("[nothing to retry]")
                else:
                    pending = msgs[last]["content"]
                    msgs = msgs[:last]
            elif cmd == "/history":
                for m in msgs:
                    t = m["content"].replace("\n", " ")
                    print(f"{m['role']:>9}: {t[:110]}{'…' if len(t) > 110 else ''}")
                print(f"[{len(msgs)} messages]")
            elif cmd == "/save":
                path = arg or time.strftime("agent-%Y%m%d-%H%M%S.md")
                Path(path).write_text(to_markdown(msgs))
                note(f"[saved {len(msgs)} messages to {path}]", "green")
            elif cmd == "/ctx":
                if msgs:
                    n_now = len(tok(chat_prompt(tok, msgs, schema, think)).input_ids)
                else:
                    n_now = 0
                note(f"[context: {n_now:,} of {a.ctx:,} tokens used ({100 * n_now / a.ctx:.0f}%), {len(msgs)} messages. "
                     f"The whole conversation is sent every turn (a CTF task starts fresh). When it would pass "
                     f"{a.ctx - REPLY_ROOM:,}, the oldest tool outputs are shortened, then the oldest messages dropped. "
                     f"Model max 40,960; it was trained on texts up to ~4k tokens, so very long chats get less reliable. "
                     f"Change with --ctx N.]", "cyan")
            elif cmd == "/flags":
                if arg == "clear":
                    FLAGS_FILE.unlink(missing_ok=True)
                    note("[flag memory cleared]", "dim")
                else:
                    mem = load_flags()
                    console.print(flags_table(mem) if mem else Text("[no flags found yet]", style="dim"))
            elif cmd == "/stats":
                sp = stats["gen_tokens"] / stats["gen_s"] if stats["gen_s"] else 0
                note(f"[{stats['turns']} questions, {stats['tool_calls']} tool calls, {stats['gen_tokens']} tokens "
                      f"generated in {stats['gen_s']:.1f}s = {sp:.1f} tok/s average]", "cyan")
            elif cmd == "/tools":
                for t in schema:
                    f = t.get("function", t)
                    print(f"  {f['name']}: {f.get('description', '')[:90]}")
            else:
                note(f"unknown command {cmd}; /help lists them", "red")
            continue
        subs = challenge_dirs(q)
        if subs:
            queue, board = [f"solve the ctf in {d}" for d in subs], []
            note(f"[batch] {len(subs)} challenge folders: solving them one at a time (Ctrl-C stops the batch)", "bold magenta")
            continue
        task = ctf_prompt(q)
        state["jail"] = None
        if task != q or q.startswith("CTF challenge"):
            msgs, schema = [], CTF_TOOLS
            if can_jail:
                if not re.search(r"(^|\s)" + PATH_START, q):
                    os.makedirs(CTF_HOME / "web", exist_ok=True)
                    os.chdir(CTF_HOME / "web")
                state["jail"] = os.getcwd()
            note(f"[agent] CTF task (fresh episode, CTF tools): {task}", "magenta")
        elif (bb := bb_prompt(q)) != q or q.startswith("ADVANCED BUG BOUNTY TASK"):
            task, msgs, schema = bb, [], TOOLS
            note(f"[agent] bug-bounty task (fresh episode): {task}", "magenta")
        elif not msgs:
            schema = TOOLS
        if task == q and re.search(r"\bflags?\b|\bsolved\b|\bfound\b", q, re.I) and load_flags():
            task = q + "\n\n[Memory: flags you found earlier, saved by the agent (each one was printed by a tool):\n" + \
                "\n".join(f"- {m['challenge']}: {m['flag']} ({m['time']})" for m in load_flags()) + "]"
        samp = dict(temperature=0.6, top_p=0.95, top_k=20) if think else dict(temperature=0.7, top_p=0.8, top_k=20)
        if qwen4:
            samp = dict(temperature=1.0, top_p=0.95, top_k=20) if think else \
                dict(temperature=0.7, top_p=0.8, top_k=20, presence_penalty=1.5)
        msgs.append({"role": "user", "content": task})
        stats["turns"] += 1
        outs, last_call, checks, repeats, stopped = [], None, 0, 0, False
        done_calls, blocked = [], 0
        turn_tok, turn_s = 0, 0.0
        try:
            for step in range(a.max_steps + 6):
                if step == a.max_steps + checks + blocked:
                    note(f"\n[agent] step limit ({a.max_steps}) reached without a final answer; ask again to continue.")
                    break
                p, used, cut = fit(msgs, lambda ms: chat_prompt(tok, ms, schema, think),
                                   lambda t: len(tok(t).input_ids), a.ctx)
                if cut:
                    note(f"[context full: trimmed {cut} old message(s) to stay under {a.ctx} tokens]")
                console.print()
                t0 = time.time()
                text, n, ctx_len = llm.generate(p, samp, "<think>" if qwen4 and think else "")
                text = text.strip()
                dt = time.time() - t0
                turn_tok, turn_s = turn_tok + n, turn_s + dt
                stats["gen_tokens"] += n
                stats["gen_s"] += dt
                pct = 100 * ctx_len / a.ctx
                note(f"[{n / dt:.1f} tok/s · {n} tokens · {dt:.1f}s · context {ctx_len:,}/{a.ctx:,} ({pct:.0f}%)]",
                     "dim" if pct < 75 else "yellow" if pct < 90 else "bold red")
                msgs.append({"role": "assistant", "content": text})
                cs = calls(text)
                if not cs:
                    bad = unverified_flags(text, outs)
                    if bad and outs and checks < 2:
                        checks += 1
                        why = ("is only one of xorbrute's brute-force guesses, not a confirmed flag"
                               if any(b[b.find("{"):] in o for b in bad for o in outs) else
                               "does not appear in any tool output so far")
                        msg = (f"Check: {', '.join(bad)} {why}. Don't guess a flag: "
                                f"keep investigating with the tools, or say you haven't found it yet.")
                        console.print(Text(f"\n[verifier] {msg}", style="bold yellow"))
                        msgs.append({"role": "user", "content": msg})
                        continue
                    untested = unverified_bb_claim(text, outs, task)
                    if untested and checks < 2:
                        checks += 1
                        msg = f"Check: {untested}"
                        console.print(Text(f"\n[verifier] {msg}", style="bold yellow"))
                        msgs.append({"role": "user", "content": msg})
                        continue
                    given = FLAG_RE.findall(text.split("</think>")[-1])
                    if ctfd is not None and given and checks < 2 and task.startswith("CTF challenge") \
                            and not any(f in ctfd for f in given):
                        checks += 1
                        msg = (f"Check: the CTF platform says {', '.join(sorted(set(given)))} is incorrect. Look for "
                               f"another flag or a step you have not done yet, then reply with the correct flag.")
                        console.print(Text(f"\n[ctfd] {msg}", style="bold yellow"))
                        msgs.append({"role": "user", "content": msg})
                        continue
                    break
                for c in cs:
                    f = tools.get(c.get("name"))
                    key = json.dumps(c, sort_keys=True)
                    stats["tool_calls"] += 1
                    cmd_ = str(c.get("arguments", {}).get("command", "")) if c.get("name") == "run_shell" else ""
                    dup = near_dup(c, done_calls) if a.block_repeats and blocked < 3 else None
                    done_calls.append(c)
                    if dup:
                        blocked += 1
                        res = (f"(not run: nearly the same as your earlier call {json.dumps(dup.get('arguments', {}))[:200]}, "
                               "whose output is above. Repeating it will not help. Do something different: another tool, "
                               "another file, decode or transform the output you have, or answer if you have the flag.)")
                        f = None
                        note("[agent] near-repeat of an earlier call: not run")
                    elif schema is CTF_TOOLS and re.search(r"\bfind\s+/(\s|$)", cmd_):
                        res = ("(not run: find / searches the whole disk, which takes minutes. The challenge files are "
                               f"all in the working directory {os.getcwd()}: {', '.join(sorted(os.listdir()))})")
                        f = None
                    elif SERVER.search(cmd_) and not re.search(r"&\s*($|;|\n)|\bnohup\b|\btimeout\s", cmd_):
                        res = ("(not run: this starts a server that runs until killed, so the command would hang. "
                               "Start it in the background and then query it, e.g. `CMD > server.log 2>&1 & sleep 2; "
                               "curl -s 127.0.0.1:PORT/`. Often no server is needed: read or run the files directly.)")
                        f = None
                    else:
                        res = None
                    try:
                        res = res or c.get("error") or (f(**c.get("arguments", {})) if f else
                                                  f"unknown tool {c.get('name')}. The tools are: "
                                                  f"{', '.join(t.get('function', t)['name'] for t in schema)}. "
                                                  "If no tool is needed, answer the user directly.")
                    except Exception as e:
                        res = f"tool error: {e}"
                    if c.get("name") == "run_shell" and "No such file" in res:
                        fixed = fix_missing_path(str(c.get("arguments", {}).get("command", "")), msgs)
                        if fixed:
                            note(f"[agent] file not in {os.getcwd()}: rerunning with the full path")
                            res = f"(that file is not in the current directory; ran it with the full path: {fixed})\n" + sh(fixed, timeout=60)
                        else:
                            res += f"\n(files in the working directory {os.getcwd()}: {', '.join(sorted(os.listdir())[:30])})"
                    repeats = repeats + 1 if key == last_call else 0
                    if key == last_call:
                        res = "(identical to your previous call, so the result is the same; try a different approach)\n" + res
                    elif len(outs) >= 2 and outs[-1] == outs[-2] == res[:MAX_OUT]:
                        res = ("(the last 3 commands all gave this same output: this approach is not working. Step back "
                               "and try a different technique, e.g. the forms, parameters or files you have seen)\n" + res)
                        note("[agent] no progress for 3 calls: nudging the model to change approach")
                    last_call = key
                    res = res[:MAX_OUT]
                    outs.append(res)
                    console.print(Panel(Text(res[:1500] + ("\n…" if len(res) > 1500 else "")),
                                        title=f"[bold cyan]{escape(str(c.get('name')))}[/] output", title_align="left",
                                        border_style="cyan"))
                    msgs.append({"role": "tool", "content": res})
                if repeats >= 2:
                    note("\n[agent] the model repeated the same call 3 times: stopping this turn; rephrase or give it a hint.")
                    break
        except KeyboardInterrupt:
            note("\n[stopped; the conversation keeps what was done so far]", "red")
            queue, stopped = [], True
        if turn_s:
            note(f"[turn: {turn_tok} tokens in {turn_s:.1f}s of generation = {turn_tok / turn_s:.1f} tok/s]", "dim")
        if task.startswith("CTF challenge"):
            ans = msgs[-1]["content"].split("</think>")[-1] if msgs and msgs[-1]["role"] == "assistant" else ""
            given = " ".join(open(x, errors="replace").read() for x in os.listdir() if x.endswith(".txt") and os.path.isfile(x))
            named = DEFAULT_FMT not in task
            got = [as_printed(f, outs, named) for f in FLAG_RE.findall(ans) if seen_in(f, outs) and f not in given + task]
            for f in FLAG_RE.findall(ans):
                if as_printed(f, outs, named) != f:
                    note(f"[agent] the tool printed {as_printed(f, outs, named)}, not {f}: using the printed flag", "yellow")
            url = TARGET.search(task)
            name = (os.path.basename(os.getcwd()) if re.search(r"(^|\s)" + PATH_START, q) or not url
                    else url.group(1).rstrip(".,)"))
            if got and remember_flag(name, got[0]):
                note(f"[memory] saved {name}: {got[0]}  (/flags lists them)", "bold green")
            ok = [f for f in got if ctfd is None or f in ctfd]
            if not ok and not stopped and attempt < a.attempts:
                attempt += 1
                note(f"\n[agent] no {'correct ' if ctfd is not None else ''}flag: fresh attempt {attempt}/{a.attempts}",
                     "magenta")
                pending = task
                continue
            attempt = 1
        if board is not None:
            board.append((name, got[0] if got else ""))
            if not queue:
                print_board(board)
                board = None

if __name__ == "__main__":
    main()