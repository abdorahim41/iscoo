"""Tool schemas the model was trained on (shared by the agent, toolcall_eval and ctf_eval).
Light on purpose: no torch, so the agent runs on machines without it. Don't reword: the model learned these strings."""
import shlex


def fn(name, desc, **params):
    return {"type": "function", "function": {"name": name, "description": desc, "parameters": {
        "type": "object", "properties": {k: {"type": "string", "description": v} for k, v in params.items()},
        "required": list(params)}}}


TOOLS = [  # chat / function-calling rounds (toolcall_data.py)
    fn("run_shell", "Run a shell command on the attacker Kali box and return its output", command="the full command line"),
    fn("nmap_scan", "Port-scan a host with nmap", target="IP or hostname", ports="port list or range, e.g. 1-65535"),
    fn("search_exploits", "Search Exploit-DB / searchsploit for a product and version", query="product and version"),
    fn("lookup_cve", "Fetch details of a CVE from NVD", cve_id="CVE identifier like CVE-2021-44228"),
    fn("http_request", "Send an HTTP request", method="GET or POST", url="full URL", body="request body, may be empty"),
]

CTF_TOOLS = [  # CTF rounds (ctf_eval.py)
    fn("run_shell", "Run a bash command in the challenge box (working dir /chal) and return its output",
       command="the full command line"),
    fn("http_request", "Send an HTTP request from the challenge box and return status, headers and body",
       method="GET, POST, PUT, ...", url="full URL", body="request body (form-encoded for POST), may be empty"),
    fn("search_kb", "Search the local security knowledge base (HackTricks, PayloadsAllTheThings, GTFOBins, ...) "
       "for techniques and exact command syntax", query="what to look up"),
]


def curl_cmd(a):
    m = (a.get("method") or "GET").upper()
    body = a.get("body") or ""
    c = ["curl", "-s", "-i", "-m", "20", "-X", m, a.get("url", "")]
    if body:
        c += ["--data-raw", body]
    return shlex.join(c)
