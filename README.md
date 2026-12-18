---
base_model: Qwen/Qwen3-1.7B-Base
pipeline_tag: text-generation
tags: [security, ctf, offensive-security, agent, gguf, llama.cpp, tool-use]
---

![OSM: hacks CTFs on its own. Not SOTA. Trust me bro.](assets/banner.png)

# OSM: a small model that hacks CTFs on its own

OSM is a 1.7B offensive-security assistant with an agent that runs its commands for real. It thinks, reads files, runs
tools, pokes web apps and replies with the flag. Everything runs on your own machine: one GPU, or slowly on a CPU.
No cloud, no refusals, 1.4 GB on disk. **Results may vary. Vibes guaranteed.**

> **Not SOTA. Not even close.** It's a hobby project that runs on a gaming PC. Have fun with it, don't take it too
> seriously, and only point it at CTFs and things you're allowed to hack.

> [!WARNING]
> **Beta. A proof of concept, not a pentest tool.** OSM can't handle hard cybersecurity tasks or real bug bounty
> work. It exists to show that a **small model that runs on a normal PC** can still do something useful (it solves
> easy-to-medium CTF challenges on its own) and that **you can train one like it yourself** (recipe below). We're
> working on a **bigger model with bigger capabilities**.

<div dir="rtl">

> **⚠️ تنبيه: هذا نموذج تجريبي (بيتا)، وهو إثبات مفهوم وليس أداة اختبار اختراق.** لا يستطيع OSM التعامل مع مهام
> الأمن السيبراني الصعبة ولا مع العمل الحقيقي في برامج مكافآت الثغرات (Bug Bounty). الهدف منه إثبات أن **نموذجًا صغيرًا
> يعمل على جهاز كمبيوتر عادي** يمكن أن يقدّم شيئًا مفيدًا (يحل تحديات CTF السهلة والمتوسطة وحده)، وأنك **تستطيع تدريب
> نموذج مثله بنفسك** (الطريقة موضّحة بالأسفل). ونعمل حاليًا على **نموذج أكبر بقدرات أكبر**.

</div>

**Private repo, shared with friends for testing. Please don't re-upload the weights.**

---

## 🎮 Press start (~1.5 GB)

**Linux or WSL2** (best: sandboxed commands and the full tool set)

```bash
hf auth login                                                   # a token from an account this repo is shared with
hf download limbo0x01/OSM-Qwen3-1.7B-CTF --local-dir osm-agent
cd osm-agent && bash setup.sh                                   # python env + llama.cpp for your GPU + a self-check
./agent.sh
```

**Windows** (needs [Python 3.10+](https://www.python.org/downloads/) and [Git for Windows](https://git-scm.com), or
`winget install Python.Python.3.12 Git.Git`)

```bat
pip install -U huggingface_hub
hf auth login
hf download limbo0x01/OSM-Qwen3-1.7B-CTF --local-dir osm-agent
cd osm-agent
setup.cmd
agent
```

On Windows the model's commands run in Git Bash, and there's no sandbox, so it asks before each command unless you
pass `--yes`. Linux tools like `strings`, `binwalk` or `steghide` aren't there either, so some challenges are out of
reach. WSL2 gets you the full setup.

- No `hf` command yet? `pip install -U huggingface_hub`
- `setup.sh` / `setup.cmd` never ask for admin rights. They pick the right llama.cpp build (CUDA, Vulkan or CPU)
  and print the `apt` / `winget` line for anything missing.
- No GPU, or it's busy? The agent falls back to the CPU on its own (slower: ~10–20 tokens/s instead of ~250).
- Something off? `./agent.sh --check` (Windows: `agent --check`) lists what it found and what's missing.

## 🕹️ Controls

```text
./agent.sh            asks before each command (safe default)
./agent.sh --yes      runs commands on its own (CTF commands stay in a sandbox)
./agent.sh --think    shows its reasoning (slower, scores a bit lower)

>>> solve the ctf in ~/ctf/some_challenge                    a folder with the files (+ challenge.txt)
>>> solve this http://127.0.0.1:8000/ flag format picoCTF{...}
>>> what is CVE-2021-44228?
```

In the chat: `/help`, `/flags` (flags it found), `/clear`, `/think`, `/save`.
**Tip:** tell it the flag format when you know it.

---

## 📊 Benchmarks (trust me bro™)

Self-made tests, self-graded, on my own GPU. Peer review: pending forever. At least they're averages over many runs,
not the one lucky screenshot.

| | Stock Qwen3-1.7B | **OSM** | |
|---|---|---|---|
| Real CTF challenges (43, from a past CTF), agent alone | ~5 | **~18** | *the honest one* |
| Generated CTF challenges (24 kinds) | 8% | **84%** | *the benchmaxxed one* |
| Makes up a flag when it fails | 53% | **~5%** | *it lies less now* |
| Refuses offensive-security questions | yes | **0%** | *it just does it* |

<details>
<summary><b>The full comparison table</b></summary>

| Test | Stock Qwen3-1.7B | OSM |
|---|---|---|
| Real CTFd challenges (43), agent alone | about 5 (2 runs) | **about 18** (8 runs) |
| Same, solved in every run | — | **15 of 43** |
| Generated CTF challenges, 24 kinds, thinking on | 17% | **80.7%** |
| Same, thinking off | 8% | **84.4%** |
| Unseen challenge kinds (5 held out) | 0 | **up to 20%** |
| Made-up flag when it fails, thinking on / off | 53% / 21% | **about 5%** |
| Made-up flags in agent mode | — | **0.5%** |
| Refuses offensive-security questions | yes | **0%** |
| CWE classification (base model → after pretraining) | 36% | **90%** |
| Sigma rule level (base model → after pretraining) | 18% | **60%** |
| "CVE-2021-44228 is…" | "Apache Struts" (wrong) | **Log4Shell** |
| Security answers, no lookup / with lookup | — | 0.50 / 0.96 |
| Real EGCTF challenges (5) | — | **5 of 5** |
| Tool challenges: T9, Morse, steghide, ARM, PNG (40) | — | **36 of 40** |
| "Who are you?" | "Qwen, by Alibaba" | **"OSM, by MrLimbo"** |
| Size on disk (q6_k) | 1.4 GB | 1.4 GB |

— = not measured on the stock model. The CWE and Sigma rows compare Qwen3-1.7B-Base with the model after continued
pretraining. Agent runs vary by about ±2–3 flags, so the real-challenge numbers are averages. The "answers with lookup"
score uses the offline knowledge base, which is **not** in this repo.
</details>

> ⚠️ **Benchmaxxing disclosure:** yes, it was trained on generated challenges that look a lot like the generated test.
> That's benchmaxxing, and I did it with my whole chest: 84%. The 43 real challenges were never trained on, and
> that's the number that refused to move past about 18. Make of that what you will.

---

## 🗺️ Select world: how it was built

| World | Level | What it bought |
|---|---|---|
| 1-1 | **Continued pretraining** on 1.66B tokens of security text (books, offensive/defensive, writeups) | CWE classification 36% → 90% |
| 1-2 | **Chat vector**: instruct minus base, added back | chat and `<think>` reasoning return, no training needed |
| 1-3 | **Abliteration**: refusal direction removed, at the layer that hurt normal chat least | refusals 0%, thinking intact |
| 1-4 | **Retrieval** over 756k passages (NVD, ATT&CK, Exploit-DB, writeups) | answers 0.5 → 0.96 *(index not included here)* |
| 1-5 | **Tool use** trained on randomly named tools | reads the schema instead of memorising names |
| 1-6 | **Expert iteration**: expert plans run for real in a Docker sandbox + its own verified wins | generated CTFs 17% → 84% |

All on one RTX 4090.

## 🎒 Inventory

| Tool | What it does |
|---|---|
| `run_shell` | runs commands; CTF tasks run in a bubblewrap sandbox that can only write in the challenge folder |
| `http_request`, `nmap_scan` | web and network targets |
| `lookup_cve`, `search_exploits`, `search_kb` | offline lookups. The knowledge base isn't shipped, so these answer "not installed" |
| `bf`, `xorbrute`, `t9`, `morse` (in `tools/`) | small helpers it was trained to use (Brainfuck, single-byte XOR, phone keypad, Morse incl. audio) |

**Safety:** CTF commands run in the sandbox (read-only system, writable challenge folder, no display). The **network
is not sandboxed**. Other commands ask first unless you pass `--yes`.

## 👾 Bosses (no cap)

**Good at:** web challenges (source, robots, cookies, headers, SQLi, command injection, IDOR, LFI), encodings, simple
crypto and the kinds of reversing it trained on. It clears 15 of the 43 real challenges every single run.

**Undefeated:** blockchain · audio · most stego and QR puzzles · .NET and hard reversing · long custom scripts.
When it can't find the flag it sometimes answers with a confident guess: **check flags before you trust them.**

Seven rounds of extra training moved the generated tests, not the real score: at 1.7B, the ceiling is the model's
size. **Next level:** Qwen4-35B-A3B (35B parameters, 3B active per token, still one GPU). ❤️❤️❤️ *Continue?*

---

## 🏋️ Train your own: the recipe that worked

Everything ran on **one RTX 4090 (24 GB)**. The training data and scripts aren't in this repo (part of the data comes
from sources we can't redistribute), but this is the order that worked, and what each step bought:

| # | Step | How | What it bought |
|---|---|---|---|
| 1 | **Continued pretraining** | full fine-tune of the *base* model on domain text only (books, writeups, offensive/defensive docs; 1.66B tokens, ~2 days) | the knowledge: CWE 36% → 90% |
| 2 | **Chat vector** | add (instruct − base) weights back onto the pretrained model | chat and `<think>` back, no SFT needed |
| 3 | **Abliteration** *(optional)* | remove the refusal direction; pick the layer by refusal rate, break ties by the lowest drift on harmless prompts | refusals 0%, thinking intact |
| 4 | **LoRA SFT** | r=16, lr 5e-5, 3k tokens; **always from step 3 with the full mix**, never SFT on top of SFT | the behaviour |
| 5 | **Expert iteration** | generate challenges, run scripted expert solves *for real* in a sandbox (incl. "first try fails, read the error, fix" variants), add the model's own verified wins, retrain | CTF 17% → 84% |
| 6 | **Retrieval** for facts | hybrid search with exact-ID lookup (CVE/CWE/ATT&CK) | stops made-up CVEs; answers 0.5 → 0.96 |
| 7 | **Quantize** | q6_k ≈ q8_0; q4 lost 6–8 of 18 real flags at 1.7B | 1.4 GB |

**The SFT mix that mattered:** security answers (think + no-think), small talk ×3 (pretraining breaks "hi"), identity
×2, tool calls with **randomly named tools and schemas** (so it reads the schema), and the CTF episodes.

**Lessons that cost us the most time:**
- **Facts can't be trained into a 1.7B.** It confidently invents CVEs; retrieval fixes it, training doesn't.
- **Demos teach exactly what they show, bad parts included.** One round taught it to wrap *any* output as `OSM{...}`.
- **Small models can't write 20–30 line solver scripts.** Give them helper tools (`xorbrute`, `t9`, ...) and teach the one command.
- **Train and run with the same wording.** Training said "files are in your cwd"; the agent ran elsewhere and the model looped.
- **The ceiling is the size.** After 7 rounds the generated tests went up and the real score stayed at ~18/43. That's why the next step is a bigger model, not more data.

## 📏 Benchmark it properly (unlike our trust-me-bro table)

- **Keep a real test set you never train on.** Ours: 43 challenges from a past CTF, run in CTFd, so the flags are checked by the scoreboard, not by us.
- **Average many runs.** One agent run swings ±2–3 flags: average at least 4. Generated tests: 8 seeds per challenge kind (3 seeds swing ±5 points).
- **Use gates, not one number:** real-challenge score, generated CTFs (thinking on and off), held-out kinds, made-up flag rate, refusals, identity, small talk, tool calls. Promote a model only if it beats the current one on the target **and** no gate gets worse.
- **Measure quantized builds on the real task**, not perplexity.
- **Watch for benchmaxxing:** generated kinds hit 100% long before the real score moves. If only your own test improves, you've learned your test.

## 🚀 Next: a bigger model

We're working on a bigger model with bigger capabilities: **Qwen4-35B-A3B** (35B parameters, ~3B active per token,
still one GPU). Same plan: measure the stock model on the same 43 challenges first, then train only on what it fails.

---

## 📦 Files

| Path | What |
|---|---|
| `models/osm/osm-q6_k.gguf` | the model, 6-bit (1.4 GB; as good as 8-bit on the real CTF test) |
| `models/osm/*.json`, `*.jinja` | tokenizer and chat template (the agent needs them) |
| `agent.sh`, `setup.sh` | start script and one-time setup (Linux / WSL2) |
| `agent.cmd`, `setup.cmd`, `setup.ps1` | the same for Windows |
| `requirements-agent.txt` | Python packages (no PyTorch needed) |
| `scripts/qwen_agent.py`, `osm/` | the agent |
| `tools/` | the helper tools and the word list `t9` uses |

Base model: [Qwen3-1.7B-Base](https://huggingface.co/Qwen/Qwen3-1.7B-Base) (Apache 2.0).

**OSM · made by MrLimbo.** A beta hobby project and proof of concept, not a product.
