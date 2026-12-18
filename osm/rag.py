"""Hybrid retrieval over rag_index/ (built by scripts/build_rag_index.py): exact-ID lookup + boosted TF-IDF."""
import json
import re
from pathlib import Path

import joblib
import numpy as np
from scipy import sparse

INDEX = Path(__file__).resolve().parent.parent / "rag_index"
_ID_RE = re.compile(r'(?:CVE-\d{4}-\d{3,7}|CWE-\d+|CAPEC-\d+|T\d{4}(?:\.\d{3})?)', re.I)
_STOP = set(("what is which the are an and how does do of to in it tell me about a an "
             "explain describe define give show can could would should with for on your you").split())
# greetings / smalltalk: no knowledge query, so don't retrieve (retrieved noise hijacks the answer)
_GREET = set("hi hello hey yo sup hiya morning afternoon evening thanks thank thx ty please ok okay "
             "cool nice bye goodbye lol np who".split())


def content_tokens(q: str):
    return [w for w in re.findall(r"[a-z0-9][a-z0-9._\-]{2,}", q.lower()) if w not in _STOP and w not in _GREET]


RERANK_MODEL = "BAAI/bge-reranker-v2-m3"
BGE_QUERY = "Represent this sentence for searching relevant passages: "


class Retriever:
    """mode: lexical (TF-IDF + id lookup), hybrid (+ dense bge vectors, reciprocal-rank fusion),
    rerank (hybrid candidates re-scored by a cross-encoder). Default: the best the index supports."""

    def __init__(self, index: Path = INDEX, mode: str | None = None, device: str = "cuda"):
        # joblib.load unpickles: safe here, the file is written by our own build_rag_index.py, local only.
        self.vec = joblib.load(index / "tfidf.joblib")
        self.mat = sparse.load_npz(index / "matrix.npz")
        self.passages = [json.loads(l) for l in (index / "passages.jsonl").open()]
        assert self.mat.shape[0] == len(self.passages), "index/passages mismatch: rebuild the index"
        self.src = np.array([p["source"] for p in self.passages])
        self.low = [p["text"].lower() for p in self.passages]
        voc, idf = self.vec.vocabulary_, self.vec.idf_
        self.rarity = lambda w: idf[voc[w]] / idf.max() if w in voc else 0.0  # 1 for the rarest terms
        self.boost = np.where(np.isin(self.src, ["mitre-attack", "mitre-cwe", "mitre-capec"]), 2.0, 1.0)
        has_emb = (index / "emb.npy").exists()
        self.mode = mode or ("rerank" if has_emb else "lexical")
        if self.mode != "lexical":
            import torch
            from sentence_transformers import CrossEncoder, SentenceTransformer
            meta = json.loads((index / "embed.json").read_text())
            self.enc = SentenceTransformer(meta["model"], device=device)
            self.emb = torch.from_numpy(np.load(index / "emb.npy")).to(device)
            if self.mode == "rerank":
                self.rr = CrossEncoder(RERANK_MODEL, device=device, max_length=512,
                                       model_kwargs={"torch_dtype": torch.float16})

    def _stem(self, i):
        x = self.passages[i]["id"]
        return x.split("/", 1)[1].split("#", 1)[0].upper() if "/" in x else ""

    def _lexical(self, q: str, n: int):
        """(forced, ranked): exact-id hits (canonical docs; TF-IDF ranks by term density, so hundreds of
        advisories citing "CWE-89" would drown the one CWE-89 definition) and the top-n of TF-IDF with a
        boost for the authoritative mitre-* sources and a rarity-weighted title-match bonus."""
        forced = []
        for m in _ID_RE.finditer(q):
            idu = m.group(0).upper()
            if idu.startswith(("CWE-", "CAPEC-")) or (idu[0] == "T" and idu[1:2].isdigit()):
                s0 = "mitre-cwe" if idu.startswith("CWE") else "mitre-capec" if idu.startswith("CAPEC") else "mitre-attack"
                forced += [i for i in range(len(self.passages)) if self.src[i] == s0 and self._stem(i) == idu]
            else:  # CVE: no canonical source dir, match the id in advisory/exploit text
                idl = idu.lower()  # passages *about* the CVE (id in header, cited often) before ones citing it in passing
                hits = [i for i, t in enumerate(self.low) if idl in t]
                canon = [i for i in hits if self.passages[i]["id"].upper().startswith(idu + "#")]  # the NVD record
                rest = sorted((i for i in hits if i not in canon),
                              key=lambda i: (idl not in self.low[i][:200], -self.low[i].count(idl)))
                forced += canon[:2] + rest[:2]
        scores = (self.vec.transform([q]) @ self.mat.T).toarray()[0] * self.boost
        for w in (w for w in re.findall(r"[a-z0-9]{5,}", q.lower()) if w not in _STOP):
            bonus = self.rarity(w) ** 2  # a header hit on "kerberoasting" counts, on "domain" barely
            for i in range(len(self.passages)):  # name match in the passage header
                if w in self.low[i][:120]:
                    scores[i] += bonus
        fs = set(forced)
        top = np.argpartition(-scores, n)[:n]
        return forced, [int(i) for i in top[np.argsort(-scores[top])] if i not in fs and scores[i] > 0]

    def _dense(self, q: str, n: int):
        import torch
        v = self.enc.encode([BGE_QUERY + q], normalize_embeddings=True, convert_to_tensor=True).to(self.emb.dtype)
        return torch.topk((self.emb @ v[0]).float(), n).indices.tolist()

    def retrieve(self, q: str, k: int = 5, n_cand: int = 40):
        """[(passage, score)], best first. Exact-id matches always come first."""
        if not content_tokens(q):
            return []
        forced, lex = self._lexical(q, 100)
        if self.mode == "lexical":
            ranked = [(i, 0.0) for i in forced + lex]
            return [(self.passages[i], s) for i, s in ranked[:k]]
        rrf = {}
        for ranking in (lex, self._dense(q, 100)):  # reciprocal-rank fusion
            for r, i in enumerate(ranking):
                rrf[i] = rrf.get(i, 0.0) + 1.0 / (60 + r)
        fs = set(forced)
        cand = [i for i in sorted(rrf, key=rrf.get, reverse=True) if i not in fs][:n_cand]
        if self.mode == "rerank" and cand:
            s = self.rr.predict([(q, self.passages[i]["text"]) for i in cand], batch_size=n_cand)
            cand = [cand[j] for j in np.argsort(-s)]
            sc = dict(zip(cand, sorted(s, reverse=True)))
        else:
            sc = rrf
        ranked = forced + cand
        return [(self.passages[i], float(sc.get(i, 0.0))) for i in ranked[:k]]


def grounded(q: str, hits) -> str:
    """User message with the retrieved passages in front of the question (for chat-template models)."""
    if not hits:
        return q
    ctx = "\n\n".join(f"[{n}] {p['text']}" for n, (p, _) in enumerate(hits, 1))
    return (f"Reference passages:\n{ctx}\n\nQuestion: {q}\n\nUse the passages when they are relevant and cite "
            f"them as [n]; if they do not cover the question, answer from your own knowledge.")
