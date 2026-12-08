"""Collects each evaluation answer with its model, timing, delivery and the tool evidence it was given.
Runs on the VM; reads /tmp/eval and the agent session files; prints one JSON document."""
import glob
import json
import os
import re

out = []
for path in sorted(glob.glob("/tmp/eval/q*.json")):
    n = re.search(r"q([a-z]*\d+)\.json$", path).group(1)  # "05", or "qa05" for the QA suite
    qfile = f"/tmp/eval/q{n}.txt"
    question = open(qfile, encoding="utf8").read() if os.path.exists(qfile) else ""
    entry = {"n": int(n) if n.isdigit() else n, "question": question}
    try:
        d = json.load(open(path, encoding="utf8"))
    except Exception as e:
        entry["error"] = f"no result: {e}; stderr: {open(path.replace('.json', '.err'), encoding='utf8').read()[:300] if os.path.exists(path.replace('.json', '.err')) else ''}"
        out.append(entry)
        continue
    meta = d.get("result", {}).get("meta", {})
    agent = meta.get("agentMeta", {})
    entry.update({
        "status": d.get("status"),
        "answer": meta.get("finalAssistantVisibleText") or "".join(p.get("text", "") for p in d.get("result", {}).get("payloads", [])),
        "delivered": (d.get("deliveryStatus") or {}).get("status"),
        "model": f"{agent.get('provider')}/{agent.get('model')}",
        "fallbacks": [a.get("error", "")[:120] for a in agent.get("fallbackAttempts", [])],
        "seconds": round((meta.get("durationMs") or 0) / 1000, 1),
        "tools": [],
    })
    sf = agent.get("sessionFile")
    if sf and os.path.exists(sf):
        for line in open(sf, encoding="utf8"):
            try:
                rec = json.loads(line)
            except Exception:
                continue
            msg = rec.get("message") or {}
            content = msg.get("content")
            if msg.get("role") == "assistant" and isinstance(content, list):
                for b in content:
                    if b.get("type") == "toolCall":
                        entry["tools"].append({"call": b.get("name"), "args": b.get("arguments")})
            if msg.get("role") == "toolResult":
                text = "".join(b.get("text", "") for b in (content or []) if isinstance(b, dict))
                if entry["tools"]:
                    entry["tools"][-1]["result"] = text[:6000]
    out.append(entry)

print(json.dumps(out, ensure_ascii=False))
