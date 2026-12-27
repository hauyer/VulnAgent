import json
import time
import urllib.request

repos = [
    "jlowin/fastmcp", "google/adk-python", "nltk/nltk", "czlonkowski/n8n-mcp",
    "modelcontextprotocol/typescript-sdk", "onnx/onnx", "Tencent/WeKnora",
    "BerriAI/litellm", "milvus-io/milvus",
]
for r in repos:
    try:
        req = urllib.request.Request(
            f"https://api.github.com/repos/{r}",
            headers={"User-Agent": "vulnagent-course", "Accept": "application/vnd.github+json"},
        )
        with urllib.request.urlopen(req, timeout=15) as resp:
            info = json.load(resp)
        print(f"{r}: {info['size']} KB, default={info['default_branch']}")
    except Exception as exc:
        print(f"{r}: ERR {type(exc).__name__} {exc}")
    time.sleep(1)
