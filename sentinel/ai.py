import os, requests
from dotenv import load_dotenv
load_dotenv()

def summarize(report):
    provider=os.getenv("AI_PROVIDER","ollama").lower()
    prompt=("You are an assistant for authorized security assessments. Summarize these passive scan "
            "results with a concise executive summary, limitations, and prioritized remediation. "
            "Do not claim findings are confirmed vulnerabilities.\n\n"+str(report))
    if provider=="ollama":
        url=os.getenv("OLLAMA_URL","http://127.0.0.1:11434").rstrip("/")+"/api/generate"
        r=requests.post(url,json={"model":os.getenv("OLLAMA_MODEL","llama3.1"),
                                "prompt":prompt,"stream":False},timeout=90)
        r.raise_for_status(); return r.json().get("response","")
    if provider=="openai":
        key=os.getenv("OPENAI_API_KEY")
        if not key: raise RuntimeError("OPENAI_API_KEY is not set")
        r=requests.post("https://api.openai.com/v1/chat/completions",
            headers={"Authorization":"Bearer "+key},
            json={"model":os.getenv("OPENAI_MODEL","gpt-4o-mini"),
                  "messages":[{"role":"user","content":prompt}]},timeout=90)
        r.raise_for_status(); return r.json()["choices"][0]["message"]["content"]
    raise ValueError("AI_PROVIDER must be ollama or openai")
