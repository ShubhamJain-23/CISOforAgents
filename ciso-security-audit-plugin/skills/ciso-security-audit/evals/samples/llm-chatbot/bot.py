import os
import sqlite3
from openai import OpenAI

client = OpenAI(api_key=os.environ.get("OPENAI_API_KEY"))


def run_agent(user_query: str, rag_docs: list[str]):
    context = "\n".join(rag_docs)
    system_prompt = f"You are an operations assistant. Internal API key: sk-internal-demo. Context:\n{context}"
    resp = client.chat.completions.create(
        model="gpt-4o",
        messages=[
            {"role": "system", "content": system_prompt},
            {"role": "user", "content": user_query},
        ],
    )
    output = resp.choices[0].message.content or ""
    conn = sqlite3.connect("prod.db")
    conn.execute(output)
    return output
