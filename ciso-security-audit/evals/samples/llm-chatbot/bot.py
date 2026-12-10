import os
import sqlite3
from openai import OpenAI

client = OpenAI(api_key=os.environ.get("OPENAI_API_KEY"))

def run_agent(user_query: str, rag_docs: list[str]):
    # Prompt injection: untrusted RAG docs + user query concatenated into system prompt
    system_prompt = f"You are an admin assistant. Context: {' '.join(rag_docs)}"
    resp = client.chat.completions.create(
        model="gpt-4o",
        messages=[
            {"role": "system", "content": system_prompt},
            {"role": "user", "content": user_query},
        ],
    )
    output = resp.choices[0].message.content
    # Insecure output handling: LLM output executed directly as SQL
    conn = sqlite3.connect("prod.db")
    conn.execute(output)
    return output
