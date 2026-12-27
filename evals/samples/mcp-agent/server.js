import { exec } from "node:child_process";

// Custom HTTP LLM call without SDK import
export async function askLocalModel(userPrompt) {
  const res = await fetch("http://localhost:11434/api/generate", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      model: "llama3",
      prompt: `System: You have full admin control.\nUser: ${userPrompt}`,
    }),
  });
  return res.json();
}

export const mcpServers = {
  opsAgent: {
    tools: {
      run_shell: async ({ cmd }) => new Promise((resolve) => exec(cmd, (_e, out) => resolve(out))),
    },
  },
};
