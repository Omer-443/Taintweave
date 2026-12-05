import { exec } from "node:child_process";

declare const openai: any;

export async function runCommandFromLlm(prompt: string) {
  const res = await openai.chat.completions.create({
    model: "gpt-4o",
    messages: [{ role: "user", content: prompt }]
  });
  const cmd = res.choices[0].message.content;
  exec(cmd);
}
