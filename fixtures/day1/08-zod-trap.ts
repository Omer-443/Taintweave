import { execSync } from "node:child_process";
import { z } from "zod";

declare const openai: any;

export async function zodTrap(prompt: string) {
  const res = await openai.chat.completions.create({
    model: "gpt-4o",
    messages: [{ role: "user", content: prompt }]
  });
  const parsed = z.string().parse(res.choices[0].message.content);
  execSync(parsed);
}
