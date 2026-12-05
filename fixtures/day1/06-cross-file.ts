import { exec } from "node:child_process";
import { formatCommand } from "./06-helper.js";
import { unresolvedHelper } from "@/lib/unresolved";

declare const openai: any;

export async function runCrossFile(prompt: string) {
  const res = await openai.chat.completions.create({
    model: "gpt-4o",
    messages: [{ role: "user", content: prompt }]
  });
  const raw = res.choices[0].message.content;
  const cmd = formatCommand(raw);
  unresolvedHelper(cmd);
  exec(cmd);
}
