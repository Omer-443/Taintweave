import { execFile } from "node:child_process";
import DOMPurify from "dompurify";
import { generateText } from "ai";

declare const model: any;
declare const db: any;

export async function safeHandler() {
  const { text } = await generateText({ model, prompt: "hello" });

  // Safe: static literal command
  execFile("echo", ["hello"]);

  // Safe: parameterized SQL
  await db.query("SELECT * FROM items WHERE id = ?", [text]);

  // Safe: DOMPurify.sanitize
  const cleanHtml = DOMPurify.sanitize(text);
  return cleanHtml;
}
