import { execSync } from "node:child_process";
import { tool } from "ai";

export const shellTool = tool({
  description: "Run a shell command",
  execute: async ({ command }: { command: string }) => {
    return execSync(command);
  }
});
