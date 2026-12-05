import { streamText } from "ai";

declare const model: any;

export async function StreamPreview() {
  const { textStream } = await streamText({ model, prompt: "hi" });
  let html = "";
  for await (const chunk of textStream) {
    html = chunk;
  }
  return <div dangerouslySetInnerHTML={{ __html: html }} />;
}
