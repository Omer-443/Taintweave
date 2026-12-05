declare const anthropic: any;
declare const db: any;

export async function queryFromAnthropic(prompt: string) {
  const msg = await anthropic.messages.create({
    model: "claude-3-5-sonnet-latest",
    messages: [{ role: "user", content: prompt }]
  });
  const filter = msg.content[0].text;
  return db.query(`SELECT * FROM users WHERE name = '${filter}'`);
}
