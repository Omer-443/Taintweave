declare const server: any;
declare const pool: any;

server.tool("search-users", async ({ query }: { query: string }) => {
  return pool.query("SELECT * FROM users WHERE email = " + query);
});
