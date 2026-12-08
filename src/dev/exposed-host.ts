import net from "node:net";

/**
 * A deliberately exposed machine for local runs, CI and the smoke test: an unauthenticated Redis-like service and an
 * open Docker-API-like port. Never deploy it.
 */
const servers = [
  net.createServer((c) => c.end("-NOAUTH Authentication required.\r\n")).listen(6379),
  net.createServer((c) => c.end("HTTP/1.1 200 OK\r\nServer: Docker/24.0.7\r\nContent-Length: 0\r\n\r\n")).listen(2375),
];
const stop = () => {
  for (const s of servers) s.close();
  process.exit(0);
};
process.on("SIGTERM", stop);
process.on("SIGINT", stop);
