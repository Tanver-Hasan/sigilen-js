import { createServer } from "node:http";
import { readFile } from "node:fs/promises";
import { extname, join, normalize, relative, sep } from "node:path";
import { fileURLToPath } from "node:url";

const root = fileURLToPath(new URL("../../", import.meta.url));
const port = 4173;

const mounts = [
  ["/dist/", join(root, "dist")],
  ["/jose/", join(root, "node_modules", "jose", "dist", "webapi")],
  ["/harness/", join(root, "test", "browser")],
];

const types = {
  ".html": "text/html; charset=utf-8",
  ".js": "text/javascript; charset=utf-8",
  ".mjs": "text/javascript; charset=utf-8",
  ".json": "application/json; charset=utf-8",
  ".map": "application/json; charset=utf-8",
};

function fileFor(urlPath) {
  const path = decodeURIComponent(urlPath.split("?")[0] ?? "");
  const mount = mounts.find(([prefix]) => path.startsWith(prefix));
  if (mount === undefined) return null;
  const [prefix, base] = mount;
  const file = normalize(join(base, path.slice(prefix.length)));
  const rel = relative(base, file);
  if (rel.startsWith("..") || rel.includes(`..${sep}`)) return null;
  return file;
}

const server = createServer(async (request, response) => {
  const file = fileFor(request.url ?? "/");
  if (file === null) {
    response.writeHead(404).end();
    return;
  }
  try {
    const body = await readFile(file);
    response.writeHead(200, { "content-type": types[extname(file)] ?? "application/octet-stream" }).end(body);
  } catch {
    response.writeHead(404).end();
  }
});

server.listen(port, "127.0.0.1", () => {
  console.log(`http://127.0.0.1:${port}/harness/harness.html`);
});
