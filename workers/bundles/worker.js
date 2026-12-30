// Serves machine bundles from the backup bucket, and nothing else.
//
//   GET /<40 hex characters>.age  ->  <PREFIX>machines/<same name>
//
// A bundle's name is derived from its machine's key, so it cannot be guessed
// or listed, and the file is age ciphertext that only that key opens. The
// vault snapshots that live beside it in the bucket are not reachable here:
// any other path is a 404.
export default {
  async fetch(request, env) {
    const { pathname } = new URL(request.url);
    const m = /^\/([0-9a-f]{40})\.age$/.exec(pathname);
    if (!m || (request.method !== "GET" && request.method !== "HEAD")) {
      return new Response("not found\n", { status: 404 });
    }
    const object = await env.BUCKET.get(`${env.PREFIX ?? "envkeep/"}machines/${m[1]}.age`);
    if (!object) return new Response("not found\n", { status: 404 });
    return new Response(request.method === "HEAD" ? null : object.body, {
      headers: { "content-type": "text/plain; charset=utf-8", "cache-control": "no-store" },
    });
  },
};
