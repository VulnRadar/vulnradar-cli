// A name under .localhost is this machine by definition (RFC 6761), and curl and
// browsers connect it to loopback without asking DNS. Node's fetch hands the
// name to the system resolver, where a spoofed answer could send the API key and
// the scan to another host. So for these names the request is made here, with
// the connection pinned to 127.0.0.1 and the original Host header kept.
import http from "node:http";
import { Readable } from "node:stream";

/** Whether a host name is under .localhost (not `localhost` itself). */
export const isLocalhostName = (hostname) =>
  hostname.toLowerCase().endsWith(".localhost");

// shortcut: IPv4 only, so a server listening only on ::1 is not reached by
// name; use `localhost` or http://[::1] for that.
const loopbackOnly = (_name, options, callback) =>
  options?.all
    ? callback(null, [{ address: "127.0.0.1", family: 4 }])
    : callback(null, "127.0.0.1", 4);

/**
 * fetch, except that an http:// URL under .localhost never reaches DNS.
 * The reply is a Response and a failure looks like fetch's, so callers cannot
 * tell the difference. A redirect is returned, not followed, and no
 * Accept-Encoding is asked for, so a body is read as the server sent it.
 */
export function apiFetch(url, init = {}) {
  const target = new URL(url);
  if (target.protocol !== "http:" || !isLocalhostName(target.hostname)) {
    return fetch(url, init);
  }
  return new Promise((resolve, reject) => {
    let replyStream = null;
    const request = http.request(
      target,
      {
        method: init.method ?? "GET",
        headers: init.headers,
        lookup: loopbackOnly,
      },
      (reply) => {
        replyStream = reply;
        const headers = new Headers();
        for (let i = 0; i < reply.rawHeaders.length; i += 2) {
          headers.append(reply.rawHeaders[i], reply.rawHeaders[i + 1]);
        }
        const noBody = [204, 205, 304].includes(reply.statusCode);
        if (noBody) reply.resume();
        resolve(
          new Response(noBody ? null : Readable.toWeb(reply), {
            status: reply.statusCode,
            statusText: reply.statusMessage,
            headers,
          }),
        );
      },
    );
    request.on("error", (err) =>
      // A timeout or an abort rejects with its reason, as fetch does.
      reject(
        init.signal?.aborted
          ? init.signal.reason
          : new TypeError("fetch failed", { cause: err }),
      ),
    );
    // The signal's reason is what fetch rejects with, before the reply and
    // while its body is read, so a timeout is a TimeoutError in both.
    const stop = () => {
      const reason = init.signal.reason;
      if (replyStream) replyStream.destroy(reason);
      request.destroy(reason);
    };
    if (init.signal?.aborted) stop();
    else init.signal?.addEventListener("abort", stop, { once: true });
    request.end(init.body);
  });
}
