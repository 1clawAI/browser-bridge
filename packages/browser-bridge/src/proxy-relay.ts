// Copyright (C) 2026 1Claw Enterprises, Inc.
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

import { createServer, request as httpRequest, type IncomingMessage, type Server } from "node:http";
import { connect as netConnect, type AddressInfo, type Socket } from "node:net";

/**
 * An upstream proxy that needs a username and password.
 *
 * Chromium answers a proxy's 407 through `Fetch.authRequired` /
 * `Fetch.continueWithAuth`, and the bridge refuses the whole Fetch domain to
 * every client: `Fetch.enable` sees request bodies in flight, a login POST
 * among them. So an agent cannot answer the prompt, and should not be able
 * to. The bridge answers it instead, from outside the browser: Chromium talks
 * to a relay on loopback that needs no credentials, and the relay adds
 * `Proxy-Authorization` on the way to the real proxy.
 */
export type ProxyOptions = {
  /** The upstream proxy, `http://host:port`. */
  readonly server: string;
  readonly username: string;
  /**
   * The password, or a function that fetches it (from a vault, say). Called
   * once, when the bridge starts. Never logged, never sent to the browser.
   */
  readonly password: string | (() => Promise<string>);
};

export type ProxyRelay = {
  /** What Chromium's `--proxy-server` should point at. */
  readonly url: string;
  close(): Promise<void>;
};

const LOOPBACK = new Set(["127.0.0.1", "::1", "::ffff:127.0.0.1"]);

function isLoopback(socket: Socket): boolean {
  return LOOPBACK.has(socket.remoteAddress ?? "");
}

/** Start the relay on 127.0.0.1, on a port the OS chooses. */
export async function startProxyRelay(opts: ProxyOptions): Promise<ProxyRelay> {
  let upstream: URL;
  try {
    upstream = new URL(opts.server);
  } catch {
    throw new Error("proxy.server must be a URL like http://host:port");
  }
  if (upstream.protocol !== "http:") {
    throw new Error("proxy.server must be an http:// proxy");
  }
  const upHost = upstream.hostname.replace(/^\[|\]$/g, "");
  const upPort = Number(upstream.port || 80);
  const password = typeof opts.password === "function" ? await opts.password() : opts.password;
  // Held as the header and nothing else, so no code path can print the
  // pieces by accident.
  const authorization = `Basic ${Buffer.from(`${opts.username}:${password}`).toString("base64")}`;

  const sockets = new Set<Socket>();
  const track = (s: Socket) => {
    sockets.add(s);
    s.once("close", () => sockets.delete(s));
  };

  const server: Server = createServer((req, res) => {
    if (!isLoopback(req.socket)) {
      res.writeHead(403).end();
      return;
    }
    // A plain-HTTP request arrives in absolute form (GET http://site/path).
    // Forward it as-is, with the proxy's credentials added and any the
    // client sent dropped: the browser has none to send, and one it did
    // send is not the bridge's to pass on.
    const headers = { ...req.headers };
    delete headers["proxy-authorization"];
    delete headers["proxy-connection"];
    const out = httpRequest(
      {
        // No pooled connection to the upstream: one that outlives close()
        // can carry a request with the credentials after the bridge is gone.
        agent: false,
        host: upHost,
        port: upPort,
        method: req.method,
        path: req.url,
        headers: { ...headers, "proxy-authorization": authorization },
      },
      (up: IncomingMessage) => {
        res.writeHead(up.statusCode ?? 502, up.headers);
        up.pipe(res);
      },
    );
    out.on("socket", track);
    out.on("error", () => {
      if (!res.headersSent) res.writeHead(502);
      res.end();
    });
    req.pipe(out);
  });

  // Every connection the browser opens, plain HTTP included, so close() ends
  // them all rather than waiting on keep-alive sockets.
  server.on("connection", track);

  // HTTPS and WebSocket traffic: a CONNECT tunnel through the upstream.
  server.on("connect", (req: IncomingMessage, client: Socket, head: Buffer) => {
    track(client);
    if (!isLoopback(client)) {
      client.end("HTTP/1.1 403 Forbidden\r\n\r\n");
      return;
    }
    const target = req.url ?? "";
    if (!/^[A-Za-z0-9.\-[\]:]+:\d+$/.test(target)) {
      client.end("HTTP/1.1 400 Bad Request\r\n\r\n");
      return;
    }
    const up = netConnect(upPort, upHost);
    track(up);
    // For the life of both sockets, not once: a reset on either side after
    // the splice is ordinary teardown, and an unhandled one crashes the bridge.
    up.on("error", () => client.destroy());
    client.on("error", () => up.destroy());
    up.once("connect", () => {
      up.write(
        `CONNECT ${target} HTTP/1.1\r\nHost: ${target}\r\nProxy-Authorization: ${authorization}\r\n\r\n`,
      );
    });
    // Read the upstream's answer to the CONNECT, then splice the sockets.
    let buffered = Buffer.alloc(0);
    const onData = (chunk: Buffer) => {
      buffered = Buffer.concat([buffered, chunk]);
      const end = buffered.indexOf("\r\n\r\n");
      if (end === -1) {
        if (buffered.length > 16_384) client.destroy();
        return;
      }
      up.off("data", onData);
      const statusLine = buffered.subarray(0, buffered.indexOf("\r\n")).toString("latin1");
      const ok = /^HTTP\/1\.[01] 2\d\d/.test(statusLine);
      if (!ok) {
        // Pass the refusal on, without the upstream's headers.
        client.end(`${statusLine}\r\n\r\n`);
        up.destroy();
        return;
      }
      client.write("HTTP/1.1 200 Connection Established\r\n\r\n");
      const rest = buffered.subarray(end + 4);
      if (rest.length) client.write(rest);
      if (head.length) up.write(head);
      up.pipe(client);
      client.pipe(up);
    };
    up.on("data", onData);
  });
  server.on("connection", track);

  await new Promise<void>((resolve, reject) => {
    server.once("error", reject);
    server.listen(0, "127.0.0.1", () => resolve());
  });
  const port = (server.address() as AddressInfo).port;

  return {
    url: `http://127.0.0.1:${port}`,
    async close() {
      for (const s of sockets) s.destroy();
      await new Promise<void>((r) => server.close(() => r()));
    },
  };
}
