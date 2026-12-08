// Copyright (C) 2026 1Claw Enterprises, Inc.
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

import { randomBytes } from "node:crypto";
import { createServer, type IncomingMessage, type Server } from "node:http";
import type { AddressInfo } from "node:net";
import type { BridgeHandle, Observation } from "./bridge.js";
import { checkLoopbackRequest } from "./loopback.js";
import { describeError } from "./safe-error.js";

/**
 * The bridge's MCP tools over loopback HTTP, for an agent running on the same
 * machine (a hosted 1Claw runtime, where the agent and the bridge share a
 * container).
 *
 *   GET  http://127.0.0.1:<port>/tools/<token>   → { tools: ToolDefinition[] }
 *   POST http://127.0.0.1:<port>/call/<token>    { name, args } → ToolResult
 *
 * The same rules as the CDP proxy: loopback Host only, no Origin (a browser
 * page cannot reach it), and a random per-start token that a wrong guess
 * cannot confirm. Page state for `request_fill` is read by the bridge from the
 * named tab (`observeTarget`), never accepted from the caller, and results are
 * the tools' own: a status, never a credential.
 */
export type ToolServer = {
  readonly url: string;
  readonly token: string;
  close(): Promise<void>;
};

const MAX_BODY = 64 * 1024;
const DEFAULT_SELECTOR = 'input[type="password"]';

function readBody(req: IncomingMessage): Promise<string> {
  return new Promise((resolve, reject) => {
    let size = 0;
    const chunks: Buffer[] = [];
    req.on("data", (c: Buffer) => {
      size += c.length;
      if (size > MAX_BODY) {
        reject(new Error("body too large"));
        req.destroy();
        return;
      }
      chunks.push(c);
    });
    // The request body (a tool name and arguments), never a secret.
    req.on("end", () => resolve(Buffer.concat(chunks).toString()));
    req.on("error", reject);
  });
}

export async function startToolServer(
  bridge: BridgeHandle,
  opts: { host?: "127.0.0.1"; port?: number; token?: string } = {},
): Promise<ToolServer> {
  const token = opts.token ?? randomBytes(24).toString("base64url");
  const host = opts.host ?? "127.0.0.1";

  const server: Server = createServer(async (req, res) => {
    const send = (status: number, body: unknown) => {
      res.writeHead(status, { "content-type": "application/json", "cache-control": "no-store" });
      res.end(JSON.stringify(body));
    };
    const path = (req.url ?? "/").split("?")[0] ?? "/";
    const check = checkLoopbackRequest({ headers: req.headers as Record<string, string | undefined>, path }, token);
    if (!check.ok) return send(check.status, { error: "not found" });

    try {
      if (req.method === "GET" && path === `/tools/${token}`) {
        return send(200, { tools: bridge.tools });
      }
      if (req.method === "POST" && path === `/call/${token}`) {
        let parsed: { name?: unknown; args?: unknown };
        try {
          parsed = JSON.parse(await readBody(req)) as typeof parsed;
        } catch {
          return send(400, { status: "error", message: "body must be JSON: {name, args}" });
        }
        const name = typeof parsed.name === "string" ? parsed.name : "";
        const args = (parsed.args && typeof parsed.args === "object" ? parsed.args : {}) as Record<string, unknown>;
        if (!name) return send(400, { status: "error", message: "name is required" });

        // Read from the page by the bridge, for the tools that need it.
        let observation: Observation | undefined;
        const targetId = typeof args.target_id === "string" ? args.target_id : "";
        if (name === "request_fill" && targetId) {
          const selector = typeof args.selector === "string" && args.selector ? args.selector : DEFAULT_SELECTOR;
          observation = await bridge.observeTarget(targetId, selector);
        }
        const empty: Observation = {
          tabOrigin: "", frameOrigin: "", formActionOrigin: "", frameId: targetId, generation: 0,
          formPath: "", fieldNames: [], redirectChain: [], currentGeneration: 0,
        };
        const result = await bridge.callTool(name, args, () => observation ?? empty);
        return send(200, result);
      }
      return send(404, { error: "not found" });
    } catch (e) {
      // Never the error text: it can come from the transport or the backend.
      console.error(`[browser-bridge] tool call failed: ${describeError(e)}`);
      return send(500, { status: "error", message: "the tool call failed" });
    }
  });

  await new Promise<void>((resolve, reject) => {
    server.once("error", reject);
    server.listen(opts.port ?? 0, host, () => resolve());
  });
  const port = (server.address() as AddressInfo).port;
  return {
    url: `http://${host}:${port}`,
    token,
    close: () => new Promise<void>((r) => server.close(() => r())),
  };
}
