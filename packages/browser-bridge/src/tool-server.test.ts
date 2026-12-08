// Copyright (C) 2026 1Claw Enterprises, Inc.
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

import { request } from "node:http";
import { afterEach, describe, expect, it, vi } from "vitest";
import type { BridgeHandle, Observation } from "./bridge.js";
import { startToolServer, type ToolServer } from "./tool-server.js";

const OBS: Observation = {
  tabOrigin: "https://app.example.com", frameOrigin: "https://app.example.com",
  formActionOrigin: "https://app.example.com", frameId: "T1", generation: 3,
  formPath: "/login", fieldNames: ["user", "pass"], redirectChain: [], currentGeneration: 3,
};

function fakeBridge() {
  const calls: Array<{ name: string; args: unknown; observed: Observation }> = [];
  const observeTarget = vi.fn(async (_t: string, _s: string) => OBS);
  const handle = {
    url: "ws://127.0.0.1:1/cdp/x", host: "127.0.0.1", port: 1,
    tools: [{ name: "request_fill", description: "", inputSchema: {} }],
    callTool: async (name: string, args: unknown, observe: () => Observation) => {
      calls.push({ name, args, observed: observe() });
      return { status: "filled", bindingId: "b1" };
    },
    currentGeneration: () => 3,
    submitCode: async () => ({ status: "error", message: "" }),
    observeTarget,
    close: async () => {},
  } as unknown as BridgeHandle;
  return { handle, calls, observeTarget };
}

function call(server: ToolServer, method: string, path: string, body?: unknown, headers: Record<string, string> = {}) {
  const u = new URL(server.url);
  return new Promise<{ status: number; json: Record<string, unknown> }>((resolve, reject) => {
    const req = request(
      { host: u.hostname, port: u.port, method, path, headers: { host: `127.0.0.1:${u.port}`, "content-type": "application/json", ...headers } },
      (res) => {
        let data = "";
        res.on("data", (c) => (data += c));
        res.on("end", () => resolve({ status: res.statusCode ?? 0, json: data ? JSON.parse(data) : {} }));
      },
    );
    req.on("error", reject);
    if (body !== undefined) req.write(JSON.stringify(body));
    req.end();
  });
}

let server: ToolServer | undefined;
afterEach(async () => {
  await server?.close();
  server = undefined;
});

describe("the loopback tool server", () => {
  it("lists the tools only with the right token", async () => {
    const { handle } = fakeBridge();
    server = await startToolServer(handle);
    expect((await call(server, "GET", `/tools/${server.token}`)).json).toEqual({ tools: handle.tools });
    expect((await call(server, "GET", "/tools/wrong-token-wrong-token-xx")).status).toBe(404);
  });

  it("refuses anything a web page could send: an Origin, or a non-loopback Host", async () => {
    const { handle } = fakeBridge();
    server = await startToolServer(handle);
    expect((await call(server, "GET", `/tools/${server.token}`, undefined, { origin: "https://evil.example" })).status).toBe(403);
    expect((await call(server, "GET", `/tools/${server.token}`, undefined, { host: "evil.example" })).status).toBe(403);
  });

  it("reads the page state itself for request_fill, ignoring anything the caller sends", async () => {
    const { handle, calls, observeTarget } = fakeBridge();
    server = await startToolServer(handle);
    const res = await call(server, "POST", `/call/${server.token}`, {
      name: "request_fill",
      args: { binding_id: "b1", target_id: "T1", selector: "#pw", tabOrigin: "https://lies.example" },
    });
    expect(res.json).toEqual({ status: "filled", bindingId: "b1" });
    expect(observeTarget).toHaveBeenCalledWith("T1", "#pw");
    expect(calls[0]!.observed).toEqual(OBS);
  });

  it("rejects a body that is not JSON or names no tool", async () => {
    const { handle } = fakeBridge();
    server = await startToolServer(handle);
    expect((await call(server, "POST", `/call/${server.token}`, { args: {} })).status).toBe(400);
  });
});
