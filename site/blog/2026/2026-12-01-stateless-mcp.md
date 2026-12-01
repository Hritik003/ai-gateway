---
slug: stateless-mcp
date: 2026-12-01
title: "Stateless MCP: session-free agents, same gateway endpoint"
authors: [hritik003]
tags: [features, news]
og_subtitle: Agent Router speaks the 2026-07-28 MCP specification — no sessions, no handshake, every request stands alone.
image: /img/og/blog/mcp-in-envoy-ai-gateway.png
description: >-
  Agent Router now supports the stateless 2026-07-28 Model Context Protocol.
  Learn what changed, why it matters, and how modern clients talk to the gateway
  without sessions.
---

![Stateless MCP on Agent Router](/img/og/blog/mcp-in-envoy-ai-gateway.png)

The [Model Context Protocol](https://modelcontextprotocol.io/) is how AI agents call tools.
For a long time that conversation started with a handshake and a session ID.
Every later call had to carry that session. Lose it, and you started over.

The **2026-07-28** MCP specification removes that model.
There is no `initialize` dance, no `Mcp-Session-Id`, and no session teardown.
Each request carries what it needs and stands on its own.

**Agent Router** now speaks that protocol on the same MCP endpoint you already use.

<!-- truncate -->

## What “stateless” means here

In the older MCP revisions, a client and server first negotiated a session.
The gateway had to keep that relationship alive across calls.

In the new revision:

- There is **no protocol session** between client and gateway
- Capability discovery uses **`server/discover`** instead of `initialize`
- Version, client identity, and capabilities travel on **every request**
- Tool calls, list calls, and the rest are ordinary request/response exchanges

If you have built HTTP APIs before, this will feel familiar:
send a request, get a response, done. Nothing to pin, reconnect, or clean up.

## Why that helps

For agent builders:

- Less setup before the first useful tool call
- No “session expired, please reconnect” class of failures
- Clients stay simpler — especially short-lived or serverless agents

For operators running Agent Router:

- Any replica can handle any modern request
- There is nothing session-shaped to store or stick to a pod
- The modern path does not depend on a client-held session token

## Same endpoint, modern conversation

Your agents still connect to the MCP path on the gateway — for example
`http://localhost:1975/mcp` with `aigw run`, or `https://<gateway>/mcp` in the cluster.

What changes is the shape of each call. A modern client:

1. Discovers what the server supports
2. Lists tools (or resources / prompts)
3. Calls a tool

No session header. No prior handshake.

### 1. Discover

```bash
curl -s http://localhost:1975/mcp \
  -H 'Content-Type: application/json' \
  -H 'Accept: application/json' \
  -H 'Mcp-Protocol-Version: 2026-07-28' \
  -H 'Mcp-Method: server/discover' \
  -d '{
    "jsonrpc": "2.0",
    "id": 1,
    "method": "server/discover",
    "params": {
      "_meta": {
        "io.modelcontextprotocol/protocolVersion": "2026-07-28",
        "io.modelcontextprotocol/clientInfo": {
          "name": "demo-agent",
          "version": "1.0.0"
        },
        "io.modelcontextprotocol/clientCapabilities": {}
      }
    }
  }'
```

The gateway answers with the protocol versions and capabilities available on that route.
That single call replaces the old initialize handshake.

### 2. List tools

```bash
curl -s http://localhost:1975/mcp \
  -H 'Content-Type: application/json' \
  -H 'Accept: application/json' \
  -H 'Mcp-Protocol-Version: 2026-07-28' \
  -H 'Mcp-Method: tools/list' \
  -d '{
    "jsonrpc": "2.0",
    "id": 2,
    "method": "tools/list",
    "params": {
      "_meta": {
        "io.modelcontextprotocol/protocolVersion": "2026-07-28",
        "io.modelcontextprotocol/clientInfo": {
          "name": "demo-agent",
          "version": "1.0.0"
        },
        "io.modelcontextprotocol/clientCapabilities": {}
      }
    }
  }'
```

### 3. Call a tool

Namespaced tool names still tell the gateway which backend to hit
(for example `github__pull_request_read`). On the modern path the same name
also appears in the `Mcp-Name` header so intermediaries can route without
guessing from the body alone:

```bash
curl -s http://localhost:1975/mcp \
  -H 'Content-Type: application/json' \
  -H 'Accept: application/json' \
  -H 'Mcp-Protocol-Version: 2026-07-28' \
  -H 'Mcp-Method: tools/call' \
  -H 'Mcp-Name: github__pull_request_read' \
  -d '{
    "jsonrpc": "2.0",
    "id": 3,
    "method": "tools/call",
    "params": {
      "name": "github__pull_request_read",
      "arguments": {
        "method": "get",
        "owner": "envoyproxy",
        "repo": "ai-gateway",
        "pullNumber": 1
      },
      "_meta": {
        "io.modelcontextprotocol/protocolVersion": "2026-07-28",
        "io.modelcontextprotocol/clientInfo": {
          "name": "demo-agent",
          "version": "1.0.0"
        },
        "io.modelcontextprotocol/clientCapabilities": {}
      }
    }
  }'
```

Every call above is self-contained. Drop any one of them on any healthy gateway
replica and it still works.

## How Agent Router tells modern from legacy

Agent Router remains **dual-era**.

- Requests that speak the modern protocol (`2026-07-28`, with the modern headers
  and `_meta` fields) take the **stateless** path
- Existing session-based clients and backends keep using the path they already
  know

You do not reconfigure the route to “turn on” stateless MCP.
Point a modern client at the same `/mcp` endpoint; the gateway classifies the
request and handles it accordingly. Older agents keep working while you adopt
the new clients at your own pace.

## What you configure

Nothing new is required on `MCPRoute` for the modern protocol itself.
If you already have a route like this, modern clients can use it:

```yaml
apiVersion: aigateway.envoyproxy.io/v1beta1
kind: MCPRoute
metadata:
  name: mcp-route
  namespace: default
spec:
  parentRefs:
    - name: aigw-run
      kind: Gateway
      group: gateway.networking.k8s.io
  path: "/mcp"
  backendRefs:
    - name: github
      kind: Backend
      group: gateway.envoyproxy.io
      path: "/mcp/readonly"
    - name: context7
      kind: Backend
      group: gateway.envoyproxy.io
      path: "/mcp"
```

Locally, the same idea with standalone mode:

```bash
aigw run --mcp-json '{
  "mcpServers": {
    "github": {
      "type": "http",
      "url": "https://api.githubcopilot.com/mcp/readonly",
      "headers": {
        "Authorization": "Bearer '"${GITHUB_ACCESS_TOKEN}"'"
      }
    },
    "context7": {
      "type": "http",
      "url": "https://mcp.context7.com/mcp"
    }
  }
}'
```

Then run the `curl` examples against `http://localhost:1975/mcp`.

## A short before / after

| | Session-based MCP | Stateless MCP (`2026-07-28`) |
| --- | --- | --- |
| Start | `initialize` + session ID | `server/discover` |
| Later calls | Must send `Mcp-Session-Id` | No session header |
| Identity / version | Negotiated up front | On every request (`_meta` + headers) |
| Gateway handling | Decode / track session | Route each request on its own |
| Failure mode | Lost session → reconnect | Retry the single request |

## Closing

Stateless MCP makes agent-to-tool traffic look like the rest of your HTTP world:
request in, response out, no sticky conversation state in the middle.

Agent Router supports that model on the endpoint you already run, without asking
you to abandon clients that still speak the session-based revisions.

If you are building or adopting modern MCP clients, point them at your gateway
`/mcp` path and start with `server/discover`. From there, list and call tools
exactly as in the snippets above.

Learn more in the [MCP Gateway docs](/docs/capabilities/mcp) and the
[MCP specification](https://modelcontextprotocol.io/specification).
We welcome feedback and contributions in the project community.
