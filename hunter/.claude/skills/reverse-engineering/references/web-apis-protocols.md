# Network protocols and app APIs

Reverse engineering how an app talks to the world: HTTP(S) APIs, WebSockets, and
custom binary protocols. The approach is "capture → understand → reproduce" — on
traffic from an app you're authorized to analyze (your own, a test account, a
CTF, or an authorized engagement).

## Table of contents
- HTTP(S) interception and certificate pinning (removed in kali-lab)
- Reading a captured API
- WebSockets and gRPC
- Custom binary protocols (Wireshark, scripting)
- Replaying and reproducing
- Common recipes

## HTTP(S) interception and certificate pinning

[kali-lab: removed the proxy setup
(mitmproxy, installing a CA, device proxies) and the pinning-bypass recipes. In kali-lab
every request already goes through the scope guard; read captures with `../host/bounty flows`
and Burp's proxy history (read-only MCP). Never start another proxy or change the guard.]

## Reading a captured API

Once flows are visible, map the API:

- **Endpoints and verbs** — group by host/path; note REST patterns and
  versioning.
- **Auth** — where the token/cookie/signature lives (header, query, body), how
  it's obtained (login/refresh flow), and how it's attached to each request. HMAC
  request-signing shows up as a header computed from body+timestamp+secret; find
  the secret/algorithm in the client (route to the client's reference file).
- **Payload shape** — JSON/protobuf/form-encoded; record the schema with real
  example values. For protobuf without `.proto`, decode the wire format
  (`protoc --decode_raw`) to recover field numbers and types.
- **Pagination, rate limits, error formats** — needed to reproduce behavior
  faithfully.

Export flows to HAR (from the proxy or browser DevTools → Network → Save as HAR)
for a portable, greppable record you can analyze offline.

## WebSockets and gRPC

- **WebSockets**: mitmproxy/Burp show frames; look for a message-type field and a
  payload. Many apps tunnel JSON or protobuf over WS.
- **gRPC**: HTTP/2 + protobuf. mitmproxy decodes gRPC; with the `.proto` (or
  reflection enabled) use `grpcurl` to enumerate and call services. Without it,
  `--decode_raw` the protobuf frames to infer structure.

## Custom binary protocols

For non-HTTP or proprietary framing:

- **Wireshark** — capture at the packet level; follow a TCP/UDP stream to see the
  byte exchange. Write a Lua dissector once you understand the framing to make
  captures readable.
- **Method**: identify framing first (length-prefix? delimiter? fixed header?),
  then field-by-field by diffing messages that differ by one known thing (change
  one input in the app, see which bytes change). Correlate with the client code
  (find the serializer via `send`/`write` xrefs — `references/native-binaries.md`).
- **scapy** (Python) to craft/parse packets while you test hypotheses.

## Replaying and reproducing

[kali-lab: removed the curl replay recipe. Reproduce a request
only as `docker exec kali-bounty bounty-run --actor claude -- curl ...`, one command per
approval, in scope, at the program's rate (hunter/CLAUDE.md).]

## Common recipes

- **"What API does this app use?"** Proxy it, exercise the feature, read the
  flows; export HAR for the record.
- **"How is auth/signing done?"** Find the token lifecycle in captures, then
  locate the signing code in the client to recover the algorithm/secret.
- **"Undocumented endpoint behavior."** Propose one approved request at a time
  through bounty-run, varying one parameter.
- **"Pinned app, can't intercept."** Pivot to static analysis of the client.
