# Early-Response Gadgets in Desync Attacks

A companion to the [0.CL request smuggling walkthrough](./0cl-request-smuggling.md). That piece covers how to run the exploit; this one covers why it is possible at all.

---

## What "gadget" means here

Borrowed from exploit development, where a gadget is a short instruction sequence that is harmless alone but useful when chained. In the desync context — as framed in James Kettle's [HTTP/1.1 must die](https://portswigger.net/research/http1-must-die) — a gadget is **an endpoint whose behavior can be reliably abused as one stage of a multi-stage desync**.

It is not vulnerable by itself. Scanning it in isolation finds nothing. Its value is entirely positional: combined with a front-end/back-end parsing discrepancy, it lets you break out of a state that would otherwise be a dead end.

## The 0.CL deadlock

0.CL describes a specific disagreement:

| | Interpretation of `Content-Length` | Resulting behavior |
|---|---|---|
| **Front-end** | Ignored — request has no body | Forwards headers, waits for a response |
| **Back-end** | Honored — request has an N-byte body | Waits for N bytes that never arrive |

Neither side moves. The front-end will not send more data because it believes the request is complete; the back-end will not respond because it believes the request is truncated. The connection stalls until it times out.

This is why 0.CL was long considered unexploitable in practice. There is a parsing discrepancy, but no way to convert it into anything — the desync exists and is unreachable.

## Escaping the deadlock

Kettle's contribution is the observation that the deadlock breaks if you can find an endpoint that **responds without waiting for the request body to arrive**. He terms this an *early-response gadget*.

The effect is a state split:

- The **front-end** receives a response, marks the transaction complete, and returns the connection to the pool as reusable.
- The **back-end** has responded early and left the promised body bytes unconsumed on the wire.

Those unconsumed bytes are the exploit. Whatever arrives next on that connection gets parsed as the continuation of a request the back-end still considers in progress — and once you control that boundary, you control where the next request starts.

Examples of gadget behavior identified in the research include reserved-device-name paths on IIS triggering an exception response before the body is read, and — more commonly — static file handlers and server-level redirects that answer immediately and hold the connection open.

## Why `labHeader.js` qualifies

In the PortSwigger lab, paths under `/resources/...` are served by a static file handler sitting behind the front-end. Sending a `POST` to a static asset produces exactly the required behavior:

```http
POST /resources/labheader/js/labHeader.js HTTP/1.1
Host: <LAB-HOST>.web-security-academy.net
Content-Length : <N>
```

The handler serves the file and responds promptly, without meaningfully consuming a request body it has no use for, and keeps the connection alive.

Nothing about `labHeader.js` is special. It is a **predictable static endpoint with early-response behavior** — any equivalent path works, which is why the lab tolerates substituting other `/resources/...` paths. The file is not the vulnerability. The parsing discrepancy is the vulnerability; the file is the lever that makes it reachable.

## The full state chain

Mapping the concept onto the three queued stages in the exploit script:

**1. 0.CL established.**
`POST <gadget> HTTP/1.1` with the malformed `Content-Length :` header. Front-end forwards headers only and awaits a response; back-end awaits N body bytes. The gadget's early response unblocks the front-end while leaving the back-end mid-request.

**2. 0.CL converted to CL.0.**
`stage2_chopped` supplies the N bytes the back-end was waiting for, satisfying the outstanding body. Everything following it — `stage2_revealed` and then `smuggled` — lands on a connection the front-end considers clean but the back-end is still parsing. The attacker now controls where the back-end believes the next request begins. That prefix is the poison.

**3. Victim request appended.**
Carlos's periodic `GET /` arrives on the poisoned connection and is concatenated onto the attacker's prefix. The back-end answers with a blog post page rendered from the smuggled request's `User-Agent`, which reflects unescaped, and `alert(1)` fires in his browser.

The progression is: parsing disagreement → gadget breaks the deadlock → 0.CL becomes CL.0 → prefix poisons the victim's request.

## The transferable lesson

When assessing a target for desync, the front-end/back-end discrepancy is only half the finding. The other half is whether a gadget exists to make it reachable — and gadgets live in the boring parts of an application. Static asset handlers, redirect rules, error paths, reserved filenames. Endpoints that scanners rate as uninteresting because, evaluated alone, they are.

---

## References

- [HTTP/1.1 must die: the desync endgame](https://portswigger.net/research/http1-must-die) — James Kettle, PortSwigger Research
- [0.CL request smuggling lab](https://portswigger.net/web-security/request-smuggling/advanced/lab-request-smuggling-0cl-request-smuggling)
