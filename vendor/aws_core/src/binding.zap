# aws.binding — the protocol-agnostic HTTP binding layer for the Zap AWS SDK.
#
# AWS's "REST" protocols (rest-json / restJson1 here, rest-xml #352 next, and the
# query/ec2 protocols after) all share one idea: an operation's input/output
# members are placed at HTTP *locations* chosen by Smithy location traits —
#   * httpLabel     → a `{Name}` / `{Name+}` segment of the URI path template,
#   * httpQuery     → a query-string parameter,
#   * httpHeader    → a single request/response header,
#   * httpPrefixHeaders → a string→string map rendered as a group of headers
#                    sharing a common name prefix (e.g. S3 `x-amz-meta-*`),
#   * httpPayload   → one member carried as the raw body, OR, when no member is
#                    marked, all remaining "document" members serialized into the
#                    body.
# Only the *document body* differs between protocols (JSON vs XML vs form). So
# this file owns the location mechanism and is deliberately format-agnostic: the
# serialized body bytes are handed in by the codec (aws.restjson plugs a JSON
# `@derive(Json)` serializer; aws.rest_xml #352 will plug an XML one), and
# nothing here mentions a wire format. That keeps the binding layer reusable
# across protocols exactly as the ticket (zaplang-io/zap#345) requires.
#
# Depends on aws.core (bundled ahead of this file; see FRICTION.md #1 on why
# there is no `import aws.core` yet). The binding builds a core `Request` that
# the core SigV4 signer consumes unchanged — the canonical request the signer
# derives from a binding-produced request is byte-identical to a hand-built one,
# so the pinned SigV4 vectors are unaffected.

import core
import crypto
import url

# ---------------------------------------------------------------------------
# Payload kinds
# ---------------------------------------------------------------------------

# How a binding's body was produced. Descriptive metadata the codec sets so a
# caller (or a debugger / trace) can tell document bodies from raw ones:
#   * Empty    — no request body (GET/DELETE with everything in URI/headers);
#   * Document — all "document" members serialized by the codec's document
#     serializer (JSON for rest-json), `content_type` the protocol media type;
#   * Raw      — one member bound with httpPayload, carried verbatim, with its
#     own `content_type`.
# `binding_request` treats every kind the same (it signs `body` as-is); the kind
# exists so the protocol framing decision stays explicit and inspectable.
enum PayloadKind:
    Empty
    Document
    Raw

# ---------------------------------------------------------------------------
# The binding plan
# ---------------------------------------------------------------------------

# A declarative map of one operation's input members to their HTTP locations,
# built by per-operation code and consumed by `binding_request` to assemble a
# signed-ready core `Request`. Everything here is protocol-agnostic: `body` is
# whatever bytes the codec serialized (document or raw payload) and `content_type`
# is set by the codec, so this struct never encodes JSON-vs-XML knowledge.
#
#   * `labels` / `greedy_labels` fill the `{Name}` / `{Name+}` segments of
#     `path_template`. A non-greedy label percent-encodes "/" (it is one path
#     segment); a greedy label keeps "/" (it spans segments, e.g. an S3 key).
#   * `query` is the decoded single-valued query parameters (the SigV4 signer
#     percent-encodes and sorts them, matching botocore).
#   * `multi_query` is the decoded list-valued query parameters — an AWS
#     `list`-typed `httpQuery` member renders as its key repeated once per
#     element (`k=v1&k=v2`). The generated aws-codegen clients populate this with
#     a `dict[str, list[str]]` (a member absent ⇒ the key is not inserted; a key
#     mapped to an empty list emits nothing). `binding_request` / the binding
#     signer fold these pairs into the SigV4 CanonicalQueryString alongside
#     `query`, sorted and percent-encoded identically (see
#     `binding_canonical_query`). A key may appear in BOTH `query` and
#     `multi_query`; all of its pairs are emitted.
#   * `headers` are member-bound headers (lowercase names). `prefix_header_prefix`
#     + `prefix_headers` render httpPrefixHeaders: each entry becomes a header
#     named `prefix + suffix`.
#   * `is_raw_bytes` / `raw_body` are the PARALLEL binary (`bytes`) raw-body
#     channel (aws#30). `str` is immutable UTF-8 (zaplang-io/zap D-0025) with no
#     lossless `bytes`→`str`, so an `application/octet-stream` httpPayload blob
#     (the SDK's binary uploads) cannot round-trip through the `str body`. When a
#     Raw member is bound as `bytes` (via `with_payload_bytes`), `is_raw_bytes` is
#     set and `raw_body` carries the member's exact bytes while `body` stays "".
#     The hash / content-length / wire serialization / SigV4 signing for THAT
#     path read `raw_body` (see `binding_request` + `binding_sign_bytes*`), so the
#     bytes are carried and signed byte-exact. Every existing `str`-body producer
#     (document bodies, the str raw payload, awsJson/query/s3) leaves
#     `is_raw_bytes` False and is byte-for-byte unchanged, so the pinned SigV4
#     vectors never drift. A plain-data flag + `bytes` field (not an
#     `Optional[bytes]`) mirrors aws.sqs.MessageAttribute so the shape is one the
#     codegen backend already lowers.
struct HttpBinding:
    str method
    str path_template
    dict[str, str] labels
    dict[str, str] greedy_labels
    dict[str, str] query
    dict[str, list[str]] multi_query
    dict[str, str] headers
    str prefix_header_prefix
    dict[str, str] prefix_headers
    PayloadKind payload_kind
    str body
    str content_type
    bool is_raw_bytes
    bytes raw_body

# An empty binding for `method` over `path_template` (e.g. "/{Bucket}/{Key+}").
# Per-operation code fills the maps and sets a payload with `with_payload`
# (usually via the codec's `rest_json_document` / `rest_json_raw_payload`).
def new_binding(str method, str path_template) -> HttpBinding:
    return HttpBinding(
        method=method,
        path_template=path_template,
        labels={},
        greedy_labels={},
        query={},
        multi_query={},
        headers={},
        prefix_header_prefix="",
        prefix_headers={},
        payload_kind=PayloadKind.Empty,
        body="",
        content_type="",
        is_raw_bytes=False,
        raw_body=bytes(),
    )

# Return a copy of `b` carrying a serialized body. `kind` is PayloadKind.Document
# or PayloadKind.Raw; `content_type` is the protocol's document media type or the
# raw member's media type. Kept format-agnostic — the codec chooses `content_type`.
#
# This is the `str`-body channel: `is_raw_bytes` is cleared and `raw_body` reset
# to empty, so a binding that was previously given a bytes body and then re-bound
# with `with_payload` reverts to the str path. The hash / content-length / wire
# serialization / signing all read `body`, exactly as before aws#30, so every
# pinned SigV4 vector and str-body test is unaffected.
def with_payload(
    HttpBinding b,
    PayloadKind kind,
    str body,
    str content_type,
) -> HttpBinding:
    return HttpBinding(
        method=b.method,
        path_template=b.path_template,
        labels=b.labels,
        greedy_labels=b.greedy_labels,
        query=b.query,
        multi_query=b.multi_query,
        headers=b.headers,
        prefix_header_prefix=b.prefix_header_prefix,
        prefix_headers=b.prefix_headers,
        payload_kind=kind,
        body=body,
        content_type=content_type,
        is_raw_bytes=False,
        raw_body=bytes(),
    )

# Return a copy of `b` carrying a BINARY raw body (aws#30). `raw` is the
# httpPayload member's exact bytes (which may be non-UTF-8, contain embedded NUL
# / 0xFF, or be empty); `content_type` is the member's media type (usually
# "application/octet-stream"). The payload kind is PayloadKind.Raw and the str
# `body` stays "" — the bytes travel in `raw_body`, selected by `is_raw_bytes`.
# Sign a binding built this way with `binding_sign_bytes` / `binding_sign_bytes_mq`
# (the rest-json / rest-xml codecs expose `*_sign_bytes` wrappers), which return
# the wire request as `bytes` so the binary body is emitted verbatim rather than
# forced through a `str`.
def with_payload_bytes(HttpBinding b, bytes raw, str content_type) -> HttpBinding:
    return HttpBinding(
        method=b.method,
        path_template=b.path_template,
        labels=b.labels,
        greedy_labels=b.greedy_labels,
        query=b.query,
        multi_query=b.multi_query,
        headers=b.headers,
        prefix_header_prefix=b.prefix_header_prefix,
        prefix_headers=b.prefix_headers,
        payload_kind=PayloadKind.Raw,
        body="",
        content_type=content_type,
        is_raw_bytes=True,
        raw_body=raw,
    )

# ---------------------------------------------------------------------------
# URI label expansion (httpLabel)
# ---------------------------------------------------------------------------

# Percent-encode one URI label value. A non-greedy label is a single path
# segment, so "/" is encoded (`url.quote` → %2F); a greedy label ({Name+}) spans
# segments, so "/" is preserved (`url.quote_path`). Everything else is RFC-3986
# percent-encoded either way (zaplang-io/zap#335).
def encode_label(str value, bool greedy) -> str:
    if greedy:
        return url.quote_path(value)
    return url.quote(value)

# Expand a URI path template: every "{Name}" is replaced by the non-greedy label
# `labels[Name]` and every "{Name+}" by the greedy label `greedy[Name]`, each
# percent-encoded by `encode_label`. A single left-to-right scan (no regex, so
# the output is deterministic); an unmatched "{" is emitted literally. A label
# named in the template but absent from the maps expands to "".
def expand_path(str template, dict[str, str] labels, dict[str, str] greedy) -> str:
    auto out = ""
    auto i = 0
    auto n = len(template)
    while i < n:
        auto ch = template[i:i + 1]
        if ch == "{":
            auto close = template[i:n].find("}")
            if close < 0:
                out = out + template[i:n]
                i = n
            else:
                auto token = template[i + 1:i + close]
                if token.endswith("+"):
                    auto name = token[0:len(token) - 1]
                    Optional[str] v = greedy.get(name)
                    out = out + encode_label(v.unwrap_or(""), True)
                else:
                    Optional[str] v = labels.get(token)
                    out = out + encode_label(v.unwrap_or(""), False)
                i = i + close + 1
        else:
            out = out + ch
            i = i + 1
    return out

# ---------------------------------------------------------------------------
# Header assembly (httpHeader + httpPrefixHeaders)
# ---------------------------------------------------------------------------

# Render httpPrefixHeaders: each `suffix → value` entry becomes a header named
# `prefix + suffix` (lowercased). Returns a fresh dict. The inverse of
# `collect_prefix_headers` on the response side.
def render_prefix_headers(str prefix, dict[str, str] entries) -> dict[str, str]:
    dict[str, str] out = {}
    for k in entries.keys():
        Optional[str] v = entries.get(k)
        out[(prefix + k).lower()] = v.unwrap_or("")
    return out

# The full set of headers to sign for a binding: the transport/signing headers
# (host, x-amz-date, x-amz-content-sha256) plus the member-bound headers, the
# rendered prefix-headers, and Content-Type when the binding sets one. All names
# are lowercased; the SigV4 signer sorts and trims them, so insertion order here
# is irrelevant to the signature.
def binding_headers(
    HttpBinding b,
    str host,
    str amz_date,
    str payload_sha,
) -> dict[str, str]:
    dict[str, str] h = {}
    h["host"] = host
    h["x-amz-date"] = amz_date
    h["x-amz-content-sha256"] = payload_sha
    for name in b.headers.keys():
        Optional[str] v = b.headers.get(name)
        h[name.lower()] = v.unwrap_or("")
    if len(b.prefix_header_prefix) > 0:
        auto pfx = render_prefix_headers(b.prefix_header_prefix, b.prefix_headers)
        for name in pfx.keys():
            Optional[str] pv = pfx.get(name)
            h[name] = pv.unwrap_or("")
    if len(b.content_type) > 0:
        h["content-type"] = b.content_type
    return h

# ---------------------------------------------------------------------------
# Canonical query (single + list-valued)
# ---------------------------------------------------------------------------

# The SigV4 CanonicalQueryString for a binding's `query` (single-valued) and
# `multi_query` (list-valued) combined. Every key/value is percent-encoded with
# `url.quote` and the `k=v` pairs are ordered by encoded key then encoded value
# — a list member contributes one pair per element (`k=v1&k=v2`), and a key may
# appear in both maps. This reproduces `url.canonical_query`'s algorithm (the
# C runtime's `zap_url_build_query` with `do_sort`: encode with `zap_url_quote`,
# then a stable sort by encoded key, encoded value) so a binding's single-query
# canonicalization is byte-identical to the core signer's.
#
# WHY NOT `url.canonical_query` directly: it takes a `dict[str, str]`, which
# cannot hold a repeated key, so list-valued members have no representation
# there. `url.encode_query_multi` handles `dict[str, list[str]]` but does NOT
# sort (iteration order), so it is unusable for SigV4. Hence this folds both
# maps into one sorted, encoded stream here in the binding layer.
#
# The sort reuses the prelude `sorted` (stable, `zap_str_cmp` = byte `memcmp`
# with shorter-is-less, identical to the runtime's `zap_url_strcmp`). Each pair
# is carried as a sort key `encoded_key \x01 encoded_value`: the separator byte
# 0x01 is strictly less than every byte a percent-encoded token can contain
# (the smallest is '%' = 0x25), so comparing the joined strings yields exactly
# the same order as comparing (encoded_key, encoded_value) pairwise — including
# the "a shorter key sorts first" tie-break. `url.quote` percent-encodes 0x01
# (→ `%01`), so the separator can never occur inside an encoded token and the
# single split on it is unambiguous.
#
# When `multi_query` is empty this delegates straight to `url.canonical_query`,
# keeping every existing single-valued signed vector byte-identical.
def binding_canonical_query(
    dict[str, str] query,
    dict[str, list[str]] multi_query,
) -> str:
    if len(multi_query) == 0:
        return url.canonical_query(query)
    list[str] pairs = []
    for k in query.keys():
        Optional[str] v = query.get(k)
        pairs.append(url.quote(k) + "\x01" + url.quote(v.unwrap_or("")))
    for mk in multi_query.keys():
        auto ek = url.quote(mk)
        Optional[list[str]] mv = multi_query.get(mk)
        auto vals = mv.unwrap_or([])
        for mval in vals:
            pairs.append(ek + "\x01" + url.quote(mval))
    auto ordered = sorted(pairs)
    auto out = ""
    auto first = True
    for p in ordered:
        auto sep = p.find("\x01")
        auto ek2 = p[0:sep]
        auto ev2 = p[sep + 1:len(p)]
        if not first:
            out = out + "&"
        out = out + ek2 + "=" + ev2
        first = False
    return out

# ---------------------------------------------------------------------------
# Request assembly
# ---------------------------------------------------------------------------

# Assemble a signed-ready core `Request` from a binding. The URI is the expanded
# path template — already percent-encoded per label (see `expand_path`) — the
# query is the binding's decoded single-valued query dict (the signer
# percent-encodes it), the headers come from `binding_headers`, and the body is
# the binding's serialized payload. x-amz-content-sha256 is set to SHA-256 of
# that body.
#
# NOTE on multi_query: the core `Request.query` is `dict[str, str]`, so it holds
# only the single-valued params; a binding's list-valued `multi_query` has no
# home on the `Request` and is NOT carried here. Pass it alongside the `Request`
# to `binding_sign_mq` (as `rest_json_sign` / `rest_xml_sign` do) so the signer
# folds it into the canonical query. The single-valued `binding_sign` wrapper
# signs a `Request` with no multi-valued params (the dynamic-dispatch / CBOR
# paths, which never produce list-valued query members).
#
# NOTE on the path contract: unlike core's own `Request` producers (aws.s3 /
# aws.dynamodb), whose `req.path` is the DECODED path that `sign_request` then
# percent-encodes, a binding `Request` carries the ALREADY-encoded wire path,
# because the binding owns per-label encoding (a non-greedy label must encode
# "/" as %2F, which core's uniform `quote_path` cannot do). Sign it with
# `binding_sign` / `binding_sign_mq` (below), NOT core's `sign_request`, so the
# path is not encoded twice.
# NOTE on the bytes raw-body channel (aws#30): when `b.is_raw_bytes` is set, the
# payload hash (x-amz-content-sha256) is SHA-256 of `b.raw_body` and the core
# `Request.body` stays "" — a `str` Request body cannot hold arbitrary binary, so
# the raw bytes do not ride the `Request`; they are passed alongside it to
# `binding_sign_bytes` / `binding_sign_bytes_mq`, which assemble the wire bytes.
# The signed x-amz-content-sha256 header is already correct here, so the bytes
# signer reuses it. The `str` path (is_raw_bytes False) hashes `b.body` exactly
# as before, so no pinned vector drifts.
def binding_request(
    HttpBinding b,
    str service,
    str region,
    str host,
    str amz_date,
) -> core.Request:
    auto path = expand_path(b.path_template, b.labels, b.greedy_labels)
    auto sha = core.payload_hash(b.body)
    auto request_body = b.body
    if b.is_raw_bytes:
        sha = crypto.sha256(b.raw_body)
        request_body = ""
    auto headers = binding_headers(b, host, amz_date, sha)
    return core.Request(
        method=b.method,
        service=service,
        region=region,
        host=host,
        path=path,
        query=b.query.copy(),
        headers=headers,
        body=request_body,
    )

# The SigV4 CanonicalURI for an ALREADY wire-encoded path (the binding path
# contract). AWS double-encodes the canonical URI for every service except S3
# (which disables path normalization), so non-S3 gets one more `url.quote_path`
# pass over the wire path while S3 uses the wire path verbatim. This mirrors
# core's `canonical_uri`, but without the first encode pass that core applies to
# a decoded path — here the first pass already happened in `expand_path`.
def canonical_uri_encoded(str wire_path_str, str service) -> str:
    if service == "s3":
        return wire_path_str
    return url.quote_path(wire_path_str)

# Sign a binding `Request` whose `path` is the already-encoded wire path, and
# return ready-to-send HTTP/1.1 text. This is `core.sign_request` with exactly
# one difference — the path is treated as pre-encoded (canonical URI via
# `canonical_uri_encoded`, wire target = `req.path` verbatim) — so it reuses
# every proven SigV4 primitive (signing_key / canonical_request / string_to_sign
# / sign / authorization_header) and produces byte-identical signatures for an
# identical canonical request. The pinned SigV4 vectors sign through
# `core.sign_request` and are untouched by this function.
#
# The single-valued-query entry point (`core.Request.query` is `dict[str, str]`).
# A binding carrying list-valued query members (`multi_query`) signs through
# `binding_sign_mq`, which `rest_json_sign` / `rest_xml_sign` call; this wrapper
# preserves the signature every other binding caller (dynamic dispatch, CBOR)
# uses and is exactly `binding_sign_mq` with no multi-valued params.
def binding_sign(
    core.Credentials creds,
    core.Request req,
    str amz_date,
    str date_stamp,
) -> str:
    dict[str, list[str]] no_multi = {}
    return binding_sign_mq(creds, req, no_multi, amz_date, date_stamp)

# `binding_sign` plus the binding's list-valued query members. The canonical
# query folds `req.query` (single-valued) and `multi_query` (list-valued) via
# `binding_canonical_query`, so a repeated httpQuery member canonicalizes to
# sorted, percent-encoded `k=v1&k=v2`. `multi_query` must be the SAME map the
# `Request` was built from (`binding_request` copies only `query` into the core
# `Request`, which has no multi-valued field — see its NOTE). When `multi_query`
# is empty the canonical query is byte-identical to the single-valued path, so
# the pinned signed vectors are unaffected.
def binding_sign_mq(
    core.Credentials creds,
    core.Request req,
    dict[str, list[str]] multi_query,
    str amz_date,
    str date_stamp,
) -> str:
    auto to_sign = req.headers.copy()
    if creds.has_session:
        to_sign["x-amz-security-token"] = creds.session_token

    auto payload_sha = crypto.sha256(req.body)
    Optional[str] psha = to_sign.get("x-amz-content-sha256")
    payload_sha = psha.unwrap_or(payload_sha)

    auto canon_uri_str = canonical_uri_encoded(req.path, req.service)
    auto canon_q = binding_canonical_query(req.query, multi_query)
    auto canon = core.canonical_headers(to_sign)
    auto shead = core.signed_headers(to_sign)
    auto creq = core.canonical_request(
        req.method,
        canon_uri_str,
        canon_q,
        canon,
        shead,
        payload_sha,
    )
    auto cred_scope = core.credential_scope(date_stamp, req.region, req.service)
    auto sts = core.string_to_sign(amz_date, cred_scope, creq)
    auto key = core.signing_key(creds.secret_key, date_stamp, req.region, req.service)
    auto signature = core.sign(key, sts)
    auto auth = core.authorization_header(
        creds.access_key,
        cred_scope,
        shead,
        signature,
    )

    auto headers_block = core.wire_headers(to_sign) + "content-length: " + core.content_length(req.body) + "\r\n" + "authorization: " + auth + "\r\n"
    auto target = req.path
    if len(canon_q) > 0:
        target = target + "?" + canon_q
    return core.http_request_text(req.method, target, headers_block, req.body)

# ---------------------------------------------------------------------------
# Signing a BINARY raw body (aws#30) — same SigV4 primitives, over bytes
# ---------------------------------------------------------------------------
#
# `binding_sign_bytes*` is `binding_sign` / `binding_sign_mq` with exactly one
# difference: the payload hash, content-length, and wire body come from the
# `raw_body` bytes rather than the str `Request.body`. A `str` HTTP request text
# cannot hold arbitrary binary, so these return the full ready-to-send HTTP/1.1
# request as `bytes` (the ASCII head encoded to bytes, then the raw body bytes
# appended verbatim) — mirroring aws.cbor.cbor_sign, which carries a binary CBOR
# body the same way. Every SigV4 primitive (canonical request → string-to-sign →
# signature → authorization header) and the binding path contract
# (`canonical_uri_encoded`, wire target = `req.path` verbatim) are reused
# unchanged, so for an identical canonical request the signature is byte-identical
# to the str path. The pinned SigV4 vectors sign str bodies through
# `core.sign_request` / `binding_sign` and are untouched.

# The wrapper for a binding with no list-valued query members (the common raw
# httpPayload case). Exactly `binding_sign_bytes_mq` with an empty `multi_query`.
def binding_sign_bytes(
    core.Credentials creds,
    core.Request req,
    bytes raw_body,
    str amz_date,
    str date_stamp,
) -> bytes:
    dict[str, list[str]] no_multi = {}
    return binding_sign_bytes_mq(creds, req, raw_body, no_multi, amz_date, date_stamp)

# Sign a binding `Request` whose binary body is `raw_body`, folding the binding's
# list-valued query members (`multi_query`) into the canonical query exactly as
# `binding_sign_mq`. The x-amz-content-sha256 header set by `binding_request`
# already hashes `raw_body`, so it is reused as-is; the canonical request signs
# that same hash. `content-length` is `len(raw_body)`. Returns the full wire
# request bytes with the raw body appended verbatim — never a `b'...'` repr and
# never a UTF-8-mangled form.
def binding_sign_bytes_mq(
    core.Credentials creds,
    core.Request req,
    bytes raw_body,
    dict[str, list[str]] multi_query,
    str amz_date,
    str date_stamp,
) -> bytes:
    auto to_sign = req.headers.copy()
    if creds.has_session:
        to_sign["x-amz-security-token"] = creds.session_token

    auto payload_sha = crypto.sha256(raw_body)
    Optional[str] psha = to_sign.get("x-amz-content-sha256")
    payload_sha = psha.unwrap_or(payload_sha)

    auto canon_uri_str = canonical_uri_encoded(req.path, req.service)
    auto canon_q = binding_canonical_query(req.query, multi_query)
    auto canon = core.canonical_headers(to_sign)
    auto shead = core.signed_headers(to_sign)
    auto creq = core.canonical_request(
        req.method,
        canon_uri_str,
        canon_q,
        canon,
        shead,
        payload_sha,
    )
    auto cred_scope = core.credential_scope(date_stamp, req.region, req.service)
    auto sts = core.string_to_sign(amz_date, cred_scope, creq)
    auto key = core.signing_key(creds.secret_key, date_stamp, req.region, req.service)
    auto signature = core.sign(key, sts)
    auto auth = core.authorization_header(
        creds.access_key,
        cred_scope,
        shead,
        signature,
    )

    auto headers_block = core.wire_headers(to_sign) + "content-length: " + str(len(raw_body)) + "\r\n" + "authorization: " + auth + "\r\n"
    auto target = req.path
    if len(canon_q) > 0:
        target = target + "?" + canon_q
    auto head = req.method + " " + target + " HTTP/1.1\r\n" + headers_block + "Connection: close\r\n" + "\r\n"

    list[int64] out = []
    auto hb = bytes(head)
    auto i = 0
    while i < len(hb):
        out.append(hb[i])
        i = i + 1
    auto j = 0
    while j < len(raw_body):
        out.append(raw_body[j])
        j = j + 1
    return bytes(out)

# The SigV4 hex signature alone for a binary raw-body binding request (mirrors
# `aws.cbor.cbor_signature`): the hex signature without assembling the wire
# bytes, for known-answer assertions. Uses the same canonicalization as
# `binding_sign_bytes_mq`.
def binding_signature_bytes_mq(
    core.Credentials creds,
    core.Request req,
    bytes raw_body,
    dict[str, list[str]] multi_query,
    str amz_date,
    str date_stamp,
) -> str:
    auto to_sign = req.headers.copy()
    if creds.has_session:
        to_sign["x-amz-security-token"] = creds.session_token
    auto payload_sha = crypto.sha256(raw_body)
    Optional[str] psha = to_sign.get("x-amz-content-sha256")
    payload_sha = psha.unwrap_or(payload_sha)
    auto canon_uri_str = canonical_uri_encoded(req.path, req.service)
    auto canon_q = binding_canonical_query(req.query, multi_query)
    auto canon = core.canonical_headers(to_sign)
    auto shead = core.signed_headers(to_sign)
    auto creq = core.canonical_request(
        req.method,
        canon_uri_str,
        canon_q,
        canon,
        shead,
        payload_sha,
    )
    auto cred_scope = core.credential_scope(date_stamp, req.region, req.service)
    auto sts = core.string_to_sign(amz_date, cred_scope, creq)
    auto key = core.signing_key(creds.secret_key, date_stamp, req.region, req.service)
    return core.sign(key, sts)

# ---------------------------------------------------------------------------
# Response binding (protocol-agnostic)
# ---------------------------------------------------------------------------

# A member bound to a response header (httpHeader), or none when absent. Matched
# case-insensitively against the parsed (lowercased) header map.
def bound_header(core.Response resp, str name) -> Optional[str]:
    return resp.headers.get(name.lower())

# Collect httpPrefixHeaders from a response: every header whose (lowercased) name
# starts with `prefix`, keyed by the suffix after the prefix. The inverse of
# `render_prefix_headers`.
def collect_prefix_headers(core.Response resp, str prefix) -> dict[str, str]:
    dict[str, str] out = {}
    auto p = prefix.lower()
    for name in resp.headers.keys():
        if name.startswith(p):
            Optional[str] v = resp.headers.get(name)
            out[name[len(p):len(name)]] = v.unwrap_or("")
    return out

# The HTTP status code bound to an output member (httpResponseCode).
def bound_status(core.Response resp) -> int64:
    return resp.status
