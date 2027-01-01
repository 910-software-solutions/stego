// The browser owns cookies. This client never accepts OAuth credentials.
const own = (value, key) => Object.prototype.hasOwnProperty.call(value, key);
const encoder = new TextEncoder();
const maxRequest = 1 << 20;
const maxResponse = 4 << 20;
let activeRequests = 0;
export class SDKError extends Error {
  constructor(code, status = 0, apiCode, retryAfter, loginUrl) {
    super("SDK request failed: " + code);
    this.name = "SDKError";
    this.code = code;
    this.status = status;
    this.apiCode = contract.errorCodes.includes(apiCode) ? apiCode : undefined;
    // The row, or another thing with a version, changed since the one that the change names (ST-SUP-RC24-OC21).
    this.versionChanged = status === 412;
    // At most one hour, so a service cannot make a client wait for days (security review of PR #485, I2).
    this.retryAfter = typeof retryAfter === "string" && /^[0-9]{1,9}$/.test(retryAfter) ? Math.min(Number(retryAfter), 3600) : undefined;
    this.loginUrl = recentLogin(loginUrl) ? loginUrl : undefined;
  }
}
// The one address that the browser backend gives with sign_in_not_recent: its own login with max_age, and the provider of
// the session when that is not the main one, and no other text of an answer (ST-SUP-RP13-LC27).
function recentLogin(value) { return typeof value === "string" && /^\/auth\/login\?max_age=(?:0|[1-9][0-9]{0,8})(?:&provider=[a-z][a-z0-9-]{0,31})?$/.test(value); }
// The name of a sign-in provider in the list of the deployment.
function providerName(value) { return typeof value === "string" && /^[a-z][a-z0-9-]{0,31}$/.test(value); }
// The documented response headers that a client needs (walkthrough 21, P-D): each value has 1 to 1024 visible ASCII
// characters or spaces, or the result gives null.
function responseHeader(response, name) {
  const value = response.headers.get(name);
  return typeof value === "string" && value.length > 0 && value.length <= 1024 && /^[\x20-\x7e]+$/.test(value) ? value : null;
}
function fail(code, status = 0) { throw new SDKError(code, status); }
function unicode(value) {
  for (let i = 0; i < value.length; i++) {
    const c = value.charCodeAt(i);
    if (c >= 0xd800 && c <= 0xdbff) {
      const next = value.charCodeAt(++i);
      if (!(next >= 0xdc00 && next <= 0xdfff)) return false;
    } else if (c >= 0xdc00 && c <= 0xdfff) return false;
  }
  return true;
}
// Bound parsing and reject duplicate keys, malformed Unicode, and unsafe integers.
function parseJSON(text) {
  let at = 0, nodes = 0;
  const space = () => { while (at < text.length && /[\x20\t\r\n]/.test(text[at])) at++; };
  const string = () => {
    const start = at++;
    while (at < text.length) {
      const c = text[at++];
      if (c === "\\") { at++; continue; }
      if (c === '"') { const value = JSON.parse(text.slice(start, at)); if (!unicode(value)) fail("invalid_response"); return value; }
    }
    fail("invalid_response");
  };
  const value = (depth) => {
    space(); if (++nodes > 10000 || depth > 32) fail("invalid_response");
    const c = text[at];
    if (c === '"') return string();
    if (c === "{" || c === "[") {
      const object = c === "{", out = object ? Object.create(null) : [];
      const close = object ? "}" : "]";
      at++; space(); if (text[at] === close) { at++; return out; }
      while (at < text.length) {
        if (object) {
          if (text[at] !== '"') fail("invalid_response");
          const key = string(); space();
          if (own(out, key) || text[at++] !== ":") fail("invalid_response");
          out[key] = value(depth + 1);
        } else out.push(value(depth + 1));
        space(); const next = text[at++];
        if (next === close) return out;
        if (next !== ",") fail("invalid_response");
        space();
      }
      fail("invalid_response");
    }
    for (const [word, result] of [["true", true], ["false", false], ["null", null]]) {
      if (text.startsWith(word, at)) { at += word.length; return result; }
    }
    const token = /^-?(?:0|[1-9][0-9]*)(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?/.exec(text.slice(at));
    if (!token || token[0].length > 128) fail("invalid_response");
    at += token[0].length;
    const number = Number(token[0]);
    if (!Number.isFinite(number) || (Number.isInteger(number) && !Number.isSafeInteger(number))) fail("invalid_response");
    // A non-integer decimal must not become an integer through rounding.
    if (Number.isInteger(number)) {
      const [mantissa, exponent = "0"] = token[0].toLowerCase().split("e");
      const [whole, fraction = ""] = mantissa.split(".");
      const scale = fraction.length - Number(exponent);
      if (scale > 0 && (scale > 400 || BigInt(whole + fraction) % (10n ** BigInt(scale)) !== 0n)) fail("invalid_response");
    }
    return number;
  };
  const result = value(0); space(); if (at !== text.length) fail("invalid_response"); return result;
}
function dateTime(value) {
  const m = /^(\d{4})-(\d{2})-(\d{2})[Tt](\d{2}):(\d{2}):(\d{2})(?:\.\d+)?(?:[Zz]|[+-](\d{2}):(\d{2}))$/.exec(value);
  if (!m) return false;
  const [year, month, day, hour, minute, second] = m.slice(1, 7).map(Number);
  const days = [31, year % 4 === 0 && (year % 100 !== 0 || year % 400 === 0) ? 29 : 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31];
  return month >= 1 && month <= 12 && day >= 1 && day <= days[month - 1] && hour < 24 && minute < 60 && second <= 60 && (m[7] === undefined || (Number(m[7]) < 24 && Number(m[8]) < 60));
}
function annotation(schema) {
  while (schema?.$ref) schema = contract.models[schema.$ref.slice("#/components/schemas/".length)];
  return schema;
}
function validate(schema, data, direction, depth = 0, budget = { nodes: 100000, chars: 8 * maxResponse }) {
  if (!schema || data === undefined || depth > 48 || --budget.nodes < 0) return false;
  if (schema.$ref) return validate(contract.models[schema.$ref.slice("#/components/schemas/".length)], data, direction, depth + 1, budget);
  if (schema.allOf && !schema.allOf.every(s => validate(s, data, direction, depth + 1, budget))) return false;
  if (schema.anyOf && !schema.anyOf.some(s => validate(s, data, direction, depth + 1, budget))) return false;
  if (schema.oneOf && schema.oneOf.filter(s => validate(s, data, direction, depth + 1, budget)).length !== 1) return false;
  if (schema.enum && !schema.enum.some(v => JSON.stringify(v) === JSON.stringify(data))) return false;
  const type = schema.type;
  if (data === null) return type === undefined || schema.nullable === true;
  if (type === "string") {
    if (typeof data !== "string" || !unicode(data)) return false;
    let length = 0; for (const _ of data) { length++; if (--budget.chars < 0) return false; }
    if ((schema.minLength !== undefined && length < schema.minLength) || (schema.maxLength !== undefined && length > schema.maxLength)) return false;
    if (schema.format === "date-time" && !dateTime(data)) return false;
    if (schema.format === "uuid" && !/^[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}$/.test(data)) return false;
    if (schema.format === "byte" && (data.length % 4 !== 0 || !/^[A-Za-z0-9+/]*={0,2}$/.test(data))) return false;
    if (schema.format === "int64") { if (!/^-?(0|[1-9][0-9]{0,18})$/.test(data)) return false; const value = BigInt(data); if (value < -(2n ** 63n) || value > 2n ** 63n - 1n) return false; }
    if (schema.format === "uri") { try { if (/[^A-Za-z0-9\-._~:/?#\[\]@!$&'()*+,;=%]/.test(data) || /%(?![0-9A-Fa-f]{2})/.test(data)) return false; new URL(data); } catch { return false; } }
  } else if (type === "number" || type === "integer") {
    if (typeof data !== "number" || !Number.isFinite(data) || (type === "integer" && !Number.isSafeInteger(data))) return false;
    if (schema.format === "int32" && (!Number.isInteger(data) || data < -2147483648 || data > 2147483647)) return false;
    if (schema.minimum !== undefined && (data < schema.minimum || (schema.exclusiveMinimum && data === schema.minimum))) return false;
    if (schema.maximum !== undefined && (data > schema.maximum || (schema.exclusiveMaximum && data === schema.maximum))) return false;
  } else if (type === "boolean") { if (typeof data !== "boolean") return false; }
  else if (type === "array") {
    if (!Array.isArray(data) || (schema.minItems !== undefined && data.length < schema.minItems) || (schema.maxItems !== undefined && data.length > schema.maxItems)) return false;
    if (!data.every(v => validate(schema.items, v, direction, depth + 1, budget))) return false;
  } else if (type === "object") {
    if (typeof data !== "object" || Array.isArray(data)) return false;
    const keys = Object.keys(data), props = schema.properties ?? {};
    if ((schema.minProperties !== undefined && keys.length < schema.minProperties) || (schema.maxProperties !== undefined && keys.length > schema.maxProperties)) return false;
    for (const name of schema.required ?? []) {
      const field = annotation(props[name]);
      if (field && ((direction === "request" && field.readOnly) || (direction === "response" && field.writeOnly))) continue;
      if (!own(data, name)) return false;
    }
    for (const name of keys) {
      if (own(props, name)) {
        const field = annotation(props[name]);
        if ((direction === "request" && field.readOnly) || (direction === "response" && field.writeOnly) || !validate(field, data[name], direction, depth + 1, budget)) return false;
      } else if (schema.additionalProperties === false || (typeof schema.additionalProperties === "object" && !validate(schema.additionalProperties, data[name], direction, depth + 1, budget))) return false;
    }
  }
  return true;
}
function boundedInput(value, depth = 0, count = { nodes: 0, text: 0 }) {
  if (++count.nodes > 10000 || depth > 32) fail("invalid_input");
  if (value === null || typeof value === "boolean") return;
  if (typeof value === "string") { count.text += value.length; if (count.text > maxRequest || !unicode(value)) fail("invalid_input"); return; }
  if (typeof value === "number") { if (!Number.isFinite(value) || (Number.isInteger(value) && !Number.isSafeInteger(value))) fail("invalid_input"); return; }
  if (typeof value !== "object") fail("invalid_input");
  if (!Array.isArray(value) && Object.getPrototypeOf(value) !== Object.prototype && Object.getPrototypeOf(value) !== null) fail("invalid_input");
  if (Array.isArray(value)) { if (value.length > 10000 || Object.keys(value).length !== value.length) fail("invalid_input"); for (let i = 0; i < value.length; i++) if (!own(value, i)) fail("invalid_input"); }
  for (const key of Object.keys(value)) { count.text += key.length; if (count.text > maxRequest || !unicode(key)) fail("invalid_input"); boundedInput(value[key], depth + 1, count); }
}
export function createBrowserClient() {
  let origin, fetcher;
  try { const url = new URL(globalThis.location.origin); if (url.protocol !== "https:" || url.username || url.password || url.pathname !== "/" || url.search || url.hash) fail("invalid_origin"); origin = url.origin; fetcher = globalThis.fetch.bind(globalThis); } catch { fail("invalid_origin"); }
  const run = async (options, action, time = 20000) => {
    if (activeRequests >= 16) fail("busy");
    activeRequests++;
    const controller = new AbortController(); let timedOut = false, supplied;
    const timer = setTimeout(() => { timedOut = true; controller.abort(); }, time);
    const abort = () => controller.abort();
    try {
      if (options !== undefined && (options === null || typeof options !== "object" || Array.isArray(options) || Object.getOwnPropertyNames(options).some(k => k !== "signal" && k !== "traceparent" /* resume */ && k !== "onProgress" /* end */))) fail("invalid_input");
      const traceparent = options && own(options, "traceparent") ? options.traceparent : undefined;
      if (traceparent !== undefined && (typeof traceparent !== "string" || traceparent.length !== 55 || !/^00-[0-9a-f]{32}-[0-9a-f]{16}-0[01]$/.test(traceparent) || traceparent.slice(3, 35) === "0".repeat(32) || traceparent.slice(36, 52) === "0".repeat(16))) fail("invalid_input");
      supplied = options?.signal;
      if (supplied !== undefined) { if (!(supplied instanceof AbortSignal)) fail("invalid_input"); supplied.addEventListener("abort", abort, { once: true }); if (supplied.aborted) controller.abort(); }
      if (controller.signal.aborted) fail("cancelled");
      return await action(controller.signal, traceparent);
    } catch (error) { if (error instanceof SDKError) throw error; fail(timedOut ? "timeout" : controller.signal.aborted ? "cancelled" : "request_failed"); }
    finally { clearTimeout(timer); activeRequests--; try { supplied?.removeEventListener("abort", abort); } catch {} }
  };
  // body is the text of a JSON body, or, for an operation with a file, a Blob or a FormData that the browser sends; type
  // is the media type of a Blob. file is what a download gives, or nothing.
  const request = async (method, path, body, csrf, signal, traceparent, extra, type, file /* resume */, see /* end */) => {
    const target = new URL(path, origin);
    if (target.origin !== origin || target.username || target.password || target.hash || target.href.length > 8192) fail("invalid_input");
    const headers = { Accept: file ? file.types.join(", ") + ", application/problem+json" : "application/json" };
    if (traceparent !== undefined) headers.traceparent = traceparent;
    if (type !== undefined) headers["Content-Type"] = type;
    else if (typeof body === "string") { headers["Content-Type"] = "application/json"; if (encoder.encode(body).length > maxRequest) fail("invalid_input"); }
    if (csrf !== undefined) headers["X-CSRF-Token"] = csrf;
    if (extra !== undefined) for (const [name, value] of Object.entries(extra)) headers[name] = value;
    const response = await fetcher(target.href, { method, headers, body, signal, credentials: "same-origin", mode: "same-origin", cache: "no-store", redirect: "error", referrerPolicy: "no-referrer" });
    /* resume */
    see?.(response);
    /* end */
    if (file && response.ok) return await download(response, file);
    const reader = response.body?.getReader(); let data = "", length = 0;
    const decoder = new TextDecoder("utf-8", { fatal: true });
    if (reader) { try { while (true) { const chunk = await reader.read(); if (chunk.done) break; length += chunk.value.byteLength; if (length > maxResponse) fail("response_limit"); data += decoder.decode(chunk.value, { stream: true }); } data += decoder.decode(); } finally { try { await reader.cancel(); } finally { reader.releaseLock(); } } }
    if (!response.ok) {
      let apiCode, loginUrl;
      const media = (response.headers.get("Content-Type") ?? "").split(";")[0].trim().toLowerCase();
      if (response.status !== 401 && (media === "application/json" || media === "application/problem+json")) {
        try { const value = parseJSON(data); if (value && typeof value === "object" && own(value, "code") && contract.errorCodes.includes(value.code)) apiCode = value.code; } catch {}
      }
      // The session is good and the sign-in too old: the person must sign in again at this address. Each other 401 is a
      // session that ended.
      if (response.status === 401 && media === "application/json") {
        try { const value = parseJSON(data); if (value && typeof value === "object" && own(value, "error") && value.error === "sign_in_not_recent" && own(value, "login_url") && recentLogin(value.login_url)) loginUrl = value.login_url; } catch {}
      }
      throw new SDKError(loginUrl !== undefined ? "sign_in_not_recent" : response.status === 401 ? "reauth_required" : "http_error", response.status, apiCode, response.headers.get("Retry-After") ?? undefined, loginUrl);
    }
    let result;
    if (data !== "") { if ((response.headers.get("Content-Type") ?? "").split(";")[0].trim().toLowerCase() !== "application/json") fail("invalid_response"); try { result = parseJSON(data); } catch { fail("invalid_response"); } }
    return { status: response.status, body: result, etag: response.headers.get("ETag"),
      authzRevocation: responseHeader(response, "Authz-Revocation"), authzRevocationLocation: responseHeader(response, "Authz-Revocation-Location"),
      preferenceApplied: responseHeader(response, "Preference-Applied"), idempotentReplayed: responseHeader(response, "Idempotent-Replayed") === "true" };
  };
  // download reads the bytes of a file, at most those that the contract states, and never as a page.
  const download = async (response, file) => {
    const type = (response.headers.get("Content-Type") ?? "").split(";")[0].trim().toLowerCase();
    if (file.types[0] !== "*/*" && !file.types.includes(type)) { await response.body?.cancel(); fail("invalid_response"); }
    const reader = response.body?.getReader(); const pieces = []; let length = 0;
    if (reader) { try { while (true) { const chunk = await reader.read(); if (chunk.done) break; length += chunk.value.byteLength; if (length > file.bytes) fail("response_limit"); pieces.push(chunk.value); } } finally { try { await reader.cancel(); } finally { reader.releaseLock(); } } }
    let fileName = null;
    const disposition = response.headers.get("Content-Disposition") ?? "";
    const named = /;\s*filename\*=utf-8''([A-Za-z0-9!#$&+.^_`|~%-]{1,3072})\s*(?:;|$)/i.exec(disposition) ?? /;\s*filename="?([A-Za-z0-9 !#$&+.^_`|~()-]{1,1024})"?\s*(?:;|$)/i.exec(disposition);
    if (named) { try { const text = decodeURIComponent(named[1]); if (text !== "." && text !== ".." && !/[/\\\x00-\x1f\x7f]/.test(text)) fileName = text; } catch {} }
    return { status: response.status, body: new Blob(pieces, { type }), fileName, etag: response.headers.get("ETag"),
      authzRevocation: responseHeader(response, "Authz-Revocation"), authzRevocationLocation: responseHeader(response, "Authz-Revocation-Location"),
      preferenceApplied: responseHeader(response, "Preference-Applied"), idempotentReplayed: false };
  };
  // A transfer gets the time that the service gives it, 30 seconds and 1 second for each 64 KiB, and 10 seconds more.
  const transferTime = bytes => 40000 + Math.ceil(bytes / 65536) * 1000;
  // upload checks the file of an input and gives its media type; parts checks the files of a command and gives the body.
  const upload = (op, input) => {
    if (!(input.file instanceof Blob) || input.file.size > op.upload.bytes) fail("invalid_input");
    const any = op.upload.types[0] === "*/*";
    const type = own(input, "mediaType") ? input.mediaType : input.file.type.split(";")[0].trim().toLowerCase() || (any ? "application/octet-stream" : "");
    if (typeof type !== "string" || (any ? !/^[a-z0-9][a-z0-9!#$&^_.+-]{0,63}\/[a-z0-9][a-z0-9!#$&^_.+-]{0,63}$/.test(type) : !op.upload.types.includes(type))) fail("invalid_input");
    return type;
  };
  const checkParts = files => {
    if (files === null || typeof files !== "object" || Array.isArray(files) || Object.keys(files).length > 1000) fail("invalid_input");
    let bytes = 0;
    for (const name of Object.keys(files)) {
      if (!/^[\x20-\x7e]{1,128}$/.test(name) || /["\\%]/.test(name) || name === "request" || !(files[name] instanceof Blob) || files[name].size > maxRequest) fail("invalid_input");
      bytes += files[name].size;
    }
    if (bytes > 16 * maxRequest) fail("invalid_input");
    return bytes;
  };
  /* resume */
  // parts sends a file of more than partBytes as an upload that can continue. After a break it asks how many bytes are
  // stored and goes on from there, so a broken line costs one part at most. It gives up after maxBreaks breaks with no new
  // byte stored, and then the service keeps the bytes for a day, or until the next upload for the same row.
  const partBytes = 8 * maxRequest, maxBreaks = 10;
  const pause = (ms, signal) => new Promise((done, stop) => {
    const end = () => { clearTimeout(timer); stop(new SDKError("cancelled")); };
    const timer = setTimeout(() => { signal.removeEventListener("abort", end); done(); }, ms);
    if (signal.aborted) end(); else signal.addEventListener("abort", end, { once: true });
  });
  const parts = async (op, path, file, csrf, signal, traceparent, extra, type, progress) => {
    let address, offset = 0, breaks = 0, lost = false;
    // Each request of the upload is one of the tenant that the caller chose.
    const tenant = own(extra, "Stego-Tenant") ? { "Stego-Tenant": extra["Stego-Tenant"] } : {};
    // A fault in the function of the caller is no break of the upload.
    const tell = () => { try { progress?.(offset, file.size); } catch {} };
    const place = value => {
      const n = typeof value === "string" && /^[0-9]{1,15}$/.test(value) ? Number(value) : NaN;
      if (!(n >= 0 && n <= file.size)) fail("invalid_response");
      if (n > offset) breaks = 0;
      offset = n; tell();
    };
    while (true) {
      const controller = new AbortController(), abort = () => controller.abort();
      const part = lost ? undefined : file.slice(offset, offset + partBytes), last = part !== undefined && offset + part.size === file.size;
      const timer = setTimeout(abort, transferTime(part ? part.size : 0));
      signal.addEventListener("abort", abort, { once: true });
      let answer;
      const see = response => { answer = response; };
      let wait = 0;
      try {
        if (signal.aborted) fail("cancelled");
        if (lost) {
          await request("HEAD", address, undefined, undefined, controller.signal, traceparent, tenant, undefined, undefined, see);
          place(answer.headers.get("Upload-Offset")); lost = false;
        } else if (address === undefined) {
          await request(op.method, path, part, csrf, controller.signal, traceparent, { ...extra, "Upload-Complete": "?0", "Upload-Length": String(file.size) }, type, undefined, see);
          const location = answer.headers.get("Location") ?? "";
          if (answer.status !== 201 || !/^[A-Za-z0-9_-]{1,128}\/uploads\/[0-9a-f-]{36}$/.test(location)) fail("invalid_response");
          address = path.split("?")[0].replace(/[^/]*$/, "") + location;
          place(answer.headers.get("Upload-Offset"));
        } else {
          const result = await request("PATCH", address, part, csrf, controller.signal, traceparent, { ...tenant, "Upload-Offset": String(offset), "Upload-Complete": last ? "?1" : "?0" }, "application/partial-upload", undefined, see);
          if (last) { offset = file.size; tell(); return result; }
          place(answer.headers.get("Upload-Offset"));
        }
      } catch (error) {
        if (signal.aborted) fail("cancelled");
        if (error instanceof SDKError) {
          if (error.apiCode === "file.offset" || error.apiCode === "file.incomplete") lost = address !== undefined;
          else if (error.status === 502 || error.status === 503 || error.status === 504) { lost = address !== undefined; wait = error.retryAfter ?? 0; }
          else throw error;
        } else lost = address !== undefined;
        if (++breaks > maxBreaks) { if (error instanceof SDKError) throw error; fail("request_failed"); }
        // The body of an answer that broke is of no use, and the place of the upload is asked again.
        await pause(Math.max(wait * 1000, Math.min(1000 * 2 ** (breaks - 1), 30000)), signal);
      } finally { clearTimeout(timer); signal.removeEventListener("abort", abort); }
    }
  };
  /* end */
  const session = async (signal, traceparent) => {
    const result = await request("GET", "/auth/session", undefined, undefined, signal, traceparent);
    const value = result.body;
    if (result.status !== 200 || !value || typeof value.authenticated !== "boolean" || !Array.isArray(value.roles) || value.roles.length > 64 || value.roles.some(r => typeof r !== "string" || r.length > 128)) fail("invalid_response");
    if (value.authenticated && (typeof value.csrf_token !== "string" || !/^[A-Za-z0-9_-]{43}$/.test(value.csrf_token))) fail("invalid_response");
    const allowed = new Set(["authenticated", "roles", "user", "expires_at", "csrf_token"]);
    if (Object.keys(value).some(k => !allowed.has(k))) fail("invalid_response");
    if (own(value, "expires_at") && (!Number.isSafeInteger(value.expires_at) || value.expires_at < 0)) fail("invalid_response");
    if (own(value, "user") && (!value.user || typeof value.user !== "object" || Array.isArray(value.user) || Object.keys(value.user).some(k => !["sub", "email", "name", "preferred_username"].includes(k) || typeof value.user[k] !== "string" || value.user[k].length > 1024))) fail("invalid_response");
    if (value.authenticated && (!own(value, "expires_at") || !value.user || typeof value.user.sub !== "string" || !value.user.sub)) fail("invalid_response");
    return value;
  };
  const client = Object.create(null);
  // The page that is open now, to which the browser comes back.
  const here = () => {
    const location = globalThis.location;
    const candidate = String(location.pathname ?? "/") + String(location.search ?? "");
    return candidate.startsWith("/") && !candidate.startsWith("//") && !/[\\\r\n\x00]/.test(candidate) && candidate.length <= 2048 && new URL(candidate, origin).origin === origin ? candidate : "/";
  };
  client.login = to => {
    const provider = to !== null && typeof to === "object" && Object.keys(to).length === 1 && own(to, "provider") ? to.provider : undefined;
    if (to !== undefined && !recentLogin(to) && !providerName(provider)) fail("invalid_input");
    try {
      const login = new URL(typeof to === "string" ? to : "/auth/login", origin);
      if (provider !== undefined) login.searchParams.set("provider", provider);
      login.searchParams.set("return_to", here());
      globalThis.location.assign(login.href);
    } catch { fail("navigation_failed"); }
  };
  client.signInProviders = options => run(options, async (signal, traceparent) => {
    const { status, body } = await request("GET", "/auth/providers", undefined, undefined, signal, traceparent);
    if (status !== 200 || !body || typeof body !== "object" || !Array.isArray(body.providers) || body.providers.length > 64 || !body.providers.every(providerName)) fail("invalid_response");
    return body.providers;
  });
  // The window goes to the one next step of the browser backend, and that goes on to the provider. So the client never has
  // the address of the provider (ST-SUP-RC02-OC70).
  client.addSignIn = (provider, options) => run(options, async (signal, traceparent) => {
    if (!providerName(provider)) fail("invalid_input");
    const value = await session(signal, traceparent);
    if (!value.authenticated) fail("reauth_required", 401);
    const query = new URLSearchParams({ provider, return_to: here() });
    const { status, body } = await request("POST", "/auth/attach?" + query, undefined, value.csrf_token, signal, traceparent);
    if (status !== 200 || !body || typeof body !== "object" || body.continue_url !== "/auth/attach/start") fail("invalid_response");
    try { globalThis.location.assign(new URL("/auth/attach/start", origin).href); } catch { fail("navigation_failed"); }
  });
  client.session = options => run(options, async (signal, traceparent) => { const value = await session(signal, traceparent); const { csrf_token, ...publicValue } = value; return publicValue; });
  client.logout = options => run(options, async (signal, traceparent) => { const value = await session(signal, traceparent); if (!value.authenticated) return; const result = await request("POST", "/auth/logout", undefined, value.csrf_token, signal, traceparent); if (result.status !== 204) fail("invalid_response"); });
  if (contract.apiPrefix !== undefined) {
    client.logout = () => { try { globalThis.location.assign(new URL("/auth/logout", origin).href); } catch { fail("navigation_failed"); } };
    client.request = (method, path, body, options) => run(options, async (signal, traceparent) => {
      if (!["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE"].includes(method) || typeof path !== "string" || path.length > 8192 || !path.startsWith("/") || /[\\\s\x00-\x1f\x7f#]/.test(path)) fail("invalid_input");
      let target;
      try { target = new URL(path, origin); } catch { fail("invalid_input"); }
      if (target.origin !== origin || target.pathname + target.search !== path || (target.pathname !== contract.apiPrefix && !target.pathname.startsWith(contract.apiPrefix + "/"))) fail("invalid_input");
      try {
        if (/%(?:2f|5c|25)/i.test(target.pathname) || /[\\\x00-\x1f\x7f]/.test(decodeURIComponent(target.pathname)) || target.pathname.split("/").some(part => [".", ".."].includes(decodeURIComponent(part)))) fail("invalid_input");
        decodeURIComponent(target.search);
      } catch { fail("invalid_input"); }
      let encoded;
      if (body !== undefined) {
        if (method === "GET" || method === "HEAD") fail("invalid_input");
        boundedInput(body); encoded = JSON.stringify(body);
        if (encoder.encode(encoded).length > maxRequest) fail("invalid_input");
      }
      let csrf;
      if (method !== "GET" && method !== "HEAD") {
        const value = await session(signal, traceparent);
        if (!value.authenticated) fail("reauth_required", 401);
        csrf = value.csrf_token;
      }
      return Object.freeze(await request(method, path, encoded, csrf, signal, traceparent));
    });
  }
  for (const [name, op] of Object.entries(contract.operations)) {
    client[name] = (input = {}, options) => {
      // The files of the input are no JSON, so they are taken from it before its check.
      let sent, type, files, time;
      try {
        if ((op.upload || op.files) && input !== null && typeof input === "object" && !Array.isArray(input)) {
          if (op.upload) { type = upload(op, input); sent = input.file; time = transferTime(sent.size); /* resume */ if (op.resume) time = 86400000; /* end */ }
          else if (own(input, "files") || op.form) { const parts = own(input, "files") ? input.files : {}; files = { ...parts }; time = transferTime(checkParts(parts)); }
          const { file: _, mediaType: __, files: ___, ...rest } = input; if (!op.upload && (own(input, "file") || own(input, "mediaType"))) fail("invalid_input"); if (op.upload && own(input, "files")) fail("invalid_input"); input = rest;
        } else if (op.download) time = transferTime(op.download.bytes);
      } catch (error) { return Promise.reject(error instanceof SDKError ? error : new SDKError("invalid_input")); }
      return run(options, async (signal, traceparent) => {
      boundedInput(input);
      if (input === null || typeof input !== "object" || Array.isArray(input)) fail("invalid_input");
      if (op.upload && sent === undefined) fail("invalid_input");
      const allowed = new Set(op.parameters.map(p => p.name)); if (op.body) allowed.add("body");
      if (Object.keys(input).some(key => !allowed.has(key))) fail("invalid_input");
      let path = op.path; const query = new URLSearchParams(); const extra = {};
      for (const param of op.parameters) {
        if (!own(input, param.name)) { if (param.required) fail("invalid_input"); continue; }
        const value = input[param.name];
        // The row that the change was made on, as a read, a list or a write gave it: its version goes into If-Match.
        if (param.row) { if (value === null || typeof value !== "object" || !own(value, "version") || !Number.isSafeInteger(value.version) || value.version < 1) fail("invalid_input"); extra[param.header] = `"${value.version}"`; continue; }
        if (!validate(param.schema, value, "request")) fail("invalid_input");
        // A header parameter that the browser backend forwards: at most 1024 visible ASCII characters (ST-SUP-RC24-OC15).
        if (param.in === "header") { if (typeof value !== "string" || !/^[\x21-\x7e]{1,1024}$/.test(value)) fail("invalid_input"); extra[param.header] = value; }
        else if (param.in === "path") { const text = String(value); if (!text || text === "." || text === "..") fail("invalid_input"); path = path.split("{" + param.name + "}").join(encodeURIComponent(text)); }
        else query.set(param.name, String(value));
      }
      if (op.required && !op.upload && !own(input, "body")) fail("invalid_input");
      if (own(input, "body") && (!op.body || !validate(op.body, input.body, "request"))) fail("invalid_input");
      const suffix = query.toString(); if (suffix) path += "?" + suffix;
      const target = new URL(path, origin); if (target.origin !== origin || target.href.length > 8192) fail("invalid_input");
      let body = own(input, "body") ? JSON.stringify(input.body) : undefined; if (body !== undefined && encoder.encode(body).length > maxRequest) fail("invalid_input");
      if (files !== undefined) {
        const form = new FormData(); form.append("request", new Blob([body ?? "{}"], { type: "application/json" }));
        for (const part of Object.keys(files)) form.append(part, files[part]);
        body = form;
      } else if (sent !== undefined) body = sent;
      let csrf;
      if (op.method !== "GET" && op.method !== "HEAD") { const value = await session(signal, traceparent); if (!value.authenticated) fail("reauth_required", 401); csrf = value.csrf_token; }
      /* resume */
      const progress = op.resume && options && own(options, "onProgress") ? options.onProgress : undefined;
      if (options && own(options, "onProgress") && (!op.resume || progress !== undefined && typeof progress !== "function")) fail("invalid_input");
      const whole = op.resume && sent.size > partBytes ? await parts(op, path, sent, csrf, signal, traceparent, extra, type, progress) : undefined;
      /* end */
      const result = /* resume */ whole ?? /* end */ await request(op.method, path, body, csrf, signal, traceparent, extra, type, op.download);
      /* resume */
      if (whole === undefined) progress?.(sent.size, sent.size);
      /* end */
      if (!own(op.responses, String(result.status))) fail("invalid_response");
      if (op.download) return Object.freeze(result);
      const schema = op.responses[String(result.status)];
      if (schema === null ? result.body !== undefined : !validate(schema, result.body, "response")) fail("invalid_response");
      return Object.freeze(result);
      }, time);
    };
  }
  return Object.freeze(client);
}
