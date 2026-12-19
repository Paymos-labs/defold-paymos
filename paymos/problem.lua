-- Strict RFC 9457 ProblemDetails parser, formatter, and linear-time secret redactor.
-- Enforces redaction BEFORE truncation on all errors and diagnostics so secrets
-- (sk_*, rs_*, pk_*, rk_*, whsec_*, HMAC-SHA256 tokens, webhook signatures, including
-- percent-encoded and escaped forms) can never leak, and never splits `[REDACTED]`.

local catalog = require("paymos.catalog")
local crypto = require("paymos.crypto")
local json = require("paymos.json")
local signer = require("paymos.signer")

local byte = string.byte
local char = string.char
local sub = string.sub
local find = string.find
local gsub = string.gsub
local format = string.format
local concat = table.concat
local sort = table.sort
local floor = math.floor
local type = type
local pairs = pairs
local tonumber = tonumber
local tostring = tostring

local REDACTED = "[REDACTED]"
local REDACTED_LEN = #REDACTED
local DEFAULT_MAX_DIAGNOSTIC_LENGTH = 512
local MAX_DECODE_PASSES = 6
local POST_VERIFY_DECODE_PASSES = 2

local _M = {
    _VERSION = catalog._VERSION,
    REDACTED = REDACTED,
    DEFAULT_MAX_DIAGNOSTIC_LENGTH = DEFAULT_MAX_DIAGNOSTIC_LENGTH,
    CONTENT_TYPE = "application/problem+json; charset=utf-8",
}

-- ---------------------------------------------------------------------------
-- UTF-8-safe control character scrubber
-- ---------------------------------------------------------------------------

function _M.strip_control_chars(input)
    if type(input) ~= "string" or #input == 0 then
        return ""
    end
    local len = #input
    local out = {}
    local out_n = 0
    local i = 1
    while i <= len do
        local b1 = byte(input, i)
        if b1 <= 0x1F or b1 == 0x7F then
            i = i + 1
        elseif b1 <= 0x7E then
            out_n = out_n + 1
            out[out_n] = sub(input, i, i)
            i = i + 1
        elseif b1 == 0xC2 and i + 1 <= len then
            local b2 = byte(input, i + 1)
            if b2 >= 0x80 and b2 <= 0x9F then
                i = i + 2
            elseif b2 >= 0xA0 and b2 <= 0xBF then
                out_n = out_n + 1
                out[out_n] = sub(input, i, i + 1)
                i = i + 2
            else
                i = i + 1
            end
        elseif b1 >= 0xC3 and b1 <= 0xDF and i + 1 <= len then
            local b2 = byte(input, i + 1)
            if b2 >= 0x80 and b2 <= 0xBF then
                out_n = out_n + 1
                out[out_n] = sub(input, i, i + 1)
                i = i + 2
            else
                i = i + 1
            end
        elseif b1 == 0xE2 and i + 2 <= len then
            local b2, b3 = byte(input, i + 1, i + 2)
            if b2 == 0x80 and (b3 == 0xA8 or b3 == 0xA9) then
                i = i + 3
            elseif b2 >= 0x80 and b2 <= 0xBF and b3 >= 0x80 and b3 <= 0xBF then
                out_n = out_n + 1
                out[out_n] = sub(input, i, i + 2)
                i = i + 3
            else
                i = i + 1
            end
        elseif b1 >= 0xE0 and b1 <= 0xEF and i + 2 <= len then
            local b2, b3 = byte(input, i + 1, i + 2)
            if b2 >= 0x80 and b2 <= 0xBF and b3 >= 0x80 and b3 <= 0xBF then
                out_n = out_n + 1
                out[out_n] = sub(input, i, i + 2)
                i = i + 3
            else
                i = i + 1
            end
        elseif b1 >= 0xF0 and b1 <= 0xF4 and i + 3 <= len then
            local b2, b3, b4 = byte(input, i + 1, i + 3)
            if b2 >= 0x80 and b2 <= 0xBF and b3 >= 0x80 and b3 <= 0xBF and b4 >= 0x80 and b4 <= 0xBF then
                out_n = out_n + 1
                out[out_n] = sub(input, i, i + 3)
                i = i + 4
            else
                i = i + 1
            end
        elseif b1 >= 0x80 and b1 <= 0x9F then
            i = i + 1
        else
            out_n = out_n + 1
            out[out_n] = sub(input, i, i)
            i = i + 1
        end
    end
    return concat(out)
end

-- ---------------------------------------------------------------------------
-- Linear O(N) percent-encoding & escape decoder with exact original spans
-- ---------------------------------------------------------------------------

local function is_hex_byte(b)
    return (b >= 0x30 and b <= 0x39)
        or (b >= 0x41 and b <= 0x46)
        or (b >= 0x61 and b <= 0x66)
end

local function is_printable_ascii(cp)
    return cp >= 0x20 and cp <= 0x7E
end

local function parse_hex_slice(str, start_idx, len)
    if start_idx < 1 or start_idx + len - 1 > #str then
        return -1
    end
    for i = 0, len - 1 do
        if not is_hex_byte(byte(str, start_idx + i)) then
            return -1
        end
    end
    return tonumber(sub(str, start_idx, start_idx + len - 1), 16) or -1
end

local function decode_one_pass(state)
    local text = state.text
    local starts = state.starts
    local ends = state.ends
    local len = #text

    local out_chars = {}
    local out_starts = {}
    local out_ends = {}
    local out_n = 0
    local changed = false
    local i = 1

    while i <= len do
        local ch = byte(text, i)
        if ch == 0x25 and i + 2 <= len then -- %XX
            local cp = parse_hex_slice(text, i + 1, 2)
            if cp >= 0 and is_printable_ascii(cp) then
                out_n = out_n + 1
                out_chars[out_n] = char(cp)
                out_starts[out_n] = starts[i]
                out_ends[out_n] = ends[i + 2]
                changed = true
                i = i + 3
            else
                out_n = out_n + 1
                out_chars[out_n] = "%"
                out_starts[out_n] = starts[i]
                out_ends[out_n] = ends[i]
                i = i + 1
            end
        elseif ch == 0x5C and i + 1 <= len then -- \/, \xXX, \uXXXX
            local next_ch = byte(text, i + 1)
            local handled = false
            if next_ch == 0x2F then
                out_n = out_n + 1
                out_chars[out_n] = "/"
                out_starts[out_n] = starts[i]
                out_ends[out_n] = ends[i + 1]
                changed = true
                i = i + 2
                handled = true
            elseif next_ch == 0x78 and i + 3 <= len then
                local cp = parse_hex_slice(text, i + 2, 2)
                if cp >= 0 and is_printable_ascii(cp) then
                    out_n = out_n + 1
                    out_chars[out_n] = char(cp)
                    out_starts[out_n] = starts[i]
                    out_ends[out_n] = ends[i + 3]
                    changed = true
                    i = i + 4
                    handled = true
                end
            elseif next_ch == 0x75 and i + 5 <= len then
                local cp = parse_hex_slice(text, i + 2, 4)
                if cp >= 0 and is_printable_ascii(cp) then
                    out_n = out_n + 1
                    out_chars[out_n] = char(cp)
                    out_starts[out_n] = starts[i]
                    out_ends[out_n] = ends[i + 5]
                    changed = true
                    i = i + 6
                    handled = true
                end
            end
            if not handled then
                out_n = out_n + 1
                out_chars[out_n] = "\\"
                out_starts[out_n] = starts[i]
                out_ends[out_n] = ends[i]
                i = i + 1
            end
        else
            out_n = out_n + 1
            out_chars[out_n] = sub(text, i, i)
            out_starts[out_n] = starts[i]
            out_ends[out_n] = ends[i]
            i = i + 1
        end
    end

    return {
        text = concat(out_chars),
        starts = out_starts,
        ends = out_ends,
    }, changed
end

local function build_decoded_states(input, max_passes)
    local len = #input
    local starts = {}
    local ends = {}
    for i = 1, len do
        starts[i] = i
        ends[i] = i
    end
    local initial = { text = input, starts = starts, ends = ends }
    local states = { initial }

    if not find(input, "%", 1, true) and not find(input, "\\", 1, true) then
        return states
    end

    local current = initial
    for _ = 1, max_passes do
        local next_state, changed = decode_one_pass(current)
        if not changed then
            break
        end
        current = next_state
        states[#states + 1] = current
    end
    return states
end

-- ---------------------------------------------------------------------------
-- Secret redaction (ALWAYS runs on FULL text BEFORE any truncation)
-- ---------------------------------------------------------------------------

local function is_secret_token_byte(b)
    return (b >= 0x30 and b <= 0x39)
        or (b >= 0x41 and b <= 0x5A)
        or (b >= 0x61 and b <= 0x7A)
        or b == 0x5F -- _
        or b == 0x2B -- +
        or b == 0x2F -- /
        or b == 0x3D -- =
        or b == 0x2D -- -
        or b == 0x2E -- .
end

local function is_ascii_word_byte(b)
    return (b >= 0x30 and b <= 0x39)
        or (b >= 0x41 and b <= 0x5A)
        or (b >= 0x61 and b <= 0x7A)
        or b == 0x5F
end

local function add_span(spans, s, e)
    if s and e and e >= s then
        spans[#spans + 1] = { s = s, e = e }
    end
end

local function collect_literal_spans(haystack, needle, case_insensitive, starts, ends, spans)
    local nlen = #needle
    local hlen = #haystack
    if nlen == 0 or nlen > hlen then
        return
    end
    local search_h = case_insensitive and crypto.to_ascii_lower(haystack) or haystack
    local search_n = case_insensitive and crypto.to_ascii_lower(needle) or needle
    local pos = 1
    while pos <= hlen - nlen + 1 do
        local idx = find(search_h, search_n, pos, true)
        if not idx then
            break
        end
        local end_idx = idx + nlen - 1
        add_span(spans, starts[idx], ends[end_idx])
        pos = end_idx + 1
    end
end

local function json_escape_secret(s)
    local out = {}
    for i = 1, #s do
        local c = sub(s, i, i)
        if c == "\\" then out[i] = "\\\\"
        elseif c == '"' then out[i] = '\\"'
        elseif c == "\n" then out[i] = "\\n"
        elseif c == "\r" then out[i] = "\\r"
        elseif c == "\t" then out[i] = "\\t"
        else out[i] = c end
    end
    return concat(out)
end

local PREFIX_PATTERNS = {
    "sk_live_",
    "sk_test_",
    "rs_live_",
    "rs_test_",
    "pk_live_",
    "pk_test_",
    "rk_live_",
    "rk_test_",
    "whsec_",
}

local function collect_prefixed_tokens(text, lower_text, starts, ends, spans)
    local len = #text
    for p = 1, #PREFIX_PATTERNS do
        local prefix = PREFIX_PATTERNS[p]
        local plen = #prefix
        local pos = 1
        while pos <= len - plen do
            local idx = find(lower_text, prefix, pos, true)
            if not idx then
                break
            end
            local prev_ok = (idx == 1) or (not is_ascii_word_byte(byte(text, idx - 1)))
            if prev_ok then
                local j = idx + plen
                while j <= len do
                    local b = byte(text, j)
                    if is_secret_token_byte(b) then
                        j = j + 1
                    elseif b == 0x25 and j + 2 <= len then
                        local cp = parse_hex_slice(text, j + 1, 2)
                        if cp >= 0 and (is_secret_token_byte(cp) or cp >= 0x80) then
                            j = j + 3
                        else
                            break
                        end
                    else
                        break
                    end
                end
                if j > idx + plen then
                    add_span(spans, starts[idx], ends[j - 1])
                    pos = j
                else
                    pos = idx + plen
                end
            else
                pos = idx + plen
            end
        end
    end
end

local function collect_hmac_auth_spans(text, lower_text, starts, ends, spans, skip_redacted)
    local len = #text
    local pos = 1
    while pos <= len do
        local s = find(lower_text, "hmac-sha256", pos, true)
        if not s then
            break
        end
        local j = s + 11
        local ws_start = j
        -- Accept space, tab, or form-encoded '+' separator after HMAC-SHA256.
        while j <= len and (byte(text, j) == 0x20 or byte(text, j) == 0x09 or byte(text, j) == 0x2B) do
            j = j + 1
        end
        if j > ws_start and j <= len then
            local tok_start = j
            while j <= len do
                local b = byte(text, j)
                if b <= 0x20 or b == 0x22 or b == 0x27 or b == 0x2C or b == 0x3B
                    or b == 0x26 or b == 0x3C or b == 0x3E or b == 0x5C or b == 0x7D
                then
                    break
                end
                j = j + 1
            end
            if j > tok_start then
                local token = sub(text, tok_start, j - 1)
                if not (skip_redacted and token == REDACTED) then
                    add_span(spans, starts[tok_start], ends[j - 1])
                end
            end
        end
        pos = j
    end
end

local function collect_webhook_sig_spans(text, lower_text, starts, ends, spans)
    local len = #text
    local pos = 1
    while pos <= len do
        local s = find(lower_text, "t=", pos, true)
        if not s then
            break
        end
        local prev_ok = (s == 1) or (not is_ascii_word_byte(byte(text, s - 1)))
        if prev_ok then
            local j = s + 2
            local d_start = j
            while j <= len and byte(text, j) >= 0x30 and byte(text, j) <= 0x39 do
                j = j + 1
            end
            if j > d_start and j + 4 <= len and sub(lower_text, j, j + 3) == ",v1=" then
                local sig_end = j - 1
                local cur = j
                while cur + 3 <= len and sub(lower_text, cur, cur + 3) == ",v1=" do
                    local h_start = cur + 4
                    local h_cur = h_start
                    while h_cur <= len do
                        local hb = byte(lower_text, h_cur)
                        if (hb >= 0x30 and hb <= 0x39) or (hb >= 0x61 and hb <= 0x66) then
                            h_cur = h_cur + 1
                        else
                            break
                        end
                    end
                    if h_cur - h_start >= 8 then
                        sig_end = h_cur - 1
                        cur = h_cur
                    else
                        break
                    end
                end
                if sig_end >= j + 11 then
                    add_span(spans, starts[s], ends[sig_end])
                    pos = sig_end + 1
                else
                    pos = s + 2
                end
            else
                pos = s + 2
            end
        else
            pos = s + 2
        end
    end
end

local SENSITIVE_HEADERS = {
    ["authorization"] = true,
    ["proxy-authorization"] = true,
    ["x-webhook-signature"] = true,
    ["cookie"] = true,
    ["set-cookie"] = true,
}

local function merge_spans(spans)
    local n = #spans
    if n <= 1 then
        return spans
    end
    sort(spans, function(a, b)
        if a.s ~= b.s then
            return a.s < b.s
        end
        return a.e > b.e
    end)
    local merged = { { s = spans[1].s, e = spans[1].e } }
    for i = 2, n do
        local cur = spans[i]
        local last = merged[#merged]
        if cur.s <= last.e + 1 then
            if cur.e > last.e then
                last.e = cur.e
            end
        else
            merged[#merged + 1] = { s = cur.s, e = cur.e }
        end
    end
    return merged
end

local function normalize_extra_secrets(extra_secrets)
    if type(extra_secrets) ~= "table" then
        return {}
    end
    local list = {}
    local seen = {}
    for i = 1, #extra_secrets do
        local s = extra_secrets[i]
        if type(s) == "string" and #s > 0 and not seen[s] then
            seen[s] = true
            list[#list + 1] = s
        end
    end
    sort(list, function(a, b)
        return #a > #b
    end)
    return list
end

local function collect_all_spans_on_states(states, sorted_secrets, skip_redacted)
    local spans = {}
    for i = 1, #states do
        local st = states[i]
        local text = st.text
        local lower_text = crypto.to_ascii_lower(text)
        local starts = st.starts
        local ends = st.ends

        for j = 1, #sorted_secrets do
            local sec = sorted_secrets[j]
            collect_literal_spans(text, sec, false, starts, ends, spans)
            local jesc = json_escape_secret(sec)
            if jesc ~= sec then
                collect_literal_spans(text, jesc, false, starts, ends, spans)
            end
            local uenc = signer.rfc3986_encode(sec)
            if uenc and uenc ~= sec then
                collect_literal_spans(text, uenc, true, starts, ends, spans)
                local form_enc = gsub(uenc, "%%20", "+")
                if form_enc ~= uenc then
                    collect_literal_spans(text, form_enc, true, starts, ends, spans)
                end
            end
            if find(sec, "_", 1, true) then
                local pct_under = gsub(sec, "_", "%%5F")
                collect_literal_spans(text, pct_under, true, starts, ends, spans)
            end
        end

        collect_hmac_auth_spans(text, lower_text, starts, ends, spans, skip_redacted)
        collect_prefixed_tokens(text, lower_text, starts, ends, spans)
        collect_webhook_sig_spans(text, lower_text, starts, ends, spans)
    end
    return spans
end

function _M.redact_secrets(input, extra_secrets)
    if type(input) ~= "string" or #input == 0 then
        return ""
    end

    local sorted_secrets = normalize_extra_secrets(extra_secrets)
    local states = build_decoded_states(input, MAX_DECODE_PASSES)
    local spans = collect_all_spans_on_states(states, sorted_secrets, false)

    local candidate
    if #spans == 0 then
        candidate = _M.strip_control_chars(input)
    else
        local merged = merge_spans(spans)
        local out = {}
        local out_n = 0
        local cursor = 1
        for i = 1, #merged do
            local sp = merged[i]
            if sp.s > cursor then
                out_n = out_n + 1
                out[out_n] = sub(input, cursor, sp.s - 1)
            end
            out_n = out_n + 1
            out[out_n] = REDACTED
            cursor = sp.e + 1
        end
        if cursor <= #input then
            out_n = out_n + 1
            out[out_n] = sub(input, cursor)
        end
        candidate = _M.strip_control_chars(concat(out))
    end

    -- Fail-closed check: verify no obfuscated secret survives bounded 2-pass decode.
    if find(candidate, "%", 1, true) or find(candidate, "\\", 1, true) then
        local verify_states = build_decoded_states(candidate, POST_VERIFY_DECODE_PASSES)
        local residual = collect_all_spans_on_states(verify_states, sorted_secrets, true)
        if #residual > 0 then
            return REDACTED
        end
        -- Also fail closed if excessive nested percent-encoding still mutates after 2 passes.
        local last = verify_states[#verify_states]
        local _, still_changing = decode_one_pass(last)
        if still_changing then
            local deep_states = build_decoded_states(last.text, MAX_DECODE_PASSES)
            local deep_hits = collect_all_spans_on_states(deep_states, sorted_secrets, true)
            if #deep_hits > 0 then
                return REDACTED
            end
        end
    end

    return candidate
end

local function rewind_utf8_boundary(str, cut)
    while cut > 0 do
        local next_b = byte(str, cut + 1)
        if next_b and next_b >= 0x80 and next_b <= 0xBF then
            cut = cut - 1
        else
            break
        end
    end
    return cut
end

-- UTF-8-aware truncation AFTER full secret redaction; NEVER splits `[REDACTED]`.
function _M.redact_and_truncate(input, max_len, extra_secrets)
    local clean = _M.redact_secrets(input, extra_secrets)
    local limit = max_len or DEFAULT_MAX_DIAGNOSTIC_LENGTH
    if type(limit) ~= "number" or floor(limit) ~= limit or limit < 4 then
        limit = DEFAULT_MAX_DIAGNOSTIC_LENGTH
    end
    if #clean <= limit then
        return clean
    end

    local cut = rewind_utf8_boundary(clean, limit - 3)

    -- Never emit a partial `[REDACTED]` prefix like `[REDA...`.
    local search_pos = 1
    while search_pos <= #clean do
        local s, e = find(clean, REDACTED, search_pos, true)
        if not s then
            break
        end
        if s <= cut and cut < e then
            if s == 1 then
                if limit >= REDACTED_LEN then
                    return REDACTED
                end
                return "..."
            end
            cut = rewind_utf8_boundary(clean, s - 1)
            break
        end
        search_pos = e + 1
    end

    if cut <= 0 then
        return "..."
    end
    return sub(clean, 1, cut) .. "..."
end

function _M.redact_headers(headers, extra_secrets)
    local out = {}
    if type(headers) ~= "table" then
        return out
    end
    for k, v in pairs(headers) do
        if type(k) == "string" and #k > 0 then
            local lk = gsub(crypto.to_ascii_lower(k), "_", "-")
            if SENSITIVE_HEADERS[lk] then
                out[k] = REDACTED
            else
                out[k] = _M.redact_and_truncate(tostring(v or ""), 256, extra_secrets)
            end
        end
    end
    return out
end

-- ---------------------------------------------------------------------------
-- Strict RFC 9457 ProblemDetails parser & builder
-- ---------------------------------------------------------------------------

function _M.build_client_error(code, status, title, detail, field, errors, extra_secrets, max_len)
    local err_code = type(code) == "string" and #code > 0 and _M.redact_and_truncate(code, 128, extra_secrets) or "client_error"
    local status_num = type(status) == "number" and status or 0
    return {
        is_problem = false,
        type = catalog.PROBLEM_TYPE_BASE .. err_code,
        title = _M.redact_and_truncate(type(title) == "string" and title or "Client Error", 128, extra_secrets),
        status = status_num,
        category = catalog.error_category_for_status(status_num),
        detail = _M.redact_and_truncate(type(detail) == "string" and detail or "", max_len or DEFAULT_MAX_DIAGNOSTIC_LENGTH, extra_secrets),
        code = err_code,
        field = type(field) == "string" and _M.redact_and_truncate(field, 128, extra_secrets) or nil,
        trace_id = nil,
        errors = type(errors) == "table" and errors or {},
    }
end

-- Parses an RFC 9457 ProblemDetails JSON document (flat and multi-error forms).
-- Redacts ALL string fields BEFORE truncation and validates decoded.status bounds (400..599).
function _M.parse(raw_body, fallback_status, extra_secrets, max_len)
    local status_code = type(fallback_status) == "number" and fallback_status or 0
    local limit = max_len or DEFAULT_MAX_DIAGNOSTIC_LENGTH

    if type(raw_body) ~= "string" or #raw_body == 0 then
        return {
            is_problem = false,
            type = "about:blank",
            title = "HTTP Error",
            status = status_code,
            category = catalog.error_category_for_status(status_code),
            detail = "Empty error response.",
            code = nil,
            field = nil,
            trace_id = nil,
            errors = {},
        }
    end

    local decoded = json.decode(raw_body)
    if not decoded or not json.is_object(decoded) then
        return {
            is_problem = false,
            type = "about:blank",
            title = "HTTP Error",
            status = status_code,
            category = catalog.error_category_for_status(status_code),
            detail = "Non-JSON error response.",
            code = nil,
            field = nil,
            trace_id = nil,
            errors = {},
        }
    end

    local has_rfc9457 = type(decoded.title) == "string"
        or type(decoded.detail) == "string"
        or type(decoded.code) == "string"
        or type(decoded.type) == "string"

    local items = {}
    if json.is_array(decoded.errors) then
        for i = 1, #decoded.errors do
            local entry = decoded.errors[i]
            if json.is_object(entry) then
                items[#items + 1] = {
                    code = type(entry.code) == "string" and _M.redact_and_truncate(entry.code, 128, extra_secrets) or nil,
                    field = type(entry.field) == "string" and _M.redact_and_truncate(entry.field, 128, extra_secrets) or nil,
                    message = type(entry.message) == "string" and _M.redact_and_truncate(entry.message, limit, extra_secrets) or nil,
                }
            end
        end
    end

    -- Prefer real HTTP status_code unless decoded.status is a valid 400..599 integer.
    local parsed_status = status_code
    if crypto.is_safe_int(decoded.status) and decoded.status >= 400 and decoded.status <= 599 then
        parsed_status = decoded.status
    end

    return {
        is_problem = has_rfc9457,
        type = type(decoded.type) == "string" and _M.redact_and_truncate(decoded.type, 256, extra_secrets) or "about:blank",
        title = type(decoded.title) == "string" and _M.redact_and_truncate(decoded.title, 128, extra_secrets) or "HTTP Error",
        status = parsed_status,
        category = catalog.error_category_for_status(parsed_status),
        detail = type(decoded.detail) == "string" and _M.redact_and_truncate(decoded.detail, limit, extra_secrets) or "",
        code = type(decoded.code) == "string" and _M.redact_and_truncate(decoded.code, 128, extra_secrets) or nil,
        field = type(decoded.field) == "string" and _M.redact_and_truncate(decoded.field, 128, extra_secrets) or nil,
        trace_id = type(decoded.trace_id) == "string" and _M.redact_and_truncate(decoded.trace_id, 128, extra_secrets) or nil,
        errors = items,
    }
end

function _M.format(problem)
    if type(problem) ~= "table" then
        return "Unknown Paymos error"
    end
    local lines = {}
    local head = format("HTTP %s %s", tostring(problem.status or 0), tostring(problem.title or "Error"))
    if problem.code then
        head = head .. " [" .. problem.code .. "]"
    end
    lines[#lines + 1] = head
    if problem.detail and #problem.detail > 0 then
        lines[#lines + 1] = "Detail: " .. problem.detail
    end
    if problem.field and #problem.field > 0 then
        lines[#lines + 1] = "Field: " .. problem.field
    end
    if problem.type and #problem.type > 0 then
        lines[#lines + 1] = "Type: " .. problem.type
    end
    if problem.trace_id and #problem.trace_id > 0 then
        lines[#lines + 1] = "Trace ID: " .. problem.trace_id
    end
    if type(problem.errors) == "table" and #problem.errors > 0 then
        lines[#lines + 1] = "Field errors:"
        for i = 1, #problem.errors do
            local item = problem.errors[i]
            local parts = {}
            if item.field then
                parts[#parts + 1] = item.field
            end
            if item.code then
                parts[#parts + 1] = "(" .. item.code .. ")"
            end
            if item.message then
                parts[#parts + 1] = "- " .. item.message
            end
            lines[#lines + 1] = "  * " .. concat(parts, " ")
        end
    end
    return concat(lines, "\n")
end

return _M
