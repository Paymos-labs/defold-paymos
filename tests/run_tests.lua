-- Standalone test suite for defold-paymos.
-- Runs cleanly under BOTH:
--   1. LuaJIT 2.1 (Defold desktop & mobile runtime): luajit tests/run_tests.lua
--   2. Lua 5.1 (Defold HTML5 runtime, pure-arithmetic SHA-256): lua5.1 tests/run_tests.lua

local script_path = debug.getinfo(1, "S").source:sub(2)
local plugin_root = script_path:match("^(.*)[/\\]tests[/\\][^/\\]+$") or "."
package.path = plugin_root .. "/?.lua;"
    .. plugin_root .. "/?/init.lua;"
    .. package.path

local paymos = require("paymos.init")
local catalog = require("paymos.catalog")
local crypto = require("paymos.crypto")
local json = require("paymos.json")
local signer = require("paymos.signer")
local webhook = require("paymos.webhook")
local problem = require("paymos.problem")
local client = require("paymos.client")

local passed = 0
local failed = 0
local failures = {}

local function assert_eq(actual, expected, msg)
    if actual ~= expected then
        error((msg or "assert_eq failed") .. ": expected=" .. tostring(expected) .. ", actual=" .. tostring(actual), 2)
    end
end

local function assert_true(cond, msg)
    if not cond then
        error(msg or "assert_true failed", 2)
    end
end

local function assert_false(cond, msg)
    if cond then
        error(msg or "assert_false failed", 2)
    end
end

local function assert_contains(haystack, needle, msg)
    if type(haystack) ~= "string" or not haystack:find(needle, 1, true) then
        error((msg or "assert_contains failed") .. ": missing '" .. tostring(needle) .. "' in '" .. tostring(haystack) .. "'", 2)
    end
end

local function assert_not_contains(haystack, needle, msg)
    if type(haystack) == "string" and haystack:find(needle, 1, true) then
        error((msg or "assert_not_contains failed") .. ": unexpectedly found '" .. tostring(needle) .. "' in '" .. tostring(haystack) .. "'", 2)
    end
end

local function test(name, fn)
    local ok, err = pcall(fn)
    if ok then
        passed = passed + 1
        io.write("  [PASS] " .. name .. "\n")
    else
        failed = failed + 1
        failures[#failures + 1] = { name = name, err = tostring(err) }
        io.write("  [FAIL] " .. name .. "\n         " .. tostring(err) .. "\n")
    end
end

local function lookup_path(tbl, path)
    local cur = tbl
    for i = 1, #path do
        if type(cur) ~= "table" then
            return nil
        end
        cur = cur[path[i]]
    end
    return cur
end

local function read_file(path)
    local f = assert(io.open(path, "rb"))
    local content = f:read("*a")
    f:close()
    return content
end

-- Load canonical cross-SDK conformance contract directly via our pure-Lua JSON decoder.
local contract_raw = read_file(plugin_root .. "/tests/fixtures/contract.json")
local contract, contract_err = json.decode(contract_raw)
assert(contract ~= nil, "Failed to decode tests/fixtures/contract.json: " .. tostring(contract_err))
local vectors = contract.vectors

io.write(string.format(
    "Running defold-paymos test suite (runtime=%s, bitops=%s)\n",
    tostring(_VERSION),
    crypto.BITOPS_BACKEND
))

-- ---------------------------------------------------------------------------
-- 1. Pure-Lua 5.1 / LuaJIT crypto primitives, lshift precision & JSON
-- ---------------------------------------------------------------------------

test("pure arithmetic SHA-256 and hardened lshift match active bitops across edge cases and UTF-8", function()
    local bin256 = {}
    for b = 0, 255 do
        bin256[b + 1] = string.char(b)
    end
    local all_bytes = table.concat(bin256)
    local utf8_sample = "Paymos \226\130\172 \230\151\165\230\156\172\232\170\158"
    local inputs = {
        "",
        "abc",
        "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq",
        string.rep("a", 55),
        string.rep("a", 64),
        all_bytes,
        utf8_sample,
        vectors.post_signing.body,
        vectors.webhook.raw_body,
    }
    assert_eq(crypto.sha256_hex(""), "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855")
    assert_eq(crypto.sha256_hex("abc"), "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")
    assert_eq(crypto.sha256_hex(string.rep("a", 55)), "9f4390f8d30c2dd92ec9f095b65e2b9ae9b0a925a5258e241c9f1e910f734318")
    assert_eq(crypto.sha256_hex(all_bytes), "40aff2e9d2d8922e47afd4648e6967497158785fbd1da870e7110266bf944880")
    assert_eq(crypto.sha256_hex(utf8_sample), "b22eac16ce7dd57102d441ccd15e25330b5ce11f357603c263aa8e96b6dde800")

    -- L-5: hardened PURE_BITOPS.lshift stays exact without 53-bit float mantissa overflow
    assert_eq(crypto._PURE_BITOPS.lshift(0xFFFFFFFF, 24), 0xFF000000)
    assert_eq(crypto._PURE_BITOPS.lshift(0x12345678, 16), 0x56780000)
    assert_eq(crypto._PURE_BITOPS.lshift(0xFFFFFFFF, 0), 0xFFFFFFFF)
    assert_eq(crypto._PURE_BITOPS.lshift(1, 32), 0)

    for i = 1, #inputs do
        local active = crypto.to_hex(crypto.sha256_raw(inputs[i]))
        local pure = crypto.to_hex(crypto._sha256_raw_pure(inputs[i]))
        assert_eq(pure, active, "pure vs active parity for input #" .. i)
    end
end)

test("HMAC-SHA256 handles RFC 4231 TC6 keys > 64 bytes and constant_time_equals checks all bytes", function()
    local long_key = string.rep("\170", 131)
    local digest = crypto.hmac_sha256_hex(long_key, "Test Using Larger Than Block-Size Key - Hash Key First")
    assert_eq(digest, "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54")
    assert_eq(crypto.encode_base64("foobar"), "Zm9vYmFy")
    assert_eq(crypto.encode_base64(""), "")
    assert_true(crypto.constant_time_equals("abcdef", "abcdef"))
    assert_false(crypto.constant_time_equals("abcdef", "abcdeg"))
    assert_false(crypto.constant_time_equals("abcdef", "abcde"))
    assert_false(crypto.constant_time_equals("abcdef", 123))
end)

test("pure-Lua RFC 8259 JSON encoder and decoder handle integers, decimals, NULL, arrays, UTF-8, and error rejection", function()
    local encoded, err = json.encode({
        z = true,
        a = 1700000000,
        f = 1.5,
        empty_arr = json.array({}),
        empty_obj = {},
        nullable = json.NULL,
        text = "Hi \"Defold\"\n\t\\€",
    })
    assert_true(encoded ~= nil, tostring(err))
    assert_contains(encoded, '"a":1700000000')
    assert_contains(encoded, '"f":1.5')
    assert_contains(encoded, '"empty_arr":[]')
    assert_contains(encoded, '"empty_obj":{}')
    assert_contains(encoded, '"nullable":null')
    assert_contains(encoded, '"z":true')

    local decoded, derr = json.decode(encoded)
    assert_true(decoded ~= nil, tostring(derr))
    assert_eq(decoded.a, 1700000000)
    assert_eq(decoded.f, 1.5)
    assert_true(json.is_array(decoded.empty_arr))
    assert_eq(#decoded.empty_arr, 0)
    assert_true(json.is_object(decoded.empty_obj))
    assert_eq(decoded.nullable, json.NULL)
    assert_eq(decoded.text, "Hi \"Defold\"\n\t\\€")

    -- Surrogate pair decoding (\uD83D\uDE80 -> U+1F680)
    local emoji = json.decode('"\\uD83D\\uDE80"')
    assert_eq(emoji, "\240\159\154\128")

    -- Reject malformed JSON, NaN/Inf, cycles, depth overflow
    assert_eq(json.decode('{"a":1} trailing'), nil)
    assert_eq(json.decode('{"a":"\1"}'), nil)
    assert_eq(json.decode('[[[[1]]]]', 2), nil)
    assert_eq(json.encode(0 / 0), nil)
    assert_eq(json.encode(math.huge), nil)
    local cyc = {}
    cyc.self = cyc
    assert_eq(json.encode(cyc), nil)
end)

-- ---------------------------------------------------------------------------
-- 2. ALL 20/20 Cross-SDK Conformance Vectors (from tests/fixtures/contract.json)
-- ---------------------------------------------------------------------------

test("vector 01/20: post_signing (JSON body)", function()
    local v = vectors.post_signing
    local res, err = paymos.sign_request({
        api_key = v.api_key,
        api_secret = v.api_secret,
        timestamp = v.timestamp,
        method = v.method,
        path = v.path,
        query = v.query,
        body = v.body,
    })
    assert_true(res ~= nil, tostring(err))
    assert_eq(res.body_hash, v.body_sha256)
    assert_eq(res.signature, v.signature)
    assert_eq(res.authorization, v.authorization)
    assert_eq(res.headers["Authorization"], v.authorization)
    assert_eq(res.headers["X-Request-Timestamp"], v.timestamp)
end)

test("vector 02/20: post_empty_body_signing (empty body hashes to '' never sha256(''))", function()
    local v = vectors.post_empty_body_signing
    local res, err = signer.sign_request({
        api_key = v.api_key,
        api_secret = v.api_secret,
        timestamp = v.timestamp,
        method = v.method,
        path = v.path,
        query = v.query,
        body = v.body,
    })
    assert_true(res ~= nil, tostring(err))
    assert_eq(res.body_hash, "")
    assert_eq(res.signature, v.signature)
    assert_eq(res.authorization, v.authorization)

    local res_nil = signer.sign_request({
        api_key = v.api_key,
        api_secret = v.api_secret,
        timestamp = v.timestamp,
        method = "post",
        path = v.path,
        query = nil,
        body = nil,
    })
    assert_eq(res_nil.signature, v.signature)
end)

test("vector 03/20: get_query_signing (raw query & sorted RFC 3986 table query)", function()
    local v = vectors.get_query_signing
    local res_raw, err1 = signer.sign_request({
        api_key = v.api_key,
        api_secret = v.api_secret,
        timestamp = v.timestamp,
        method = v.method,
        path = v.path,
        query = v.query,
        body = v.body,
    })
    assert_true(res_raw ~= nil, tostring(err1))
    assert_eq(res_raw.signature, v.signature)

    local query_tbl = {
        status = { "paid_over", "paid" },
        project_id = "prj/a",
        limit = 50,
    }
    local built, qerr = signer.build_canonical_query(query_tbl)
    assert_true(built ~= nil, tostring(qerr))
    assert_eq(built, v.query)

    local res_tbl, err2 = signer.sign_request({
        api_key = v.api_key,
        api_secret = v.api_secret,
        timestamp = v.timestamp,
        method = v.method,
        path = v.path,
        query = query_tbl,
        body = "",
    })
    assert_true(res_tbl ~= nil, tostring(err2))
    assert_eq(res_tbl.signature, v.signature)
end)

test("vector 04/20: core multi-v1 webhook rotation verification", function()
    local v = vectors.webhook
    local sig = webhook.sign_payload(v.secret, v.timestamp, v.raw_body)
    assert_eq(sig, v.signature)

    local event, info = paymos.verify_and_parse_webhook({
        raw_body = v.raw_body,
        signature_header = v.header,
        secret = v.secret,
        tolerance_seconds = v.tolerance_seconds,
        now_seconds = v.now,
    })
    assert_true(event ~= nil, tostring(info and info.detail))
    assert_true(info.valid)
    assert_eq(info.matched_index, 2)
    assert_eq(info.signature_count, 2)
    assert_eq(event.event_id, "evt_123")
    assert_eq(event.event_type, "invoice.paid")
    assert_eq(event.data.invoice_id, "inv_123")
end)

assert_eq(#vectors.ton_webhooks.vectors, 16, "contract.json must contain 16 TON webhook vectors")
for idx, tv in ipairs(vectors.ton_webhooks.vectors) do
    local vec_num = idx + 4
    test(string.format("vector %02d/20: ton_webhooks.%s", vec_num, tv.name), function()
        local event, info = webhook.verify_and_parse({
            raw_body = tv.raw_body,
            signature_header = tv.header,
            secret = vectors.ton_webhooks.secret,
            tolerance_seconds = 300,
            now_seconds = vectors.ton_webhooks.now,
            strict_event_types = true,
        })
        assert_true(event ~= nil, "failed " .. tv.name .. ": " .. tostring(info and info.detail))
        assert_true(info.valid)
        assert_eq(event.event_id, tv.event_id)
        assert_eq(event.event_type, tv.event_type)
        assert_eq(event.version, tv.version)
        for _, exp in ipairs(tv.expect) do
            local actual = lookup_path(event.data, exp.path)
            assert_eq(actual, exp.value, "expect path " .. table.concat(exp.path, "."))
        end
    end)
end

-- ---------------------------------------------------------------------------
-- 3. Strict lowercase API key/secret prefixes (C-1 & H-4) & Webhook hardening (L-2)
-- ---------------------------------------------------------------------------

test("signer enforces exact lowercase canonical prefixes and pairs sk_* with both pk_* and rk_* (C-1, H-4)", function()
    assert_true(signer.validate_api_key("pk_live_demo"))
    assert_true(signer.validate_api_key("pk_test_key"))
    assert_true(signer.validate_api_key("rk_live_demo"))
    assert_true(signer.validate_api_key("rk_test_key"))
    assert_true(signer.validate_api_secret("sk_live_demo"))
    assert_true(signer.validate_api_secret("sk_test_secret"))

    -- Reject unprefixed, uppercase, non-canonical, and rs_* secrets
    local bad_keys = {
        "unprefixed_key",
        "PK_LIVE_demo",
        "PK_TEST_key",
        "RK_TEST_key",
        "ak_live_demo",
        "p" .. "m_live_demo",
        "sk_test_secret",
        "whsec_test_secret",
        "pk_live_",
    }
    for i = 1, #bad_keys do
        assert_eq(signer.validate_api_key(bad_keys[i]), nil, "bad key #" .. i .. " must be rejected")
    end

    local bad_secrets = {
        "unprefixed_secret",
        "SK_LIVE_demo",
        "SK_TEST_secret",
        "rs_test_secret",
        "rs_live_demo",
        "pk_test_key",
        "whsec_test_secret",
        "sk_test_",
    }
    for i = 1, #bad_secrets do
        assert_eq(signer.validate_api_secret(bad_secrets[i]), nil, "bad secret #" .. i .. " must be rejected")
    end
end)

test("webhook verifier enforces replay window, t>0, mandatory max_body_bytes, and forward-compatible event_type (L-2)", function()
    local v = vectors.webhook

    local tampered = webhook.verify({
        raw_body = v.raw_body .. " ",
        signature_header = v.header,
        secret = v.secret,
        tolerance_seconds = 300,
        now_seconds = v.now,
    })
    assert_false(tampered.valid)
    assert_eq(tampered.reason, "signature_mismatch")

    local expired = webhook.verify({
        raw_body = v.raw_body,
        signature_header = v.header,
        secret = v.secret,
        tolerance_seconds = 300,
        now_seconds = v.now + 301,
    })
    assert_false(expired.valid)
    assert_eq(expired.reason, "timestamp_skew")

    local future = webhook.verify({
        raw_body = v.raw_body,
        signature_header = v.header,
        secret = v.secret,
        tolerance_seconds = 300,
        now_seconds = v.now - 301,
    })
    assert_false(future.valid)
    assert_eq(future.reason, "timestamp_skew")

    -- L-2: disallow disabling max_body_bytes via false
    local cap_disabled = webhook.verify({
        raw_body = v.raw_body,
        signature_header = v.header,
        secret = v.secret,
        max_body_bytes = false,
        now_seconds = v.now,
    })
    assert_false(cap_disabled.valid)
    assert_eq(cap_disabled.reason, "invalid_max_body_bytes")

    -- L-2: reject t=0 cleanly
    assert_eq(webhook.sign_payload(v.secret, 0, v.raw_body), nil)
    local zero_ts = webhook.verify({
        raw_body = v.raw_body,
        signature_header = "t=0,v1=" .. v.signature,
        secret = v.secret,
        now_seconds = 0,
    })
    assert_false(zero_ts.valid)
    assert_eq(zero_ts.reason, "malformed_header")

    -- L-2: unknown future event_type accepted by default, rejected when strict_event_types = true
    local future_body = '{"event_id":"evt_future","event_type":"invoice.future_state","version":1,"occurred_at":1700000000,"data":{"invoice_id":"inv_1"}}'
    local future_hdr = webhook.build_signature_header(v.secret, 1700000000, future_body)
    local ev_fwd, info_fwd = webhook.verify_and_parse({
        raw_body = future_body,
        signature_header = future_hdr,
        secret = v.secret,
        now_seconds = 1700000000,
    })
    assert_true(ev_fwd ~= nil, tostring(info_fwd and info_fwd.detail))
    assert_eq(ev_fwd.event_type, "invoice.future_state")

    local ev_strict, info_strict = webhook.verify_and_parse({
        raw_body = future_body,
        signature_header = future_hdr,
        secret = v.secret,
        now_seconds = 1700000000,
        strict_event_types = true,
    })
    assert_eq(ev_strict, nil)
    assert_eq(info_strict.reason, "invalid_payload")

    -- Rotated secrets & malformed headers
    local rotated = webhook.verify({
        raw_body = v.raw_body,
        signature_header = v.header,
        secret = { "whsec_old_key", v.secret },
        tolerance_seconds = 300,
        now_seconds = v.now,
    })
    assert_true(rotated.valid)
    assert_eq(rotated.matched_secret_index, 2)

    local empty_sec = webhook.verify({
        raw_body = v.raw_body,
        signature_header = v.header,
        secret = "",
        tolerance_seconds = 300,
        now_seconds = v.now,
    })
    assert_false(empty_sec.valid)
    assert_eq(empty_sec.reason, "empty_secret")

    local bad_headers = {
        "",
        "t=0,v1=" .. v.signature,
        "t=1700000000, v1=" .. v.signature,
        "t=1700000000,v1=" .. string.upper(v.signature),
        "t=01700000000,v1=" .. v.signature,
        "t=1700000000,t=1700000000,v1=" .. v.signature,
        "t=1700000000,v2=" .. v.signature,
        "t=1700000000,v1=short",
        "t=1700000000,v1=a=b",
    }
    for i = 1, #bad_headers do
        local res = webhook.verify({
            raw_body = v.raw_body,
            signature_header = bad_headers[i],
            secret = v.secret,
            tolerance_seconds = 300,
            now_seconds = v.now,
        })
        assert_false(res.valid, "malformed header #" .. i .. " must fail")
    end
end)

-- ---------------------------------------------------------------------------
-- 4. Catalog (H-1, L-7) & Hosted Checkout URL allowlist integrity
-- ---------------------------------------------------------------------------

test("catalog enforces 4 stablecoins (2dp) separate from gold-backed XAUT (6dp), 13 deposit / 11 Payment Channel & withdrawal networks, 45 fiats, tamper-isolated errors (H-1, L-7)", function()
    assert_eq(catalog.BASE_URL, "https://api.paymos.io")
    assert_eq(catalog.USER_AGENT:sub(1, 6), "paymos")

    assert_eq(#catalog.STABLECOINS, 4)
    assert_eq(#catalog.GOLD_BACKED_ASSETS, 1)
    assert_eq(#catalog.CRYPTO_ASSETS, 5)
    assert_true(catalog.is_stablecoin("USDT"))
    assert_true(catalog.is_stablecoin("USDC"))
    assert_true(catalog.is_stablecoin("USD1"))
    assert_true(catalog.is_stablecoin("DAI"))
    local gold_code = "XAUT"
    assert_false(catalog.is_stablecoin(gold_code), "gold-backed asset is never classified as a stablecoin")
    assert_true(catalog.is_gold_backed_asset(gold_code))
    assert_eq(catalog.get_asset_decimals("USDT"), 2)
    assert_eq(catalog.get_asset_decimals("XAUT"), 6)

    -- H-1: 13 invoice deposit networks, 11 Payment Channel networks, 11 withdrawal networks
    assert_eq(#catalog.DEPOSIT_NETWORKS, 13)
    assert_eq(#catalog.PAYMENT_CHANNEL_NETWORKS, 11)
    assert_eq(#catalog.WITHDRAWAL_NETWORKS, 11)
    assert_eq(#catalog.DEPOSIT_ONLY_NETWORKS, 2)
    assert_true(catalog.is_deposit_network("NEAR"))
    assert_true(catalog.is_deposit_network("SUI"))
    assert_false(catalog.is_payment_channel_network("NEAR"))
    assert_false(catalog.is_payment_channel_network("SUI"))
    assert_true(catalog.is_payment_channel_network("TRC20"))
    assert_true(catalog.is_payment_channel_network("PLASMA"))
    assert_false(catalog.is_withdrawal_network("NEAR"))
    assert_false(catalog.is_withdrawal_network("SUI"))
    assert_true(catalog.is_deposit_only_network("NEAR"))
    assert_true(catalog.is_deposit_only_network("SUI"))

    local pc_true_count = 0
    for _, nd in ipairs(catalog.NETWORK_DETAILS) do
        if nd.payment_channel then
            pc_true_count = pc_true_count + 1
            assert_true(nd.code ~= "NEAR" and nd.code ~= "SUI")
        else
            assert_true(nd.code == "NEAR" or nd.code == "SUI")
        end
    end
    assert_eq(pc_true_count, 11)

    -- L-7: ERROR_CATEGORIES lookup is tamper-isolated
    local orig_409 = catalog.ERROR_CATEGORIES[409]
    catalog.ERROR_CATEGORIES[409] = "mutated"
    assert_eq(catalog.error_category_for_status(409), "conflict")
    catalog.ERROR_CATEGORIES[409] = orig_409

    assert_eq(#catalog.FIAT_CURRENCIES, 45)
    local c0, c2, c3 = 0, 0, 0
    for _, code in ipairs(catalog.FIAT_CURRENCIES) do
        local dp = catalog.get_fiat_decimals(code)
        if dp == 0 then c0 = c0 + 1
        elseif dp == 2 then c2 = c2 + 1
        elseif dp == 3 then c3 = c3 + 1
        end
    end
    assert_eq(c0, 4)
    assert_eq(c3, 2)
    assert_eq(c2, 39)
    assert_eq(catalog.get_fiat_decimals("JPY"), 0)
    assert_eq(catalog.get_fiat_decimals("KRW"), 0)
    assert_eq(catalog.get_fiat_decimals("VND"), 0)
    assert_eq(catalog.get_fiat_decimals("CLP"), 0)
    assert_eq(catalog.get_fiat_decimals("BHD"), 3)
    assert_eq(catalog.get_fiat_decimals("KWD"), 3)
    assert_eq(catalog.get_fiat_decimals("USD"), 2)

    assert_eq(#catalog.INVOICE_STATUSES, 9)
    assert_true(catalog.is_final_invoice_status("paid"))
    assert_true(catalog.is_final_invoice_status("paid_over"))
    assert_false(catalog.is_final_invoice_status("confirming"))

    assert_eq(#catalog.WEBHOOK_EVENTS, 18)
    assert_eq(#catalog.API_ROUTES, 25)
end)

test("Hosted Checkout URL and API base URL validators enforce strict allowlists", function()
    local ok_base, norm = catalog.validate_api_base_url("https://api.paymos.io")
    assert_true(ok_base)
    assert_eq(norm, "https://api.paymos.io")
    assert_false(catalog.validate_api_base_url("http://api.paymos.io"))
    assert_false(catalog.validate_api_base_url("https://other.paymos.io"))
    assert_false(catalog.validate_api_base_url("https://api.paymos.io/v1"))
    assert_false(catalog.validate_api_base_url("https://evil.example"))

    local ok1, r1 = catalog.validate_checkout_url("https://checkout.paymos.io/invoice/inv_74BPZFhr9qy9Uz2fbRkdJX")
    assert_true(ok1)
    assert_eq(r1.host, "checkout.paymos.io")
    assert_eq(r1.invoice_id, "inv_74BPZFhr9qy9Uz2fbRkdJX")

    local ok2, r2 = catalog.validate_checkout_url("https://pay.paymos.io/i/inv_prod_1")
    assert_true(ok2)
    assert_eq(r2.host, "pay.paymos.io")
    assert_eq(r2.invoice_id, "inv_prod_1")

    assert_eq(catalog.build_checkout_url("inv_1234"), "https://checkout.paymos.io/invoice/inv_1234")
    assert_eq(catalog.build_checkout_url("inv_1234", true), "https://pay.paymos.io/i/inv_1234")

    local root = "https://" .. "paymos.io"
    local rejected = {
        "",
        "javascript:alert(1)",
        "http://checkout.paymos.io/invoice/inv_1234",
        "https://checkout.paymos.io/invoice/inv_1234?lang=en",
        "https://pay.paymos.io/i/inv_1234#frag",
        root .. "/pay/inv_1234",
        root .. "/i/inv_1234",
        "https://evil.example/invoice/inv_1234",
        "https://checkout.paymos.io@evil.example/invoice/inv_1234",
        "https://checkout.paymos.io:8443/invoice/inv_1234",
        "https://checkout.paymos.io/invoice/../admin",
        "https://checkout.paymos.io/invoice/inv_1234?k=%2573k_test_leak",
    }
    for i = 1, #rejected do
        local ok = catalog.validate_checkout_url(rejected[i])
        assert_false(ok, "URL #" .. i .. " must be rejected: " .. rejected[i])
    end
end)

-- ---------------------------------------------------------------------------
-- 5. RFC 9457 ProblemDetails (M-3), Never-Split [REDACTED] (H-2), Percent Redaction (H-3)
-- ---------------------------------------------------------------------------

test("ProblemDetails parses flat/multi-error fixtures, validates decoded.status 400..599 (M-3), never splits [REDACTED] (H-2), and scrubs percent-encoded secrets (H-3)", function()
    local flat_raw = json.encode(vectors.problem_details.flat)
    local flat = problem.parse(flat_raw, 409)
    assert_true(flat.is_problem)
    assert_eq(flat.status, 409)
    assert_eq(flat.category, "conflict")
    assert_eq(flat.code, "conflict")
    assert_eq(flat.field, "client_request_id")
    assert_contains(problem.format(flat), "HTTP 409 Conflict [conflict]")

    local multi_raw = json.encode(vectors.problem_details.multi)
    local multi = problem.parse(multi_raw, 400)
    assert_true(multi.is_problem)
    assert_eq(multi.status, 400)
    assert_eq(multi.category, "validation")
    assert_eq(multi.code, "validation_failed")
    assert_eq(#multi.errors, 1)
    assert_eq(multi.errors[1].code, "field_required")
    assert_eq(multi.errors[1].field, "address")
    assert_eq(multi.errors[1].message, "Required.")
    assert_contains(problem.format(multi), "address (field_required) - Required.")

    -- M-3: Reject invalid / out-of-range decoded.status and preserve real HTTP fallback status
    local bogus_statuses = {
        '{"title":"Spoof","status":200,"detail":"ok"}',
        '{"title":"Spoof","status":99999,"detail":"oob"}',
        '{"title":"Spoof","status":400.5,"detail":"float"}',
        '{"title":"Spoof","status":"400","detail":"str"}',
    }
    for i = 1, #bogus_statuses do
        local p = problem.parse(bogus_statuses[i], 502)
        assert_eq(p.status, 502, "bogus status #" .. i .. " must fall back to real HTTP 502")
        assert_eq(p.category, "server")
    end

    -- H-2: redact_and_truncate NEVER emits partial `[RED...` prefix
    local cases = {
        { text = "prefix sk_live_demo suffix", limits = { 10, 12, 14, 15, 16, 17, 18, 20 } },
        { text = "sk_live_demo trailing text", limits = { 6, 8, 10, 12, 13, 14 } },
        { text = "a sk_live_demo b", limits = { 6, 8, 10, 12, 14 } },
    }
    for _, c in ipairs(cases) do
        for _, lim in ipairs(c.limits) do
            local out = problem.redact_and_truncate(c.text, lim)
            assert_true(#out <= lim, "output exceeded limit " .. lim .. ": " .. out)
            assert_not_contains(out, "sk_live")
            assert_not_contains(out, "demo")
            -- Check no truncated `[REDACTED]` prefix like `[R...`, `[RE...`, `[REDA...`
            assert_false(out:match("%[R[EDACT]*%.%.%.$") ~= nil, "split [REDACTED] emitted at limit " .. lim .. ": " .. out)
        end
    end

    -- H-3: percent-encoded prefixes, HMAC tokens, webhook signatures, double-encoding, and extra_secrets
    local encoded_samples = {
        "err=sk%5Flive%5Fdemo&ok=1",
        "err=%73k_live_demo&ok=1",
        "err=%2573k_live_demo&ok=1",
        "err=sk_live_abc%2Fdef%3D&ok=1",
        "auth=HMAC-SHA256%20pk_test_key%3Aabc%3D%3D&ok=1",
        "auth=HMAC-SHA256+pk_test_key%3Aabc%3D%3D&ok=1",
        "sig=t%3D1700000000%2Cv1%3D8f62822925c2d12af1b822edcc1e9392ce064c20d003cbbc11f131485348005b&ok=1",
        "deep=%2525252525252573k_live_demo",
    }
    for i = 1, #encoded_samples do
        local s = problem.redact_secrets(encoded_samples[i])
        assert_not_contains(s, "demo", "sample #" .. i .. " leaked secret suffix")
        assert_not_contains(s, "pk_test_key", "sample #" .. i .. " leaked pk_test_key")
        assert_not_contains(s, "abc%3D", "sample #" .. i .. " leaked HMAC sig")
        assert_not_contains(s, "8f62822925c2d12a", "sample #" .. i .. " leaked webhook sig")
        assert_contains(s, "[REDACTED]", "sample #" .. i .. " must contain [REDACTED]")
    end

    -- H-3: extra_secrets with %5F and form '+' encoding
    local extra_scrubbed = problem.redact_secrets("q=top+secret%5Ftoken&other=ok", { "top secret_token" })
    assert_not_contains(extra_scrubbed, "secret")
    assert_not_contains(extra_scrubbed, "token")
    assert_contains(extra_scrubbed, "&other=ok")
end)

-- ---------------------------------------------------------------------------
-- 6. Defold Client-Safe Public Adapter (GET /v1/time unsigned + ignore_cache + sys.open_url)
-- ---------------------------------------------------------------------------

test("public client rejects secrets, sets ignore_cache=true, calls GET /v1/time UNSIGNED, validates int64 bounds, and guards sys.open_url (M-2)", function()
    local bad_pub, bad_err = client.new_public({ api_key = "pk_test_key", api_secret = "sk_test_secret" })
    assert_eq(bad_pub, nil)
    assert_contains(bad_err, "never receive api_key")

    local captured_req = nil
    local opened_urls = {}
    local prev_http = rawget(_G, "http")
    local prev_sys = rawget(_G, "sys")

    _G.http = {
        request = function(url, method, cb, headers, post_data, options)
            captured_req = {
                url = url,
                method = method,
                headers = headers,
                post_data = post_data,
                options = options,
            }
            cb({}, "req_1", {
                status = 200,
                response = '{"server_time":1700000005}',
                headers = { ["content-type"] = "application/json" },
            })
        end,
    }
    _G.sys = {
        open_url = function(url, attrs)
            opened_urls[#opened_urls + 1] = { url = url, attrs = attrs }
            return true
        end,
    }

    local pub, perr = paymos.new_public_client({
        clock = function() return 1700000000 end,
    })
    assert_true(pub ~= nil, tostring(perr))
    assert_eq(pub.create_invoice, nil, "public client must not expose signed server methods")

    local time_res, time_err
    pub:get_server_time(function(res, err)
        time_res, time_err = res, err
    end)
    assert_eq(time_err, nil)
    assert_eq(captured_req.url, "https://api.paymos.io/v1/time")
    assert_eq(captured_req.method, "GET")
    assert_eq(captured_req.post_data, nil, "GET must pass nil post_data")
    assert_eq(captured_req.options.ignore_cache, true, "M-2: ignore_cache must be true")
    assert_eq(captured_req.headers["Authorization"], nil, "GET /v1/time MUST be unsigned")
    assert_eq(captured_req.headers["X-Request-Timestamp"], nil, "GET /v1/time MUST omit X-Request-Timestamp")
    assert_eq(captured_req.headers["User-Agent"], catalog.USER_AGENT)
    assert_eq(time_res.server_time, 1700000005)
    assert_eq(time_res.skew_seconds, -5)

    -- Strict server_time bounds rejection
    local bad_time_payloads = {
        '{}',
        '{"server_time":"1700000000"}',
        '{"server_time":1700000000.5}',
        '{"server_time":0}',
        '{"server_time":-10}',
        '{"server_time":9999999999}',
    }
    for i = 1, #bad_time_payloads do
        local p_bad = client.new_public({
            transport = function(_req, respond)
                respond({ status = 200, response = bad_time_payloads[i], headers = {} })
            end,
        })
        local r_bad, e_bad
        p_bad:get_server_time(function(r, e) r_bad, e_bad = r, e end)
        assert_eq(r_bad, nil, "bad server_time #" .. i .. " must fail")
        assert_eq(e_bad.code, "invalid_server_time")
    end

    -- Valid Hosted Checkout URL opens via sys.open_url
    local ok_open, open_info = pub:open_checkout_url("https://checkout.paymos.io/invoice/inv_74BPZFhr9qy9Uz2fbRkdJX", { target = "_blank" })
    assert_true(ok_open)
    assert_eq(open_info.invoice_id, "inv_74BPZFhr9qy9Uz2fbRkdJX")
    assert_eq(#opened_urls, 1)
    assert_eq(opened_urls[1].url, "https://checkout.paymos.io/invoice/inv_74BPZFhr9qy9Uz2fbRkdJX")
    assert_eq(opened_urls[1].attrs.target, "_blank")

    -- Untrusted URL MUST NOT invoke sys.open_url
    local ok_evil, evil_err = pub:open_checkout_url("https://evil.example/invoice/inv_1234")
    assert_false(ok_evil)
    assert_eq(evil_err.code, "invalid_checkout_url")
    assert_eq(#opened_urls, 1, "sys.open_url must never be called for invalid URL")

    _G.http = prev_http
    _G.sys = prev_sys
end)

-- ---------------------------------------------------------------------------
-- 7. Server Client Guardrails (L-3 unconditional HTML5/Android/iPhone OS block, C-1, H-4)
-- ---------------------------------------------------------------------------

test("server client blocks live credentials unconditionally on HTML5/Android/iPhone OS and enforces key pairing & roles (C-1, H-4, L-3)", function()
    for _, blocked_platform in ipairs({ "HTML5", "Android", "iPhone OS" }) do
        local plat_sys = {
            get_sys_info = function() return { system_name = blocked_platform } end,
            get_engine_info = function() return { is_debug = true } end,
        }
        local c_blk, e_blk = client.new_server({
            api_key = "pk_live_demo",
            api_secret = "sk_live_demo",
            sys_module = plat_sys,
            headless_server = true,
        })
        assert_eq(c_blk, nil, blocked_platform .. " must block live credentials even with headless_server=true")
        assert_contains(e_blk, blocked_platform)
    end

    local linux_release_sys = {
        get_sys_info = function() return { system_name = "Linux" } end,
        get_engine_info = function() return { is_debug = false } end,
    }
    local c_rel, e_rel = client.new_server({
        api_key = "pk_live_demo",
        api_secret = "sk_live_demo",
        sys_module = linux_release_sys,
    })
    assert_eq(c_rel, nil)
    assert_contains(e_rel, "headless_server = true")

    local c_headless, e_headless = client.new_server({
        api_key = "pk_live_demo",
        api_secret = "sk_live_demo",
        sys_module = linux_release_sys,
        headless_server = true,
        transport = function(_req, respond)
            respond({ status = 200, response = '{"server_time":1700000000}', headers = {} })
        end,
    })
    assert_true(c_headless ~= nil, tostring(e_headless))

    -- C-1: rk_live_* pairs with sk_live_* cleanly on headless Linux
    local c_rk_live, e_rk_live = client.new_server({
        api_key = "rk_live_demo",
        api_secret = "sk_live_demo",
        sys_module = linux_release_sys,
        headless_server = true,
    })
    assert_true(c_rk_live ~= nil, tostring(e_rk_live))

    -- Live key cannot hit sandbox simulation endpoints
    local sim_res, sim_err
    c_headless:simulate_invoice_payment("inv_1", "paid", function(r, e) sim_res, sim_err = r, e end)
    assert_eq(sim_res, nil)
    assert_eq(sim_err.code, "sandbox_requires_test_key")

    -- Reject rs_* secrets, environment mismatches, and non-canonical prefixes
    assert_eq(client.new_server({ api_key = "rk_test_key", api_secret = "rs_test_secret" }), nil)
    assert_eq(client.new_server({ api_key = "pk_live_demo", api_secret = "sk_test_secret" }), nil)
    assert_eq(client.new_server({ api_key = "rk_live_demo", api_secret = "sk_test_secret" }), nil)
    assert_eq(client.new_server({ api_key = "unprefixed_key", api_secret = "sk_test_secret" }), nil)

    -- Payment key cannot call payout endpoints; payout key cannot call payment endpoints
    local pay_cli = assert(client.new_server({
        api_key = "pk_test_key",
        api_secret = "sk_test_secret",
        transport = function() error("transport must not be called") end,
    }))
    local bal_r, bal_e
    pay_cli:get_balances(function(r, e) bal_r, bal_e = r, e end)
    assert_eq(bal_r, nil)
    assert_eq(bal_e.code, "wrong_key_role")

    local payout_cli = assert(client.new_server({
        api_key = "rk_test_key",
        api_secret = "sk_test_secret",
        transport = function() error("transport must not be called") end,
    }))
    local inv_r, inv_e
    payout_cli:get_invoice("inv_1", function(r, e) inv_r, inv_e = r, e end)
    assert_eq(inv_r, nil)
    assert_eq(inv_e.code, "wrong_key_role")
end)

-- ---------------------------------------------------------------------------
-- 8. Exact Merchant API v1 Wire Contracts (M-1, H-1, L-1, L-7)
-- ---------------------------------------------------------------------------

test("invoices wire contract: products (0.00 unit_amount, sparse reject, leading zero reject), lowercase fiat+network reject, UTF-8 reason codepoint count (M-1, L-7)", function()
    local requests = {}
    local next_response = { status = 200, response = "{}", headers = {} }
    local srv = assert(client.new_server({
        api_key = "pk_test_key",
        api_secret = "sk_test_secret",
        clock = function() return 1700000000 end,
        transport = function(req, respond)
            requests[#requests + 1] = req
            respond(next_response)
        end,
    }))

    -- Server client STILL calls GET /v1/time unsigned
    next_response = { status = 200, response = '{"server_time":1700000000}', headers = {} }
    local tr, te
    srv:get_server_time(function(r, e) tr, te = r, e end)
    assert_eq(te, nil)
    assert_eq(tr.server_time, 1700000000)
    assert_eq(requests[#requests].headers["Authorization"], nil)
    assert_eq(requests[#requests].headers["X-Request-Timestamp"], nil)

    -- M-1: Reject BOTH uppercase "USD" and lowercase "usd" with network
    for _, cur in ipairs({ "USD", "usd", "eur" }) do
        local fi_r, fi_e
        srv:create_invoice({
            project_id = "prj_1",
            amount = "47.00",
            currency = cur,
            network = "TRC20",
            external_order_id = "order-fiat-net",
        }, function(r, e) fi_r, fi_e = r, e end)
        assert_eq(fi_r, nil, "fiat+network must be rejected for " .. cur)
        assert_eq(fi_e.code, "fiat_network_forbidden")
    end

    -- M-1: Invoice amount rejects "0.00" and leading zeros "00.50"
    for _, bad_amt in ipairs({ "0", "0.00", "00.50", "10.", ".50", "-5.00" }) do
        local ar, ae
        srv:create_invoice({
            project_id = "prj_1",
            amount = bad_amt,
            currency = "USD",
            external_order_id = "order-bad-amt",
        }, function(r, e) ar, ae = r, e end)
        assert_eq(ar, nil, "invoice amount '" .. bad_amt .. "' must fail")
        assert_eq(ae.code, "invalid_amount")
    end

    -- M-1: products[].unit_amount ALLOWS "0" and "0.00" (free bonus line item), REJECTS "00.50"
    next_response = { status = 201, response = '{"invoice_id":"inv_free_item"}', headers = {} }
    local free_r, free_e
    srv:create_invoice({
        project_id = "prj_1",
        amount = "10.00",
        currency = "USD",
        external_order_id = "order-bonus",
        products = {
            { title = "Main Pack", quantity = 1, unit_amount = "10.00" },
            { title = "Bonus Emote", quantity = 1, unit_amount = "0.00" },
            { title = "Free Badge", quantity = 1, unit_amount = "0" },
        },
    }, function(r, e) free_r, free_e = r, e end)
    assert_eq(free_e, nil)
    assert_eq(free_r.invoice_id, "inv_free_item")

    local bad_unit_r, bad_unit_e
    srv:create_invoice({
        project_id = "prj_1",
        amount = "10.00",
        currency = "USD",
        external_order_id = "order-bad-unit",
        products = { { title = "Bad", quantity = 1, unit_amount = "00.50" } },
    }, function(r, e) bad_unit_r, bad_unit_e = r, e end)
    assert_eq(bad_unit_r, nil)
    assert_eq(bad_unit_e.code, "invalid_unit_amount")

    -- M-1: Reject sparse products array and non-integer keys
    local sparse_r, sparse_e
    srv:create_invoice({
        project_id = "prj_1",
        amount = "10.00",
        currency = "USD",
        external_order_id = "order-sparse",
        products = { [1] = { title = "A", quantity = 1, unit_amount = "10.00" }, [3] = { title = "B", quantity = 1, unit_amount = "0.00" } },
    }, function(r, e) sparse_r, sparse_e = r, e end)
    assert_eq(sparse_r, nil)
    assert_eq(sparse_e.code, "invalid_products")

    local mixed_r, mixed_e
    srv:create_invoice({
        project_id = "prj_1",
        amount = "10.00",
        currency = "USD",
        external_order_id = "order-mixed",
        products = { { title = "A", quantity = 1, unit_amount = "10.00" }, extra = true },
    }, function(r, e) mixed_r, mixed_e = r, e end)
    assert_eq(mixed_r, nil)
    assert_eq(mixed_e.code, "invalid_products")

    -- Single product, multi product, legacy, and null products vectors
    local sp_vec = vectors.invoices.create_single_product
    next_response = { status = 201, response = json.encode(sp_vec.response), headers = {} }
    local sp_r, sp_e
    srv:create_invoice({
        project_id = "prj_1",
        amount = "47.00",
        currency = "USD",
        external_order_id = "order-product-single",
        products = {
            {
                title = "Studio Pro",
                description = "One-month access",
                quantity = 2,
                unit_amount = "24.50",
                image_url = "https://should-be-stripped.example/a.png",
            },
        },
    }, function(r, e) sp_r, sp_e = r, e end)
    assert_eq(sp_e, nil)
    assert_eq(sp_r.invoice_id, "inv_prod_1")
    local sent_sp = json.decode(requests[#requests].body)
    assert_eq(sent_sp.products[1].image_url, nil)

    local mp_vec = vectors.invoices.create_multi_product
    next_response = { status = 201, response = json.encode(mp_vec.response), headers = {} }
    srv:create_invoice(mp_vec.body, function(r, e) assert_eq(e, nil); assert_eq(r.invoice_id, "inv_prod_2") end)

    local leg_vec = vectors.invoices.legacy_without_products
    next_response = { status = 201, response = json.encode(leg_vec.response), headers = {} }
    srv:create_invoice(leg_vec.body, function(r, e) assert_eq(e, nil); assert_eq(r.invoice_id, "inv_legacy_1") end)
    assert_not_contains(requests[#requests].body, '"products"')

    local np_vec = vectors.invoices.null_products
    next_response = { status = 201, response = json.encode(np_vec.response), headers = {} }
    srv:create_invoice({
        project_id = "prj_1",
        amount = "30.00",
        currency = "USD",
        external_order_id = "order-null-products-1",
        products = json.NULL,
    }, function(r, e) assert_eq(e, nil); assert_eq(r.invoice_id, "inv_null_1") end)
    assert_contains(requests[#requests].body, '"products":null')

    -- L-7: UTF-8 codepoint counting on cancel_invoice reason (300 3-byte CJK chars = 900 bytes passes; 501 fails)
    local cjk_char = "\230\151\165" -- U+65E5 (3 UTF-8 bytes)
    next_response = { status = 200, response = '{"invoice_id":"inv_1","status":"cancelled"}', headers = {} }
    local cjk_ok_r, cjk_ok_e
    srv:cancel_invoice("inv_1", string.rep(cjk_char, 300), function(r, e) cjk_ok_r, cjk_ok_e = r, e end)
    assert_eq(cjk_ok_e, nil)
    assert_eq(cjk_ok_r.status, "cancelled")

    local cjk_bad_r, cjk_bad_e
    srv:cancel_invoice("inv_1", string.rep(cjk_char, 501), function(r, e) cjk_bad_r, cjk_bad_e = r, e end)
    assert_eq(cjk_bad_r, nil)
    assert_eq(cjk_bad_e.code, "invalid_reason")

    -- Confirm payment & list/get/simulate
    local cp_bad_r, cp_bad_e
    srv:confirm_invoice_payment("inv_1", "USD", "TRC20", function(r, e) cp_bad_r, cp_bad_e = r, e end)
    assert_eq(cp_bad_r, nil)
    assert_eq(cp_bad_e.code, "invalid_currency")

    next_response = { status = 200, response = '{"invoice_id":"inv_1","status":"awaiting_payment"}', headers = {} }
    srv:confirm_invoice_payment("inv_1", "USDT", "NEAR", function(r, e) assert_eq(e, nil) end)
    assert_eq(requests[#requests].body, '{"currency":"USDT","network":"NEAR"}')

    next_response = { status = 200, response = '{"invoice_id":"inv_1","status":"paid"}', headers = {} }
    srv:simulate_invoice_payment("inv_1", "paid", function(r, e) assert_eq(e, nil) end)

    next_response = { status = 200, response = '{"items":[],"next_cursor":null}', headers = {} }
    srv:list_invoices({ status = { "paid_over", "paid" }, project_id = "prj/a", limit = 50 }, function(r, e) assert_eq(e, nil) end)
    assert_eq(requests[#requests].headers["Authorization"], "HMAC-SHA256 pk_test_key:" .. vectors.get_query_signing.signature)
end)

test("payment channels (pc_1, rejects NEAR/SUI on simulate_deposit), empty-body POST post_data='', deposits, and refunds (H-1, M-2, L-1)", function()
    local requests = {}
    local next_response = { status = 200, response = "{}", headers = {} }
    local srv = assert(client.new_server({
        api_key = "pk_test_key",
        api_secret = "sk_test_secret",
        clock = function() return 1700000000 end,
        transport = function(req, respond)
            requests[#requests + 1] = req
            respond(next_response)
        end,
    }))

    -- POST /v1/payment-channels accepts ONLY project_id and external_id
    local bad_pc_r, bad_pc_e
    srv:create_payment_channel({
        project_id = "prj_1",
        external_id = "player-42",
        currency = "USDT",
    }, function(r, e) bad_pc_r, bad_pc_e = r, e end)
    assert_eq(bad_pc_r, nil)
    assert_eq(bad_pc_e.code, "unexpected_field")

    next_response = { status = 201, response = '{"id":"pc_1","status":"active"}', headers = {} }
    local pc_r, pc_e
    srv:create_payment_channel({ project_id = "prj_1", external_id = "player-42" }, function(r, e) pc_r, pc_e = r, e end)
    assert_eq(pc_e, nil)
    assert_eq(pc_r.id, "pc_1")
    assert_eq(requests[#requests].body, '{"external_id":"player-42","project_id":"prj_1"}')

    -- H-1: simulate_payment_channel_deposit rejects NEAR and SUI (invoice deposit-only)
    for _, bad_net in ipairs({ "NEAR", "SUI" }) do
        local sd_r, sd_e
        srv:simulate_payment_channel_deposit("pc_1", { amount = "10.00", currency = "USDT", network = bad_net }, function(r, e) sd_r, sd_e = r, e end)
        assert_eq(sd_r, nil, "simulate_payment_channel_deposit must reject " .. bad_net)
        assert_eq(sd_e.code, "unsupported_payment_channel_network")
    end

    -- M-2: verify Defold default_defold_transport passes post_data = "" for empty-body POST and ignore_cache = true
    local prev_http = rawget(_G, "http")
    local defold_post_capture = nil
    _G.http = {
        request = function(url, method, cb, headers, post_data, options)
            defold_post_capture = { url = url, method = method, headers = headers, post_data = post_data, options = options }
            cb({}, "req_post", { status = 200, response = '{"id":"pc_1","status":"blocked"}', headers = {} })
        end,
    }
    local srv_defold = assert(client.new_server({
        api_key = "pk_test_key",
        api_secret = "sk_test_secret",
        clock = function() return 1700000000 end,
    }))
    srv_defold:block_payment_channel("pc_1", function(r, e) assert_eq(e, nil); assert_eq(r.status, "blocked") end)
    assert_eq(defold_post_capture.post_data, "", "M-2: empty-body POST must pass '' so Content-Length: 0 is sent")
    assert_eq(defold_post_capture.options.ignore_cache, true)
    assert_eq(defold_post_capture.headers["Content-Type"], nil)
    _G.http = prev_http

    -- Remaining payment channel, deposit feed, and refund endpoints
    next_response = { status = 200, response = '{"id":"pc_1","status":"active"}', headers = {} }
    srv:get_payment_channel("pc_1", function(r, e) assert_eq(e, nil); assert_eq(r.id, "pc_1") end)
    srv:unblock_payment_channel("pc_1", function(r, e) assert_eq(e, nil); assert_eq(r.status, "active") end)

    next_response = { status = 200, response = '{"items":[],"next_cursor":null}', headers = {} }
    srv:list_payment_channels({ limit = 10 }, function(r, e) assert_eq(e, nil) end)

    next_response = { status = 200, response = '{"id":"pcd_1","status":"confirmed"}', headers = {} }
    srv:simulate_payment_channel_deposit("pc_1", { amount = "10.50", currency = "USDT", network = "TON", stage = "confirmed" }, function(r, e) assert_eq(e, nil) end)
    srv:get_payment_channel_deposit("pcd_1", function(r, e) assert_eq(e, nil) end)

    next_response = { status = 200, response = '{"items":[],"next_cursor":"feed_cur_1"}', headers = {} }
    srv:read_payment_channel_deposits({ limit = 25 }, function(r, e) assert_eq(e, nil); assert_eq(r.next_cursor, "feed_cur_1") end)

    for _, bad_field in ipairs(vectors.refunds.create.rejected_fields) do
        local payload = { invoice_id = "inv_1", mode = "full", external_order_id = "ref-1" }
        payload[bad_field] = "bad"
        local rr, re
        srv:create_refund(payload, function(r, e) rr, re = r, e end)
        assert_eq(rr, nil)
        assert_eq(re.code, "forbidden_field")
    end

    next_response = { status = 201, response = '{"withdrawal_id":"wdr_9","mode":"overpayment","type":"refund"}', headers = {} }
    srv:create_refund({ invoice_id = "inv_1", mode = "overpayment", external_order_id = "ref-2" }, function(r, e) assert_eq(e, nil); assert_eq(r.withdrawal_id, "wdr_9") end)
    srv:get_refund("wdr_9", function(r, e) assert_eq(e, nil) end)
    next_response = { status = 200, response = '{"items":[],"next_cursor":null}', headers = {} }
    srv:list_refunds({ invoice_id = "inv_1" }, function(r, e) assert_eq(e, nil) end)
    next_response = { status = 200, response = '{"withdrawal_id":"wdr_9","status":"completed"}', headers = {} }
    srv:simulate_refund("wdr_9", "completed", function(r, e) assert_eq(e, nil) end)
end)

test("withdrawals (rk_* + sk_*, 5 required fields, rejects NEAR/SUI) and balances (JSON array) (C-1)", function()
    local requests = {}
    local next_response = { status = 200, response = "[]", headers = {} }
    local srv = assert(client.new_server({
        api_key = "rk_test_key",
        api_secret = "sk_test_secret",
        clock = function() return 1700000000 end,
        transport = function(req, respond)
            requests[#requests + 1] = req
            respond(next_response)
        end,
    }))

    local w_miss_r, w_miss_e
    srv:create_withdrawal({
        destination_address = "T9yD14Nj9j7xAB4dbGeiX9h8unkKHxuWwb",
        network = "TRC20",
        currency = "USDT",
        amount = "25.00",
    }, function(r, e) w_miss_r, w_miss_e = r, e end)
    assert_eq(w_miss_r, nil)
    assert_eq(w_miss_e.code, "field_required")
    assert_eq(w_miss_e.field, "external_order_id")

    for _, dep_only in ipairs({ "NEAR", "SUI" }) do
        local wr, we
        srv:create_withdrawal({
            destination_address = "addr_1",
            network = dep_only,
            currency = "USDT",
            amount = "10.00",
            external_order_id = "wd-1",
        }, function(r, e) wr, we = r, e end)
        assert_eq(wr, nil)
        assert_eq(we.code, "deposit_only_network")
    end

    next_response = { status = 201, response = '{"withdrawal_id":"wdr_1","status":"created"}', headers = {} }
    srv:create_withdrawal({
        destination_address = "T9yD14Nj9j7xAB4dbGeiX9h8unkKHxuWwb",
        network = "TRC20",
        currency = "USDT",
        amount = "25.00",
        external_order_id = "payout-001",
    }, function(r, e) assert_eq(e, nil); assert_eq(r.withdrawal_id, "wdr_1") end)

    next_response = { status = 200, response = '[{"currency":"USDT","available":"120.50"},{"currency":"XAUT","available":"0.125000"}]', headers = {} }
    local b_r, b_e
    srv:get_balances(function(r, e) b_r, b_e = r, e end)
    assert_eq(b_e, nil)
    assert_true(json.is_array(b_r))
    assert_eq(#b_r, 2)

    next_response = { status = 200, response = '{"withdrawal_id":"wdr_1","status":"created"}', headers = {} }
    srv:get_withdrawal("wdr_1", function(r, e) assert_eq(e, nil) end)
    next_response = { status = 200, response = '{"items":[],"next_cursor":null}', headers = {} }
    srv:list_withdrawals({ limit = 20 }, function(r, e) assert_eq(e, nil) end)
    next_response = { status = 200, response = '{"withdrawal_id":"wdr_1","status":"cancelled"}', headers = {} }
    srv:cancel_withdrawal("wdr_1", "Duplicate payout", function(r, e) assert_eq(e, nil) end)
    next_response = { status = 200, response = '{"withdrawal_id":"wdr_1","status":"completed"}', headers = {} }
    srv:simulate_withdrawal_completion("wdr_1", function(r, e) assert_eq(e, nil) end)
    assert_eq(requests[#requests].body, "")
end)

-- ---------------------------------------------------------------------------
-- 9. Retry policy, M-2 status/error precedence, L-6 stop_on_empty pagination
-- ---------------------------------------------------------------------------

test("client enforces retry policy, M-2 HTTP 4xx/5xx error precedence & negative status retry, and L-6 stop_on_empty continuous feed pagination", function()
    local tick = 1700000000
    local delays = {}
    local attempts = 0
    local timestamps_seen = {}

    -- 429 on POST retries with Retry-After and fresh timestamp
    local srv_429 = assert(client.new_server({
        api_key = "pk_test_key",
        api_secret = "sk_test_secret",
        clock = function()
            tick = tick + 1
            return tick
        end,
        delay_fn = function(ms, fn)
            delays[#delays + 1] = ms
            fn()
        end,
        transport = function(req, respond)
            attempts = attempts + 1
            timestamps_seen[#timestamps_seen + 1] = req.headers["X-Request-Timestamp"]
            if attempts == 1 then
                respond({ status = 429, response = '{"title":"Too Many Requests","status":429,"code":"rate_limited"}', headers = { ["Retry-After"] = "2" } })
            else
                respond({ status = 200, response = '{"invoice_id":"inv_1","status":"cancelled"}', headers = {} })
            end
        end,
    }))
    local r429, e429
    srv_429:cancel_invoice("inv_1", "retry test", function(r, e) r429, e429 = r, e end)
    assert_eq(e429, nil)
    assert_eq(attempts, 2)
    assert_eq(delays[1], 2000)
    assert_true(timestamps_seen[1] ~= timestamps_seen[2])

    -- M-2: HTTP 400 with response.error STILL parses RFC 9457 ProblemDetails instead of transport_error
    local srv_400_err = assert(client.new_server({
        api_key = "pk_test_key",
        api_secret = "sk_test_secret",
        transport = function(_req, respond)
            respond({
                status = 400,
                response = '{"title":"Bad Request","status":400,"code":"validation_failed","detail":"Bad field"}',
                headers = {},
                error = "HTTP 400 Bad Request",
            })
        end,
    }))
    local r400, e400
    srv_400_err:get_invoice("inv_1", function(r, e) r400, e400 = r, e end)
    assert_eq(r400, nil)
    assert_true(e400.is_problem)
    assert_eq(e400.status, 400)
    assert_eq(e400.code, "validation_failed")

    -- M-2: Negative status (-1) retries GET via Defold timer.delay and succeeds
    local neg_attempts = 0
    local prev_timer = rawget(_G, "timer")
    _G.timer = {
        delay = function(_sec, _rep, fn) fn() end,
    }
    local srv_neg = assert(client.new_server({
        api_key = "pk_test_key",
        api_secret = "sk_test_secret",
        transport = function(_req, respond)
            neg_attempts = neg_attempts + 1
            if neg_attempts == 1 then
                respond({ status = -1, response = "", headers = {}, error = "connection aborted with sk_test_secret" })
            else
                respond({ status = 200, response = '{"invoice_id":"inv_1"}', headers = {} })
            end
        end,
    }))
    local rneg, eneg
    srv_neg:get_invoice("inv_1", function(r, e) rneg, eneg = r, e end)
    assert_eq(eneg, nil)
    assert_eq(neg_attempts, 2)
    _G.timer = prev_timer

    -- M-2: 200 with response.error triggers transport_error (with redaction)
    local srv_200_err = assert(client.new_server({
        api_key = "pk_test_key",
        api_secret = "sk_test_secret",
        max_retries = 0,
        transport = function(_req, respond)
            respond({ status = 200, response = "", headers = {}, error = "disk full near sk_test_secret" })
        end,
    }))
    local r200e, e200e
    srv_200_err:get_invoice("inv_1", function(r, e) r200e, e200e = r, e end)
    assert_eq(r200e, nil)
    assert_eq(e200e.code, "transport_error")
    assert_not_contains(e200e.detail, "sk_test_secret")

    -- 302 redirect rejected immediately
    local redir_attempts = 0
    local srv_302 = assert(client.new_server({
        api_key = "pk_test_key",
        api_secret = "sk_test_secret",
        delay_fn = function(_ms, fn) fn() end,
        transport = function(_req, respond)
            redir_attempts = redir_attempts + 1
            respond({ status = 302, response = "", headers = { location = "https://evil.example" } })
        end,
    }))
    local r302, e302
    srv_302:get_invoice("inv_1", function(r, e) r302, e302 = r, e end)
    assert_eq(r302, nil)
    assert_eq(redir_attempts, 1)
    assert_eq(e302.code, "redirect_rejected")

    -- L-6: collect_pages with stop_on_empty = true stops on empty continuous feed page & returns last_cursor
    local feed_calls = 0
    local feed_items, feed_err, feed_cursor
    client.collect_pages(function(cursor, cb)
        feed_calls = feed_calls + 1
        if cursor == nil then
            cb({ items = { { id = "pcd_1" } }, next_cursor = "feed_2" }, nil)
        elseif cursor == "feed_2" then
            cb({ items = {}, next_cursor = "feed_3" }, nil)
        else
            error("stop_on_empty must have stopped after empty page")
        end
    end, { stop_on_empty = true }, function(items, err, last_cur)
        feed_items, feed_err, feed_cursor = items, err, last_cur
    end)
    assert_eq(feed_err, nil)
    assert_eq(feed_calls, 2)
    assert_eq(#feed_items, 1)
    assert_eq(feed_cursor, "feed_3")

    -- Repeated cursor rejected
    local loop_items, loop_err
    client.collect_pages(function(_cursor, cb)
        cb({ items = { { id = "x" } }, next_cursor = "same_cursor" }, nil)
    end, {}, function(items, err)
        loop_items, loop_err = items, err
    end)
    assert_eq(loop_items, nil)
    assert_eq(loop_err.code, "repeated_cursor")
end)

-- ---------------------------------------------------------------------------
-- 10. Defold game.project, asset-portal-entry.json & 900x600 WebP assets (M-4)
-- ---------------------------------------------------------------------------

test("game.project, asset-portal-entry.json (thumb+hero), and WebP assets under 100 KB are valid (M-4)", function()
    local gp = read_file(plugin_root .. "/game.project")
    assert_contains(gp, "[project]")
    assert_contains(gp, "title = paymos")
    assert_contains(gp, "[library]")
    assert_contains(gp, "include_dirs = paymos")

    local portal_raw = read_file(plugin_root .. "/asset-portal-entry.json")
    local portal, perr = json.decode(portal_raw)
    assert_true(portal ~= nil, tostring(perr))
    assert_eq(portal.id, "paymos")
    assert_eq(portal.author_id, "paymos-labs")
    assert_eq(portal.isDefoldLibrary, true)
    assert_eq(portal.website_url, "https://paymos.io/docs/server-sdks")
    assert_eq(portal.project_url, "https://github.com/Paymos-labs/defold-paymos")
    assert_true(json.is_array(portal.platforms) and #portal.platforms == 6)
    assert_true(json.is_array(portal.tags) and #portal.tags == 3)
    assert_eq(portal.images.thumb, "paymos-thumb.webp")
    assert_eq(portal.images.hero, "paymos-hero.webp")

    for _, fname in ipairs({ "paymos-thumb.webp", "paymos-hero.webp" }) do
        local data = read_file(plugin_root .. "/assets/" .. fname)
        assert_true(#data > 1000 and #data < 102400, fname .. " must be >1 KB and <100 KB, got " .. tostring(#data))
        assert_eq(data:sub(1, 4), "RIFF", fname .. " must start with RIFF")
        assert_eq(data:sub(9, 12), "WEBP", fname .. " must have WEBP header")
    end
end)

io.write(string.format("\nSummary: %d passed, %d failed\n", passed, failed))
if failed > 0 then
    os.exit(1)
end
