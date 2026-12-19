-- Pure-Lua cryptographic primitives for Defold (LuaJIT 2.1 on desktop/mobile and Lua 5.1 on HTML5).
-- Implements FIPS 180-4 SHA-256, RFC 2104 HMAC-SHA256, RFC 4648 Base64, constant-time comparison,
-- and strict RFC 3629 UTF-8 validation with ZERO external dependencies and ZERO Lua 5.3 syntax.

local catalog = require("paymos.catalog")

local byte = string.byte
local char = string.char
local sub = string.sub
local format = string.format
local rep = string.rep
local gsub = string.gsub
local concat = table.concat
local floor = math.floor
local type = type
local pcall = pcall
local rawget = rawget

local MAX_SAFE_INTEGER = 9007199254740991 -- 2^53 - 1

-- ---------------------------------------------------------------------------
-- Portable 32-bit bitwise operations (LuaJIT `bit`, `bit32`, or pure arithmetic)
-- ---------------------------------------------------------------------------

local POW2 = {}
for i = 0, 32 do
    POW2[i] = 2 ^ i
end

local NIB_AND = {}
local NIB_OR = {}
local NIB_XOR = {}
for a = 0, 15 do
    NIB_AND[a] = {}
    NIB_OR[a] = {}
    NIB_XOR[a] = {}
    for b = 0, 15 do
        local ra, ro, rx = 0, 0, 0
        local p = 1
        local va, vb = a, b
        for _ = 1, 4 do
            local ba = va % 2
            local bb = vb % 2
            if ba == 1 and bb == 1 then
                ra = ra + p
            end
            if ba == 1 or bb == 1 then
                ro = ro + p
            end
            if ba ~= bb then
                rx = rx + p
            end
            va = floor(va / 2)
            vb = floor(vb / 2)
            p = p * 2
        end
        NIB_AND[a][b] = ra
        NIB_OR[a][b] = ro
        NIB_XOR[a][b] = rx
    end
end

local function pure_op2(tbl, a, b)
    a = a % 4294967296
    b = b % 4294967296
    local res = 0
    local mult = 1
    for _ = 1, 8 do
        res = res + tbl[a % 16][b % 16] * mult
        a = floor(a / 16)
        b = floor(b / 16)
        mult = mult * 16
    end
    return res
end

local PURE_BITOPS = {
    name = "pure",
    tobit = function(x)
        return x % 4294967296
    end,
    band = function(a, b, c)
        local r = pure_op2(NIB_AND, a, b)
        if c ~= nil then
            r = pure_op2(NIB_AND, r, c)
        end
        return r
    end,
    bor = function(a, b, c, d)
        local r = pure_op2(NIB_OR, a, b)
        if c ~= nil then
            r = pure_op2(NIB_OR, r, c)
        end
        if d ~= nil then
            r = pure_op2(NIB_OR, r, d)
        end
        return r
    end,
    bxor = function(a, b, c)
        local r = pure_op2(NIB_XOR, a, b)
        if c ~= nil then
            r = pure_op2(NIB_XOR, r, c)
        end
        return r
    end,
    bnot = function(a)
        return 4294967295 - (a % 4294967296)
    end,
    rshift = function(a, n)
        return floor((a % 4294967296) / POW2[n])
    end,
    lshift = function(a, n)
        if n == 0 then
            return a % 4294967296
        end
        if n >= 32 then
            return 0
        end
        return ((a % POW2[32 - n]) * POW2[n])
    end,
    ror = function(a, n)
        a = a % 4294967296
        if n == 0 then
            return a
        end
        local p = POW2[n]
        local lo = a % p
        return floor(a / p) + lo * POW2[32 - n]
    end,
}

local ACTIVE_BITOPS = PURE_BITOPS
do
    local lj_bit = rawget(_G, "bit")
    if type(lj_bit) ~= "table" then
        local ok_bit, loaded_bit = pcall(require, "bit")
        if ok_bit then
            lj_bit = loaded_bit
        end
    end
    if type(lj_bit) == "table" and type(lj_bit.bxor) == "function" and type(lj_bit.ror) == "function" then
        ACTIVE_BITOPS = {
            name = "bit",
            tobit = lj_bit.tobit,
            band = lj_bit.band,
            bor = lj_bit.bor,
            bxor = lj_bit.bxor,
            bnot = lj_bit.bnot,
            rshift = lj_bit.rshift,
            lshift = lj_bit.lshift,
            ror = lj_bit.ror,
        }
    else
        local g_bit32 = rawget(_G, "bit32")
        if type(g_bit32) == "table" and type(g_bit32.bxor) == "function" and type(g_bit32.rrotate) == "function" then
            ACTIVE_BITOPS = {
                name = "bit32",
                tobit = function(x)
                    return x % 4294967296
                end,
                band = g_bit32.band,
                bor = g_bit32.bor,
                bxor = g_bit32.bxor,
                bnot = g_bit32.bnot,
                rshift = g_bit32.rshift,
                lshift = g_bit32.lshift,
                ror = g_bit32.rrotate,
            }
        end
    end
end

local _M = {
    _VERSION = catalog._VERSION,
    BITOPS_BACKEND = ACTIVE_BITOPS.name,
    MAX_SAFE_INTEGER = MAX_SAFE_INTEGER,
    _ACTIVE_BITOPS = ACTIVE_BITOPS,
    _PURE_BITOPS = PURE_BITOPS,
}

-- ---------------------------------------------------------------------------
-- Pure ASCII, numeric & UTF-8 helpers
-- ---------------------------------------------------------------------------

function _M.to_ascii_lower(str)
    if type(str) ~= "string" or #str == 0 then
        return str
    end
    return (gsub(str, "[A-Z]", function(c)
        return char(byte(c) + 32)
    end))
end

function _M.to_ascii_upper(str)
    if type(str) ~= "string" or #str == 0 then
        return str
    end
    return (gsub(str, "[a-z]", function(c)
        return char(byte(c) - 32)
    end))
end

function _M.format_safe_int(v)
    if v == 0 then
        v = 0
    end
    return format("%.0f", v)
end

function _M.is_non_neg_safe_int(v)
    return type(v) == "number" and v == v and v >= 0 and v <= MAX_SAFE_INTEGER and floor(v) == v
end

function _M.is_safe_int(v)
    return type(v) == "number" and v == v and v >= -MAX_SAFE_INTEGER and v <= MAX_SAFE_INTEGER and floor(v) == v
end

function _M.has_control_chars(str)
    if type(str) ~= "string" then
        return false
    end
    for i = 1, #str do
        local b = byte(str, i)
        if b <= 0x1F or b == 0x7F then
            return true
        end
    end
    return false
end

-- Strict RFC 3629 UTF-8 validator.
function _M.is_valid_utf8(str)
    if type(str) ~= "string" then
        return false
    end
    local len = #str
    local i = 1
    while i <= len do
        local b1 = byte(str, i)
        if b1 <= 0x7F then
            i = i + 1
        elseif b1 >= 0xC2 and b1 <= 0xDF then
            if i + 1 > len then
                return false
            end
            local b2 = byte(str, i + 1)
            if b2 < 0x80 or b2 > 0xBF then
                return false
            end
            i = i + 2
        elseif b1 == 0xE0 then
            if i + 2 > len then
                return false
            end
            local b2, b3 = byte(str, i + 1, i + 2)
            if b2 < 0xA0 or b2 > 0xBF or b3 < 0x80 or b3 > 0xBF then
                return false
            end
            i = i + 3
        elseif (b1 >= 0xE1 and b1 <= 0xEC) or (b1 >= 0xEE and b1 <= 0xEF) then
            if i + 2 > len then
                return false
            end
            local b2, b3 = byte(str, i + 1, i + 2)
            if b2 < 0x80 or b2 > 0xBF or b3 < 0x80 or b3 > 0xBF then
                return false
            end
            i = i + 3
        elseif b1 == 0xED then
            if i + 2 > len then
                return false
            end
            local b2, b3 = byte(str, i + 1, i + 2)
            if b2 < 0x80 or b2 > 0x9F or b3 < 0x80 or b3 > 0xBF then
                return false
            end
            i = i + 3
        elseif b1 == 0xF0 then
            if i + 3 > len then
                return false
            end
            local b2, b3, b4 = byte(str, i + 1, i + 3)
            if b2 < 0x90 or b2 > 0xBF or b3 < 0x80 or b3 > 0xBF or b4 < 0x80 or b4 > 0xBF then
                return false
            end
            i = i + 4
        elseif b1 >= 0xF1 and b1 <= 0xF3 then
            if i + 3 > len then
                return false
            end
            local b2, b3, b4 = byte(str, i + 1, i + 3)
            if b2 < 0x80 or b2 > 0xBF or b3 < 0x80 or b3 > 0xBF or b4 < 0x80 or b4 > 0xBF then
                return false
            end
            i = i + 4
        elseif b1 == 0xF4 then
            if i + 3 > len then
                return false
            end
            local b2, b3, b4 = byte(str, i + 1, i + 3)
            if b2 < 0x80 or b2 > 0x8F or b3 < 0x80 or b3 > 0xBF or b4 < 0x80 or b4 > 0xBF then
                return false
            end
            i = i + 4
        else
            return false
        end
    end
    return true
end

-- Counts Unicode scalar values (codepoints) in a valid UTF-8 string.
function _M.utf8_len(str)
    if type(str) ~= "string" then
        return 0
    end
    local count = 0
    for i = 1, #str do
        local b = byte(str, i)
        if b < 0x80 or b >= 0xC0 then
            count = count + 1
        end
    end
    return count
end

-- ---------------------------------------------------------------------------
-- FIPS 180-4 SHA-256 (identical output on LuaJIT `bit`, `bit32`, and pure Lua 5.1)
-- ---------------------------------------------------------------------------

local SHA256_K = {
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
}

local function make_sha256_raw(ops)
    local band = ops.band
    local bor = ops.bor
    local bxor = ops.bxor
    local bnot = ops.bnot
    local rshift = ops.rshift
    local lshift = ops.lshift
    local ror = ops.ror
    local tobit = ops.tobit

    local function word_to_be4(w)
        return char(
            band(rshift(w, 24), 0xFF),
            band(rshift(w, 16), 0xFF),
            band(rshift(w, 8), 0xFF),
            band(w, 0xFF)
        )
    end

    return function(msg)
        msg = msg or ""
        local msg_len = #msg
        local rem = (msg_len + 1) % 64
        local pad_zeros = (56 - rem) % 64
        local bit_hi = floor(msg_len / 536870912)
        local bit_lo = tobit((msg_len % 536870912) * 8)

        local padded = msg .. "\128" .. rep("\0", pad_zeros) .. word_to_be4(bit_hi) .. word_to_be4(bit_lo)

        local h0 = 0x6a09e667
        local h1 = 0xbb67ae85
        local h2 = 0x3c6ef372
        local h3 = 0xa54ff53a
        local h4 = 0x510e527f
        local h5 = 0x9b05688c
        local h6 = 0x1f83d9ab
        local h7 = 0x5be0cd19

        local w = {}
        local total_len = #padded

        for offset = 1, total_len, 64 do
            for j = 0, 15 do
                local idx = offset + j * 4
                local b1, b2, b3, b4 = byte(padded, idx, idx + 3)
                w[j + 1] = tobit(bor(lshift(b1, 24), lshift(b2, 16), lshift(b3, 8), b4))
            end

            for j = 17, 64 do
                local w15 = w[j - 15]
                local w2 = w[j - 2]
                local s0 = bxor(ror(w15, 7), ror(w15, 18), rshift(w15, 3))
                local s1 = bxor(ror(w2, 17), ror(w2, 19), rshift(w2, 10))
                w[j] = tobit(w[j - 16] + s0 + w[j - 7] + s1)
            end

            local a, b, c, d, e, f, g, h = h0, h1, h2, h3, h4, h5, h6, h7

            for j = 1, 64 do
                local S1 = bxor(ror(e, 6), ror(e, 11), ror(e, 25))
                local ch = bxor(band(e, f), band(bnot(e), g))
                local temp1 = tobit(h + S1 + ch + SHA256_K[j] + w[j])
                local S0 = bxor(ror(a, 2), ror(a, 13), ror(a, 22))
                local maj = bxor(band(a, b), band(a, c), band(b, c))
                local temp2 = tobit(S0 + maj)

                h = g
                g = f
                f = e
                e = tobit(d + temp1)
                d = c
                c = b
                b = a
                a = tobit(temp1 + temp2)
            end

            h0 = tobit(h0 + a)
            h1 = tobit(h1 + b)
            h2 = tobit(h2 + c)
            h3 = tobit(h3 + d)
            h4 = tobit(h4 + e)
            h5 = tobit(h5 + f)
            h6 = tobit(h6 + g)
            h7 = tobit(h7 + h)
        end

        return word_to_be4(h0)
            .. word_to_be4(h1)
            .. word_to_be4(h2)
            .. word_to_be4(h3)
            .. word_to_be4(h4)
            .. word_to_be4(h5)
            .. word_to_be4(h6)
            .. word_to_be4(h7)
    end
end

local sha256_raw_active = make_sha256_raw(ACTIVE_BITOPS)
local sha256_raw_pure = make_sha256_raw(PURE_BITOPS)

_M._sha256_raw_pure = sha256_raw_pure

-- ---------------------------------------------------------------------------
-- Hex & RFC 4648 Base64 encoding
-- ---------------------------------------------------------------------------

local HEX_CHARS = {}
for i = 0, 255 do
    HEX_CHARS[i] = format("%02x", i)
end

function _M.to_hex(bin)
    if type(bin) ~= "string" or #bin == 0 then
        return ""
    end
    local len = #bin
    local out = {}
    for i = 1, len do
        out[i] = HEX_CHARS[byte(bin, i)]
    end
    return concat(out)
end

local B64_ALPHA = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"

function _M.encode_base64(data)
    if type(data) ~= "string" or #data == 0 then
        return ""
    end
    local len = #data
    local out = {}
    local idx = 1
    local i = 1
    local band = ACTIVE_BITOPS.band
    local rshift = ACTIVE_BITOPS.rshift
    local lshift = ACTIVE_BITOPS.lshift
    while i <= len do
        local b1 = byte(data, i)
        local b2 = byte(data, i + 1)
        local b3 = byte(data, i + 2)
        local n = lshift(b1, 16) + lshift(b2 or 0, 8) + (b3 or 0)

        local c1 = band(rshift(n, 18), 0x3F) + 1
        local c2 = band(rshift(n, 12), 0x3F) + 1
        local c3 = band(rshift(n, 6), 0x3F) + 1
        local c4 = band(n, 0x3F) + 1

        out[idx] = sub(B64_ALPHA, c1, c1)
        out[idx + 1] = sub(B64_ALPHA, c2, c2)
        out[idx + 2] = b2 and sub(B64_ALPHA, c3, c3) or "="
        out[idx + 3] = b3 and sub(B64_ALPHA, c4, c4) or "="
        idx = idx + 4
        i = i + 3
    end
    return concat(out)
end

-- ---------------------------------------------------------------------------
-- SHA-256 & RFC 2104 HMAC-SHA256
-- ---------------------------------------------------------------------------

function _M.sha256_raw(data)
    return sha256_raw_active(data or "")
end

function _M.sha256_hex(data)
    return _M.to_hex(sha256_raw_active(data or ""))
end

-- Returns lowercase hex SHA-256 of exact UTF-8/byte body, or "" when body is nil/empty.
-- Never returns sha256("") for empty bodies.
function _M.sha256_body_hash(body)
    if body == nil or body == "" then
        return ""
    end
    if type(body) ~= "string" then
        return nil, "Request body must be a string or nil."
    end
    return _M.sha256_hex(body)
end

local function hmac_pads(key)
    if #key > 64 then
        key = sha256_raw_active(key)
    end
    local key_len = #key
    local bxor = ACTIVE_BITOPS.bxor
    local ipad = {}
    local opad = {}
    for i = 1, 64 do
        local kb = i <= key_len and byte(key, i) or 0
        ipad[i] = char(bxor(kb, 0x36))
        opad[i] = char(bxor(kb, 0x5C))
    end
    return concat(ipad), concat(opad)
end

function _M.hmac_sha256_raw(key, msg)
    local ipad, opad = hmac_pads(key)
    local inner = sha256_raw_active(ipad .. (msg or ""))
    return sha256_raw_active(opad .. inner)
end

function _M.hmac_sha256_hex(key, msg)
    return _M.to_hex(_M.hmac_sha256_raw(key, msg))
end

function _M.hmac_sha256_base64(key, msg)
    return _M.encode_base64(_M.hmac_sha256_raw(key, msg))
end

-- ---------------------------------------------------------------------------
-- Constant-time comparison (never short-circuits on content differences)
-- ---------------------------------------------------------------------------

function _M.constant_time_equals(a, b)
    if type(a) ~= "string" or type(b) ~= "string" then
        return false
    end
    local bxor = ACTIVE_BITOPS.bxor
    local bor = ACTIVE_BITOPS.bor
    local len_a = #a
    local len_b = #b
    local diff = bxor(len_a, len_b)
    local max_len = len_a > len_b and len_a or len_b
    for i = 1, max_len do
        local ba = byte(a, i) or 0
        local bb = byte(b, i) or 0
        diff = bor(diff, bxor(ba, bb))
    end
    return diff == 0
end

return _M
