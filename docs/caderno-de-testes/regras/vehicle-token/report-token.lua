-- Suricata 8.x HTTP transaction output. Only the fingerprint leaves this callback.
local http = require("suricata.http")
local flow = require("suricata.flow")
local packet = require("suricata.packet")
local config = require("suricata.config")
local hashing = require("suricata.hashlib")
local output
function init(args)
    return {protocol = "http"}
end

function setup(args)
    output = assert(io.open(config.log_path() .. "/crapi-report-token.jsonl", "ab"))
end

function log(args)
    local tx = http.get_tx()
    if not tx then return end
    local line = tx:request_line() or ""
    if not line:match("^GET ") then return end
    local path = tx:request_uri_raw() or ""
    local route, query = path:match("^([^?]+)%?(.*)$")
    local function decode(value)
        return (value:gsub("%%(%x%x)", function(hex) return string.char(tonumber(hex,16)) end))
    end
    if not route or decode(route) ~= "/workshop/api/mechanic/mechanic_report" then return end
    local id
    for pair in query:gmatch("[^&]+") do
        local key, value = pair:match("^([^=]*)=?(.*)$")
        if decode(key) == "report_id" then id = decode(value) end
    end
    if not id or #id > 128 or not id:match("^%d+$") then return end
    local _, src, dst, _, _, port = flow.get():tuple()
    if dst ~= "192.168.1.5" or port ~= 8888 then return end
    local auth = tx:request_header("Authorization") or ""
    local scheme, token = auth:match("^%s*(%a+)[ \t]+([%w._~+/%-=]+)%s*$")
    if not token or scheme:lower() ~= "bearer" then return end
    local fingerprint = hashing.sha256_hexdigest(token)
    local ts = packet.get():timestring_iso8601()
    local event = string.format(
        '{"event_kind":"crapi_report_token","timestamp":"%s","token_sha256":"%s","report_id":"%s","src_ip":"%s","dest_ip":"%s","dest_port":%d}\n',
        ts, fingerprint, id, src, dst, port)
    assert(output:write(event))
    assert(output:flush())
end

function deinit(args)
    if output then output:close() end
end
