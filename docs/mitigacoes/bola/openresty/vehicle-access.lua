-- Executado antes do proxy para o serviço Identity.
local uri = ngx.var.uri
local report = uri == "/workshop/api/mechanic/mechanic_report"
if not report and not uri:match("^/identity/api/v2/vehicle/[^/]+/location/?$") then
    return
end

local authorization = ngx.var.http_authorization or ""
local scheme, token = authorization:match("^%s*(%a+)[ \t]+([%w._~+/%-=]+)%s*$")
if not token or scheme:lower() ~= "bearer" then
    return
end

local sha256 = assert(require("resty.sha256"):new())
assert(sha256:update(token))
local hash = require("resty.string").to_hex(sha256:final())
local entry, _, errno = io.open("/run/crapi-bola/" .. (report and "report-" or "") .. hash .. ".block", "r")
if not entry then
    if errno ~= 2 then
        ngx.log(ngx.ERR, "BOLA: erro ao ler o estado de bloqueio: ", errno)
    end
    return
end

local expires = tonumber(entry:read(24))
entry:close()
if expires and ngx.now() * 1000 < expires then
    ngx.log(ngx.NOTICE, "crAPI BOLA: credencial temporariamente bloqueada na rota protegida")
    ngx.header["Cache-Control"] = "no-store"
    return ngx.exit(ngx.HTTP_FORBIDDEN)
end
