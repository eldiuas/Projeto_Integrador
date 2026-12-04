if ngx.var.uri == "/workshop/api/mechanic/mechanic_report" then
    return dofile("/opt/crapi-bola/vehicle-access.lua")
end

-- Chamado na fase de acesso das rotas Community e Workshop, antes do proxy_pass.
if ngx.req.get_method() ~= "POST" then
    return
end

local rules = require("coupon-rules")[ngx.var.uri]
if not rules then
    return
end

ngx.req.read_body()
local body = ngx.req.get_body_data()
if not body then
    local path = ngx.req.get_body_file()
    if not path then
        return
    end

    local file = io.open(path, "rb")
    if file then
        body = file:read("*a")
        file:close()
    end
    if not body then
        ngx.log(ngx.ERR, "crAPI cupons: falha ao ler o corpo da requisição")
        return ngx.exit(ngx.HTTP_SERVICE_UNAVAILABLE)
    end
end

local matched_rule
for _, rule in ipairs(rules) do
    local first, _, err = ngx.re.find(body, rule.pattern, "o")
    if err then
        ngx.log(ngx.ERR, "crAPI cupons: falha na inspeção da regra ", rule.id, ": ", err)
        return ngx.exit(ngx.HTTP_SERVICE_UNAVAILABLE)
    end
    if not first then
        break
    end
    matched_rule = rule.id
end

if matched_rule then
    ngx.log(ngx.WARN, "crapi_coupon_block rule_id=", matched_rule, " path=", ngx.var.uri)
    ngx.header["Cache-Control"] = "no-store"
    return ngx.exit(ngx.HTTP_FORBIDDEN)
end
