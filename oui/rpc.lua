local codec = require "cjson.safe"
local oui = require "oui.rpc"
local endpoint = "unix:/var/run/glinet-discord-voice/panel.sock"
local profiles = __PROFILES__
local engineProfiles = __ENGINE_PROFILES__
local allowedProfiles = {vpn=profiles, direct=profiles, zapret=engineProfiles}
local function authorized(write)
    if not ngx.ctx or type(ngx.ctx.sid) ~= "string" or #ngx.ctx.sid == 0 then return false end
    local site = ngx.var.http_sec_fetch_site
    if site and site ~= "same-origin" then return false end
    local origin = ngx.var.http_origin
    -- HTTP panels can lack Fetch Metadata. A matching Origin on POST suffices.
    if write and not origin and not site then return false end
    if origin then
        local scheme, host = ngx.var.scheme, ngx.var.http_host
        if not host or host == "" or (scheme ~= "http" and scheme ~= "https") then return false end
        local trim = scheme == "http" and ":80$" or ":443$"
        if origin:lower():gsub(trim, "") ~= scheme .. "://" .. host:lower():gsub(trim, "") then return false end
    end
    local session = oui.session()
    return type(session) == "table" and session.aclgroup == "root"
end

local function revision(v)
    return type(v) == "number" and v >= 0 and v % 1 == 0
end

local function request(action, args)
    if not authorized(action ~= "get_status") then return {error="denied"} end
    local invalid = {error="invalid"}
    if type(args) ~= "table" then return invalid end
    local input = {action=action}
    if action == "apply" then
        local types = {enabled="boolean", autostart="boolean", allLAN="boolean", devices="table",
                       revision="number", mode="string", profile="string"}
        for k in pairs(args) do if not types[k] then return invalid end end
        for k, kind in pairs(types) do if type(args[k]) ~= kind then return invalid end end
        local choices = allowedProfiles[args.mode]
        if not choices or not choices[args.profile] then return invalid end
        if not revision(args.revision) or #args.devices > 128 then return invalid end
        for k, mac in pairs(args.devices) do
            if type(k) ~= "number" or k < 1 or k > #args.devices or k % 1 ~= 0 or
               type(mac) ~= "string" or #mac ~= 17 or not mac:match("^%x%x:%x%x:%x%x:%x%x:%x%x:%x%x$") then return invalid end
        end
        input.settings = args
    elseif action == "retry" then
        for k in pairs(args) do if k ~= "revision" then return invalid end end
        if not revision(args.revision) then return invalid end
        input.revision = args.revision
    elseif next(args) then return invalid end
    local line = codec.encode(input)
    if not line or #line > 8000 then return invalid end
    -- Lua 5.1 cjson encodes an empty list as {}. Only this typed field is a list.
    line = line:gsub('"devices":{}', '"devices":[]')
    local socket = ngx.socket.tcp()
    local unavailable = {error="unavailable"}
    socket:settimeout(1000)
    if not socket:connect(endpoint) or not socket:send(line .. "\n") then
        socket:close()
        return unavailable
    end
    socket:settimeout(12000)
    local response = socket:receive("*l")
    socket:close()
    if not response then return unavailable end
    local decoded = codec.decode(response)
    if type(decoded) ~= "table" then return unavailable end
    return decoded
end
return {
    get_status = function(args) return request("get_status", args) end,
    retry = function(args) return request("retry", args) end,
    apply = function(args) return request("apply", args) end
}
