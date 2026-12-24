local codec = require "cjson.safe"
local role, sent = "root", nil
package.loaded["oui.rpc"] = {session=function() return {aclgroup=role} end}
ngx = {
    var={scheme="https",http_origin="https://router.test",http_host="router.test:443",http_sec_fetch_site="same-origin"},
    ctx={sid="fixture"},
    socket={tcp=function() return {
        settimeout=function() end, connect=function(_,path) assert(path=="unix:/var/run/glinet-discord-voice/panel.sock"); return true end,
        send=function(_,data) sent=data; return 1 end,
        receive=function() return '{"ok":true}' end,close=function() end
    } end}
}
local rpc=dofile(arg[1])
role="guest"
assert(rpc.get_status({}).error=="denied")
role="root"
ngx.var.http_origin="https://other.test"
assert(rpc.get_status({}).error=="denied")
ngx.var.http_origin="https://router.test"
ngx.var.http_sec_fetch_site="cross-site"
assert(rpc.apply({}).error=="denied")
ngx.var.http_sec_fetch_site=nil
ngx.ctx.sid=""
assert(rpc.get_status({}).error=="denied")
ngx.ctx.sid="test"
assert(rpc.apply({foo="x"}).error=="invalid")
assert(sent==nil)
assert(rpc.get_status({}).ok)
assert(codec.decode(sent).action=="get_status")
local settings={enabled=true,autostart=false,allLAN=true,revision=1,devices={}}
assert(rpc.apply(settings).ok and sent:find('"devices":[]',1,true))
settings.tunnel="wg"
assert(rpc.apply(settings).error=="invalid")
settings.tunnel=nil
settings.devices={"bad"}
assert(rpc.apply(settings).error=="invalid")
settings.devices={"02:00:00:00:00:02"}
settings.allLAN=false
assert(rpc.apply(settings).ok and codec.decode(sent).settings.devices[1]==settings.devices[1])
print("PASS Lua root, origin, methods, schema, empty list")
