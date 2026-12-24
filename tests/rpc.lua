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
local settings={enabled=true,autostart=false,allLAN=true,revision=1,devices={},profile="auto"}
role="guest"
assert(rpc.get_status({}).error=="denied")
assert(rpc.retry({revision=1}).error=="denied")
role="root"
ngx.var.http_origin="https://other.test"
assert(rpc.get_status({}).error=="denied")
assert(rpc.retry({revision=1}).error=="denied")
ngx.var.http_origin="https://router.test"
ngx.var.http_sec_fetch_site="cross-site"
assert(rpc.apply({}).error=="denied")
ngx.var.http_sec_fetch_site=nil
ngx.var.http_origin=nil
assert(rpc.apply(settings).error=="denied")
assert(rpc.retry({revision=1}).error=="denied")
ngx.ctx.sid=""
assert(rpc.get_status({}).error=="denied")
ngx.ctx.sid="test"
assert(sent==nil)
assert(rpc.get_status({}).ok)
assert(codec.decode(sent).action=="get_status")
ngx.var.http_sec_fetch_site="same-origin"
assert(rpc.apply({foo="x"}).error=="invalid")
assert(rpc.retry({revision=1}).ok)
local retried=codec.decode(sent)
assert(retried.action=="retry" and retried.revision==1 and not retried.settings)
sent=nil
for _,bad in ipairs({{}, {revision=-1}, {revision=1.5}, {revision="1"}, {revision=true},
                     {revision=1,allLAN=true},settings}) do
    assert(rpc.retry(bad).error=="invalid")
end
assert(sent==nil)
ngx.var.http_sec_fetch_site=nil
ngx.var.http_origin="https://router.test"
assert(rpc.apply(settings).error=="invalid")
for _,bad in ipairs({"", "awg", "DIRECT", "auto", false, 1, {}}) do
    settings.mode=bad
    assert(rpc.apply(settings).error=="invalid")
end
assert(sent==nil)
settings.mode="vpn"
settings.profile=nil
assert(rpc.apply(settings).error=="invalid")
for _,bad in ipairs({"", "AUTO", "alt11", "ALT1", "ALT11 ", "ALT5\n", "FAKE TLS AUTO ALT3", false, 1, {}}) do
    settings.profile=bad
    assert(rpc.apply(settings).error=="invalid")
end
assert(sent==nil)
settings.profile="auto"
assert(rpc.apply(settings).ok and sent:find('"devices":[]',1,true))
assert(codec.decode(sent).settings.mode=="vpn")
settings.mode="direct"
for _,profile in ipairs({"auto", "GENERAL", "ALT", "ALT5", "ALT12", "ALT13", "ALT14", "FAKE TLS AUTO ALT4"}) do
    settings.profile=profile
    assert(rpc.apply(settings).ok)
    local applied=codec.decode(sent).settings
    assert(applied.mode=="direct" and applied.profile==profile)
end
settings.mode="zapret"
for _,profile in ipairs({"auto", "GENERAL", "ALT", "ALT2", "ALT3", "ALT4", "ALT5", "ALT6", "ALT7",
                         "ALT8", "ALT9", "ALT10", "ALT11", "ALT12", "ALT13", "ALT14", "FAKE TLS AUTO",
                         "FAKE TLS AUTO ALT", "FAKE TLS AUTO ALT2", "FAKE TLS AUTO ALT3", "FAKE TLS AUTO ALT4",
                         "SIMPLE FAKE", "SIMPLE FAKE ALT", "SIMPLE FAKE ALT2", "EXP"}) do
    settings.profile=profile
    assert(rpc.apply(settings).ok)
    local applied=codec.decode(sent).settings
    assert(applied.mode=="zapret" and applied.profile==profile)
end
sent=nil
settings.profile=nil
assert(rpc.apply(settings).error=="invalid")
for _,bad in ipairs({"AUTO", "ALT1", "ALT15", "EXP ", "SIMPLE FAKE ALT3", "FAKE TLS AUTO ALT5",
                     "general.bat", "alt11", "ALT11 ", "", false, 1, {}}) do
    settings.profile=bad
    assert(rpc.apply(settings).error=="invalid")
end
settings.profile="auto"
settings.engine={Discovery="GENERAL"}
assert(rpc.apply(settings).error=="invalid")
settings.engine=nil
settings.profile="ALT11"
for _,bad in ipairs({"direct", "vpn", "zapret2", "ZAPRET", "zapret "}) do
    settings.mode=bad
    assert(rpc.apply(settings).error=="invalid")
end
assert(sent==nil)
settings.mode="zapret"
ngx.var.scheme="http"
ngx.var.http_host="router.test:8080"
assert(rpc.apply(settings).error=="denied")
ngx.var.http_origin="http://router.test:8080"
assert(rpc.retry({revision=1}).ok)
settings.tunnel="wg"
assert(rpc.apply(settings).error=="invalid")
settings.tunnel=nil
settings.devices={"bad"}
assert(rpc.apply(settings).error=="invalid")
settings.devices={"02:00:00:00:00:02"}
settings.allLAN=false
assert(rpc.apply(settings).ok and codec.decode(sent).settings.devices[1]==settings.devices[1])
print("PASS Lua root, origin, isolated retry, modes, profiles, schema, empty list")
