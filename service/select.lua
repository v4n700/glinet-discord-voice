-- Loaded only by the bundled nfqws2 in automatic mode. A worker lives for
-- one verified WAN path and binding set. Six fixed-size records; no disk,
-- external lookups, addresses, payloads or names in the status pipe.
local stages = {}
local requests = {
    Discovery = "discord_ip_discovery", QUIC = "quic_initial", HTTP = "http_req",
    Media = "tls_client_hello", Download = "tls_client_hello", TLS = "tls_client_hello"
}

-- Only match an Initial response for the client's version and connection ID.
-- Retry, version negotiation and unrelated long headers cannot confirm it.
local function initial(p)
    if #p < 24 then return end
    local v = p:sub(2,5)
    local kind = math.floor(p:byte(1)/16)
    if not ((v == "\0\0\0\1" and kind == 12) or
            (v == "\107\51\67\207" and kind == 13)) then return end
    local n = p:byte(6)
    if n > 20 or #p < 7+n then return end
    local m = p:byte(7+n)
    if m > 20 or #p < 7+n+m+19 then return end
    return v, p:sub(7,6+n), p:sub(8+n,7+n+m)
end

local function response(d, stage)
    -- Only a validated reverse tuple, SSRC and response format can be
    -- handed to this queue by the manager for the Discovery profile.
    if stage == "Discovery" then return true end
    if stage == "HTTP" then return d.l7payload == "http_reply" end
    local payload = d.dis.payload or ""
    if stage == "QUIC" then
        local version, destination = initial(payload)
        local conn = d.track.lua_state
        return version and version == conn.dv_version and destination == conn.dv_source
    end
    return d.l7payload == "tls_server_hello" or
        (#payload >= 6 and payload:byte(1)==22 and payload:byte(2)==3 and payload:byte(6)==2)
end

function dv_select(ctx, d)
    orchestrate(ctx, d)
    if not d.track then return VERDICT_PASS end
    local conn = d.track.lua_state
    local now = clock_getfloattime()
    if not d.outgoing then
        local state = stages[conn.dv_stage]
        if state and state.until_time and now < state.until_time and
           state.window == conn.dv_window and response(d,conn.dv_stage) then
            state.until_time = nil
            if conn.dv_stage == "Discovery" then
                io.stdout:write("DV_OK Discovery ", tostring(conn.dv_index), "\n")
                io.stdout:flush()
            end
        end
        return VERDICT_PASS
    end

    local stage = d.arg.stage
    local count = tonumber(d.arg.count)
    if stage == "TLS" and d.l7payload == "http_req" then
        stage, count = "HTTP", tonumber(d.arg.http)
    end
    if d.l7payload ~= requests[stage] then return VERDICT_PASS end
    local state = stages[stage]
    if not state then
        state = {index=1, window=0}
        stages[stage] = state
    end
    -- Do not switch a live TCP connection mid-handshake, including on
    -- retransmissions and replay of a split ClientHello. Discord can
    -- repeat UDP probes on the same socket after a timeout.
    if not conn.dv_index or (d.dis.udp and replay_first(d)) then
        if state.until_time and (now >= state.until_time or now < state.until_time - 3) then
            state.index = state.index % count + 1
            state.until_time = nil
        end
        if not state.until_time then
            state.window = state.window + 1
            state.until_time = now + 3
        end
        conn.dv_stage, conn.dv_window, conn.dv_index = stage, state.window, state.index
        if stage == "QUIC" then
            local version, _, source = initial(d.dis.payload or "")
            conn.dv_version, conn.dv_source = version, source
        end
        if state.reported ~= state.index then
            state.reported = state.index
            io.stdout:write("DV ", stage, " ", tostring(state.index), "\n")
            io.stdout:flush()
        end
    end
    local chosen, verdict = conn.dv_index, VERDICT_PASS
    while true do
        local op = plan_instance_pop(d)
        if not op then return verdict end
        if tonumber(op.arg.strategy) == chosen then
            verdict = plan_instance_execute(d, verdict, op)
        end
    end
end
