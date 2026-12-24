-- The RPC layer validates types and field names, the daemon rechecks the full schema.
return { get_status = {}, retry = {}, apply = { devices = function(v)
    return type(v) == "table" and #v <= 128
end } }
