local junk = {}

junk.Enabled = function(self)
    return IsEnterpriseApplication() and InRelayList(JunkRelays)
end

junk.GetRequest = function(self)
    local from_user, from_domain = select(2, GetHdrFromEmail())
    local to_user, to_domain = select(2, GetHdrToEmail())
    return {header_from_user_crc = CrcStr(from_user), header_from_domain = from_domain, to_crc_user = CrcStr(to_user), to_crc_domain = CrcStr(to_domain)}
end

junk.GetRules = function(self, context)
    return {
        {
            Id = "cloud_personal",
            Conditions = {
                {function() return context.response and context.response.result end},
            },
            Actions = {
                {DoSetInfo, info="{cloud_personal}"},
            },
        },
    }
end

KsnCloudRules.Services.junk = junk

JunkRelays = nil
