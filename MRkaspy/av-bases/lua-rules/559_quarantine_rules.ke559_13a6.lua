local quarantine = {}

quarantine.Enabled = function(self)
    return IsEnterpriseApplication() and InRelayList(QuarantineRelaysLetters, GetPCIDFirstLetter)
end

quarantine.GetRequest = function(self)
    return {msgid = GetMessageID(), mailer_name = GetMailerType(), hdr_seq = GetFullHeaderSeq()}
end

local function CheckResponseResult(self)
    return self.context.response and self.context.response.result
end

quarantine.GetRules = function(self, context)
    return {
        {
            Id = "cloud_quarantine",
            Conditions = {
                {CheckResponseResult, context = context},
            },
            Actions = {
                {DoSetInfo, info="{cloud_quarantine}"},
                {DoSetCloudQuarantine},
            },
        },
    }
end

KsnCloudRules.Services.quarantine = quarantine

QuarantineRelaysLetters = nil
