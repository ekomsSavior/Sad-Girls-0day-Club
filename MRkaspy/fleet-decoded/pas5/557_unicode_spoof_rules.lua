function SpoofCheckAddress(address)
    if not Context.GetSpoofChecker then return false end
    local spoofChecker = Context:GetSpoofChecker()
    spoofChecker:GetChecks():All(true)
    spoofChecker:SetRestrictionLevel(uspoofing.HIGHLY_RESTRICTIVE)
    local checks = spoofChecker:Check(address)
    return checks:RestrictionLevel() or checks:Invisible() or checks:MixedNumbers()
end

function SpoofCheckFromAddress()
    local hdr, smtp = GetFromEmail()
    return SpoofCheckAddress(hdr) or SpoofCheckAddress(smtp)
end

function SpoofCheckFromAddressDomain()
    local hdr_from_domain = select(3, GetHdrFromEmail())
    local smtp_from_domain = select(3, GetSmtpFromEmail())
    return SpoofCheckAddress(hdr_from_domain) or SpoofCheckAddress(smtp_from_domain)
end

function SpoofCheckSenderAddress()
    return SpoofCheckAddress(eml.sender or '')
end

function SpoofCheckReplyToAddress()
    return SpoofCheckAddress(eml.reply_to or '')
end

function SpoofCheckReplyToAddressDomain()
    return SpoofCheckAddress(eml.reply_to_domain)
end

function BECExploit()
    MessageHeaders:SetIteratorStart()
    local headers = Context:GetHeadersRAW(0)
    if not headers then
        return false
    end

    local _,_,raw_from = string.find(headers, "\nFrom:%s?\r?\n?([^\n]+)")

    if not raw_from then
        return false
    end

    local expl = string.match(raw_from, "=%?[A-Za-z0-9-]+%?Q%?.*=00.*%?=")

    if expl then
        return true
    end

    return false

end



Unicode_spoof_rules = {
    {
        Id = "from_sender_reply_to_address",
        Conditions =
        {
            {CheckOption, option = "UNICODE_SPOOF"},
            {FromList, list="unicode_spoof_exceptions_from", negative=true},
            {BindOr(SpoofCheckFromAddress, BindOr(SpoofCheckSenderAddress, SpoofCheckReplyToAddress))},
        },
        Actions =
        {
            {DoRateAdd, value = 100},
            {DoSetStatus, status = "spam", method = "unicode_spoof"},
        },
    },

    {
        Id = "idn_homograph_silent",
        Conditions =
        {
            {BindOr(SpoofCheckFromAddressDomain, SpoofCheckReplyToAddressDomain)},
        },
        Actions =
        {
            {DoSetInfo, info="{idn_homograph_silent}"},
        },
    },
}


BEC_rules = {
   {
        Id="BEC_bq",
        Conditions={

              {BECExploit},
              {Exception, header='From', regexp=[[@interroll\.com>]]},
              {Exception, header='From', regexp=[[@marport\.com\.tr>]]},

        },
        Actions={
            {DoRateAdd, value = 100},
            {DoSetInfo, info="{BEC_bq_0}"},
            {DoSetInfo, info="BEC_DETECTED"},

        },
    },

    {
        Id="BEC_cont",
        Conditions={
            
            {CategoryMatch, category="Content/BEC/Simple"},
            {HeaderMatch, header='From', regexp=[[\".+@([^>]+)>?[^"]+\"\s*?\t?[^@]+@(?!\1)]]},
            {HeaderMatch, header="Content-Type", regexp=[[(?:mixed|related)]], negative=true},

        },
        Actions={
            {DoSetInfo, info="{BEC_cont}"},
            {DoSetInfo, info="BEC_PROBABLE"},
        },

    },

    {
        Id="BEC_AU_strict", 
        Conditions={
            
            {CategoryMatch, category="Content/Phishing_test/strict"},
            {HeaderMatch, header='From', regexp=[[\".*?@([^>]+)>?[^"]++\"\s*?\t?[^@]++@(?!\1)]]},

        },
        Actions={
            {DoSetInfo, info="{BEC_AU_strict}"},
        },

    },

    {
        Id="BEC_AU_manual", 
        Conditions={
            
            {CategoryMatch, category="Content/Phishing_test/manual"},
            {HeaderMatch, header='From', regexp=[[\".*?@([^>]+)>?[^"]++\"\s*?\t?[^@]++@(?!\1)]]},

        },
        Actions={
            {DoSetInfo, info="{BEC_AU_manual}"},
        },

    },

    {
        Id="BEC_AU_loose", 
        Conditions={
            
            {CategoryMatch, category="Content/Phishing_test/loose"},
            {HeaderMatch, header='From', regexp=[[\".*?@([^>]+)>?[^"]++\"\s*?\t?[^@]++@(?!\1)]]},

        },
        Actions={
            {DoSetInfo, info="{BEC_AU_loose}"},
        },

    },
}

