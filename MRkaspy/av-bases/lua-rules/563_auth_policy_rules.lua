local AuthPolicyRules = {}

AuthPolicyRules.ContextProvider = {}

function AuthPolicyRules:GetContext(name)
    return self.ContextProvider and self.ContextProvider.GetContext and self.ContextProvider:GetContext(name)
end

function AuthPolicyGetContext(name)
    return AuthPolicyRules:GetContext(name)
end

function GetDmarcRules(contextProvider)
    AuthPolicyRules.ContextProvider = contextProvider
    return AuthPolicyRules.DmarcRules
end

function GetSpfRules(contextProvider)
    AuthPolicyRules.ContextProvider = contextProvider
    return AuthPolicyRules.SpfRules
end

local function DmarcTrustedDomainsIndex(self, key)
	while #self > 0 do
		self[self[#self]:lower()] = true -- convert array into map
		table.remove(self)
	end

    return rawget(self, key)
end

if DmarcTrustedDomains then
	setmetatable(DmarcTrustedDomains, {__index = DmarcTrustedDomainsIndex})  
end

function IsDomainDmarcTrusted()
    return DmarcTrustedDomains[GetFromDomain():lower()] ~= nil
end

function IsDomainInDmarcIgnoreList()
    return Table.FindByValue(DmarcIgnoreDomains, GetFromDomain(), CaseInsensitiveCompare) ~= nil
end

local function IsOnlyOneExternalIp()
    return AuthPolicyGetContext("is_only_one_external_ip")
end

local function IsDmarcPassed()
    return AuthPolicyGetContext("dmarc_result") == Dmarc.Status.Passed
end

function IsDmarcFailed()
    return IsOnlyOneExternalIp() and AuthPolicyGetContext("dmarc_result") == Dmarc.Status.Failed or false
end

local function IsPolicyActionRequired()
    local dmarc = AuthPolicyGetContext("dmarc")
    return dmarc and (dmarc:GetDmarcPolicy() == 'reject' or dmarc:GetDmarcPolicy() == 'quarantine')
end

local function DkimSignaturesMissed()
    return AuthPolicyGetContext("dkim_signatures_missed")
end

local function IsBlacklisted()
    return status == "blacklisted"
end

local function IsSpfFailed()
    local spfResult = AuthPolicyGetContext("spf_result")
    return spfResult == SPF_RESULT_FAIL or spfResult == SPF_RESULT_SOFTFAIL
end

local function DoSpfRate()
    local spfResult = AuthPolicyGetContext("spf_result")
    if spfResult == SPF_RESULT_FAIL then
        DoRateAdd{value=45}
    elseif spfResult == SPF_RESULT_SOFTFAIL then
        DoRateAdd{value=15}
    end
    return true
end

local function SetSpfDiagnosticHeader()
    local headerValue = "{spf:"..SpfStatusToDescription(AuthPolicyGetContext("spf_result"))..";mailfrom:" .. tostring(AuthPolicyGetContext("spf_resolved_domain")).."}"
    DoSetInfo{info=headerValue}
    return true
end

function IsFromFreeMailDomain()
    local free_mail_domains = {
        'yandex.ru', 
        'mail.ru',
        'bk.ru',
        'inbox.ru',
        'list.ru',
        'rambler.ru',
        'gmail.com',
    }

    local fromDomain = GetFromDomain()

    return Table.FindByValue(free_mail_domains, fromDomain) ~= nil
end

local mosru_ng_relays = {
    '37D5B8D3-8493-4293-B135-BE382C27CA29',
    '90f90c41-b213-48d7-b1fd-26fb0697e6ef',
    '661c251a-a6c1-4b5f-a2da-283bcfd8431a',
    'fec718ce-1dfc-478b-8b3b-e2141401e6c2',
}

function IsMosRuRelay()
    return InRelayList(mosru_ng_relays)
end

local kas_123_citrt_net_relays = {
    'fb74b801-2388-7ebf-4646-ff8e63a264cf',
    'b4321144-f16f-cbb4-2544-25879b84f00f',
    '42c5f835-ad16-bd8f-2e47-7af3869a00ba',
}

function IsDmarcBlackStrictRelay()
    return InRelayList(kas_123_citrt_net_relays)
end

function FromAndToSameDomain()
    if #eml.to_domain > 0 and #eml.from_domain > 0 then
        local from_success, fromDomain = pcall(ParseOrganizationDomain,eml.from_domain)
        local to_success, toDomain = pcall(ParseOrganizationDomain,eml.to_domain)
        if from_success and to_success then
            return fromDomain == toDomain
        end
    end

    return false
end

function CheckDmarcAfRules(dmarcResult)
    local statusPassed = dmarcResult == Dmarc.Status.Passed and IsDomainDmarcTrusted()
    local statusFailed = dmarcResult == Dmarc.Status.Failed and IsDomainDmarcTrusted()
    DoSetInfo{info=statusPassed and "DmarcAF: passed" or statusFailed and "DmarcAF: failed" or nil}
end

local function HasMessageId(self)
  return self.msgid == GetMessageID()
end

AuthPolicyRules.DmarcRules = {
    {
        Id="dmarc_black",
        Conditions=
        {
            {IsDmarcFailed},
            {IsPolicyActionRequired},
            {BindNot(IsDomainInDmarcIgnoreList)}
        },
        Actions=
        {
            {DoSetInfo, info="{dmarc_black}"},
            {DoRateAdd, value=45},
        }
    },
    {
        Id="dmarc_white",
        Conditions=
        {
            {BindNot(IsNotDeliveryReport)},
            {BindNot(IsBlacklisted)},
            {IsDmarcPassed},
            {IsDomainDmarcTrusted},
        },
        Actions=
        {
            {DoSetStatus, status="trusted", method="dmarc_rule"},
            {DoSetInfo, info="{Dmarc: trusted sender domain}"},
            {AnnulSpamRate},
        }
    },
    {
        Id="silent_dmarc_local_policy_1",
        Conditions=
        {
            {IsDmarcFailed},
            {IsPolicyActionRequired},
            {DkimSignaturesMissed},
        },
        Actions=
        {
            -- {DoSetStatus, status="spam", method="dmarc_rule"},
            {DoSetInfo, info="dmarc_local_policy_1"}
        }
    },
    {
        Id="dmarc_local_policy_2",
        Conditions=
        {
            {IsMosRuRelay},
            {IsFromFreeMailDomain},
            {IsDmarcFailed},
            {IsSpfFailed},
            {DkimSignaturesMissed},
        },
        Actions=
        {
            {DoSetSpamRate},
            {DoSetStatus, status="spam", method="dmarc_rule"},
            {DoSetInfo, info="dmarc_local_policy_2"}
        }
    },
    {
        Id="dmarc_passed_eternal",
        Conditions=
        {
            {HasMessageId, msgid=" <11E10EC5C2604605A029C3156F0E167F@kaspersky.com>"},
            {IsDmarcPassed},
        },
        Actions=
        {
            {DoSetInfo, info="{dmarc_passed_eternal}"},
        },
    },
    {
        Id="dmarc_failed_eternal",
        Conditions=
        {
            {HasMessageId, msgid=" <11E10EC5C2604605A029C3156F0E167F@kaspersky.com>"},
            {IsDmarcFailed},
        },
        Actions=
        {
            {DoSetInfo, info="{dmarc_failed_eternal}"},
        },
    },
}

AuthPolicyRules.SpfRules = {
    {
        Id="spf",
        Conditions=
        {
            {IsOnlyOneExternalIp},
            {HasHeader, negative="yes", header="List-Id"},
            {IsSpfFailed}
        },
        Actions=
        {
            {DoSetInfo, info="{spf_failed}"},
            {DoSpfRate},
            {SetSpfDiagnosticHeader},
        }
    },

    {
        Id="bec_spf",
        Conditions=
        {

            {IsOnlyOneExternalIp},
            {HasHeader, negative="yes", header="List-Id"},
            {FromAndToSameDomain},
            {IsSpfFailed}
        },
        Actions=
        {
            {DoSetInfo, info="{bec_spf}"},
            {DoSetInfo, info="BEC_PROBABLE"},
            --{DoSpfRate},
            --{SetSpfDiagnosticHeader},
        }
    },

    {
        Id="spf_failed_eternal",
        Conditions=
        {
            {HasMessageId, msgid=" <11E10EC5C2604605A029C3156F0E167F@kaspersky.com>"},
            {IsSpfFailed},
        },
        Actions=
        {
            {DoSetInfo, info="{spf_failed_eternal}"},
        },
    },
}
