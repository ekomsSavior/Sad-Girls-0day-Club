function ParseFromDomain(rfc5322From)
    local flags = rex_pcre.flags().UTF8 + (rex_pcre.flags().UCP or 0)
    local success, domain = pcall(rex_pcre.match, rfc5322From, [[[\w%.!#$&'*+\/=?^`{|}~\\-]+@\K[\pL\d.-]+(?=>?\s*$)]], nil, flags)
    if not success or not domain then
        return ''
    end
    return domain:gsub('%.$', '')
end

function GetFirstHeaderValue(header)
    MessageHeaders:SetIteratorStart()
    local first_header = MessageHeaders:GetHeaderValue(header)
    return first_header
end

function GetFromDomain()
    local fromDomain = nil
    for hdrFrom in GetHeaderValue("From") do
        if fromDomain ~= nil then
            return ''
        end

        fromDomain = ParseFromDomain(hdrFrom)
    end
    return fromDomain or ''
end

function GetFromDomainRfc5322()
    local fromDomain = nil
    for hdrFrom in GetHeaderValue("From", nil, KasCodePage.UTF8) do
        if fromDomain ~= nil then
            return ''
        end

        fromDomain = ParseRfc5322FromDomain(hdrFrom)
    end
    return fromDomain or ''
end

function GetFromOrganizationDomain()
    local fromDomain = GetFromDomain()
    if fromDomain ~= '' then
        local success, orgDomain = pcall(ParseOrganizationDomain,fromDomain)
        if success then 
            return orgDomain
        end
    end
    return fromDomain
end

function HasFromDomainValidTld()
    local success = pcall(ParseOrganizationDomain, GetFromDomain())
    return success
end

function GetFromUserCrc()
    return CrcStr((select(2, GetHdrFromEmail())))
end

function GetToUserCrc()
    local to_user, to_domain = select(2, GetHdrToEmail())
    return CrcStr(to_user)
end

function GetToUserDomainCrc()
    local to_user, to_domain = select(2, GetHdrToEmail())
    return CrcStr(to_domain)
end

function ParseDomainFromMailFrom(mailFrom)
    if not mailFrom then
        return ''
    end

    local index = string.find(mailFrom, '@')
    if not index then
        return ''
    end

    return (string.sub(mailFrom, index + 1) or ''):gsub('%.$', '')
end

function IsRfc2822LineEndings()
    local header = Context:GetHeadersRAW(0)
    if not header then
        return false
    end
    return string.find(header, "\r\n") ~= nil
end

local function GetExternalIps()
    local externalReceivedes = Table.Unique(GetExternalIpsStrings())
    local ipFrom = GetIpFrom()
    if ipFrom and not Table.FindByValue(externalReceivedes, ipFrom) then
        table.insert(externalReceivedes, ipFrom)
    end
    return externalReceivedes
end

local function IsOnlyOneExternalIp()

    -- check if the only external ip in Received records
    local externalIps = GetExternalIps()
    
    -- if not then it isn't border MTA
    if #externalIps ~= 1 then return false end
    
    -- check if envelope ip-from is set - and if so - it must be equal to that external ip
    local envelopeIp = GetIpFrom()
    local theOnlyExtIp = externalIps[1]
    return envelopeIp == theOnlyExtIp
end

local function IsBorderMTAMode()
    -- if option is set then we trust the value
    if option.MTA_IS_ON_EDGE == true then return true end

    -- or if only one external ip in relays
    return IsOnlyOneExternalIp()
end

StopOnWhitelisted = {
    GroupStart = function()
        return status == 'trusted' or status == 'blacklisted'
            or status == 'spam' and not IsDomainDmarcTrusted()
    end,

    RuleFinish = function() 
        return false 
    end,

    GroupFinish = function(current_method)
        if status == 'not_detected' and spam_rate >= spam_weight_threshold[option.SPAM_RATE_LIMIT] then
            status = 'spam'
            method='multiple'
            return true
        end

        return false
    end,
}

-- for global use
Dkim_Features = { IsReady = function () return false end, Signatures = function () return {} end }

local function FillDkimFeatures(sigs)
    Dkim_Features.IsReady = function () return true end
    local signatures = {}
    for _,sig in pairs(sigs) do
        TraceSignatureMessage(KAS_LOG_LEVEL.INFO, '[Dmarc] ', sig)
        table.insert(signatures, { Domain = (sig.Domain or '') , Status = (sig.Status or '') , Selector = (sig.Selector or '') , SelectorValue = (sig.SelectorValue or '') })
    end
    Dkim_Features.Signatures = function () return signatures end
end

local function DkimSignaturesMissed()

    local res = false
    local sigs = Dkim_Features.Signatures()

    if sigs ~= nil then
        res = #sigs == 0
    end

    return res
end

-- Interface for all rule groups with context and dynamic initialization
AdvancedRulesBase={
    Context = {},

-- public:
    -- GetRules() = 0;
    -- GetName() = 0;
}

-- protected
function AdvancedRulesBase:SetContext(name, value)
    self.Context[name] = value
end

function AdvancedRulesBase:GetContext(name)
    return self.Context[name]
end

function AdvancedRulesBase:ResetContext()
    EmptyTable(self.Context)
end

-- AdvancedRulesBase
local function AuthRulesIndex(self, key)
    if key == "DmarcRules" then
        return GetDmarcRules(self)
    elseif key == "SpfRules" then
        return GetSpfRules(self)
    end
end

AsyncDnsRules = {}
setmetatable(AsyncDnsRules, {__index = setmetatable(Table.DeepCopy(AdvancedRulesBase), {__index = AuthRulesIndex})})

-- private

UseAuthPolicyMethods = true

function AsyncDnsRules:GetFromDomain()
    local result = self:GetContext("from_domain")
    if not result then
        for hdrFrom in GetHeaderValue("From", nil, KasCodePage.UTF8) do
            if result ~= nil then
                result = ''
                break
            end
            result = ParseFromDomain(hdrFrom)
        end
        result = result or ''
        self:SetContext("from_domain", result)
    end
    return result
end

function AsyncDnsRules:IsAuthPolicyReady()
    if not UseAuthPolicyMethods then
        Context:Logger(KAS_LOG_LEVEL.INFO, "[Dmarc] Auth methods globaly disabled")
        return false
    end

    if not IsEngine554Plus() then
        Context:Logger(KAS_LOG_LEVEL.INFO, "[Dmarc] is fully supported in engine 5.5.4 plus")
        return false
    end

    return true
end


function AsyncDnsRules:IsDnsAvailable()
    if not IsEngine553Plus() then
        Context:Logger(KAS_LOG_LEVEL.INFO, "[Dmarc] async dns rules supported in 553 plus")
        return false
    end

    if not IsTimeUtilsSupported() then
        Context:Logger(KAS_LOG_LEVEL.INFO, "[Dmarc] time utils are not supported in this engine version")
        return false
    end

    if not IsAsyncResolverSupported() then
        Context:Logger(KAS_LOG_LEVEL.INFO, "[Dmarc] async resolver is not provided")
        return false
    end

    if not IsDnsEnabled() then
        Context:Logger(KAS_LOG_LEVEL.INFO, "[Dmarc] dns is disabled")
        return false
    end

    return true
end

function AsyncDnsRules:IsDnsReady()
    if GetTimeoutProcessor():IsTemporaryDisabled(DNS_based_rules) then
        Context:Logger(KAS_LOG_LEVEL.INFO, "[Dmarc] dns rules temporary disabled")
        return false
    end

    if GetTimeoutProcessor():GetRemainingTime(DNS_based_rules) == 0 then
        Context:Logger(KAS_LOG_LEVEL.INFO, "[Dmarc] no dns timeout time left to resolve")
        return false
    end

    return true
end

function SpfStatusToDescription(status)
    local statusToDescr = {}
    statusToDescr[SPF_RESULT_INVALID] = 'internal_error'
    statusToDescr[SPF_RESULT_PASS] = 'pass'
    statusToDescr[SPF_RESULT_FAIL] = 'fail'
    statusToDescr[SPF_RESULT_SOFTFAIL] = 'softfail'
    statusToDescr[SPF_RESULT_NEUTRAL] = 'neutral'
    statusToDescr[SPF_RESULT_PERMERROR] = 'perm_error'
    statusToDescr[SPF_RESULT_TEMPERROR] = 'tmp_error'
    statusToDescr[SPF_RESULT_NONE] = 'none'
    return statusToDescr[status] or statusToDescr[SPF_RESULT_INVALID]
end

local function SpfStatusToRfc7001(status)
    local statusToRfc7001 = {}
    statusToRfc7001[SPF_RESULT_INVALID] = 'none'
    statusToRfc7001[SPF_RESULT_PASS] = 'pass'
    statusToRfc7001[SPF_RESULT_FAIL] = 'fail'
    statusToRfc7001[SPF_RESULT_SOFTFAIL] = 'softfail'
    statusToRfc7001[SPF_RESULT_NEUTRAL] = 'neutral'
    statusToRfc7001[SPF_RESULT_PERMERROR] = 'permerror'
    statusToRfc7001[SPF_RESULT_TEMPERROR] = 'temperror'
    statusToRfc7001[SPF_RESULT_NONE] = 'none'
    local result =  statusToRfc7001[status] or statusToRfc7001[SPF_RESULT_INVALID]
    Context:Logger(KAS_LOG_LEVEL.DEBUG, "[SpfStatusToRfc7001] spf code: " .. SpfStatusToDescription(status) .. " mapped to status rfc7001: " .. result)
    return result
end

function AsyncDnsRules:SetSpfAlignment(spfResolvedDomain)
    local from_domain = spfResolvedDomain ~= "" and self:GetFromDomain() or ""
    if from_domain ~= "" then
        self:SetContext("spf_alignment", CheckAlignment(spfResolvedDomain, from_domain) or "none")
    end
end

function AsyncDnsRules:SpfResolve(timeout, statWriter)
    if not IsSpfSupported() then
        Context:Logger(KAS_LOG_LEVEL.INFO, "[SPF] spf is not supported")
        statWriter:PushInt("spf_supp", 1)
        return nil
    end

    if not IsSpfEnabled() then
        Context:Logger(KAS_LOG_LEVEL.INFO, "[SPF] spf is not enabled")
        statWriter:PushInt("spf_en", 1)
        return nil
    end

    Context:Logger(KAS_LOG_LEVEL.INFO, "[SPF] called with timeout : " .. tostring(timeout))

    local ipStr = Context:GetAttribute(attrs.MAIL_ATTR_CLIENT_ADDR)
    local ip = extractIpFromString(nil, ipStr)
    if not ip then
        Context:Logger(KAS_LOG_LEVEL.INFO, "[SPF] no ip address is set")
        statWriter:PushInt("no_ip", 1)
        return nil
    end

    if IsIpSpecial(ip) then
        Context:Logger(KAS_LOG_LEVEL.WARNING, "[SPF] local ip address is set. Spf is automatically disabled. Spf should work only at the border of you network")
        statWriter:PushInt("loc_ip", 1)
        return nil
    end
    Context:Logger(KAS_LOG_LEVEL.INFO, "[SpfResolve] ip: " .. ipStr)
    self:SetContext("env_ip", ipStr)

    local mailFrom = Context:GetAttribute(attrs.MAIL_ATTR_MAIL_FROM) or ''
    local mailFromDomain = ParseDomainFromMailFrom(mailFrom)
    local helo = Context:GetAttribute(attrs.MAIL_ATTR_HELO_NAME) or ''

    if mailFromDomain == '' then
        Context:Logger(KAS_LOG_LEVEL.INFO, "[SpfResolve] mail from empty or not set")
        statWriter:PushInt("no_mfrom", 1)
    end

    -- rfc7208 2.6.1: A result of "none" means either (a) no syntactically valid DNS domain
    -- name was extracted from the SMTP session that could be used as the
    -- one to be authorized, or (b) ...
    local result = SPF_RESULT_NONE
    local spfResolvedDomain = mailFromDomain ~= '' and mailFromDomain or helo
    if mailFromDomain == '' and helo == '' then
        Context:Logger(KAS_LOG_LEVEL.INFO, "[SpfResolve] Both mail_from and helo are empty or not set. Set spf vedrict to none.")
    else
        Context:Logger(KAS_LOG_LEVEL.INFO, "[SpfResolve] mailFrom : " .. mailFrom .. " helo : " .. helo )
        result = Context:ResolveSpf(ipStr, mailFrom, helo, timeout)
        spfResolvedDomain = Context.GetSpfResolvedDomain and Context:GetSpfResolvedDomain() ~= '' and Context:GetSpfResolvedDomain() or spfResolvedDomain
    end

    Context:Logger(KAS_LOG_LEVEL.INFO, "[SpfResolve] spfResolvedDomain : " .. spfResolvedDomain .. " result of check : " .. SpfStatusToDescription(result))
    self:SetContext("spf_result", result)
    statWriter:PushInt("spf_result", result)
    self:SetContext("spf_resolved_domain", spfResolvedDomain)
    self:SetSpfAlignment(spfResolvedDomain)
    return result
end

function AsyncDnsRules:DkimSchedule(resolver, statWriter)
    if not IsDkimSupported()then
        Context:Logger(KAS_LOG_LEVEL.INFO, "[Dmarc] dkim is not supported")
        statWriter:PushInt("dkim_supp", 1)
        return nil
    end

    if not IsDkimEnabled() then
        Context:Logger(KAS_LOG_LEVEL.INFO, "[Dmarc] dkim is not enabled")
        statWriter:PushInt("dkim_en", 1)
        return nil
    end

    if not IsRfc2822LineEndings() then
        Context:Logger(KAS_LOG_LEVEL.WARNING, "[Dmarc] mime has not Rfc2822-canonical line endings. It may be caused by old version of receiver MTA")
        statWriter:PushInt("endings", 1)
        return nil
    end

    local dkim = DkimVerifier.Create()
    self:SetContext("dkim", dkim)
    return dkim:Schedule(DkimParser, resolver)
end

function AsyncDnsRules:DmarcResolve(spfResult, signatures, resolver, statWriter)
    if not spfResult then
        Context:Logger(KAS_LOG_LEVEL.INFO, "[Dmarc] spf result is unavailable")
        return nil
    end

    if not signatures then
        Context:Logger(KAS_LOG_LEVEL.INFO, "[Dmarc] no dkim signatures results available")
        return nil
    end

    local fromDomain = self:GetFromDomain()
    if fromDomain == '' then
        Context:Logger(KAS_LOG_LEVEL.INFO, "[Dmarc] there is no domain in from header")
        statWriter:PushInt("no_from", 1)
        return nil
    end

    local dmarc = DmarcVerifier.Create()
    self:SetContext("dmarc", dmarc)
    dmarc:Schedule(fromDomain, signatures, resolver, statWriter)

    resolver:Resolve()

    local dmarcResult = dmarc:GetDmarcVerdict(self:GetContext("spf_resolved_domain"), spfResult)
    self:SetContext("dmarc_result", dmarcResult)
    local dmarc_policy = dmarc:GetDmarcPolicy() or ""
    self:SetContext("dmarc_policy", dmarc_policy ~= "" and dmarc_policy or nil)
    self:SetContext("dmarc_aligned_signatures", dmarc:GetAlignedSignatures())
    if dmarcResult == Dmarc.Status.Failed then
        local smtpfrom = self:GetContext("spf_resolved_domain")
        statWriter:PushStr("smtpfrom", smtpfrom ~= "" and smtpfrom or "no")
        statWriter:PushStr("hdrfrom", fromDomain)
    end
    return dmarcResult
end

local function HasSignatureLegacyUnknownStatus(signatures)
    local legacy_unknown_status = {
        [Dkim.DKIM_SELECTOR_INVALID] = true,
        [Dkim.DKIM_SELECTOR_PUBLIC_KEY_INVALID] = true,
        [Dkim.DKIM_SELECTOR_ALGORITHM_MISMATCH] = true,
    }

    return not not Table.FindByValue(signatures, nil, function(sig) return legacy_unknown_status[sig.Status] end)
end

function AsyncDnsRules:DoInitPolicy(spfResult, dmarcResult)
    if not spfResult then
        Context:Logger(KAS_LOG_LEVEL.INFO, "[DoInitPolicy] spf result is unavailable, no policy applied")
        return nil
    end

    if self:GetContext("spf_resolved_domain") == "" then
        Context:Logger(KAS_LOG_LEVEL.INFO, "[DoInitPolicy] spf domain is empty, no policy applied")
        return nil
    end

    if dmarcResult == Dmarc.Status.Failed and HasSignatureLegacyUnknownStatus(self:GetContext("dmarc_aligned_signatures") or {}) then
        Context:Logger(KAS_LOG_LEVEL.INFO, "[DoInitPolicy] dmarc fail but dkim has legacy unknown status, spf policy applied")
        return "spf"
    end

    if dmarcResult == Dmarc.Status.Passed or dmarcResult == Dmarc.Status.Failed then
        Context:Logger(KAS_LOG_LEVEL.INFO, "[DoInitPolicy] dmarc policy applied")
        return "dmarc"
    end

    Context:Logger(KAS_LOG_LEVEL.INFO, "[DoInitPolicy] spf policy applied")
    return "spf"
end

function CreateResolver(timeout)
    local resolver = {}
    resolver.timeout = timeout
    resolver.requests = {}
    resolver.AddRequest = function(self, request, reqtype, reqcallback)
        table.insert(self.requests, {domain = request, type = reqtype, callback = reqcallback})
    end
    resolver.Resolve = function(self)
        if #self.requests == 0 then
            return
        end
        for _,request in pairs(self.requests) do
            local err = Resolver:AddRequest(request.domain, request.type, request.callback)
            if err ~= DnsResolver.Good then
                Context:Logger(KAS_LOG_LEVEL.ERROR, 'Resolver: AddRequest returned error code : ' .. tostring(err) .. ' ' .. tostring(request.domain) .. ' ' .. tostring(request.type) .. ' ' .. tostring(request.callback))
            end
        end
        self.requests = {}
        Resolver:Resolve(self.timeout)
    end
    
    return resolver
end

local function DkimStatusToDescription(status)
    local statusToDescr = {}
    statusToDescr[Dkim.DKIM_SUCCESS_BUT_EXTRA] = 'success_but_extra'
    statusToDescr[Dkim.DKIM_SUCCESS] = 'success'
    statusToDescr[Dkim.DKIM_BAD_SYNTAX] = 'bad_signature_syntax'
    statusToDescr[Dkim.DKIM_SIGNATURE_BAD] = 'bad_rsa'
    statusToDescr[Dkim.DKIM_SIGNATURE_BAD_BUT_TESTING] = 'bad_rsa_testing'
    statusToDescr[Dkim.DKIM_SIGNATURE_EXPIRED] = 'signature_expired'
    statusToDescr[Dkim.DKIM_SELECTOR_INVALID] = 'selector_syntax_wrong'
    statusToDescr[Dkim.DKIM_SELECTOR_GRANULARITY_MISMATCH] = 'granularity_mismatch'
    statusToDescr[Dkim.DKIM_SELECTOR_KEY_REVOKED] = 'key_revoked'
    statusToDescr[Dkim.DKIM_SELECTOR_DOMAIN_NAME_TOO_LONG] = 'selector_domain_too_long'
    statusToDescr[Dkim.DKIM_SELECTOR_DNS_TEMP_FAILURE] = 'dns_tmp_failure'
    statusToDescr[Dkim.DKIM_SELECTOR_DNS_PERM_FAILURE] = 'dns_perm_failure'
    statusToDescr[Dkim.DKIM_SELECTOR_PUBLIC_KEY_INVALID] = 'public_key_invalid'
    statusToDescr[Dkim.DKIM_BODY_HASH_MISMATCH] = 'hash_mismatch'
    statusToDescr[Dkim.DKIM_SELECTOR_ALGORITHM_MISMATCH] = 'selector_algorithm_mismatch'
    statusToDescr[Dkim.DKIM_STAT_INCOMPAT] = 'version_incompatible'
    statusToDescr[Dkim.DKIM_UNSIGNED_FROM] = 'unsigned_from'
    statusToDescr[Dkim.DKIM_MAX_ERROR] = 'internal_error'
    return statusToDescr[status] or statusToDescr[Dkim.DKIM_MAX_ERROR]
end

local function DkimStatusToRfc7001(status)
    local statusToRfc7001 = {}
    statusToRfc7001[Dkim.DKIM_SUCCESS_BUT_EXTRA] = 'pass'
    statusToRfc7001[Dkim.DKIM_SUCCESS] = 'pass'
    statusToRfc7001[Dkim.DKIM_BAD_SYNTAX] = 'neutral'
    statusToRfc7001[Dkim.DKIM_SIGNATURE_BAD] = 'fail'
    statusToRfc7001[Dkim.DKIM_SIGNATURE_BAD_BUT_TESTING] = 'neutral'
    statusToRfc7001[Dkim.DKIM_SIGNATURE_EXPIRED] = 'neutral'
    statusToRfc7001[Dkim.DKIM_SELECTOR_INVALID] = 'permerror'
    statusToRfc7001[Dkim.DKIM_SELECTOR_GRANULARITY_MISMATCH] = 'permerror'
    statusToRfc7001[Dkim.DKIM_SELECTOR_KEY_REVOKED] = 'permerror'
    statusToRfc7001[Dkim.DKIM_SELECTOR_DOMAIN_NAME_TOO_LONG] = 'neutral'
    statusToRfc7001[Dkim.DKIM_SELECTOR_DNS_TEMP_FAILURE] = 'temperror'
    statusToRfc7001[Dkim.DKIM_SELECTOR_DNS_PERM_FAILURE] = 'permerror'
    statusToRfc7001[Dkim.DKIM_SELECTOR_PUBLIC_KEY_INVALID] = 'permerror'
    statusToRfc7001[Dkim.DKIM_BODY_HASH_MISMATCH] = 'fail'
    statusToRfc7001[Dkim.DKIM_SELECTOR_ALGORITHM_MISMATCH] = 'permerror'
    statusToRfc7001[Dkim.DKIM_STAT_INCOMPAT] = 'permerror'
    statusToRfc7001[Dkim.DKIM_UNSIGNED_FROM] = 'permerror'
    statusToRfc7001[Dkim.DKIM_MAX_ERROR] = 'permerror'

    local result = statusToRfc7001[status] or statusToRfc7001[Dkim.DKIM_MAX_ERROR]
    Context:Logger(KAS_LOG_LEVEL.DEBUG, "[DkimStatusToRfc7001] dkim code: " .. DkimStatusToDescription(status) .. " mapped to status rfc7001: " .. result)
    return result
end

local function SetAuthHeader()
    local authHeaders = {}
    local dmarc_result = AsyncDnsRules:GetContext("dmarc_result")
    if dmarc_result ~= nil and dmarc_result ~= Dmarc.Status.Unknown then
        local dmarcAuth = 'dmarc=' .. DmarcStatusToText(dmarc_result) .. ' header.from=' .. AsyncDnsRules:GetFromDomain()
        if dmarc_result == Dmarc.Status.Passed or dmarc_result == Dmarc.Status.Failed then
            local dmarc = AsyncDnsRules:GetContext("dmarc")
            dmarcAuth = dmarcAuth .. ' policy=' .. dmarc:GetDmarcPolicy()
        end
        table.insert(authHeaders, dmarcAuth)
    end

    local spf_result = AsyncDnsRules:GetContext("spf_result")
    if spf_result ~= nil then
        local spfStatusReport = 'spf=' .. SpfStatusToRfc7001(spf_result)
        local spfResolvedDomain = AsyncDnsRules:GetContext("spf_resolved_domain") or ''
        local smtpDomains = spfResolvedDomain ~= '' and ' smtp.mailfrom=' .. spfResolvedDomain or ''
        table.insert(authHeaders, spfStatusReport .. smtpDomains)
    end

    local dkim = AsyncDnsRules:GetContext("dkim")
    if dkim ~= nil then
        for _,sig in pairs(dkim:GetSignaturesInfos()) do
            table.insert(authHeaders, 'dkim=' .. DkimStatusToRfc7001(sig.Status) .. ' header.d=' .. sig.Domain)
        end

        if IsTableEmpty(dkim:GetSignaturesInfos()) then
            table.insert(authHeaders, 'dkim=none')
        end
    end

    local headerValue = table.concat(authHeaders, ';')
    if headerValue == '' then
        return
    end

    DoSetAuthHeader(headerValue)
end

local function SetAuthDomainHeaders()
    local dnsHeuristics = AsyncDnsRules:GetContext("dnsHeuristics")
    if option.DNS_CHECK_HELO and dnsHeuristics:IsHeloMxNotInDns() and dnsHeuristics:IsHeloANotInDns() then
        DoSetInfo{info = "HeloNotInDNS"}
    end
    if option.DNS_CHECK_FROM and dnsHeuristics:IsMailFromNotInDns() then
        DoSetInfo{info = "MailFromMxNotInDNS"}
    end
end

function AsyncDnsRules:InitAuth(resolver)
    local statWriter = CreateStatisticWriter()

    local spfResult = self:SpfResolve(math.floor(GetTimeoutProcessor():GetRemainingTime(DNS_based_rules)/2), statWriter)

    local signatures = self:DkimSchedule(resolver, statWriter)

    local dmarcResult = self:DmarcResolve(spfResult, signatures, resolver, statWriter)
    resolver:Resolve()

    FillDkimFeatures(signatures or {})
    self:SetContext("dkim_signatures_missed", DkimSignaturesMissed())
    self:SetContext("is_only_one_external_ip", IsOnlyOneExternalIp())

    GetStatistic():PushFields(statWriter)

    return self:DoInitPolicy(spfResult, dmarcResult)
end

function AsyncDnsRules:Init(resolver, flags)
    local dnsHeuristics = DnsBasedHeuristics.Create(resolver)
    self:SetContext("dnsHeuristics", dnsHeuristics)

    local helo = Context:GetAttribute(attrs.MAIL_ATTR_HELO_NAME) or ''
    local heloMatchesSmtpFrom = eml.smtp_from_domain:lower() == helo:lower()

    if flags.ReverseDnsStatus then
        dnsHeuristics:ScheduleIpFromCheck()
    end

    if flags.MailFromMxStatus then
        dnsHeuristics:ScheduleMailFromCheck()
    end

    if flags.HeloMxStatus and not heloMatchesSmtpFrom then
        dnsHeuristics:ScheduleHeloMxCheck()
    end

    if flags.HeloAStatus then
        dnsHeuristics:ScheduleHeloACheck()
    end

    local ret
    if flags.RunAuth then
        ret = self:InitAuth(resolver)
    end
    resolver:Resolve()

    if heloMatchesSmtpFrom then
        dnsHeuristics.HeloMxStatus = dnsHeuristics.MailFromMxStatus
    end

    return ret
end

-- input {{hash=,data=,code=},...}
function FormatReputationListsHeader(lists)
    local hashToCodes = {}
    for _,v in pairs(lists) do
        if v.hash and not hashToCodes[v.hash] then
            hashToCodes[v.hash] = {}
        end
        hashToCodes[v.hash][v.code] = true
    end

    local res = ''
    for hash,codes in pairs(hashToCodes) do
        local codesStr = ''
        for code,_ in pairs(codes) do
            if codesStr ~= '' then
                codesStr = codesStr .. ','
            end

            codesStr = codesStr .. (string.match(code, '127.(.+)') or '')
        end

        if codesStr ~= '' then
            if res ~= '' then
                res = res .. ';'
            end

            res = res .. hash .. ':' .. codesStr
        end
    end
    return res
end

function SetReputationListsHeader(lists)
    local formattedHeader = FormatReputationListsHeader(lists)
    if formattedHeader ~= '' then
        DoSetInfo{info=formattedHeader}
    end
end

ForceReputation = true

function IsPermittedReputationUser()
    return ForceReputation
end

local function AmIGuineaPig()
    local usersToDomains = {
        '@cyramed.com',
        '@myagworks.com',
        '@rosesnm.com',
        '@fmcconnell.com',
        '@careinitiatives.org',
        '@gpco.com',
    }
    for _,v in pairs(usersToDomains) do
        if string.find(GetHeaderValue('To')() or '', v) ~= nil then
            return true
        end
    end

    return false
end

function AsyncDnsRules:InitReputation(resolver)
    if not IsPermittedReputationUser() then
        return {}
    end

    if GetCloudTransportType() ~= 'ksn' or not IsCloudVerdict() then
        return {}
    end

    local reputation = ReputationResolver.Create(true, IsDnsblEnabled(), ReputationZone, resolver)
    if AmIGuineaPig() then
        reputation:SchedulePreparation()
    end

    Context:Logger(KAS_LOG_LEVEL.DEBUG, 'Reputation : is scheduled')
    self:SetContext("reputation", reputation)
end

function AsyncDnsRules:GetAuthPolicyRules(resolver)
    local rules = {}
    if not self:IsAuthPolicyReady() then
        return {}
    end

    rules = Table.UnionAll(rules, AsyncDnsRules.Common)
    local availableAuth = self:Init(resolver, {
        RunAuth          = true,
        ReverseDnsStatus = true,
        MailFromMxStatus = true,
        HeloMxStatus     = option.DNS_CHECK_HELO,
        HeloAStatus      = option.DNS_CHECK_HELO,
    })
    if AuthLocalPolicy3Enabled() then
        rules = Table.UnionAll(rules, AsyncDnsRules.LocalPolicy3)
    end
    if availableAuth == "dmarc" then
        rules = Table.UnionAll(rules, AsyncDnsRules.DmarcRules)
    elseif availableAuth == "spf" then
        rules = Table.UnionAll(rules, AsyncDnsRules.SpfRules)
    end

    SetAuthHeader()
    SetAuthDomainHeaders();

    return rules
end

function AsyncDnsRules:ReportTempError(RunAuth)
    Context:Logger(KAS_LOG_LEVEL.DEBUG, "ReportTempError : DNS isn't ready. Reporting temperror for methods.")
    if RunAuth then
        if IsSpfSupported() and IsSpfEnabled() then 
            local mailFrom = Context:GetAttribute(attrs.MAIL_ATTR_MAIL_FROM) or ''
            local mailFromDomain = ParseDomainFromMailFrom(mailFrom)
            local helo = Context:GetAttribute(attrs.MAIL_ATTR_HELO_NAME) or ''
            self:SetContext("spf_resolved_domain", mailFromDomain ~= '' and mailFromDomain or helo)
            Context:Logger(KAS_LOG_LEVEL.DEBUG, 'ReportTempError : reporting SPF temperror explicitly')
            self:SetContext('spf_result',SPF_RESULT_TEMPERROR)
        end

        if IsDkimSupported() and IsDkimEnabled() then
            Context:Logger(KAS_LOG_LEVEL.DEBUG, 'ReportTempError : reporting Dkim temperror explicitly')
            local dkim = DkimVerifier:Create()
            local signaturesIterator = DkimParser:GetResults()
            local signature = signaturesIterator:GetNext()
            while signature do
                local sig_info = {}
                sig_info.Status = Dkim.DKIM_SELECTOR_DNS_TEMP_FAILURE
                sig_info.Domain = signature:GetDomain()
                sig_info.Signature= ''
                sig_info.Selector = ''
                table.insert(dkim:GetSignaturesInfos(),sig_info)
                signature = signaturesIterator:GetNext()
            end
            self:SetContext("dkim",dkim)
        end

        -- if Spf and Dkim are enabled then Dmarc is assumed enabled too
        if IsSpfSupported() and IsSpfEnabled() and IsDkimSupported() and IsDkimEnabled() then
            Context:Logger(KAS_LOG_LEVEL.DEBUG, 'ReportTempError : reporting DMARC temperror explicitly')
            self:SetContext("dmarc_result",Dmarc.Status.TmpError)
        end

        SetAuthHeader()
    end
end

-- public
function AsyncDnsRules:GetRules()
    self:ResetContext()

    local rules = {}

    if self:IsDnsAvailable() then 
        if not self:IsDnsReady() then
            self:ReportTempError(true)
        else
            local resolver = CreateResolver(math.floor(GetTimeoutProcessor():GetRemainingTime(DNS_based_rules)/2))
            self:InitReputation(resolver)

            rules = self:GetAuthPolicyRules(resolver)
            resolver:Resolve()
            CheckDmarcAfRules(IsBorderMTAMode() and self:GetContext("dmarc_result") or nil)
        end
    end

    return rules
end

function AsyncDnsRules:GetName()
    return "AsyncDnsRules"
end

function AsyncDnsRules:GetWorkflow()
    return StopOnWhitelisted
end

function AsyncDnsRules:RunAuth()
    if next(self.Context) ~= nil
    or not self:IsDnsAvailable()
    or not self:IsAuthPolicyReady() then
        return
    end

    if not self:IsDnsReady() then
        self:ReportTempError(option.NO_SKIP_AUTH)
    else
        local resolver = CreateResolver(math.floor(GetTimeoutProcessor():GetRemainingTime(DNS_based_rules)/2))
        self:Init(resolver, {
            RunAuth          = option.NO_SKIP_AUTH,
            MailFromMxStatus = option.DNS_CHECK_FROM,
            HeloMxStatus     = option.DNS_CHECK_HELO,
            HeloAStatus      = option.DNS_CHECK_HELO,
        })
        SetAuthHeader()
        SetAuthDomainHeaders()
    end
end

-- private
local function IsMailFromNotResolved()
    local dnsHeuristics = AsyncDnsRules:GetContext("dnsHeuristics")
    if not dnsHeuristics then
        return false
    end

    return dnsHeuristics:IsMailFromNotInDns()
end

local function IsIpNotReversed()
    local dnsHeuristics = AsyncDnsRules:GetContext("dnsHeuristics")
    if not dnsHeuristics then
        return false
    end
    return dnsHeuristics:IsIpFromNotInDns()
end

local rosatom_relays = {
     '904AFB69-1389-43AD-DB4C-A28ECC840531', 
     '5A73C6BA-9DE6-D4B5-C341-3A1E004214E4',
}

function IsRosatomRelay()
    return InRelayList(rosatom_relays)
end

local ipblack_relays = {
    '37D5B8D3-8493-4293-B135-BE382C27CA29',
    '90f90c41-b213-48d7-b1fd-26fb0697e6ef',
    '661c251a-a6c1-4b5f-a2da-283bcfd8431a',
    'fec718ce-1dfc-478b-8b3b-e2141401e6c2',
    'b27857ba-ae63-4b4c-84ac-48f596f1d585',
    'c7efb74f-3c35-4d81-ac00-0de5e8cb8a0f',
    '11476739-0B40-47D3-916F-EB61F23B29B5',
    '35749e87-f042-4a2e-8f18-38621d87a74e',
    'C8F685C7-9761-44BB-B593-52183192B1C2',
    '22139DBE-DFB7-4EA6-8DB4-05F0F2993B28',
    '21A844D4-F76B-4323-9979-7F2622AD115D',
    '836A29EB-1355-4775-8B40-81D03924F031',
    '01204AA6-75A9-45AA-1149-2D18B200660C',
    'E13FA8FC-8991-90BE-4E47-EADC72DE436B',
    '258E63C9-0E1F-45BC-97DA-1B69CFDA2B98',
    'F88265D8-3E69-4210-8D77-9F159EF06AD3',
    'C3341319-6C42-4AB3-A3E0-8BE8C54D1072',
    '647F8409-EBEB-34AB-8845-E39FB66C7600',
    'B2096CF1-6E90-4486-930A-F3306D1EEA43',
    '229CBC22-7C9D-4F7C-B735-557A99F91BA8',
}

function IsIpBlackRelay()
    return InRelayList(ipblack_relays)
end

function CreateRfc5322FromParser()
    local crlf = BnfRule.Sequence(
        BnfRule.Char("\r"),
        BnfRule.Char("\n")
    )
    local wsp = BnfRule.CharChoice(" \t")
    local fws = BnfRule.Sequence(
        BnfRule.Optional(
            BnfRule.Sequence(
                BnfRule.ZeroOrMore(wsp),
                crlf
            )
        ),
        BnfRule.OneOrMore(wsp)
    )
    local ofws = BnfRule.Optional(fws)
    local vchar = BnfRule.CharRange(0x21, 0x7E)
    local dquote = BnfRule.Char('"')
    local quoted_pair = BnfRule.Sequence(
        BnfRule.Char('\\'),
        BnfRule.Choice(vchar, wsp)
    )
    local utf8_tail = BnfRule.CharRange(0x80, 0xBF)
    local utf8_2 = BnfRule.Sequence(
        BnfRule.CharRange(0xC2, 0xDF),
        utf8_tail
    )
    local utf8_3 = BnfRule.Choice(
        BnfRule.Sequence(
            BnfRule.CharRange(0xE0, 0xE0),
            BnfRule.CharRange(0xA0, 0xBF),
            utf8_tail
        ),
        BnfRule.Sequence(
            BnfRule.CharRange(0xE1, 0xEC),
            utf8_tail,
            utf8_tail
        ),
        BnfRule.Sequence(
            BnfRule.CharRange(0xED, 0xED),
            BnfRule.CharRange(0x80, 0x9F),
            utf8_tail
        ),
        BnfRule.Sequence(
            BnfRule.CharRange(0xEE, 0xEF),
            utf8_tail,
            utf8_tail
        )
    )
    local utf8_4 = BnfRule.Choice(
        BnfRule.Sequence(
            BnfRule.CharRange(0xF0, 0xF0),
            BnfRule.CharRange(0x90, 0xBF),
            utf8_tail,
            utf8_tail
        ),
        BnfRule.Sequence(
            BnfRule.CharRange(0xF1, 0xF3),
            utf8_tail,
            utf8_tail,
            utf8_tail
        ),
        BnfRule.Sequence(
            BnfRule.CharRange(0xF4, 0xF4),
            BnfRule.CharRange(0x80, 0x8F),
            utf8_tail,
            utf8_tail
        )
    )
    local utf8_non_ascii = BnfRule.Choice(
        utf8_2,
        utf8_3,
        utf8_4
    )
    local atext = BnfRule.Choice(
        BnfRule.CharRange(48, 57), -- 0..9
        BnfRule.CharRange(65, 90), -- A..Z
        BnfRule.CharRange(97, 122), -- a..z
        BnfRule.CharChoice("!#$%&'*+-/=?^_`{|}~"),
        utf8_non_ascii
    )
    local ctext = BnfRule.Choice(
        BnfRule.CharRange(33, 39),
        BnfRule.CharRange(42, 91),
        BnfRule.CharRange(93, 126),
        utf8_non_ascii
    )
    local ccontent = BnfRule.Choice(
        ctext,
        quoted_pair
    )
    local comment = BnfRule.Sequence(
        BnfRule.Char('('),
        BnfRule.ZeroOrMore(BnfRule.Sequence(
            ofws,
            ccontent
        )),
        ofws,
        BnfRule.Char(')')
    )
    local cfws = BnfRule.Choice(
        BnfRule.Sequence(
            BnfRule.OneOrMore(BnfRule.Sequence(
                ofws,
                comment
            )),
            ofws
        ),
        fws
    )
    local ocfws = BnfRule.Optional(cfws)
    local atom = BnfRule.Sequence(
        ocfws,
        BnfRule.OneOrMore(atext),
        ocfws
    )
    local dot_atom_text = BnfRule.Sequence(
        BnfRule.OneOrMore(atext),
        BnfRule.ZeroOrMore(BnfRule.Sequence(
            BnfRule.Char('.'),
            BnfRule.OneOrMore(atext)
        ))
    )
    local dot_atom = BnfRule.Sequence(
        ocfws,
        dot_atom_text,
        ocfws
    )
    local dot_domain_atom = BnfRule.Sequence(
        ocfws,
        dot_atom_text:Callback("domain"),
        ocfws
    )
    local qtext = BnfRule.Choice(
        BnfRule.CharRange(33, 33),
        BnfRule.CharRange(35, 91),
        BnfRule.CharRange(93, 126),
        utf8_non_ascii
    )
    local qcontent = BnfRule.Choice(
        qtext,
        quoted_pair
    )
    local quoted_string = BnfRule.Sequence(
        ocfws,
        dquote,
        BnfRule.ZeroOrMore(BnfRule.Sequence(
            ofws,
            qcontent
        )),
        ofws,
        dquote,
        ocfws
    )
    local local_part = BnfRule.Choice(
        dot_atom,
        quoted_string
    )
    local addr_spec = BnfRule.Sequence(
        local_part,
        BnfRule.Char('@'),
        dot_domain_atom
    )
    local angle_addr = BnfRule.Sequence(
        ocfws,
        BnfRule.Char('<'),
        addr_spec,
        BnfRule.Char('>'),
        ocfws
    )
    local word = BnfRule.Choice(
        atom,
        quoted_string
    )
    local phrase = BnfRule.Sequence(
        word,
        BnfRule.ZeroOrMore(BnfRule.Choice(
            word,
            BnfRule.Char("."),
            BnfRule.Char(","),
            cfws
        ))
    )
    local display_name = phrase
    local name_addr = BnfRule.Sequence(
        BnfRule.Optional(display_name),
        angle_addr
    )
    local mailbox = BnfRule.Choice(
        name_addr,
        addr_spec
    )
    local mailbox_list = BnfRule.Sequence(
        mailbox,
        BnfRule.ZeroOrMore(
            BnfRule.Sequence(
                BnfRule.Char(','),
                mailbox
            )
        )
    )
    local group_list = BnfRule.Choice(
        mailbox_list,
        cfws
    )
    local group = BnfRule.Sequence(
        display_name,
        BnfRule.Char(':'),
        BnfRule.Optional(group_list),
        BnfRule.Char(';'),
        ocfws
    )
    local address = BnfRule.Choice(
        mailbox,
        group
    )
    return BnfRule.Sequence(
        address,
        BnfRule.ZeroOrMore(BnfRule.Sequence(
            BnfRule.Char(','),
            address
        ))
    )
end

local Rfc5322FromParser = CreateRfc5322FromParser()

function ParseRfc5322FromDomain(rfc5322From)
    local domains = {}
    local result = Rfc5322FromParser.parse(rfc5322From, 1, function(name, val)
        if (name == "domain") then
            table.insert(domains, val)
        end
    end)
    return result.success
       and result.range.finish == #rfc5322From
       and #domains > 0
       and domains[#domains] or ''
end

AsyncDnsRules.Common = {
    {
        Id="silent_rdns",
        Conditions=
        {
            {IPLocalOrZero, negative="yes"},
            {IsIpNotReversed},
        },
        Actions=
        {
            {DoSetInfo, info="{rdns complete}"},
        }
    },
    {
        Id="silent_fromrtbl",
        Conditions=
        {
            {IPLocalOrZero, negative="yes"},
            {IsMailFromNotResolved},
        },
        Actions=
        {
            {DoSetInfo, info="{fromrtbl complete}"},
        }
    },
}

function SetAuthLocalPolicy3(value)
    auth_local_policy3_enabled = value
end

function AuthLocalPolicy3Enabled()
    return not not auth_local_policy3_enabled
end

local function IsBorderMTA()
    return not not AsyncDnsRules:GetContext("is_only_one_external_ip")
end

local function IsDmarcFailed()
    return AsyncDnsRules:GetContext("dmarc_result") == Dmarc.Status.Failed
end

local function DmarcPolicyEquals(self)
    return AsyncDnsRules:GetContext("dmarc_policy") == assert(self.value)
end

local function SpfResultEquals(self)
    return AsyncDnsRules:GetContext("spf_result") == assert(self.value)
end

local function IsSpfNotAligned()
    local alignment = AsyncDnsRules:GetContext("spf_alignment")
    return not not (alignment and alignment ~= "s")
end

AsyncDnsRules.LocalPolicy3 = {
    {
        Id="auth_lp3_avail",
        Conditions=
        {
            {AuthLocalPolicy3Enabled},
        },
        Actions=
        {
            {DoSetInfo, info="{auth_lp3_avail}"},
        }
    },
    {
        Id="auth_lp3_border",
        Conditions=
        {
            {IsBorderMTA},
        },
        Actions=
        {
            {DoSetInfo, info="{auth_lp3_border}"},
        }
    },
    {
        Id="auth_lp3_spam_dmarc",
        Conditions=
        {
            {IsBorderMTA},
            {IsDmarcFailed},
            {DmarcPolicyEquals, value="reject"}
        },
        Actions=
        {
            {DoSetInfo, info="{auth_lp3_spam_dmarc}"},
        }
    },
    {
        Id="auth_lp3_spam_spf",
        Conditions=
        {
            {IsBorderMTA},
            {SpfResultEquals, value=SPF_RESULT_FAIL},
        },
        Actions=
        {
            {DoSetInfo, info="{auth_lp3_spam_spf}"},
        }
    },
    {
        Id="auth_lp3_prob_dmarc",
        Conditions=
        {
            {IsBorderMTA},
            {IsDmarcFailed},
            {DmarcPolicyEquals, value="quarantine"}
        },
        Actions=
        {
            {DoSetInfo, info="{auth_lp3_prob_dmarc}"},
        }
    },
    {
        Id="auth_lp3_prob_spf",
        Conditions=
        {
            {IsBorderMTA},
            {SpfResultEquals, value=SPF_RESULT_SOFTFAIL},
        },
        Actions=
        {
            {DoSetInfo, info="{auth_lp3_prob_spf}"},
        }
    },
    {
        Id="auth_lp3_prob_spf_align",
        Conditions=
        {
            {IsBorderMTA},
            {SpfResultEquals, value=SPF_RESULT_PASS},
            {IsSpfNotAligned},
        },
        Actions=
        {
            {DoSetInfo, info="{auth_lp3_prob_spf_align}"},
        }
    },
}

local ReputationProbableThreshold = 80
local ReputationSpamThreshold = 100

local function ParseVerdict(verdict)
    if verdict == 'probable' then
        return ReputationProbableThreshold
    end

    if verdict == 'spam' then
        return ReputationSpamThreshold
    end

    return string.match(verdict, '(%d+)')
end

local function GetRateFromVerdict(reputation, listType)
    local weight = 0
    for _,v in pairs(reputation:GetContext("reputation_lists")) do
        if v.type == listType then
            local rate = ParseVerdict(v.verdict)
            if rate then
                weight = math.max(tonumber(rate),weight)
            end
        end
    end

    return weight
end

local function AddListRate(reputation, name)
    for _,v in pairs(reputation():GetContext("reputation_lists")) do
        if v.name == name then
            local rate = ParseVerdict(v.verdict)
            if rate then
                spam_rate = spam_rate + tonumber(rate)
                return true
            end
        end
    end
    return false
end

function AddReputationRate(reputationInstatnce, listType)
    local lists = reputationInstatnce():GetContext("reputation_lists")
    if not lists then
        return false
    end

    spam_rate = spam_rate + GetRateFromVerdict(reputationInstatnce(), listType)
    return true
end

function HasReputationRate(reputationInstatnce, listType)
    local lists = reputationInstatnce():GetContext("reputation_lists")
    if not lists then
        return false
    end

    return GetRateFromVerdict(reputationInstatnce(), listType) > 0
end

function IsReputationSpam(reputationInstatnce)
    local lists = reputationInstatnce():GetContext("reputation_lists")
    if not lists then
        return false
    end

    return GetRateFromVerdict(reputationInstatnce(), 'content') > ReputationProbableThreshold and GetRateFromVerdict(reputationInstatnce(), 'sender') > ReputationProbableThreshold
end

function IsReputationListMatched(reputationInstatnce, field, value)
    local lists = reputationInstatnce():GetContext("reputation_lists")
    if not lists then
        return false
    end

    local fields = Table.Transform(lists, function(r) return r[field] end)
    return Table.FindByValue(fields, value) ~= nil
end

function GetMatchedReputationLists()
    local instance = ReputationInstance()
    local lists = instance and instance:GetContext("reputation_lists") or {}
    return Table.Unique(Table.Transform(lists, function(item) return item.name end))
end

function GetRawMatchedReputationLists()
    local instance = ReputationInstance()
    local lists = instance and instance:GetContext("raw_reputation_lists") or {}
    return Table.Unique(Table.Transform(lists, function(item) return item.name end))
end

function SetReputationStrategy(strategy)
    ReputationStrategy = strategy
end

function ReputationInstance()
    return ReputationStrategy
end

function FromDomainNotInMsgid()
    if not eml or type(eml) ~= 'table' then
        return false
    end

    if type(eml.from_second_level_domain) ~= 'string' then
        return false
    end

    if not eml.from_second_level_domain or eml.from_second_level_domain == '' then
        return false
    end

    local msgid = GetFirstHeaderValue("Message-Id")
    if not msgid then
        return true
    end

    local _,_,msgid_domain_part = string.find(msgid, "@([^@>]+)>?")

    if not msgid_domain_part then
        return true
    end

    local equal_find = string.find(msgid_domain_part:gsub('%.$', ''), eml.from_second_level_domain, 1, true)
    if not equal_find then
        return true
    end

    return false
end

function Z0mbieMIDV2()
    local msgid_32_hex = GetFirstHeaderValue("Message-Id")
    if not msgid_32_hex then
        return false
    end

    local _,_,hex_msgid = string.find(msgid_32_hex, "<([A-F%d]+)@")
    if not hex_msgid then
        return false
    end

    local _,_,idoctet = string.find(hex_msgid, "([A-F%d])", 17)
    if not idoctet then
        return false
    end

    return idoctet ~= '8' and idoctet ~= '9' and idoctet ~= 'A' and idoctet ~= 'B'
end

-- 70% users
local IpSgetDynamicRelaysLetters = {
    '8',
    '2',
    'f',
    'c',
    'b',
    '5',
    'a',
    '0',
    '3',
    '9',
    '7',
}

function GetClientAddress()
    return Context:GetAttribute(attrs.MAIL_ATTR_CLIENT_ADDR)
end

function IsExternalIpInEnvelope()
    local ipStr = GetClientAddress()
    local ip = extractIpFromString(nil, ipStr)
    return ip and not IsIpSpecial(ip)
end

ReputationRules = {

    {
        Id = "half_year_domain",
        Conditions =
        {

            {Any,
                half_year={
                    {check.reputation_lists, value='half_year_created'},
                },
                month={
                    {Any,
                        body_urls = {{check.reputation_lists, value='month_created'},},
                        mime_from = {{check.reputation_lists, value='month_created_from'},},
                    }
                },
                week={
                    {check.reputation_lists, value='week_created'},
                },
            },

        },
        Actions=
        {
            {DoSetInfo, info="{Tracking: half_year_domain}"},
        },
    },
    {
        Id = "cent_hy_b3",
        Conditions =
        {
            {HeaderMatch, header="Received", regexp=[[(?i)[@.]centuryac\.com]], full_received=true},

            {UrlsSameDomain},

            {Any,
                veryold_domain={
                    {Has2013LaterGenericTLD},
                },
                old_domain={
                    {Has2015GenericTLD},
                },
                unknown_domain={
                    {HasUnknownTLD},
                },
                us_domain={
                    {BodyMatch, where="urls", regexp=[=[https://([^.]++\.){1,3}us(?:/|$)]=]},
                },
            },
            {Any,
                half_year={
                    {check.reputation_lists, value='half_year_created'},
                },
                month={
                    {Any,
                        body_urls = {{check.reputation_lists, value='month_created'},},
                        mime_from = {{check.reputation_lists, value='month_created_from'},},
                    }
                },
                week={
                    {check.reputation_lists, value='week_created'},
                },
            },

        },
        Actions=
        {
            --{DoSetSpamRate},
            {DoSetInfo, info="{cent_hy_b3}"},
        },
    },
    {
        Id="bl_sget",
        Conditions=
        {
            {Bind3(IsReputationListMatched, ReputationInstance, 'name', 'sget')},
        },
        Actions=
        {
            --{Bind2(AddListRate, ReputationInstance, 'sget')},
            {DoSetInfo, info="{Found in bl_sget}"},
        }
    },
    {
        Id="hunt_targeted_xbl_ips",
        Conditions=
        {
            {Bind3(IsReputationListMatched, ReputationInstance, 'name', 'targeted_xbl_ips')},
        },
        Actions=
        {
            --{Bind2(AddListRate, ReputationInstance, 'targeted_xbl_ips')},
            {DoSetInfo, info="{Found in targeted_xbl_ips}"},
        }
    },
    {
        Id="cssdbl_by_owners_11",
        Conditions=
        {
            {Bind3(IsReputationListMatched, ReputationInstance, 'name', 'cssdbl_by_owners_11')},
        },
        Actions=
        {
            --{Bind2(AddListRate, ReputationInstance, 'cssdbl_by_owners_11')},
            {DoSetInfo, info="{Found in cssdbl_by_owners_11}"},
        }
    },
    {
        Id="cssdbl_by_owners_12",
        Conditions=
        {
            {Bind3(IsReputationListMatched, ReputationInstance, 'name', 'cssdbl_by_owners_12')},
        },
        Actions=
        {
            --{Bind2(AddListRate, ReputationInstance, 'cssdbl_by_owners_12')},
            {DoSetInfo, info="{Found in cssdbl_by_owners_12}"},
        }
    },
    {
        Id="cssdbl_by_owners_13",
        Conditions=
        {
            {Bind3(IsReputationListMatched, ReputationInstance, 'name', 'cssdbl_by_owners_13')},
        },
        Actions=
        {
            --{Bind2(AddListRate, ReputationInstance, 'cssdbl_by_owners_13')},
            {DoSetInfo, info="{Found in cssdbl_by_owners_13}"},
        }
    },
    {
        Id="cssdbl_by_owners_14",
        Conditions=
        {
            {Bind3(IsReputationListMatched, ReputationInstance, 'name', 'cssdbl_by_owners_14')},
        },
        Actions=
        {
            --{Bind2(AddListRate, ReputationInstance, 'cssdbl_by_owners_14')},
            {DoSetInfo, info="{Found in cssdbl_by_owners_14}"},
        }
    },
    {
        Id="cssdbl_by_owners_15",
        Conditions=
        {
            {Bind3(IsReputationListMatched, ReputationInstance, 'name', 'cssdbl_by_owners_15')},
        },
        Actions=
        {
            --{Bind2(AddListRate, ReputationInstance, 'cssdbl_by_owners_15')},
            {DoSetInfo, info="{Found in cssdbl_by_owners_15}"},
        }
    },
    {
        Id="cssdbl_by_owners_16",
        Conditions=
        {
            {Bind3(IsReputationListMatched, ReputationInstance, 'name', 'cssdbl_by_owners_16')},
        },
        Actions=
        {
            --{Bind2(AddListRate, ReputationInstance, 'cssdbl_by_owners_16')},
            {DoSetInfo, info="{Found in cssdbl_by_owners_16}"},
        }
    },
    {
        Id="cssdbl_by_owners_17",
        Conditions=
        {
            {Bind3(IsReputationListMatched, ReputationInstance, 'name', 'cssdbl_by_owners_17')},
        },
        Actions=
        {
            --{Bind2(AddListRate, ReputationInstance, 'cssdbl_by_owners_17')},
            {DoSetInfo, info="{Found in cssdbl_by_owners_17}"},
        }
    },
    {
        Id="cssdbl_by_owners_18",
        Conditions=
        {
            {Bind3(IsReputationListMatched, ReputationInstance, 'name', 'cssdbl_by_owners_18')},
        },
        Actions=
        {
            --{Bind2(AddListRate, ReputationInstance, 'cssdbl_by_owners_18')},
            {DoSetInfo, info="{Found in cssdbl_by_owners_18}"},
        }
    },
    {
        Id="cssdbl_by_owners_19",
        Conditions=
        {
            {Bind3(IsReputationListMatched, ReputationInstance, 'name', 'cssdbl_by_owners_19')},
        },
        Actions=
        {
            --{Bind2(AddListRate, ReputationInstance, 'cssdbl_by_owners_19')},
            {DoSetInfo, info="{Found in cssdbl_by_owners_19}"},
        }
    },
    {
        Id="cssdbl_by_owners",
        Conditions=
        {
            {Bind3(IsReputationListMatched, ReputationInstance, 'name', 'cssdbl_by_owners')},
        },
        Actions=
        {
            --{Bind2(AddListRate, ReputationInstance, 'cssdbl_by_owners')},
            {DoSetInfo, info="{Found in cssdbl_by_owners}"},
        }
    },
    {
        Id="cssdbl_by_senders",
        Conditions=
        {
            {Bind3(IsReputationListMatched, ReputationInstance, 'name', 'cssdbl_by_senders')},
        },
        Actions=
        {
            --{Bind2(AddListRate, ReputationInstance, 'cssdbl_by_senders')},
            {DoSetInfo, info="{Found in cssdbl_by_senders}"},
        }
    },
    {
        Id="hunter_quaran_domain",
        Conditions=
        {
            {HasFromDomainValidTld},
            {Bind3(IsReputationListMatched, ReputationInstance, 'name', 'eternal_quarantine_domain')},
            {Bind3(IsReputationListMatched, ReputationInstance, 'name', 'not_seen_domains')},
        },
        Actions=
        {
            {DoQuarantineRecommend},
            {DoSetInfo, info="{hunter_quaran_domain}"},
        }
    },
    {
        Id="hunter_quaran",
        Conditions=
        {
            {Bind3(IsReputationListMatched, ReputationInstance, 'name', 'eternal_quarantine_domain')},
            {Bind3(IsReputationListMatched, ReputationInstance, 'name', 'eternal_quarantine_ip')},
            {Bind3(IsReputationListMatched, ReputationInstance, 'name', 'not_seen_domains')},
            {Bind3(IsReputationListMatched, ReputationInstance, 'name', 'not_seen_ips')},
        },
        Actions=
        {
            --{DoQuarantineRecommend},
            {DoSetInfo, info="{heur quarantine}"},
        }
    },
    {
        Id="ssnetrank_quaran",
        Conditions=
        {
            {Bind3(IsReputationListMatched, ReputationInstance, 'name', 'known_ss_subnets')},
            {HasHeader, header="List-Unsubscribe", negative=true},
            {HeaderMatch, regexp=[[bulk]], header="Precedence", negative=true},

        },
        Actions=
        {
            --{DoQuarantineRecommend},
            {DoSetInfo, info="{ssnetrank quarantine}"},
        }
    },

    {
        Id="tsh_EK_silent",
        Conditions=
        {
            {IsEugene},
	    {Bind3(IsReputationListMatched, ReputationInstance, 'name', 'eternal_quarantine_domain')},
            {Bind3(IsReputationListMatched, ReputationInstance, 'name', 'not_seen_domains')},
        },
        Actions=
        {
            {DoSetInfo, info="{tsh_EK_silent}"},
        }
    },

    {
        Id="tld_EK_silent",
        Conditions=
        {
            {IsEugene},
            {Has2013LaterGenericTLD},
        },
        Actions=
        {
            {DoSetInfo, info="{tld_EK_silent}"},
        }
    },

    {
        Id="subscr_d_cat",
        Conditions=
        {
            {IsEugene},
            {Bind3(IsReputationListMatched, ReputationInstance, 'name', 'eternal_quarantine_domain')},
            {Bind3(IsReputationListMatched, ReputationInstance, 'name', 'not_seen_domains')},
            {CategoryMatch, category="Content/Massmail/Subscribe"},
        },
        Actions=
        {
            --{DoSetSpamRate},
            {DoSetInfo, info="subscr_d_cat"}
        }
    },
    {
        Id="subscr_ip_cat",
        Conditions=
        {
            {IsEugene},
            {Bind3(IsReputationListMatched, ReputationInstance, 'name', 'eternal_quarantine_ip')},
            {Bind3(IsReputationListMatched, ReputationInstance, 'name', 'not_seen_ips')},
            {CategoryMatch, category="Content/Massmail/Subscribe"},
        },
        Actions=
        {
            --{DoSetSpamRate},
            {DoSetInfo, info="subscr_ip_cat"}
        }
    },
    {
        Id="pdf_quaran",
        Conditions=
        {
            {Bind3(IsReputationListMatched, ReputationInstance, 'name', 'eternal_quarantine_domain')},
            {Bind3(IsReputationListMatched, ReputationInstance, 'name', 'not_seen_domains')},
            {HasPdfAttach},
            {HasPdfAttachDomains},
        },
        Actions=
        {
            --{DoQuarantineRecommend},
            {DoSetInfo, info="{pdf quarantine}"},
        }
    },
    {
        Id="ek_quaran_pdf_attach",
        Conditions=
        {
            {IsEugene},
            {HeaderMatch, header="From", negative=true, regexp=[[(?i)@kaspersky\.]]},
            {HasPdfAttach},
        },
        Actions=
        {
            {DoQuarantineRecommend},
            {DoSetInfo, info="{ek_quaran_pdf_attach}"},
        }
    },

    {
        Id="ek_quaran_html_attach",
        Conditions=
        {
            {IsEugene},
            {HeaderMatch, header="From", negative=true, regexp=[[(?i)@kaspersky\.]]},
            {Any,
            cont={{AttachmentHeaderMatch, regexp=[[(?i)\.html?]], header="Content-Type"},},
            disp={{AttachmentHeaderMatch, regexp=[[(?i)\.html?]], header="Content-Disposition"},},
            desc={{AttachmentHeaderMatch, regexp=[[(?i)\.html?]], header="Content-Description"},},
            },

        },
        Actions=
        {
            {DoQuarantineRecommend},
            {DoSetInfo, info="{ek_quaran_html_attach}"},
        }
    },

    {
        Id="ek_quaran_doc_attach",
        Conditions=
        {
            {IsEugene},
            {HeaderMatch, header="From", negative=true, regexp=[[(?i)@kaspersky\.]]},
            {AttachmentHeaderMatch, regexp=[[(?i)(?:application/(?:msword|x-msexcel|vnd\.ms-excel|vnd\.ms-word|msword doc|rtf|x-msword|vnd\.openxmlformats-officedocument\.wordprocessingml\.document|vnd\.openxmlformats-officedocument\.spreadsheetml\.sheet)[.;]|application/octet-stream;\s*name=\s*+"(?:[^.]++\.)+?(?:doc|xls)[xm]?")]], header="Content-Type"},

        },
        Actions=
        {
            {DoQuarantineRecommend},
            {DoSetInfo, info="{ek_quaran_doc_attach}"},
        }
    },


    {
        Id="ek_419sc_info",
        Conditions=
        {
            {IsEugene},
            {HeaderMatch, header="From", negative=true, regexp=[[(?i)@kaspersky\.]]},
            "REPLY_TO_FREE_HOSTING",
            {FromList, negative=true, list='mail_free_hosting'},
            {Any,
                pdf={{HasPdfAttach},},
                doc={{AttachmentHeaderMatch, regexp=[[(?i)(?:application/(?:msword|x-msexcel|vnd\.ms-excel|vnd\.ms-word|msword doc|rtf|x-msword|vnd\.openxmlformats-officedocument\.wordprocessingml\.document|vnd\.openxmlformats-officedocument\.spreadsheetml\.sheet)[.;]|application/octet-stream;\s*name=\s*+"(?:[^.]++\.)+?(?:doc|xls)[xm]?")]], header="Content-Type"},},
            },
        },
        Actions=
        {
            {DoSetInfo, info="{ek_419sc_info}"},
        }
    },



    {
        Id="phish_url_for_ektask_quaran",
        Conditions=
        {
            {IsEugene},
            {HeaderMatch, header="From", negative=true, regexp=[[(?i)@kaspersky\.]]},
            {Bind3(IsReputationListMatched, ReputationInstance, 'name', 'phish_url_for_ektask')},
        },
        Actions=
        {
            {DoQuarantineRecommend},
            {DoSetInfo, info="{phish_url_for_ektask_quaran}"},
        }
    },
    {
        Id="hunt_ns2ip",
        Conditions=
        {
            {Bind3(IsReputationListMatched, ReputationInstance, 'name', 'new_subnets_2ip')},
        },
        Actions=
        {
            {DoSetInfo, info="{new_subnets_2ip}"},
        }
    },
    {
        Id="hunt_nset3ip",
        Conditions=
        {
            {Bind3(IsReputationListMatched, ReputationInstance, 'name', 'new_subnets_3ip')},
        },
        Actions=
        {
            {DoSetInfo, info="{new_subnets_3ip}"},
        }
    },
    {
        Id="hunt_ssnetrank",
        Conditions=
        {
            {Bind3(IsReputationListMatched, ReputationInstance, 'name', 'known_ss_subnets')},
        },
        Actions=
        {
            {DoSetInfo, info="{known_ss_subnets}"},
        }
    },
    {
        Id="hunt_noptr",
        Conditions=
        {
            {Bind3(IsReputationListMatched, ReputationInstance, 'name', 'no_ptr')},
        },
        Actions=
        {
            {DoSetInfo, info="{no_ptr}"},
            --{Bind2(AddListRate, ReputationInstance, 'no_ptr')},
        }
    },
    {
        Id="hunt_dynhost",
        Conditions=
        {
            {IsIpBlackRelay},
            {Bind3(IsReputationListMatched, ReputationInstance, 'name', 'dynamic')},
        },
        Actions=
        {
            {DoSetInfo, info="{dynamic}"},
            --{Bind2(AddListRate, ReputationInstance, 'dynamic')},
        }
    },
    {
        Id="hunt_zmbv2",
        Conditions=
        {
            {Z0mbieMIDV2},
            --{FromDomainNotInMsgid},
            {HeaderMatch, regexp=[[Microsoft (?:(?:Outlook Express 6)|(?:Windows Live Mail 1[456])|(?:Windows Mail 6))]], header="X-Mailer"},
            {HeaderMatch, regexp=[[^\s*<[A-F\d]{32}@]], header="Message-Id"},
            {Exception, regexp=[[(?i)@accordpost\.ru]], header="FROM"},
            {BodyMatch, regexp=[[(?i)https://]], negative=true, where="body"},
        },
        Actions=
        {
            {DoSetInfo, info="{Z0mbieMIDV2_F}"},
            --{DoRateAdd, value=100},
        }
    },
    {
        Id="cloud_iprep_silent",
        Conditions=
        {
            -- {IsIpBlackRelay},
            {Bind3(IsReputationListMatched, ReputationInstance, 'name', 'iprep_blacklist')},
        },
        Actions=
        {
            --{Bind2(AddListRate, ReputationInstance, 'iprep_blacklist')},
            {DoSetInfo, info="{cloud_iprep_silent}"},
        }
    },
    {
        Id="sget_dynamic",
        Conditions=
        {
            {IsRelayFirstLetterInList, letters=IpSgetDynamicRelaysLetters},
            {IsExternalIpInEnvelope},
            {Bind3(IsReputationListMatched, ReputationInstance, 'name', 'sget_dynamic')},
        },
        Actions=
        {
            {DoSetInfo, info="{sget_dynamic}"},
            {DoRateAdd, value=0},
        }
    },
    {
        Id="at_snms",
        Conditions=
        {

            {Bind3(IsReputationListMatched, ReputationInstance, 'name', 'not_seen_domains')},
            {Bind3(IsReputationListMatched, ReputationInstance, 'name', 'not_seen_ips')},

	    {Bind2(Functor1Equal,GetMailerType,'none')},
 	    {Bind2(Functor1Equal,GetMsgidType,'msgid_mix_sensi_letters')},
	    {Bind2(Functor1Equal,cType,'multipart/alternative')},
	    
            {Any,
                un={{Bind2(Functor1Equal,GetBoundaryType,'unknown')},},
                low={{Bind2(Functor1Equal,GetBoundaryType,'low_hex_boundary')},},
                dig={{Bind2(Functor1Equal,GetBoundaryType,'all_digits_boundary')},},
	    },
	

            {HeaderMatch, regexp=[[<E1|\.ru>|sendgrid\.net]], negative=true, header='Message-Id'},
            {HasHeader, negative=true, header="List-Unsubscribe"},
	    {HeaderMatch, regexp=[[@]], header='Message-Id'},

        },
        Actions=
        {
            --{DoSetSpamRate},
            {DoSetInfo, info="at_snms"},
        }
    },

    {
        Id="hunt_botip_kas",
        Conditions=
        {
            {HeaderMatch, header="From", negative=true, regexp=[[(?i)(?:@kaspersky\.)|(?:\.kaspersky-labs\.)|(?:\.avp\.)]]},
            {HeaderMatch, header="To", regexp=[[(?i)(?:@kaspersky\.)]]},
            {HeaderMatch, full_received="yes", header="Received", regexp=[[(?i)(?:@kaspersky\.)]]},
            {Bind3(IsReputationListMatched, ReputationInstance, 'name', 'iprep_blacklist')},
        },
        Actions=
        {
            --{DoSetSpamRate},
            {DoSetInfo, info="{botip_blacklist_kas}"},
        }
    },
    {
        Id="domain_spoofing",
        Conditions=
        {
            {Bind3(IsReputationListMatched, ReputationInstance, 'name', 'domain_spoofing')},
        },
        Actions=
        {
            {DoSetSpamRate},
            {DoSetInfo, info="{domain_spoofing}"},
            {DoSetSpoofing},
        }
    },
}

-- AsyncDnsRules
