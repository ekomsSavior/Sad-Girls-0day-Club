-- Dmarc http://www.dmarc.org/specification.html

Dmarc = {}

Dmarc.Status = {}
Dmarc.Status.Passed = 0
Dmarc.Status.Failed = 1
Dmarc.Status.Unknown = 2
Dmarc.Status.None = 3
Dmarc.Status.TmpError = 4
Dmarc.Status.PermError = 5

function DmarcStatusToText(status)
    if status == Dmarc.Status.Passed then
        return 'pass'
    elseif status == Dmarc.Status.Failed then
        return 'fail'
    elseif status == Dmarc.Status.TmpError then
        return 'temperror'
    elseif status == Dmarc.Status.PermError then
        return 'permerror'
    else
        return 'none'
    end
end

Dmarc.Code = {}
Dmarc.Code.Success = 100
Dmarc.Code.RecordHasntRequiredTag = 101
Dmarc.Code.UnsupportedVersion = 102
Dmarc.Code.OtherSyntaxError = 103



function ParseOrganizationDomain(domain)

    local parts = {}
    string.gsub(domain or "", "[^.]+", function(c) table.insert(parts, c) end)

    for i = 1, #parts do
        local candidate = table.concat(parts, ".", i)
        local wCandidate = i ~= #parts and "*." .. table.concat(parts, ".", i + 1)
        if i ~= #parts and TLD.has("!" .. candidate) then
            return candidate
        elseif wCandidate and TLD.has(wCandidate) or TLD.has(candidate) then
            return table.concat{assert(parts[i - 1], "only tld"), ".", candidate}
        end
    end

    error("no tld")
end

function ParsePublicSuffix(domain)
    local org = ParseOrganizationDomain(domain)
    return string.sub(org, string.find(org, '.', 1, true) + 1)
end

local function stringSplit(str, pattern)
  local ret = {}

  local theStart = 1
  local theSplitStart, theSplitEnd = string.find(str, pattern, theStart)
  while theSplitStart do
    table.insert(ret, string.sub(str, theStart, theSplitStart-1))
    theStart = theSplitEnd + 1
    theSplitStart, theSplitEnd = string.find(str, pattern, theStart)
  end
  table.insert(ret, string.sub(str, theStart))

  return ret
end

local function TokenizeRecord(record)
    local result = {}
    local code = Dmarc.Code.Success
    for _,tagValue in ipairs(stringSplit(record, "%s*;%s*")) do
        if tagValue ~= '' then 
            local tag, value = string.match(tagValue, "([^=%s]+)%s*=%s*(.+)")
            if tag == nil then
                code = Dmarc.Code.OtherSyntaxError
            end
            local tag = string.lower(tostring(tag));
            result[tag] = value
        end
    end
    return result, code
end


Dmarc.Record = {}
Dmarc.Record.verifyVersionValue = function(ver)
    local res = ''
    if ver ~= 'DMARC1' then 
        res = ' Invalid version: \'' .. ver .. '\' Expecting DMARC1'
    end

    return res
end

Dmarc.Record.verifyAdkimValue = function(val)
    local res = ''

    if val ~= 'r' and val ~= 's' then
        res = ' Invalid adkim arg: \'' .. val .. '\', Expecting \'r\' or \'s\''
    end

    return res
end

Dmarc.Record.verifyAspfValue = function(val)
    local res = ''

    if val ~= 'r' and val ~= 's' then
        res = ' Invalid aspf arg: \'' .. val .. '\', Expecting \'r\' or \'s\''
    end

    return res
end

Dmarc.Record.verifyPValue = function(val)
    local res = ''

    if val ~= 'none' and val ~= 'quarantine' and val ~= 'reject' then
        res = ' Invalid p arg: \'' .. val .. '\', Expecting {none|quarantine|reject}'
    end

    return res
end

Dmarc.Record.verifyPctValue = function(val)
    local res = ''
    local pattern = '^[0-9]+$'
    local ok = true
    local int_val = 0

    if not string.match(val,pattern) then
        ok = false
    else
        int_val = tonumber(val)
    end

    if ok and int_val > 100 then
        ok = false
    end

    if not ok then
        res = ' Invalid pct arg: \'' .. val .. "\', Expecting int value in range of [0, 100]"
    end

    return res
end

Dmarc.Record.verifyRfValue = function(val)
    -- todo: afrf or something else?
    return ''
end

Dmarc.Record.verifyRiValue = function(val)
    local res = ''
    local pattern = '^[0-9]+$'

    if not string.match(val,pattern) then
        res = ' Invalid ri arg: \'' .. val .. '\', Expecting positive int value'
    end

    return res
end

Dmarc.Record.verifyRuaValue = function(val)
    -- todo: list of addresses
    return ''
end

Dmarc.Record.verifyRufValue = function(val)
    -- todo: list of addresses
    return ''
end

Dmarc.Record.verifySpValue = function(val)
    local res = ''

    if val ~= 'none' and val ~= 'quarantine' and val ~= 'reject' then
        res = ' Invalid sp arg: \'' .. val .. '\', Expecting {none|quarantine|reject}'
    end

    return res
end

local CreateTagVerifier = function()
    local tagVerifier = {}
    tagVerifier['v']      = Dmarc.Record.verifyVersionValue
    tagVerifier['adkim']  = Dmarc.Record.verifyAdkimValue
    tagVerifier['aspf']   = Dmarc.Record.verifyAspfValue
    tagVerifier['p']      = Dmarc.Record.verifyPValue
    tagVerifier['pct']    = Dmarc.Record.verifyPctValue
    tagVerifier['rf']     = Dmarc.Record.verifyRfValue
    tagVerifier['ri']     = Dmarc.Record.verifyRiValue
    tagVerifier['rua']    = Dmarc.Record.verifyRuaValue
    tagVerifier['ruf']    = Dmarc.Record.verifyRufValue
    tagVerifier['sp']     = Dmarc.Record.verifySpValue
    return tagVerifier
end

Dmarc.Record.tagVerifier = nil

Dmarc.Record.getTagVerifier = function()

    if Dmarc.Record.tagVerifier == nil then
        Dmarc.Record.tagVerifier = CreateTagVerifier()
    end

    return Dmarc.Record.tagVerifier
end

local function ValidateRequiredTags(tagValueList)
    if tagValueList["p"] == nil or tagValueList["v"] == nil then
        return Dmarc.Code.RecordHasntRequiredTag
    end

    if Dmarc.Record.verifyVersionValue(tagValueList['v']) ~= '' then
        return Dmarc.Code.UnsupportedVersion
    end

    local tagVerifier = Dmarc.Record.getTagVerifier()
    local err_status = ''

    for tag,value in pairs(tagValueList) do
        local verifier = tagVerifier[tag]
        if verifier ~= nil and type(verifier) == 'function' then 
            err_status = err_status .. verifier(value)
        end
    end

    if err_status ~= '' then
        Context:Logger(KAS_LOG_LEVEL.ERROR, '[Dmarc] invalid record:' .. err_status)
        return Dmarc.Code.OtherSyntaxError
    end

    return Dmarc.Code.Success
end

local function OptionalTag(name, default, tagValueList)
    if tagValueList[name] ~= nil then
        if type(default) == "number" then
            tagValueList[name] = tonumber(tagValueList[name])
        else
            tagValueList[name] = string.lower(tagValueList[name])
        end
    else
        tagValueList[name] = default
    end
end

local function NormalizeTags(tagValueList)
    tagValueList["p"] = string.lower(tagValueList["p"])

    OptionalTag("aspf", "r", tagValueList)
    OptionalTag("adkim", "r", tagValueList)
    OptionalTag("fo", "0", tagValueList)
    OptionalTag("pct", 100, tagValueList)
    OptionalTag("rf", "afrf", tagValueList)
    OptionalTag("ri", 86400, tagValueList)
    OptionalTag("rua", "", tagValueList)
    OptionalTag("ruf", "", tagValueList)
    OptionalTag("sp", tagValueList["p"], tagValueList)
end

local function IsDmarcRecord(dnsRecord)
    local dmarc_record_pattern = "^%s*V%s*=%s*DMARC"
    if string.upper(dnsRecord:GetType()) ~= 'TXT' then
        return false
    end

    if not string.match(string.upper(dnsRecord:GetData()), dmarc_record_pattern) then
        return false
    end

    return true
end

local function ExtractDmarcRecord(answer)
    local record = ''

    for i = 0, answer:GetRecordsCount() - 1 do
        local rr = answer:GetRecord(i)
        if IsDmarcRecord(rr) then
            if record ~= '' then
                -- 8.  Policy Discovery
                -- If the remaining set contains multiple records or no records,
                -- processing terminates and the Mail Receiver takes no action
                return ''
            end
            record = rr:GetData()
        end
    end

    return record
end

function OnDmarcFromDomainResolvedPrototype(context, answer)
    if answer:GetStatus() == DnsResolver.DnsOk then 
        context.DomainPolicyRecord = ExtractDmarcRecord(answer)
    end

    context.DomainPolicyRecordStatus = answer:GetStatus()

    return DnsResolver.Continue
end

function OnDmarcOrganizationDomainResolvedPrototype(context, answer)
    if answer:GetStatus() == DnsResolver.DnsOk then
        context.OrganizationPolicyRecord = ExtractDmarcRecord(answer)
    end

    context.OrganizationPolicyRecordStatus = answer:GetStatus()

    return DnsResolver.Continue
end 

DmarcVerifier = {}
DmarcVerifier.__index = DmarcVerifier

--static

function DmarcVerifier.ParseRecord(record)
    local tagValueList,code = TokenizeRecord(record)

    if code ~= Dmarc.Code.Success then
        return code
    end

    code = ValidateRequiredTags(tagValueList)
    if (code ~= Dmarc.Code.Success) then
        return code
    end

    NormalizeTags(tagValueList)

    return Dmarc.Code.Success, tagValueList
end

-- public:

function DmarcVerifier.Create()
    local ret = {}
    setmetatable(ret, DmarcVerifier)
    ret.DomainPolicyRecord = ''
    ret.OrganizationPolicyRecord = ''
    return ret
end

local function GetAsciiDomain(domain)
    local success, result = pcall(ConvertToALabel, domain)
    if not success then
        Context:Logger(KAS_LOG_LEVEL.INFO, "[Dmarc] can't convert domain to ASCII: " .. domain)
        return ''
    end
    return result
end

local function GetAsciiOrgDomain(domain)
    local success, domain_utf8 = pcall(ConvertToULabel, domain)
    if not success then
        Context:Logger(KAS_LOG_LEVEL.INFO, "[Dmarc] can't convert domain to UTF-8: " .. domain)
        return ''
    end
    local org_domain_utf8
    success, org_domain_utf8 = pcall(ParseOrganizationDomain, domain_utf8)
    if not success then
        Context:Logger(KAS_LOG_LEVEL.INFO, "[Dmarc] can't parse organization domain: " .. domain_utf8)
        return ''
    end
    local org_domain_ascii
    success, org_domain_ascii = pcall(ConvertToALabel, org_domain_utf8)
    if not success then
        Context:Logger(KAS_LOG_LEVEL.INFO, "[Dmarc] can't convert organization domain to ASCII: " .. org_domain_utf8)
        return ''
    end
    return org_domain_ascii
end

function DmarcVerifier:Schedule(fromDomain, signatures, resolver, statWriter)
    if not fromDomain or not signatures or not resolver then
        Context:Logger(KAS_LOG_LEVEL.ERROR, '[Dmarc] wrong params.')
        return
    end

    self.StatWriter = statWriter
    self.FromDomain = fromDomain
    self.DkimSignatures = signatures

    local from_domain_ascii = GetAsciiDomain(fromDomain)
    if from_domain_ascii == '' then
        return
    end

    OnDmarcFromDomainResolved = Bind1(OnDmarcFromDomainResolvedPrototype, self)
    Context:Logger(KAS_LOG_LEVEL.INFO, '[Dmarc] fromDomain: ' .. from_domain_ascii)
    resolver:AddRequest('_dmarc.' .. from_domain_ascii, 'txt', 'OnDmarcFromDomainResolved')

    local org_domain_ascii = GetAsciiOrgDomain(fromDomain)
    if org_domain_ascii == '' or org_domain_ascii == from_domain_ascii then
        return
    end

    OnDmarcOrganizationDomainResolved = Bind1(OnDmarcOrganizationDomainResolvedPrototype, self)
    Context:Logger(KAS_LOG_LEVEL.INFO, '[Dmarc] organization fromDomain: ' .. org_domain_ascii)
    resolver:AddRequest('_dmarc.' .. org_domain_ascii, 'txt', 'OnDmarcOrganizationDomainResolved')
end

function CheckAlignment(domain1, domain2)
    local success

    success, domain1 = pcall(ConvertToULabel, tostring(domain1))
    if not success then
        return nil
    end

    success, domain2 = pcall(ConvertToULabel, tostring(domain2))
    if not success then
        return nil
    end

    if domain1 == domain2 then
        return 's'
    end

    success, domain1 = pcall(ParseOrganizationDomain, domain1)
    if not success then
        return nil
    end

    success, domain2 = pcall(ParseOrganizationDomain, domain2)
    if not success then
        return nil
    end

    return domain1 == domain2 and 'r' or nil
end

local function IsDkimSuccess(status)
    if status == Dkim.DKIM_SUCCESS or status == Dkim.DKIM_SUCCESS_BUT_EXTRA then
        return true
    end

    return false
end

local function IsDkimFail(status)
    if status == Dkim.DKIM_BAD_SYNTAX or status == Dkim.DKIM_SIGNATURE_BAD or status == Dkim.DKIM_SIGNATURE_EXPIRED or status == Dkim.DKIM_SELECTOR_GRANULARITY_MISMATCH
    or status == Dkim.DKIM_SELECTOR_KEY_REVOKED or status == Dkim.DKIM_SELECTOR_DOMAIN_NAME_TOO_LONG or status == Dkim.DKIM_SELECTOR_DNS_PERM_FAILURE
    or status == Dkim.DKIM_SELECTOR_INVALID or status == Dkim.DKIM_SELECTOR_PUBLIC_KEY_INVALID or status == Dkim.DKIM_SELECTOR_ALGORITHM_MISMATCH
    or status == Dkim.DKIM_BODY_HASH_MISMATCH or status == Dkim.DKIM_STAT_INCOMPAT or status == Dkim.DKIM_UNSIGNED_FROM then
        return true
    end

    return false
end

local function IsDkimTemperror(status)
    return status == Dkim.DKIM_SELECTOR_DNS_TEMP_FAILURE
end

local function IsAlignmentMatched(alignment, required_alignment)
    return alignment ~= nil and required_alignment == 'r'
        or alignment == 's' and required_alignment == 's'
end

function DmarcVerifier:CalculateDkimVerdict(parsedRecord)
    local status = {}
    local sigStats = {}
    self.AlignedSignatures = {}

    for _, sig in pairs(self.DkimSignatures) do
        local sigAlignment = CheckAlignment(sig.Domain, self.FromDomain)
        if IsAlignmentMatched(sigAlignment, parsedRecord.adkim) then
            table.insert(self.AlignedSignatures, sig)
            if IsDkimSuccess(sig.Status) then
                status.passed = sig.Status
            elseif IsDkimFail(sig.Status) then
                status.failed = sig.Status
            elseif IsDkimTemperror(sig.Status) then
                status.temperror = sig.Status
            else
                status.unknown = sig.Status
            end
        end

        table.insert(sigStats, CreateStatisticWriter()
            :PushInt("sig_status", sig.Status)
            :PushStr("selector", sig.Selector))
    end

    self.StatWriter:PushStr("p", parsedRecord.p)
      :PushStr("sp", parsedRecord.sp)
      :PushStr("pct", parsedRecord.pct)
      :PushStr("adkim", parsedRecord.adkim)
      :PushDocumentsArray("sigs", sigStats)

    if status.passed then
        return Dmarc.Status.Passed, (parsedRecord.adkim == 's' and 'strict' or 'relaxed') .. ' alignment matched successfully'
    elseif status.temperror then
        return Dmarc.Status.TmpError, 'temperror, code: ' .. tostring(status.temperror)
    elseif status.unknown then
        return Dmarc.Status.Unknown, 'technical problem, code: ' .. tostring(status.unknown)
    elseif status.failed then
        return Dmarc.Status.Failed, 'failed, code: ' .. tostring(status.failed)
    end

    return Dmarc.Status.Failed, 'no signatures with appropriate alignment'
end

local function IsSpfFailStatus(status)
    if status == SPF_RESULT_NEUTRAL or status == SPF_RESULT_FAIL or status == SPF_RESULT_SOFTFAIL or status == SPF_RESULT_NONE or status == SPF_RESULT_PERMERROR then
        return true
    end
    return false
end

function DmarcVerifier:CalculateSpfVerdict(spfResolvedDomain, spfResult, parsedRecord)
    if spfResolvedDomain == '' then
        return Dmarc.Status.Failed, 'spf mailFromDomain and helo are empty '
    end

    if IsSpfFailStatus(spfResult) then
        return Dmarc.Status.Failed, 'spf is not passed. code : ' .. tostring(spfResult)
    end

    local realSpfAlignment = CheckAlignment(self.FromDomain, spfResolvedDomain)
    if not IsAlignmentMatched(realSpfAlignment, parsedRecord.aspf) then
        return Dmarc.Status.Failed, 'alignment mismatch'
    end

    if spfResult == SPF_RESULT_PASS then
        return Dmarc.Status.Passed, (parsedRecord.aspf == 's' and 'strict' or 'relaxed') .. ' alignment matched successfully'
    end

    if spfResult == SPF_RESULT_TEMPERROR then
        return Dmarc.Status.TmpError, 'spf temperror'
    end

    return Dmarc.Status.Unknown, 'technical problem. code : ' .. tostring(spfResult)
end

function DmarcVerifier:CalculateVerdict(spfResolvedDomain, spfResult)
    local dmarcRecord = self.DomainPolicyRecord
    if dmarcRecord == '' then
        self.StatWriter:PushInt("no_dns", 1)
        dmarcRecord = self.OrganizationPolicyRecord
    end

    if dmarcRecord == '' then
        self.StatWriter:PushInt("no_org_dns", 1)
        if self.DomainPolicyRecordStatus == DnsResolver.DnsTimeoutExpired or self.OrganizationPolicyRecordStatus == DnsResolver.DnsTimeoutExpired then
            return Dmarc.Status.TmpError, 'dmarc dns record is not resolved due timeout'
        end
        if self.DomainPolicyRecordStatus == DnsResolver.DnsError or self.OrganizationPolicyRecordStatus == DnsResolver.DnsError then
            return Dmarc.Status.TmpError, 'dmarc dns record is not resolved due network error'
        end
        return Dmarc.Status.None, 'dmarc dns record is not resolved or empty'
    end

    local errorCode, parsedRecord = DmarcVerifier.ParseRecord(dmarcRecord)
    if (errorCode ~= Dmarc.Code.Success) then
        self.StatWriter:PushInt("bad_dns", 1)
        return Dmarc.Status.PermError, 'error occured during dmarc record parsing code : ' .. tostring(errorCode)
    end

    local dkimVerdict, dkimReason = self:CalculateDkimVerdict(parsedRecord)
    local spfVerdict, spfReason = self:CalculateSpfVerdict(spfResolvedDomain, spfResult, parsedRecord)

    if dkimVerdict == Dmarc.Status.Passed or spfVerdict == Dmarc.Status.Passed then
        return Dmarc.Status.Passed, ' Dkim : ' .. dkimReason .. ' Spf : ' .. spfReason
    end

    if dkimVerdict == Dmarc.Status.TmpError or spfVerdict == Dmarc.Status.TmpError then
        -- rfc7489 6.6.2: If neither passes and one or both of them fail due to a
        -- temporary error, the Receiver evaluating the message is unable to
        -- conclude that the DMARC mechanism had a permanent failure; they
        -- therefore cannot apply the advertised DMARC policy.
        return Dmarc.Status.TmpError, 'temporary error due to spf(' .. spfReason .. ') or dkim(' .. dkimReason .. ')'
    end

    if dkimVerdict == Dmarc.Status.Unknown or spfVerdict == Dmarc.Status.Unknown then
        return Dmarc.Status.Unknown, 'some technical problems occured with spf(' .. spfReason .. ') or dkim(' .. dkimReason .. ')'
    end

    return Dmarc.Status.Failed, ' Dkim : ' .. dkimReason .. ' Spf : ' .. spfReason
end

function DmarcVerifier:GetDmarcVerdict(spfResolvedDomain, spfResult)
    if not spfResolvedDomain or not spfResult then
        return Dmarc.Status.Unknown
    end

    if self.Verdict == nil then
        local verdict, logDetails = self:CalculateVerdict(spfResolvedDomain, spfResult)
        self.StatWriter:PushStr("verdict", DmarcStatusToText(verdict))
        Context:Logger(KAS_LOG_LEVEL.INFO, '[Dmarc] Status: ' .. DmarcStatusToText(verdict) .. ';' .. ' Details: ' .. logDetails .. ';' .. ' Parsed domain: ' .. self.FromDomain .. ';' .. ' Mail from domain:' .. spfResolvedDomain)
        self.Verdict = verdict
    end
    return self.Verdict
end

function DmarcVerifier:GetDmarcPolicy()
    local dmarcRecord = self.DomainPolicyRecord
    if dmarcRecord == '' then
        dmarcRecord = self.OrganizationPolicyRecord
    end

    local errorCode, parsedRecord = DmarcVerifier.ParseRecord(dmarcRecord)
    if errorCode ~= Dmarc.Code.Success then
        return ''
    end

    if self.DomainPolicyRecord ~= '' then
        return parsedRecord.p
    else
        return parsedRecord.sp
    end
end

function DmarcVerifier:GetAlignedSignatures()
    return self.AlignedSignatures
end
