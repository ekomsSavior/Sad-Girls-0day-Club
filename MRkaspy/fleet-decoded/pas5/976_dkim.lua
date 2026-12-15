-- comments are quotes from DKIM RFC 4871

MaxDomainNameLength = 254
MaxTxtRecordLength = 1023 -- internal engine null terminated buffer size is 1024

function TraceSignatureMessage(level, str, signature)
    local sigParams = 'Dkim signature: '
    if (signature.Domain ~= nil) then
        sigParams = sigParams .. ' Domain: ' .. signature.Domain
    end
    if (signature.Status ~= nil) then
        sigParams = sigParams .. ' Status: ' .. signature.Status
    end
    if (signature.Selector ~= nil) then
        sigParams = sigParams .. ' Selector: ' .. signature.Selector
    end
    if (signature.SelectorValue ~= nil) then
        sigParams = sigParams .. ' SelectorValue: ' .. signature.SelectorValue
    end
    Context:Logger(level, str .. sigParams)
end

local function TxtRecordFromAnswer(answer)
    local selectorValue = ''
    -- 3.6.2.2.  Resource Record Types for Key Storage
    -- ... if there are multiple records in an RRset, the results are undefined...
    if answer:GetRecordsCount() == 0 then
        return selectorValue
    end

    local rr = answer:GetRecord(0)

    if (string.upper(rr:GetType()) == 'TXT') then
        -- 3.6.2.2.  Resource Record Types for Key Storage
        -- ... The only option defined in this base specification is "txt", indicating the use of a TXT Resource Record
        -- (RR).  A later extension of this standard may define another RR type...
        selectorValue = rr:GetData()
    end

    return selectorValue
end

function FormatFullSelector(selector, domain)
    -- 3.6.2.1.  Namespace
    return selector .. '._domainkey.' .. domain
end

local function VerifySignature(signature, dnsStatus, selectorValue)
    -- 6.1.  Extract Signatures from the Message
    -- In the following description, text reading "return status (explanation)" (where "status" is one of "PERMFAIL" or "TEMPFAIL")
    -- means that the verifier MUST immediately cease processing that signature.
    if dnsStatus == DnsResolver.DnsTimeoutExpired or dnsStatus == DnsResolver.DnsError then
        -- 6.1.2.2
        -- If the query for the public key fails to respond, the verifier MAY defer acceptance of this email and return TEMPFAIL
        return Dkim.DKIM_SELECTOR_DNS_TEMP_FAILURE
    elseif dnsStatus == DnsResolver.DnsHostNotFound then
        -- 6.1.2.3
        -- If the query for the public key fails because the corresponding key record does not exist, the verifier MUST immediately return PERMFAIL (no key for signature).
        return Dkim.DKIM_SELECTOR_DNS_PERM_FAILURE
    elseif #selectorValue > MaxTxtRecordLength then
        -- Treat long TXT RR as a syntax error. TODO: such logic must be performed inside signature:Verify
        -- 6.1.2.5
        -- If the result returned from the query does not adhere to the format defined in this specification, the Verifier MUST ignore the key record and return PERMFAIL (key syntax error).
        return Dkim.DKIM_SELECTOR_DNS_PERM_FAILURE
    end

    return signature:Verify(selectorValue)
end

function OnSelectorResolvedPrototype(context, answer)
    for key,sig in pairs(context.DkimSignaturesInfos) do 
        if sig.Selector == answer:GetDomain() and sig.Status == Dkim.DKIM_MAX_ERROR then -- status undefined yet
            local dnsStatus = answer:GetStatus()
            sig.SelectorValue = TxtRecordFromAnswer(answer)
            sig.Status = VerifySignature(sig.Signature, dnsStatus, sig.SelectorValue)
        end
    end

    return DnsResolver.Continue
end 

local function CreateSignatureInfo(signature)
    local info = {}
    info.Status = Dkim.DKIM_MAX_ERROR -- default means that not verified
    info.Signature = signature
    info.Domain = signature:GetDomain() -- we need Domain for Auth header
    info.Selector = ''

    if signature:GetParseStatus() ~= Dkim.DKIM_SUCCESS then
        -- 6.1.1.  Validate the Signature Header Field
        -- Implementers MUST meticulously validate the format and values in the
        -- DKIM-Signature header field; any inconsistency or unexpected values
        -- MUST cause the header field to be completely ignored and the verifier
        -- to return PERMFAIL (signature syntax error).
        info.Status = signature:GetParseStatus()
        return info
    end

    info.Selector = FormatFullSelector(signature:GetSelector(), info.Domain)
    local success
    success, info.Selector = pcall(ConvertToALabel, info.Selector)
    if not success then
        info.Status = Dkim.DKIM_SELECTOR_INVALID
    elseif string.len(info.Selector) > MaxDomainNameLength then
        info.Status = Dkim.DKIM_SELECTOR_DOMAIN_NAME_TOO_LONG
    end

    return info
end

local function ScheduleDnsCheck(info, resolver)
    resolver:AddRequest(info.Selector, 'txt', 'OnSelectorResolved')
end

-- public:

DkimVerifier = {}
DkimVerifier.__index = DkimVerifier

function DkimVerifier.Create()
    local ret = {}
    setmetatable(ret, DkimVerifier)
    ret.DkimSignaturesInfos = {}
    -- Domain
    -- Selector
    -- SelectorValue
    -- Status
    -- Signature
    return ret
end

function DkimVerifier:Schedule(parser, resolver)
    OnSelectorResolved = Bind1(OnSelectorResolvedPrototype, self) 

    if parser == nil or resolver == nil then
        Context:Logger(KAS_LOG_LEVEL.ERROR, '[Dmarc] Dkim schedule wrong params')
        return self.DkimSignaturesInfos
    end

    local signaturesIterator = parser:GetResults()
    local signature = signaturesIterator:GetNext()
    while signature do
        local info = CreateSignatureInfo(signature)
        if info.Status == Dkim.DKIM_MAX_ERROR then
            ScheduleDnsCheck(info, resolver)
        end
        table.insert(self.DkimSignaturesInfos, info)

        signature = signaturesIterator:GetNext()
    end

    return self.DkimSignaturesInfos
end

function DkimVerifier:GetSignaturesInfos()
    return self.DkimSignaturesInfos
end
