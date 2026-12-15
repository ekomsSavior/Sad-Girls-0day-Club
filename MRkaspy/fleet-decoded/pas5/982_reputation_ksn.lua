ReputationSerializer = {}
ReputationSerializer.__index = ReputationSerializer

function ReputationSerializer.Create()
    local ret = {}
    setmetatable(ret, ReputationSerializer)
    ret.Request = ''
    -- reqType, source, request
    ret.Result = {}
    return ret
end

function ReputationSerializer:HaveRequestData()
    return self:GetRequest() ~= ''
end

function ReputationSerializer:Append(reqType, source, request)
    if self.Request ~= '' then
        self.Request = self.Request .. ';'
    end
    self.Request = self.Request .. request
    table.insert(self.Result, {reqType=reqType, source=source, request=request})
    Context:Logger(KAS_LOG_LEVEL.DEBUG, "Reputation : " .. reqType .. ' ' .. source)
end

function ReputationSerializer:ScheduleIpFrom()
    local ipStr = GetIpFrom()
    if not ipStr then
        return
    end

    self:Append('first_ip', ipStr, ReverseIpV4(ipStr))
end

function ReputationSerializer:ScheduleExternalRcvd()
    local ipLimitMax = 5
    for _,v in pairs(Table.Slice(Table.Unique(GetExternalIpsStrings()),1,ipLimitMax)) do
        self:Append('external_rcvd', v, ReverseIpV4(v))
    end
end

function ReputationSerializer:ScheduleBodyUrls()
    for _,domain in pairs(GetDomainForResolve()) do
        if ValidateDomain(domain) then
            self:Append('body_url', domain, domain)
        end
    end
end

function ReputationSerializer:ScheduleMimeDomains()
    local from = ParseHeaderDomain("From")
    if from ~= '' then
        self:Append('mime_from', from, from)
    end

    local id = ParseHeaderDomain("Message-ID")
    if id ~= '' then
        self:Append('message_id', id, id)
    end

    local reply = ParseHeaderDomain("Reply-To")
    if reply ~= '' then
        self:Append('reply_to', reply, reply)
    end
end

function ReputationSerializer:ScheduleHeloDomain()
    local helo = ValidateDomain(eml.helo or '')
    if not helo then
        Context:Logger(KAS_LOG_LEVEL.DEBUG, "Reputation no valid domain in helo")
        return
    end

    self:Append('helo', helo, helo)
end

function ReputationSerializer:ScheduleSmtpFromDomain()
    local smtp_from_domain = ValidateDomain(eml.smtp_from_domain or '')
    if not smtp_from_domain then
        Context:Logger(KAS_LOG_LEVEL.DEBUG, "Reputation no valid smtp from domain")
        return
    end

    self:Append('smtp_from', smtp_from_domain, smtp_from_domain)
end

function ReputationSerializer:ScheduleSblIps(uriSblIps)
    for _,v in pairs(uriSblIps) do
        self:Append('rhs_body_url', v.sourceUrl, ReverseIpV4(v.resolvedIp))
    end
end

function ReputationSerializer:ScheduleReverseIpDomain(domain)
    local smtpDomain = ValidateDomain(domain or '')
    if not smtpDomain then
        Context:Logger(KAS_LOG_LEVEL.DEBUG, "Reputation no valid reverse smtp.ip domain")
        return
    end

    self:Append('rdns_first_ip', GetIpFrom(), smtpDomain)
end

function ReputationSerializer:ScheduleSelfTest()
    self:Append('self_test', GetEternalQuarantineIp(), ReverseIpV4(GetEternalQuarantineIp()))
    self:Append('self_test', GetEternalQuarantineDomain(), GetEternalQuarantineDomain())
    self:Append('self_test', GetEternalAllIpsIp(), ReverseIpV4(GetEternalAllIpsIp()))
end

-- public:

ForceExternalRcvd = false

function  ReputationSerializer:ScheduleCheck(uriSblIps, smtpDomain)
    self:ScheduleIpFrom()
    
    if ForceExternalRcvd then
        self:ScheduleExternalRcvd()
    end

    self:ScheduleBodyUrls()
    self:ScheduleMimeDomains()
    self:ScheduleHeloDomain()
    self:ScheduleSmtpFromDomain()
    self:ScheduleSblIps(uriSblIps)
    self:ScheduleReverseIpDomain(smtpDomain)

    if self:HaveRequestData() then
        self:ScheduleSelfTest()
    end
end

function ReputationSerializer:GetRequest()
    return self.Request
end

function ReputationSerializer:SetRequestString()
    if self:HaveRequestData() then
        local request = self:GetRequest()
        Context:CloudSetRequestString("reputation", request)
        Context:Logger(KAS_LOG_LEVEL.INFO, "[KsnCloudRules] request = " .. request)
    end
end

local function ParseRecordset(recordset)
    local resource, records = string.match(recordset, "([^:]+):(.+)")
    if not resource or not records then
        return {}
    end

    local ret = {}
    for record in string.gmatch(records, '([^,]+)') do
        table.insert(ret, {request=resource, code=record})
    end
    return ret
end

local function ParseResponse(response)
    local ret = {}
    for recordset in string.gmatch(string.gsub(response, "%s+", ""), '([^;]+)') do
        ret = Table.UnionAll(ret, ParseRecordset(recordset))
    end
    return ret
end

function ReputationSerializer:GetMatchedLists(response)
    local hashInRequest = Table.Transform(ParseResponse(response), function(r) return r.request end)
    local notFoundResources = Table.Transform(Table.DeleteIf(self.Result, function(r) return Table.FindByValue(hashInRequest,r.request) end), function(r) local res = {} res.hash = r.source res.data = r.reqType res.code = GetNotFoundLampCode() return res end)

    local foundedResources = Table.CrossJoin(self.Result, ParseResponse(response), function(r1,r2) return r1.request == r2.request end, function(r1,r2) local r = {} r.hash = r1.source r.data = r1.reqType r.code = r2.code return r end)
    
    return Table.UnionAll(notFoundResources, foundedResources)
    -- hash, data, code
end


-- New implementation of ReputationSerializer

local function semicolonIfNeeded( str )
    if str ~= '' then return ';'
    else return ''
    end
end

local ReqType_reputationIp = {
    'first_ip', 
    'external_rcvd', 
    'rhs_body_url',
}

local ReqType_reputationDomain = {
    'body_url',
    'rdns_first_ip',
    'mime_from',
    'message_id',
    'reply_to',
    'helo',
    'smtp_from',
}

local ReqType_Exact = {
    'html_crc',
}


ReputationSerializer2 = {}
setmetatable(ReputationSerializer2,{__index = ReputationSerializer})

function ReputationSerializer2.Create()
    local ret = {}
    setmetatable(ret,{__index=ReputationSerializer2})

    ret.RequestReputationIp = ''
    ret.RequestReputationDomain = ''
    ret.RequestExact = ''

    ret.Result = {}

    return ret
end

function ReputationSerializer2:HaveRequestData()
    return self.RequestReputationIp ~= ''
    or self.RequestReputationDomain ~= ''
    or self.RequestExact ~= ''
end

function ReputationSerializer2:SetRequestString()
    if self.RequestReputationIp ~= '' then 
        Context:CloudSetRequestString("reputationIP", self.RequestReputationIp)
        Context:Logger(KAS_LOG_LEVEL.INFO, "[KsnCloudRules] reputationIP request = " .. self.RequestReputationIp)
    end

    if self.RequestReputationDomain ~= '' then 
        Context:CloudSetRequestString("reputationDomain", self.RequestReputationDomain)
        Context:Logger(KAS_LOG_LEVEL.INFO, "[KsnCloudRules] reputationDomain request = " .. self.RequestReputationDomain)
    end

    if self.RequestExact ~= '' then 
        Context:CloudSetRequestString("Exact", self.RequestExact)
        Context:Logger(KAS_LOG_LEVEL.INFO, "[KsnCloudRules] Exact request = " .. self.RequestExact)
    end
end


function ReputationSerializer2:DispatchRequest(reqType, request)
    if  Table.FindByValue(ReqType_reputationIp, reqType) then
        self.RequestReputationIp = self.RequestReputationIp .. semicolonIfNeeded(self.RequestReputationIp) .. request
        return true
    end

    if Table.FindByValue(ReqType_reputationDomain, reqType) then
        self.RequestReputationDomain = self.RequestReputationDomain .. semicolonIfNeeded(self.RequestReputationDomain) .. request
        return true
    end

    if Table.FindByValue(ReqType_Exact,reqType) then
        self.RequestExact = self.RequestExact .. semicolonIfNeeded(self.RequestExact) .. request
        return true
    end

    return false
end

function ReputationSerializer2:Append(reqType, source, request)
    if self:DispatchRequest(reqType, request) then
        table.insert(self.Result, {reqType=reqType, source=source, request=request})
        Context:Logger(KAS_LOG_LEVEL.DEBUG, "Reputation : " .. reqType .. ' ' .. source)
    end
end

function ReputationSerializer2:AppendIp(reqType, source, request)
    self.RequestReputationIp = self.RequestReputationIp .. semicolonIfNeeded(self.RequestReputationIp) .. request
    table.insert(self.Result, {reqType=reqType, source=source, request=request})
    Context:Logger(KAS_LOG_LEVEL.DEBUG, "Reputation : " .. reqType .. ' ' .. source)
end

function ReputationSerializer2:AppendDomain(reqType, source, request)
    self.RequestReputationDomain = self.RequestReputationDomain .. semicolonIfNeeded(self.RequestReputationDomain) .. request
    table.insert(self.Result, {reqType=reqType, source=source, request=request})
    Context:Logger(KAS_LOG_LEVEL.DEBUG, "Reputation : " .. reqType .. ' ' .. source)
end


function ReputationSerializer2:ScheduleSelfTest()
    self:AppendIp('self_test', GetEternalQuarantineIp(), ReverseIpV4(GetEternalQuarantineIp()))
    self:AppendDomain('self_test', GetEternalQuarantineDomain(), GetEternalQuarantineDomain())
    self:AppendIp('self_test', GetEternalAllIpsIp(), ReverseIpV4(GetEternalAllIpsIp()))
end


-- Interface

ReputationSerializerInterface = {}
ReputationSerializerInterface.__index = ReputationSerializerInterface

function ReputationSerializerInterface.Create()
    local ret = {}
    setmetatable(ret,ReputationSerializerInterface)

    ret.Implementations = {}
    table.insert(ret.Implementations,ReputationSerializer.Create())
    table.insert(ret.Implementations,ReputationSerializer2.Create())

    return ret
end

function ReputationSerializerInterface:HaveRequestData()
    for _,i in ipairs(self.Implementations) do
        if i:HaveRequestData() then return true end
    end
    return false
end

function ReputationSerializerInterface:ScheduleCheck(uriSblIps, smtpDomain)
    for _,i in ipairs(self.Implementations) do
        i:ScheduleCheck(uriSblIps,smtpDomain)
    end
end

function ReputationSerializerInterface:SetRequestString()
    for _,i in ipairs(self.Implementations) do
        i:SetRequestString()
    end
end

function ReputationSerializerInterface:GetMatchedLists(response)
    local ret = {}
    for _,i in ipairs(self.Implementations) do
        ret = Table.UnionAll(ret, i:GetMatchedLists(response))
    end
    return Table.Unique(ret)
end
