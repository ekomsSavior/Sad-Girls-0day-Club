function ParseHeaderDomain(name)
    for headerValue in GetHeaderValue(name) do
        local _,_,domain = string.find(headerValue, [[[%w%%.!#$&'*+/=?^_`{|}~\-]+@([%w.-]+)>?%s*$]])
        if domain then
            return domain:gsub('%.$', '')
        end
    end

    return ''
end

function ValidateDomain(str)
    -- UTF-8 symbols are ignored because of infrastructure restrictions
    local domain = string.match(str, "([a-zA-Z%d._-]+)")
    if domain == str then
        return domain
    end
    return nil
end

function ReverseIpV4(ip)
    local chunks = {ip:match("(%d+)%.(%d+)%.(%d+)%.(%d+)")}
    local tmp = ''
    for k,v in pairs(chunks) do
        if tmp == '' then
            tmp = v
        else
            tmp = v .. '.' .. tmp
        end
    end
    return tmp
end

local function IsIpAddress(str)
    return str:match('%d+%.%d+%.%d+%.%d+') ~= nil
end

local function HasInvalidHostSymbol(str)
    return str:match(':') ~= nil
end

local function HasValidOrganizationDomain(str)
    local success = pcall(ParseOrganizationDomain,str)
    return success
end

local function ParseDomainFromUrl(url)
    if string.len(url) > 1024 then
        -- guard from trash
        return ''
    end

    local parsed = ParseUrl(url)

    local validSchemes = {}
    validSchemes['http'] = true
    validSchemes['https'] = true
    validSchemes['ftp'] = true
    validSchemes['ftps'] = true
    validSchemes['gopher'] = true
    validSchemes['mailto'] = true
    if not parsed.scheme or not validSchemes[parsed.scheme] then
        return ''
    end

    parsed.host = parsed.host or ''

    if IsIpAddress(parsed.host) then
        return ''
    end
    
    if HasInvalidHostSymbol(parsed.host) then
        return ''
    end

    if not HasValidOrganizationDomain(parsed.host) then
        return ''
    end

    return parsed.host
end

function GetDomainsFromBodyUrls()
    local ret = {}

    for _, data in ipairs(eml.urls_uniq) do
        local rfc2396domain = ParseDomainFromUrl(data)
        if rfc2396domain ~= '' then
            table.insert(ret, rfc2396domain)
        end
    end
    
    return ret
end

function GetDomainForResolve()
    local limitForResolve = 10
    return Table.UnionAll(Table.Slice(Table.Unique(GetDomainsFromBodyUrls()), 1 , limitForResolve),Table.Slice(GetDomainsFromPdfAttaches(), 1 , limitForResolve))
end


function GetIpFrom()
    if not IpUtils then
        return nil
    end

    local ipStr = Context:GetAttribute(attrs.MAIL_ATTR_CLIENT_ADDR)
    local ip = extractIpFromString(nil, ipStr)
    if ip and not IsIpSpecial(ip) and not isV6(ip) then
        Context:Logger(KAS_LOG_LEVEL.DEBUG, "Reputation first_ip is smtp ip : " .. ipStr)
        return ipStr
    end

    for _,v in pairs(Table.Slice(GetExternalIpsStrings(),1,1)) do
        Context:Logger(KAS_LOG_LEVEL.DEBUG, "Reputation first_ip is first external recieved : " .. v)
        return v
    end

    Context:Logger(KAS_LOG_LEVEL.DEBUG, "Reputation no ip in smtp from and no external recieved")
    return nil
end

local function ProcessAnswer(answer, reqType, logIdentity, fnctr)
    if answer:GetStatus() ~= DnsResolver.DnsOk then 
        return DnsResolver.Continue
    end

    for i = 0, answer:GetRecordsCount() - 1 do
        local rr = answer:GetRecord(i)
        if string.lower(rr:GetType()) == reqType then
            Context:Logger(KAS_LOG_LEVEL.DEBUG, "Reputation : " .. (answer:GetDomain() or '') .. ' resolved in ' .. (rr:GetData() or '') .. ' source type ' .. logIdentity)
            fnctr(rr)
        end
    end

    return DnsResolver.Continue
end

function OnSblPreparationResolvedPrototype(context, answer)
    return ProcessAnswer(answer, 'a', 'sbl domain to ip preparation', function(rr) table.insert(context.UriSblIps, {resolvedIp = rr:GetData(), sourceUrl = answer:GetDomain()}) end)
end

function OnReverseIpResolvedPrototype(context, answer)
    return ProcessAnswer(answer, 'ptr', 'smtp ip reverse', function(rr) context.SmtpIpDomain = rr:GetData() end)
end

function ProcessResolvedCodes(context, reputationType, requestHash, answer)
    return ProcessAnswer(answer, 'a', reputationType, function (rr) table.insert(context.Result, {data = reputationType, code = rr:GetData(), hash = requestHash}) end)
end

ReputationResolver = {}
ReputationResolver.__index = ReputationResolver

function ReputationResolver.Create(useDomains, useIPs, zone, resolver)
    local ret = {}
    setmetatable(ret, ReputationResolver)
    ret.UseDomains = useDomains
    ret.UseIps = useIPs
    ret.Zone = zone
    ret.Resolver = resolver
    ret.Result = {}
    ret.UriSblIps = {}
    ret.SmtpIpDomain = ''
    ret.ReqNum = 0
    return ret
end

function ReputationResolver:CreateUniqueGlobalCallbackWrapper(callback)
    self.ReqNum = self.ReqNum + 1
    local callbackName = 'OnReputationResourceResolved' .. tostring(self.ReqNum)
    _G[callbackName] = callback
    return callbackName
end

function ReputationResolver:AddToResolver(request, reqType, callback)
    if string.len(request) > 255 then
        Context:Logger(KAS_LOG_LEVEL.DEBUG, "Reputaion too huge dns request to resolve : " .. request)
        return
    end

    self.Resolver:AddRequest(request, reqType, self:CreateUniqueGlobalCallbackWrapper(callback))
end

function ReputationResolver:ScheduleIpFrom()
    local ipStr = GetIpFrom()
    if not ipStr then
        return
    end

    Context:Logger(KAS_LOG_LEVEL.DEBUG, "Reputation smtp ip scheduled : " .. ipStr)
    self:AddToResolver(ReverseIpV4(ipStr) .. '.' .. self.Zone, 'a', Bind3(ProcessResolvedCodes, self, 'first_ip', ipStr))
end

function ReputationResolver:ScheduleExternalRcvd()
    local ipLimitMax = 5
    for _,v in pairs(Table.Slice(Table.Unique(GetExternalIpsStrings()),1,ipLimitMax)) do
        Context:Logger(KAS_LOG_LEVEL.DEBUG, "Reputation received ip scheduled : " .. v)
        self:AddToResolver(ReverseIpV4(v) .. '.' .. self.Zone, 'a', Bind3(ProcessResolvedCodes, self, 'external_rcvd', v))
    end
end

function ReputationResolver:ScheduleBodyUrls()
    for _,domain in pairs(GetDomainForResolve()) do
        Context:Logger(KAS_LOG_LEVEL.DEBUG, "Reputation body url domain prepared : " .. domain)
        self:AddToResolver(domain .. "." .. self.Zone, 'a', Bind3(ProcessResolvedCodes, self, 'body_url', domain))
    end
end

function ReputationResolver:ScheduleMimeDomains()
    local from = ParseHeaderDomain("From")
    if from ~= '' then
        Context:Logger(KAS_LOG_LEVEL.DEBUG, "Reputation From scheduled : " .. from)
        self:AddToResolver(from .. "." .. self.Zone, 'a', Bind3(ProcessResolvedCodes, self, 'mime_from', from))
    end

    local id = ParseHeaderDomain("Message-ID")
    if id ~= '' then
        Context:Logger(KAS_LOG_LEVEL.DEBUG, "Reputation Message-ID scheduled : " .. id)
        self:AddToResolver(id .. "." .. self.Zone, 'a', Bind3(ProcessResolvedCodes, self, 'message_id', id))
    end

    local reply = ParseHeaderDomain("Reply-To")
    if reply ~= '' then
        Context:Logger(KAS_LOG_LEVEL.DEBUG, "Reputation Reply-To scheduled : " .. reply)
        self:AddToResolver(reply .. "." .. self.Zone, 'a', Bind3(ProcessResolvedCodes, self, 'reply_to', reply))
    end
end

function ReputationResolver:ScheduleHeloDomain()
    local helo = ValidateDomain(eml.helo or '')
    if not helo then
        Context:Logger(KAS_LOG_LEVEL.DEBUG, "Reputation no valid domain in helo")
        return
    end

    Context:Logger(KAS_LOG_LEVEL.DEBUG, "Reputation smtp.helo scheduled : " .. helo)
    self:AddToResolver(helo .. "." .. self.Zone, 'a', Bind3(ProcessResolvedCodes, self, 'helo', helo))
end

function ReputationResolver:ScheduleSblPreparation() -- 1nd step
    for _,domain in pairs(GetDomainForResolve()) do
        Context:Logger(KAS_LOG_LEVEL.DEBUG, "Reputation body url domain prepared : " .. domain)
        self:AddToResolver(domain, 'a', Bind1(OnSblPreparationResolvedPrototype, self))
    end
end

function ReputationResolver:ScheduleReverseIpPreparation() -- 1nd step
    local ipStr = GetIpFrom()
    if not ipStr then
        return
    end

    self:AddToResolver(IpUtils.format_reverse_ipv4(extractIpFromString(nil, ipStr)), 'ptr', Bind1(OnReverseIpResolvedPrototype, self))
end

function ReputationResolver:ScheduleSblIps() -- 2nd step
    for _,v in pairs(self:GetUriSblIps()) do
        Context:Logger(KAS_LOG_LEVEL.DEBUG, "Reputation sbl ip scheduled : " .. v.resolvedIp)
        self:AddToResolver(ReverseIpV4(v.resolvedIp) .. '.' .. self.Zone, 'a', Bind3(ProcessResolvedCodes, self, 'rhs_body_url', v.sourceUrl))
    end
end

function ReputationResolver:ScheduleReverseIpDomain() -- 2nd step
    local smtpDomain = ValidateDomain(self:GetSmtpIpDomain() or '')
    if not smtpDomain then
        Context:Logger(KAS_LOG_LEVEL.DEBUG, "Reputation no valid reverse smtp.ip domain")
        return
    end

    Context:Logger(KAS_LOG_LEVEL.DEBUG, "Reputation smtp.ip domain schedued : " .. smtpDomain)
    self:AddToResolver(smtpDomain .. '.' .. self.Zone, 'a', Bind3(ProcessResolvedCodes, self, 'rdns_first_ip', GetIpFrom()))
end

function ReputationResolver:SchedulePreparationThrow()
    -- domains
    if self.UseDomains then
        self:ScheduleSblPreparation()
        self:ScheduleReverseIpPreparation()
    end
end

function  ReputationResolver:ScheduleCheckThrow()
    if self.UseIps then
        self:ScheduleIpFrom()
        --self:ScheduleExternalRcvd()
    end
    
    if self.UseDomains then
        self:ScheduleBodyUrls()
        self:ScheduleMimeDomains()
        self:ScheduleHeloDomain()
        self:ScheduleSblIps()
        self:ScheduleReverseIpDomain()
    end
end

-- public:

function ReputationResolver:SchedulePreparation()
    local stat, res = pcall(self.SchedulePreparationThrow, self)
    if not stat then
        Context:Logger(KAS_LOG_LEVEL.ERROR, "Error in SchedulePreparation " .. tostring(res))
    end
end

function  ReputationResolver:ScheduleCheck()
    local stat, res = pcall(self.ScheduleCheckThrow, self)
    if not stat then
        Context:Logger(KAS_LOG_LEVEL.ERROR, "Error in ScheduleCheck " .. tostring(res))
    end
end

function ReputationResolver:GetResult()
    -- data = 'reputation type', code = 'server record', hash = 'unique identifier or reputation resource'
    return self.Result
end

function ReputationResolver:GetUriSblIps()
    return self.UriSblIps
end

function ReputationResolver:GetSmtpIpDomain()
    return self.SmtpIpDomain
end
