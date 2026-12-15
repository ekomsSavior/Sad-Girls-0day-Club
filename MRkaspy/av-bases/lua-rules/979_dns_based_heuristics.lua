local function IsIpV4Special(ip)
    if IpUtils.is_equal(extractIpFromString(nil, "0.0.0.0"), ip) then
        return true
    end

    if IpUtils.is_equal(extractIpFromString(nil, "255.255.255.255"), ip) then
        return true
    end

    if IpUtils.is_in_range(extractIpFromString(nil, "127.0.0.0"), extractIpFromString(nil, "127.255.255.255"), ip) then
        return true
    end

    if IpUtils.is_in_range(extractIpFromString(nil, "192.168.0.0"), extractIpFromString(nil, "192.168.255.255"), ip) then
        return true
    end

    if IpUtils.is_in_range(extractIpFromString(nil, "172.16.0.0"), extractIpFromString(nil, "172.31.255.255"), ip) then
        return true
    end

    if IpUtils.is_in_range(extractIpFromString(nil, "10.0.0.0"), extractIpFromString(nil, "10.255.255.255"), ip) then
        return true
    end

    return false
end

local function IsIpV6Special(ip)
    if IpUtils.is_equal(extractIpFromString(nil, "::"), ip) then
        return true
    end

    if IpUtils.is_equal(extractIpFromString(nil, "::1"), ip) then
        return true
    end

    if IpUtils.is_in_range(extractIpFromString(nil, "2001:db8::"), extractIpFromString(nil, "2001:db8:ffff:ffff:ffff:ffff:ffff:ffff"), ip) then
        return true
    end
    
    if IpUtils.is_in_range(extractIpFromString(nil, "fc00::"), extractIpFromString(nil, "fdff:ffff:ffff:ffff:ffff:ffff:ffff:ffff"), ip) then
        return true
    end

    if IpUtils.is_in_range(extractIpFromString(nil, "fe80::"), extractIpFromString(nil, "febf:ffff:ffff:ffff:ffff:ffff:ffff:ffff"), ip) then
        return true
    end

    if IpUtils.is_in_range(extractIpFromString(nil, "fec0::"), extractIpFromString(nil, "feff:ffff:ffff:ffff:ffff:ffff:ffff:ffff"), ip) then
        return true
    end

    if IpUtils.is_in_range(extractIpFromString(nil, "ff00::"), extractIpFromString(nil, "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff"), ip) then
        return true
    end

    return false
end

function IsIpSpecial(ip)
    if isV6(ip) then 
        return IsIpV6Special(ip)
    end
    return IsIpV4Special(ip)
end

local function FormatReverseIpLookup(ip)
    if isV6(ip) then 
        return IpUtils.format_reverse_ipv6(ip)
    end
    return IpUtils.format_reverse_ipv4(ip)
end

local function SelectIpFrom()
    local ip = extractIpFromString(nil, Context:GetAttribute(attrs.MAIL_ATTR_CLIENT_ADDR))
    if not ip then
        Context:Logger(KAS_LOG_LEVEL.INFO, 'SelectIpFromByConfig: extractIpFromString returned nil.')
    end

    return ip
end

local function MailFromDomain()
    local mailFrom = Context:GetAttribute(attrs.MAIL_ATTR_MAIL_FROM)
    if not mailFrom then
        return ''
    end

    local index = string.find(mailFrom, '@')
    if not index then
        return ''
    end

    return string.sub(mailFrom, index + 1) or ''
end

function OnIpFromResolvedPrototype(context, answer)
    context.ReverseDnsStatus = answer:GetStatus()
    return DnsResolver.Continue
end

function OnMailFromResolvedPrototype(context, answer)
    context.MailFromMxStatus = answer:GetStatus()
    return DnsResolver.Continue
end

function OnHeloAResolvedPrototype(context, answer)
    context.HeloAStatus = answer:GetStatus()
    return DnsResolver.Continue
end

function OnHeloMxResolvedPrototype(context, answer)
    context.HeloMxStatus = answer:GetStatus()
    return DnsResolver.Continue
end

DnsBasedHeuristics = {}
DnsBasedHeuristics.__index = DnsBasedHeuristics

function DnsBasedHeuristics.Create(resolver)
    local ret = {}
    setmetatable(ret, DnsBasedHeuristics)
    ret.ReverseDnsStatus = nil
    ret.MailFromMxStatus = nil
    ret.HeloAStatus      = nil
    ret.HeloMxStatus     = nil
    ret.Resolver = resolver
    return ret
end

function DnsBasedHeuristics:ScheduleIpFromCheck()
    local ipFrom = SelectIpFrom()
    if not ipFrom then
        Context:Logger(KAS_LOG_LEVEL.INFO, 'ScheduleIpFromCheck: no sender ip')
        return
    end
    
    if IsIpSpecial(ipFrom) then
        Context:Logger(KAS_LOG_LEVEL.INFO, 'ScheduleIpFromCheck: from address is local or special')
        return
    end

    OnIpFromResolved = Bind1(OnIpFromResolvedPrototype, self)
    self.Resolver:AddRequest(FormatReverseIpLookup(ipFrom), 'ptr', 'OnIpFromResolved')
end

function DnsBasedHeuristics:ScheduleMailFromCheck()
    local domainFrom = MailFromDomain()
    if domainFrom == '' then
        Context:Logger(KAS_LOG_LEVEL.INFO, 'ScheduleMailFromCheck: cant parse domain from mailfrom')
        return
    end

    OnMailFromResolved = Bind1(OnMailFromResolvedPrototype, self)
    self.Resolver:AddRequest(domainFrom, 'mx', 'OnMailFromResolved')
end

function DnsBasedHeuristics:ScheduleHeloMxCheck()
    local domainHelo = Context:GetAttribute(attrs.MAIL_ATTR_HELO_NAME) or ''
    if domainHelo == '' then
        Context:Logger(KAS_LOG_LEVEL.INFO, 'ScheduleHeloMxCheck: domain from helo is empty')
        return
    end
    OnHeloMxResolved = Bind1(OnHeloMxResolvedPrototype, self)
    self.Resolver:AddRequest(domainHelo, 'mx', 'OnHeloMxResolved')
end

function DnsBasedHeuristics:ScheduleHeloACheck()
    local domainHelo = Context:GetAttribute(attrs.MAIL_ATTR_HELO_NAME) or ''
    if domainHelo == '' then
        Context:Logger(KAS_LOG_LEVEL.INFO, 'ScheduleHeloACheck: domain from helo is empty')
        return
    end
    OnHeloAResolved = Bind1(OnHeloAResolvedPrototype, self)
    self.Resolver:AddRequest(domainHelo, 'a', 'OnHeloAResolved')
end

function DnsBasedHeuristics:IsMailFromNotInDns()
    return self.MailFromMxStatus == DnsResolver.DnsHostNotFound
end

function DnsBasedHeuristics:IsIpFromNotInDns()
    return self.ReverseDnsStatus == DnsResolver.DnsHostNotFound
end

function DnsBasedHeuristics:IsHeloMxNotInDns()
    return self.HeloMxStatus == DnsResolver.DnsHostNotFound
end

function DnsBasedHeuristics:IsHeloANotInDns()
    return self.HeloAStatus == DnsResolver.DnsHostNotFound
end
