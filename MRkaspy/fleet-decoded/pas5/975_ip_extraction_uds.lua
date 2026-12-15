local function isUsefulForCloud(received)
    assert(received)
    local lf = 0 
    local fromDomain = received:get_from_domain(lf)
    return domainFilterForIps and (not domainFilterForIps(from)) or true
end

local function CmpIpsForUds(ip1, ip2)
    if (not ip1) or (not ip2) then
        return false
    end
    local oldMask = ip1.mask
    ip1.mask = IpUtils.determine_mask_size(ip1)
    result = IpUtils.is_equal(ip1, ip2)
    ip1.mask = oldMask
    return result
end

local function feedIpToIpAnalyzer(ip)
    if IpAnalyzer then
        if (IpAnalyzer:AddNewIp(ip) ~= 0) then
            error("Ip analyzer error, code "..tostring(err))
        end
    end
end

local function getSourceIp(ips)
  if not IpAnalyzer then return nil end
    forEach(ips, feedIpToIpAnalyzer)
    for k,v in pairs(ips) do
        if IpAnalyzer:IsExternal(v) then 
            return k
        end
    end
  return nil
end


local localIps = 
{
  {"192.168.0.0", "192.168.255.255"},
    {"10.0.0.0", "10.255.255.255"},
    {"172.16.0.0", "172.31.255.255"},
    {"0.0.0.0", "0.0.0.0"},
    {"127.0.0.0", "127.0.0.255"},
}

local function getLocalIpsIntervalsHelper()
    local result = {}
    for _,interval in ipairs(localIps) do
        table.insert(result, stringIntervalToKasIpInterval(interval))
    end
    return result
end

local getLocalIpsIntervals = memoize(getLocalIpsIntervalsHelper)


local function LuaLocalIpsIntervalCheck(intervalStart,intervalEnd,ipToCheck)
  local iS = LuaExtractIpFromString(intervalStart)
  local iE = LuaExtractIpFromString(intervalEnd)
  local ip = LuaExtractIpFromString(ipToCheck)
  if (not iS or not iE or not ip) then return false end
  local cmpResult = 
      iS[1] <= ip[1] and ip[1] <= iE[1] and
      iS[2] <= ip[2] and ip[2] <= iE[2] and
      iS[3] <= ip[3] and ip[3] <= iE[3] and
      iS[4] <= ip[4] and ip[4] <= iE[4] 
   return cmpResult
end


local function makeIntervalFilter(ipStat,intervals)
    assert(intervals)
    local function cl(ipStruct)
        assert(ipStruct)
    local isLocalIpByC = false
    local isLocalIpByLua = false
        for index, interval in pairs(intervals) do
      isLocalIpByC = IpUtils.is_in_range(interval[1], interval[2], ipStruct.ip)
      if isLocalIpByC then break end
        end
    if ipStruct.str then
      for k,v in pairs(localIps) do
          isLocalIpByLua = LuaLocalIpsIntervalCheck(v[1],v[2],ipStruct.str)
          if isLocalIpByLua then break end
      end
      if (isLocalIpByC ~= isLocalIpByLua and ipStat) then
        ipStat:PushStr("local_ip4_err",ipStruct.str) 
      end
    end
        return isLocalIpByC
    end
    return cl
end

function getIpFromEnvelope()
    local envelope = Context:GetEnvelope()
    return envelope and envelope.client_address or nil
end

function getUdsMaxIpCount()
    return 4
end

local function ipStructHasIp(ipStruct)
  return ipStruct.ip ~= nil
end

local function ipStructHasIpStr(ipStruct)
  return ipStruct.str ~= nil
end

local function ipStructHasV4(ipStruct)
  return isV4(ipStruct.ip)
end

local function ipStructHasV6(ipStruct)
  return isV6(ipStruct.ip)
end

local function FilterIps(ipStatistics)
  local envType = 0
  local isEnvUseless = Context:IsIPLocalOrZero()
  local receivedFields = getReceivedFieldsFromParser()
  if ipStatistics then
    local envelope = Context:GetEnvelope()
    if envelope then
      if not IpUtils.is_equal(envelope.client_address,IpUtils.create_ip_v4()) then
        envType = 1
      end
      if not IpUtils.is_equal(envelope.client_address_v6,IpUtils.create_ip_v6()) then
        envType = 2
      end
    end
    ipStatistics:PushInt("env_type", envType)
    ipStatistics:PushInt("ext_env", isEnvUseless and 0 or 1)
    if not isEnvUseless and envType == 1 then
        ipStatistics:PushStr("env_ip", Context:GetAttribute(attrs.MAIL_ATTR_CLIENT_ADDR))
    end
    ipStatistics:PushInt("rcv_fld",#receivedFields)
  end
  local allIps = getIpsFromReceivedFields(receivedFields,ipStatistics)
  local ips = filter(allIps, ipStructHasV4)
  local envelopeIp = getIpFromEnvelope()
  if envelopeIp and not IpUtils.is_equal(envelopeIp,IpUtils.create_ip_v4()) then
    local ipEnv = {ip = envelopeIp, str = Context:GetAttribute(attrs.MAIL_ATTR_CLIENT_ADDR)}
    table.insert(ips, 1, ipEnv)
  end
  ips = filter(ips, not1(makeIntervalFilter(ipStatistics,getLocalIpsIntervals())))
  local tmpIpValues = {}
  local tmpIpStrings = {}
    for k,v in pairs(ips) do
        if not CmpIpsForUds(v.ip, tmpIpValues[#tmpIpValues]) then
            table.insert(tmpIpValues, v.ip)
            table.insert(tmpIpStrings, v.str)
        end
    end
  if (ipStatistics) then
    ipStatistics:PushInt("sender_ip_num",#tmpIpStrings)
    local senderIps = {}
    if #tmpIpStrings > 0 then
      ipStatistics:PushStr("first_ip", tmpIpStrings[1])
      ipStatistics:PushStr("last_ip", tmpIpStrings[#tmpIpStrings])
      for i = 1,#tmpIpStrings do
          table.insert(senderIps, CreateStatisticWriter():PushStr("sender_ip",tmpIpStrings[i]))
      end
      ipStatistics:PushDocumentsArray("ips", senderIps)
    end
  end
  return tmpIpValues
end

function GetExternalIpsStrings()
    local source = GetIpsFromReceivedFields()
    local ret = filter(filter(filter(filter(source, ipStructHasIpStr), ipStructHasIp), ipStructHasV4), not1(makeIntervalFilter(nil, getLocalIpsIntervals())))
    local extractIp = function(f) return f.str end
    return Table.Transform(ret, extractIp)
end

function getUdsIpsIterator()
    local ips = FilterIps()
    local firstExtIp = getSourceIp(ips)
    ips = firstExtIp and fromslice(ips, firstExtIp) or ips
    return getIterator(toslice(ips, getUdsMaxIpCount()))
end

local function FillFromToInfo(ipStatistics)
    if not ipStatistics then return nil end

    local hdr_from_user, hdr_from_domain = select(2, GetHdrFromEmail())
    local hdr_from_user_crc = CrcStr(hdr_from_user)
    if hdr_from_domain then ipStatistics:PushStr("header_from_domain", hdr_from_domain) end
    if hdr_from_user_crc then ipStatistics:PushStr("header_from_user_crc", hdr_from_user_crc) end

    if GetFromOrganizationDomain() ~= '' then
        ipStatistics:PushStr("header_from_org_domain", GetFromOrganizationDomain())
    end

    local smtp_from_user, smtp_from_domain = select(2, GetSmtpFromEmail())
    local smtp_from_user_crc = CrcStr(smtp_from_user)
    if smtp_from_domain then ipStatistics:PushStr("smtp_from_domain", smtp_from_domain) end
    if smtp_from_user_crc then ipStatistics:PushStr("smtp_from_user_crc", smtp_from_user_crc) end

    local to_address, to_user, to_domain = GetHdrToEmail()
    local to_user_crc, to_domain_crc = CrcStr(to_user), CrcStr(to_domain)
    if to_domain_crc then ipStatistics:PushStr("to_crc_domain", to_domain_crc) end
    if to_user_crc then ipStatistics:PushStr("to_crc_user", to_user_crc) end
    if not to_address then ipStatistics:PushInt("no_to", 1) end

    return true
end

function FillDomains(ipStatistics)
  if not ipStatistics then return nil end
  FillFromToInfo(ipStatistics)
end


local function CheckStatHelpers()
  return Context.GetEnvelope and
         Context.GetReceivedIterator and
         Context.IsIPLocalOrZero and
         Context.GetAttribute and
         IpUtils  and
         IpUtils.is_equal and
         IpUtils.create_ip_v6 and
         IpUtils.create_ip_v4 and
         MessageHeaders.SetIteratorStart and
         MessageHeaders.GetHeaderValue
end

function FillIpExtractorStatistics()
  if not CheckStatHelpers() then return end
  local statWriter = CreateStatisticWriter()
  FilterIps(statWriter)
  FillDomains(statWriter)
  GetStatistic():PushFields(statWriter)
end



function initUdsIpsIterator()
    nextReceivedIpForUds, ipsForUdsResetter, getIpsForUdsCount = getUdsIpsIterator()
end
