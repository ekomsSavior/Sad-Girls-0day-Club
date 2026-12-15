-- substitute by getting iterator from Context object in production code

function isV4(ip)
	return tolua.type(ip) == "KASIPAddress"
end

function isV6(ip)
	return tolua.type(ip) == "KASIP6Address"
end

function getReceivedFieldsFromParser()
  local result = {}
  for item in ReceivedFields(Context) do
      table.insert(result, item)
  end
  return result
end

function LuaExtractIpFromString(ip)
  if ip == nil or type(ip) ~= "string" then
      return nil
  end
  local chunks = {ip:match("(%d+)%.(%d+)%.(%d+)%.(%d+)")}
  if (#chunks ~= 4) then return nil end
  local tmp = {}
  for k,v in pairs(chunks) do
    tmp[k] = tonumber(v)
    if (tonumber(v) < 0 or tonumber(v) > 255) then
      return nil
    end
  end
  return tmp
end

function getIpsFromReceivedFields(received,ipStat)
  local ips = map(received, Bind1(getIpFromReceivedField,ipStat))
	ips = filter(ips, not1(isNil))
	if #ips > limitOfExtractedIps() then
		ips = toslice(ips, limitOfExtractedIps())
	end
	return ips
end

function GetIpsFromReceivedFields()
    return getIpsFromReceivedFields(getReceivedFieldsFromParser())
end


function extractIpFromString(ipStat,str)
	if not str then
		return nil
	end
	local ipv4, ipv6 = IpUtils.create_ip_v4(), IpUtils.create_ip_v6()
  if IpUtils.extract_ip_address(str, ipv6) then
		assert(tolua.type(ipv6) == "KASIP6Address")
		return ipv6
	end
	if IpUtils.extract_ip_address(str, ipv4) then
		assert(tolua.type(ipv4) == "KASIPAddress")
    return ipv4
	end
	return nil
end

function getIpFromReceivedField(ipStat,received)
	assert(received)
  local lf, ipStruct = 0,{}
	ipStruct.ip = extractIpFromString(ipStat,received:get_from_tcp_info2(lf))
	if (ipStruct.ip) then 
    ipStruct.str = received:get_from_tcp_info2(lf)
    return ipStruct
	end
	ipStruct.ip = extractIpFromString(ipStat,received:get_from_tcp_info1(lf))
	if (ipStruct.ip) then 
    ipStruct.str = received:get_from_tcp_info1(lf)
		return ipStruct
	end
	ipStruct.ip = extractIpFromString(ipStat,received:get_from_tcp_add(lf))
	if (ipStruct.ip) then 
    ipStruct.str = received:get_from_tcp_add(lf)
		return ipStruct
	end
	ipStruct.ip = extractIpFromString(ipStat,received:get_from_domain(lf))
  ipStruct.str = received:get_from_domain(lf)
	return ipStruct
end

function stringIntervalToKasIpInterval(pair)
	local beginIp, endIp = IpUtils.create_ip_v4(), IpUtils.create_ip_v4()
	IpUtils.extract_ip_address(pair[1], beginIp)
	IpUtils.extract_ip_address(pair[2], endIp)
	return {beginIp, endIp}
end

function getIpsIterator()
  local parsedIps = {}
  for k,v in pairs(GetIpsFromReceivedFields()) do 
    if v.ip then table.insert(parsedIps,v.ip) end 
  end
	return getIterator(parsedIps)
end

function limitOfExtractedIps()
	return 64
end

function initIpsIterator()
	nextReceivedIp, ipsResetter, getIpsCount = getIpsIterator()
end
