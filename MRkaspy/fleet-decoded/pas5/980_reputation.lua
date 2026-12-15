local ReputationData={
    'body_url', -- domain
    'first_ip', -- ip
    'external_rcvd', -- ip
    'rhs_body_url', -- ip -- double request
    'helo', -- domain
    'rdns_first_ip', -- domain -- double request
    'mime_from', -- domain
    'reply_to', -- domain
    'message_id', -- domain
    'self_test', -- any data
    'html_crc', -- html checksum
}

local ReputationWeight={
    'spam',
    'probable',
    'clean',
    'quarantine',
    -- rate
}

function GetEternalQuarantineDomain() return 'd41d8cd98f00b204e9800998ecf8427e.com' end
function GetEternalQuarantineIp() return '127.0.0.199' end
function GetEternalAllIpsIp() return '127.0.0.200' end

ReputationList={
    {name = 'sget',       type='content', matchRule=Bind1(Equal, '127.0.0.2'), 
                                          score=Bind1(Return, 'spam')},
    {name = 'sget_sbl',    type='content', matchRule=Bind1(Equal, '127.0.0.3'), 
                                          score=Bind1(Return, 'spam')},
    {name = 'rp_black',   type='sender',  matchRule=Bind1(Equal, '127.2.3.0'), 
                                          score=Bind1(Return, '50')},
    {name = 'rp_white',   type='sender',  matchRule=Bind1(Equal, '127.2.2.0'), 
                                          score=Bind1(Return, 'clean')},
   {name = 'rp_score',   type='sender',  matchRule=function(code) local lastChunk = string.match(code,"127.2.4.(%d+)") 
                                                    return lastChunk ~= nil and tonumber(lastChunk) <= 100 and tonumber(lastChunk) >= 0 end,
                                          score=function(code) 
                                                local lastChunk = string.match(code,"127.2.4.(%d+)") 
                                                if tonumber(lastChunk) >= 70 then return 'clean' end
                                                return tostring(math.floor((70-tonumber(lastChunk))/140*80)) end},
    {name = 'sget_white_ips', type='sender',  matchRule=Bind1(Equal, '127.4.0.2'), 
                                          score=Bind1(Return, 'clean')},
    {name = 'sget_white_domains', type='content',  matchRule=Bind1(Equal, '127.4.0.1'), 
                                          score=Bind1(Return, 'clean')},
    {name = 'cssdbl_by_owners', type='content', matchRule=Bind1(Equal, '127.7.0.1'), 
                                          score=Bind1(Return, 'spam'),
                                          notify_if_cleaned=true},
    {name = 'cssdbl_by_owners_11', type='content', matchRule=Bind1(Equal, '127.7.0.11'), 
                                          score=Bind1(Return, 'spam'),
                                          notify_if_cleaned=true},
    {name = 'cssdbl_by_owners_12', type='content', matchRule=Bind1(Equal, '127.7.0.12'), 
                                          score=Bind1(Return, 'spam'),
                                          notify_if_cleaned=true},
    {name = 'cssdbl_by_owners_13', type='content', matchRule=Bind1(Equal, '127.7.0.13'), 
                                          score=Bind1(Return, 'spam'),
                                          notify_if_cleaned=true},
    {name = 'cssdbl_by_owners_14', type='content', matchRule=Bind1(Equal, '127.7.0.14'), 
                                          score=Bind1(Return, 'spam'),
                                          notify_if_cleaned=true},
    {name = 'cssdbl_by_owners_15', type='content', matchRule=Bind1(Equal, '127.7.0.15'), 
                                          score=Bind1(Return, 'spam'),
                                          notify_if_cleaned=true},
    {name = 'cssdbl_by_owners_16', type='content', matchRule=Bind1(Equal, '127.7.0.16'), 
                                          score=Bind1(Return, 'spam'),
                                          notify_if_cleaned=true},
    {name = 'cssdbl_by_owners_17', type='content', matchRule=Bind1(Equal, '127.7.0.17'), 
                                          score=Bind1(Return, 'spam'),
                                          notify_if_cleaned=true},
    {name = 'cssdbl_by_owners_18', type='content', matchRule=Bind1(Equal, '127.7.0.18'), 
                                          score=Bind1(Return, 'spam'),
                                          notify_if_cleaned=true},
    {name = 'cssdbl_by_owners_19', type='content', matchRule=Bind1(Equal, '127.7.0.19'), 
                                          score=Bind1(Return, 'spam'),
                                          notify_if_cleaned=true},
    {name = 'cssdbl_by_senders', type='content', matchRule=Bind1(Equal, '127.7.0.2'), 
                                          score=Bind1(Return, 'spam'),
                                          notify_if_cleaned=true},
    {name = 'sget_ksntop', type='content', matchRule=Bind1(Equal, '127.4.0.3'), 
                                          score=Bind1(Return, 'clean')},
    {name = 'sget_alexatop', type='content', matchRule=Bind1(Equal, '127.4.0.4'), 
                                          score=Bind1(Return, 'clean')},
    {name = 'sget_dynamic', type='sender', matchRule=Bind1(Equal, '127.7.7.6'),
                                          score=Bind1(Return, 'spam')},
    {name = 'eternal_quarantine_domain', type='content', matchRule=function(code, resource) return code == '127.7.1.1' and resource == GetEternalQuarantineDomain() end,
                                          score=Bind1(Return, '0')},
    {name = 'eternal_quarantine_ip', type='sender', matchRule=function(code, resource) return code == '127.7.1.2' and resource == GetEternalQuarantineIp() end,
                                          score=Bind1(Return, '0')},
    {name = 'mass_mail_from_not_seen', type='sender', matchRule=Bind1(Equal, '127.7.2.1'), 
                                          score=Bind1(Return, '0')},
    {name = 'new_subnets_2ip', type='sender', matchRule=Bind1(Equal, '127.7.3.1'), 
                                          score=Bind1(Return, '0')},
    {name = 'new_subnets_3ip', type='sender', matchRule=Bind1(Equal, '127.7.3.2'), 
                                          score=Bind1(Return, 'spam')},
    {name = 'known_ss_subnets', type='sender', matchRule=Bind1(Equal, '127.7.3.3'), 
                                          score=Bind1(Return, '0')},
    {name = 'iprep_blacklist', type='sender', matchRule=Bind1(Equal, '127.7.4.1'), 
                                          score=Bind1(Return, 'spam')},
    {name = 'susp_ss_bnets', type='sender',  matchRule=Bind1(Equal, '127.7.3.4'), 
                                          score=Bind1(Return, '0')},
    {name = 'quarantine_domains', type='sender',  matchRule=Bind1(Equal, '127.7.0.4'), 
                                          score=Bind1(Return, 'spam')},
    {name = 'latterly_changed_domains', type='sender',  matchRule=Bind1(Equal, '127.7.0.3'),
                                          score=Bind1(Return, 'spam')},
    {name = 'no_ptr', type='sender', matchRule=Bind1(Equal, '127.7.3.6'), 
                                          score=Bind1(Return, 'spam')},
    {name = 'dynamic', type='sender', matchRule=Bind1(Equal, '127.7.3.7'), 
                                          score=Bind1(Return, 'spam')},
    {name = 'dnswl', type='sender', matchRule=Bind1(Equal, '127.7.5.0'), 
                                          score=Bind1(Return, 'clean')},
    {name = 'bot_ip', type='sender', matchRule=Bind1(Equal, '127.7.3.8'), 
                                          score=Bind1(Return, 'spam')},
    {name = 'targeted_xbl_ips', type='sender', matchRule=Bind1(Equal, '127.7.3.9'), 
                                          score=Bind1(Return, 'spam')},
    {name = 'half_year_created',   type='sender',
    matchRule=function(code)
        local lastChunk = string.match(code,"127.8.0.(%d+)")
        return lastChunk ~= nil and (tonumber(lastChunk) <= 180 and tonumber(lastChunk) > 30)
    end,
    score=Bind1(Return, 'spam')},
    {name = 'month_created',   type='sender',
    matchRule=function(code)
        local lastChunk = string.match(code,"127.8.0.(%d+)")
        return lastChunk ~= nil and tonumber(lastChunk) <= 30 and tonumber(lastChunk) > 7
    end,
    score=Bind1(Return, 'spam')},
    {name = 'week_created',   type='sender',
    matchRule=function(code)
        local lastChunk = string.match(code,"127.8.0.(%d+)")
        return lastChunk ~= nil and tonumber(lastChunk) <= 7
    end,
    score=Bind1(Return, 'spam')},
    {name = 'month_created_from', type='sender',  matchRule=Bind1(Equal, '127.8.0.29'),
                                                              score=Bind1(Return, '0')},
    {name = 'phish_url_for_ektask', type='content', matchRule=Bind1(Equal, '127.10.0.0'), 
                                          score=Bind1(Return, '0')},
    {name = 'domain_spoofing', type='content', matchRule=Bind1(Equal, '127.7.7.7'),
                                          score=Bind1(Return, '0')},
    {name = 'white_domains', type='sender', matchRule=Bind1(Equal, '127.5.0.1'),
                                          score=Bind1(Return, '0')},
    {name = 'white_ips', type='sender', matchRule=Bind1(Equal, '127.5.0.2'),
                                          score=Bind1(Return, '0')},
}

InvertedList={
    {name = 'not_seen_domains', type='content', matchRule=Bind1(Equal, '127.7.1.1'), 
                                          score=Bind1(Return, 'quarantine')},
    {name = 'not_seen_urls_domains', type='content', matchRule=Bind1(Equal, '127.7.1.1'),
                                          score=Bind1(Return, '0')},
    {name = 'not_seen_ips', type='sender', matchRule=Bind1(Equal, '127.7.1.2'), 
                                          score=Bind1(Return, 'quarantine')},
}

local Timeouted = '255.255.255.255'
local NotFoundLampCode = '0.0.0.0' function GetNotFoundLampCode() return NotFoundLampCode end

ListDataMatch={
    {list='sget',       data='body_url'},
    {list='sget_sbl',       data='rhs_body_url'},
    {list='rp_black',   data='first_ip'},
    {list='rp_white',   data='first_ip'},
    {list='rp_score',   data='first_ip'},
    {list='sget_white_ips', data='first_ip'},
    {list='sget_white_domains', data='body_url'},
    {list='sget_white_domains', data='rhs_body_url'},
    {list='sget_white_domains', data='helo'},
    {list='sget_white_domains', data='rdns_first_ip'},
    {list='sget_white_domains', data='reply_to'},
    {list='sget_white_domains', data='message_id'},
    {list='cssdbl_by_owners', data='body_url'},
    {list='cssdbl_by_owners', data='mime_from'},
    {list='cssdbl_by_owners_11', data='body_url'},
    {list='cssdbl_by_owners_11', data='mime_from'},
    {list='cssdbl_by_owners_12', data='body_url'},
    {list='cssdbl_by_owners_12', data='mime_from'},
    {list='cssdbl_by_owners_13', data='body_url'},
    {list='cssdbl_by_owners_13', data='mime_from'},
    {list='cssdbl_by_owners_14', data='body_url'},
    {list='cssdbl_by_owners_14', data='mime_from'},
    {list='cssdbl_by_owners_15', data='body_url'},
    {list='cssdbl_by_owners_15', data='mime_from'},
    {list='cssdbl_by_owners_16', data='body_url'},
    {list='cssdbl_by_owners_16', data='mime_from'},
    {list='cssdbl_by_owners_17', data='body_url'},
    {list='cssdbl_by_owners_17', data='mime_from'},
    {list='cssdbl_by_owners_18', data='body_url'},
    {list='cssdbl_by_owners_18', data='mime_from'},
    {list='cssdbl_by_owners_19', data='body_url'},
    {list='cssdbl_by_owners_19', data='mime_from'},
    {list='cssdbl_by_senders', data='body_url'},
    {list='cssdbl_by_senders', data='mime_from'},
    {list='sget_ksntop', data='body_url'},
    {list='sget_alexatop', data='body_url'},
    {list = 'sget_dynamic', data='first_ip'},
    {list = 'not_seen_domains', data='mime_from'},
    {list = 'not_seen_ips', data='first_ip'},
    {list = 'eternal_quarantine_domain', data='self_test'},
    {list = 'eternal_quarantine_ip', data='self_test'},
    {list = 'mass_mail_from_not_seen', data='mime_from'},
    {list = 'new_subnets_2ip', data='first_ip'},
    {list = 'new_subnets_3ip', data='first_ip'},
    {list = 'known_ss_subnets', data='first_ip'},
    {list = 'iprep_blacklist', data='first_ip'},
    {list = 'susp_ss_bnets', data='first_ip'},
    {list = 'quarantine_domains', data='body_url'},
    {list = 'quarantine_domains', data='mime_from'},
    {list = 'latterly_changed_domains', data='body_url'},
    {list = 'latterly_changed_domains', data='mime_from'},
    {list = 'no_ptr',   data='first_ip'},
    {list = 'dynamic',   data='first_ip'},
    {list = 'dnswl',   data='first_ip'},
    {list = 'bot_ip',   data='first_ip'},
    {list = 'targeted_xbl_ips',   data='first_ip'},
    {list = 'half_year_created',   data='body_url'},
    {list = 'half_year_created',   data='mime_from'},
    {list = 'month_created',   data='body_url'},
    {list = 'week_created',   data='body_url'},
    {list = 'week_created',   data='mime_from'},
    {list = 'month_created_from', data='mime_from'},
    {list = 'phish_url_for_ektask', data='body_url'},
    {list = 'domain_spoofing', data='mime_from'},
    {list = 'white_ips', data='first_ip'},
    {list = 'white_domains', data='smtp_from'},
    {list = 'not_seen_urls_domains', data='body_url'},
}

local function DecodeReputationList(code, dataType, resource)
    local possibleLists = {}
    for _,v in pairs(ReputationList) do
        if (v.matchRule)(code, resource) then
            table.insert(possibleLists, v)
        end
    end

    possibleLists = Table.CrossJoin(possibleLists, ListDataMatch, function(r1,r2) return r1.name == r2.list and r2.data == dataType end, function(r1,r2) return r1 end)
    if #possibleLists == 1 then
        return possibleLists[1]
    end

    return nil
end

-- input {{hash=,data=,code=},...}
-- output = {{name=,type=,verdict=,resource=},...}
local function MatchReputationLists(hashDataCode)
    -- {{hash=,data=,code=,list=},...}
    local decodedLists = Table.Transform(hashDataCode, function(r) local res = Table.ShallowCopy(r) res.list = DecodeReputationList(r.code, r.data, r.hash) if not res.list then return nil end return res end)
    local matchedListOnData = Table.CrossJoin(decodedLists, ListDataMatch, function(r1,r2) return r1.list.name == r2.list and r1.data == r2.data end, function(r1,r2) return r1 end)
    return Table.Transform(matchedListOnData, function(r) local res = {} res.name = r.list.name res.type = r.list.type res.verdict = (r.list.score)(r.code) res.resource = r.hash return res end)
end

-- input  {{hash=,data=,code=},...}
-- output = {{name=,type=,verdict=,resource=},...}
local function MatchInvertedLists(hashDataCode)
    -- data, list{name, ...}
    local invertedResourcesTypes = Table.CrossJoin(InvertedList, ListDataMatch, function(r1,r2) return r1.name == r2.list end, function(r1,r2) local r = {} r.data = r2.data r.list = r1 return r end)
    -- resource{hash=,data=,code=}, list{name, ...}
    local resourceToList = Table.CrossJoin(hashDataCode, invertedResourcesTypes, function(r1,r2) return r1.data == r2.data end, function(r1,r2) local r = {} r.resource = r1 r.list = r2.list return r end)
    local matchedResourcesHashes = Table.Transform(resourceToList, function(r) if (r.list.matchRule)(r.resource.code) or r.resource.code == Timeouted then return r.resource.hash end return nil end)
    local unmatchedResourcesToLists = Table.DeleteIf(resourceToList, function(r) return Table.FindByValue(matchedResourcesHashes,r.resource.hash) end)

    return Table.Transform(unmatchedResourcesToLists, function(r) local res = {} res.name=r.list.name res.type=r.list.type res.verdict=(r.list.score)(r.resource.code) res.resource = r.resource.hash return res end)
end

local function FilterCleanedLists(hashDataCode, stat)
    local decodedLists = Table.Transform(hashDataCode, function(r) local res = Table.ShallowCopy(r) res.list = DecodeReputationList(r.code, r.data) if not res.list then return nil end return res end)
    local cleanedHash = Table.Transform(decodedLists, function(r) if (r.list.score)(r.code) == 'clean' then return r.hash end return nil end)
    
    Table.ForEach(hashDataCode, function(r) local list = DecodeReputationList(r.code, r.data) if Table.FindByValue(cleanedHash,r.hash) and list and list.notify_if_cleaned then stat:PushInt('cleaned_'..tostring(list.name), 1) end end)

    return Table.DeleteIf(hashDataCode, function(r) return Table.FindByValue(cleanedHash,r.hash) end)
end

function IsFalseDangerousVerdict(verdict)
    return verdict == 'spam' or verdict == 'quarantine' or ((tonumber(verdict) or 0) > 80)
end

function IsDomainFromStaticTopAlex(fullDomain)
    local found = false
    Table.ForEach(Top60Alex, function(r) if fullDomain == r or string.find(fullDomain .. '#', '.' .. r .. '#', 1, true) ~= nil then found = true end end)
    return found
end

function CheckAlexTopStaticFalseAlarm(lists, stat)
    local topalexStaticFalseAlarm = false
    local falseResourec= ''
    Table.ForEach(lists, function(r) if IsFalseDangerousVerdict(r.verdict) and IsDomainFromStaticTopAlex(r.resource) then topalexStaticFalseAlarm = true falseResourec = r.resource or '' end end)
    if topalexStaticFalseAlarm then
        ForceReputation = false
        Context:Logger(KAS_LOG_LEVEL.ERROR, "[Reputation] some ksn banned domains was found in local white list: '" .. falseResourec .. "'")
        stat:PushStr("falseResourec", falseResourec)
        stat:PushInt("alextop60false", 1)
        return false
    end
    return true
end

-- input {{hash=,data=,code=},...}
-- output = {{name=,type=,verdict=,resource=},...}
function MatchLists(hashDataCode, stat)
    local withoutCleaned = FilterCleanedLists(hashDataCode, stat)
    local matchedLists = Table.UnionAll(MatchReputationLists(withoutCleaned), MatchInvertedLists(withoutCleaned))
    return CheckAlexTopStaticFalseAlarm(matchedLists, stat) and  matchedLists or {}
end

-- input {{hash=,data=,code=},...}
-- output = {{name=,type=,verdict=,resource=},...}
function MatchListsRaw(hashDataCode)
    return MatchReputationLists(hashDataCode)
end
