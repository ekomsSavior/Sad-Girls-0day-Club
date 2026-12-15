local NoSlashedSchemes = {
    ["http"] = true,
    ["mailto"] = true,
}

local function ParseScheme(url)
    local scheme = ""
    local result_url = string.gsub(url, "^([a-zA-Z][%w+-.]*)%:", function(v) scheme = v:lower(); return "" end)
    local slashes_matched = false
    result_url = string.gsub(result_url, "^//", function() slashes_matched = true; return "" end)
    local valid = slashes_matched or NoSlashedSchemes[scheme]
    return (valid and result_url or url), (valid and scheme or nil)
end

local function ParseAuthority(url)
    local authority = ""
    url = string.gsub(url, "^[^/?#]+", function(v) authority = v; return "" end)
    local userinfo
    authority = string.gsub(authority, "^([^@]*)@", function(v) userinfo = #v > 0 and v or nil; return "" end)
    local host
    authority = string.gsub(authority, "^[^:]+", function(v) host = (v ~= '.' and v:gsub('%.$', '') or nil); return "" end)
    return url, {userinfo = userinfo, host = host}
end

local function IsSchemeless(url)
    return url:match("^www%.") or url:match("^ftp%.")
end

function ParseUrl(url)
    local url, scheme = ParseScheme(string.gsub(url or "", "%s", ""))
    local valid = scheme or IsSchemeless(url:lower())
    local url, authority = ParseAuthority(valid and scheme ~= "mailto" and url or "") -- TODO: parse authority for mailto: urls
    scheme = scheme ~= "" and scheme or nil
    return {scheme = scheme, userinfo = authority.userinfo, host = authority.host}
end
