local unpack = unpack or table.unpack

local function SpfStatusToSpfResult(status)
    local spfResults = {
        ["pass"] = SPF_RESULT_PASS,
        ["fail"] = SPF_RESULT_FAIL,
        ["softfail"] = SPF_RESULT_SOFTFAIL,
        ["neutral"] = SPF_RESULT_NEUTRAL,
        ["none"] = SPF_RESULT_NONE,
        ["temperror"] = SPF_RESULT_TEMPERROR,
        ["permerror"] = SPF_RESULT_PERMERROR,
    }

    return spfResults[status] or SPF_RESULT_INVALID
end

local function IsSpfResultRelevant(result)
    local relevantResults = {
        [SPF_RESULT_PASS] = true,
        [SPF_RESULT_FAIL] = true,
        [SPF_RESULT_SOFTFAIL] = true,
        [SPF_RESULT_NEUTRAL] = true,
    }

    return relevantResults[result]
end

local function GetDmarcResult(dmarcStatus)
    local dmarcResults = {
        ["pass"] = Dmarc.Status.Passed,
        ["fail"] = Dmarc.Status.Failed,
        ["bestguesspass"] = Dmarc.Status.Unknown,
        ["none"] = Dmarc.Status.None,
        ["permerror"] = Dmarc.Status.PermError,
        ["temperror"] = Dmarc.Status.TmpError,
    }

    return dmarcResults[dmarcStatus] or Dmarc.Status.Unknown
end

local function GetDmarcPolicy(dmarcAction)
    local dmarcPolicies = {
        ["oreject"] = "reject",
        ["o.reject"] = "reject",
        ["pct.reject"] = "reject",
        ["pct.quarantine"] = "quarantine",
    }

    return dmarcPolicies[dmarcAction]
end

local function IsDmarcResultRelevant(result)
    local relevantResults = {
        [Dmarc.Status.Passed] = true,
        [Dmarc.Status.Failed] = true,
    }

    return relevantResults[result]
end

local function GetStringContext(key)
    return tostring(Office365AuthRules:GetContext(key))
end

local function PushStr(writer, key, value)
    return type(value) == "string" and writer:PushStr(key, value)
end

local function PushInt(writer, key, value)
    return type(value) == "number" and writer:PushInt(key, value)
end

local function PushWriter(writer)
    return writer.content and #writer.content > 0 and GetStatistic():PushFields(writer)
end

Office365AuthRules = {}
setmetatable(Office365AuthRules, {__index = Table.DeepCopy(AdvancedRulesBase)})

function GetOffice365AuthHeader()
    return GetHeaderValue("Authentication-Results")()
end

local function ParseSpfIP(sender)
    local senderIP = string.match(sender, "%(sender IP is ([^%)%s]+)%)")
    return extractIpFromString(nil, senderIP) and senderIP
end

function ParseOffice365Spf(authHeader)
    local spfStatus, sender, domainFrom = string.match(authHeader or "", "spf=(%a+)([^;]+)smtp.mailfrom=([^%s;]+)")
    return spfStatus, sender and ParseSpfIP(sender), domainFrom
end

function Office365AuthRules:SetSpfContext(spfStatus, senderIP, domainFrom)
    local spfResult = SpfStatusToSpfResult(spfStatus)
    self:SetContext("spf_status", spfStatus)
    self:SetContext("env_ip", senderIP)
    self:SetContext("spf_resolved_domain", domainFrom)
    self:SetContext("spf_result", spfResult)
    return IsSpfResultRelevant(spfResult)
end

function Office365AuthRules:ProcessSpf(authHeader)
    local matchResult = {ParseOffice365Spf(authHeader)}
    return #matchResult == 3 and self:SetSpfContext(unpack(matchResult))
end

function Office365AuthRules:SetDmarcContext(dmarcStatus, dmarcAction, fromDomain)
    local dmarcResult = GetDmarcResult(dmarcStatus)
    local dmarcPolicy = GetDmarcPolicy(dmarcAction)
    local dmarc = dmarcPolicy and {
        GetDmarcPolicy = function()
            return dmarcPolicy
        end
    }

    self:SetContext("dmarc_status", dmarcStatus)
    self:SetContext("dmarc_action", dmarcAction)
    self:SetContext("dmarc_result", dmarcResult)
    self:SetContext("from", fromDomain)
    self:SetContext("dmarc", dmarc)
    return IsDmarcResultRelevant(dmarcResult)
end

function Office365AuthRules:ProcessDmarc(authHeader)
    local matchResult = {string.match(authHeader, "dmarc=(%a+) action=([^%s;]+) header%.from=([^%s;]+)")}
    return #matchResult == 3 and self:SetDmarcContext(unpack(matchResult))
end

function Office365AuthRules:ProcessDkim(authHeader)
    local dkimStatus = string.match(authHeader, "dkim=(%a+)")
    self:SetContext("dkim_status", dkimStatus)
    self:SetContext("dkim_signatures_missed", not dkimStatus or dkimStatus == "none")
end

function Office365AuthRules:LogResults()
    local dmarc = self:GetContext("dmarc")
    Context:Logger(KAS_LOG_LEVEL.DEBUG, "[Office365Auth] spf="..GetStringContext("spf_status").."("..GetStringContext("spf_result")..")"..
                                        ", senderIP="..GetStringContext("env_ip")..
                                        ", smtp.mailfrom="..GetStringContext("spf_resolved_domain"))

    Context:Logger(KAS_LOG_LEVEL.DEBUG, "[Office365Auth] dkim="..GetStringContext("dkim_status")..
                                        ", signatures_missed="..GetStringContext("dkim_signatures_missed"))

    Context:Logger(KAS_LOG_LEVEL.DEBUG, "[Office365Auth] dmarc="..GetStringContext("dmarc_status").."("..GetStringContext("dmarc_result")..")"..
                                        ", action="..GetStringContext("dmarc_action")..
                                        ", header.from="..GetStringContext("from")..
                                        ", policy="..tostring(dmarc and dmarc:GetDmarcPolicy()))
end

function Office365AuthRules:PushResultsToStatistic(authHeader)
    local writer = CreateStatisticWriter()
    local spfResult = self:GetContext("spf_result")
    PushInt(writer, "spf_result", spfResult)
    PushInt(writer, "no_ip", spfResult and not self:GetContext("env_ip") and 1 or nil)
    local dmarcResult = self:GetContext("dmarc_result")
    PushStr(writer, "verdict", dmarcResult and DmarcStatusToText(dmarcResult))
    PushWriter(writer)
end

function Office365AuthRules:ProcessOffice365AuthHeader(authHeader)
    local spfAvailable = self:ProcessSpf(authHeader) or false
    local dmarcAvailable = self:ProcessDmarc(authHeader) or false
    self:ProcessDkim(authHeader, statWriter)
    self:LogResults()
    self:PushResultsToStatistic()
    return {Spf = spfAvailable, Dmarc = spfAvailable and dmarcAvailable}
end

function Office365AuthRules:InitContext()
    self:SetContext("is_only_one_external_ip", true)
    local authHeader = GetOffice365AuthHeader()
    Context:Logger(KAS_LOG_LEVEL.DEBUG, "[Office365Auth] Authentication-Results: "..(authHeader or "<no header>"))
    return authHeader and self:ProcessOffice365AuthHeader(authHeader)
end

function Office365AuthRules:GetRules()
    self:ResetContext()
    local available = IsOffice365AuthEnabled() and self:InitContext() or {}
    CheckDmarcAfRules(available.Dmarc and self:GetContext("dmarc_result") or nil)
    Context:Logger(KAS_LOG_LEVEL.INFO, "[Office365Auth] SpfAvailable="..tostring(available.Spf)..", DmarcAvailable="..tostring(available.Dmarc))
    return available.Dmarc and GetDmarcRules(self) or available.Spf and GetSpfRules(self) or {}
end

function Office365AuthRules:GetName()
    return "Office365AuthRules"
end

function Office365AuthRules:GetWorkflow()
    return StopOnWhitelisted
end
