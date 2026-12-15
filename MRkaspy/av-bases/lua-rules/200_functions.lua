local unpack = unpack or table.unpack

function MsgParts(context, ...)
    local function iter(context)
        return context:GetMsgPartData(0)
    end
    context:MsgPartsIteratorStart(...)
    return iter, context
end

function MsgUrls(context, ...)
    local function iter(context)
        return context:GetMsgUrl(0)
    end
    context:MsgUrlsIteratorStart(...)
    return iter, context
end

function MsgHtmls(context)
    local partiter = MsgParts(context, MSG_PARTS_ITERATOR_TYPE_TEXT_CF_UTF8)
    local function iter()
        for data, size in partiter, context do
            local html = context.GetHtmlFeatures and context:GetHtmlFeatures()
            if html then return html end
        end
    end
    return iter
end

function MsgRTFs(context)
    local partiter = MsgParts(context, MSG_PARTS_ITERATOR_TYPE_RAW)
    local function iter()
        for data, size in partiter, context do
            if data:match("^{\\rtf1\\") then return data end
        end
    end
    return iter
end

function MsgPDFs(context)
    local partiter = MsgParts(context, MSG_PARTS_ITERATOR_TYPE_RAW)
    local function iter()
        for data, size in partiter, context do
            if data:match("^.PDF") then return data end
        end
    end
    return iter
end

function ContentEntities(context)
    local function iter(ce)
        return ce and ce:GetNext()
    end
    local _ = context.GetCEIterator and CallCF()
    local ce = context.GetCEIterator and context:GetCEIterator()
    return iter, ce
end

function TraverseContentEntities(func)
    for ce in ContentEntities(Context) do
        local result = {pcall(func, ce)}
        local success, first_result = result[1], result[2]
        if not success then
            break
        end
        if first_result then
            return select(2, unpack(result))
        end
    end
end

function PdfUrlsIterator(pdf)
    return string.gmatch(pdf or "", "URI%s?[(]([^)%s]+)")
end

function PdfUrlsContextIterator(context)
    local index = 0
    local count = context.GetPdfUrlsCount and context:GetPdfUrlsCount()
    return function()
        if (not count) or (index >= count) then return nil end
        result = context.GetPdfUrl and context:GetPdfUrl(index, 0)
        index = index + 1
        return result
    end
end

function GetPdfUrls(context)
    local result = {}
    if context.GetPdfUrlsCount and context.GetPdfUrl then
        for url in PdfUrlsContextIterator(context) do
            table.insert(result, url)
        end
    else
        for pdf in MsgPDFs(context) do
            for url in PdfUrlsIterator(pdf) do
                table.insert(result, url)
            end
        end
    end
    return Table.Unique(result)
end

function QrCodeIterator(context, func)
    if type(func) ~= 'function' then
        return function() return nil end
    end
    if context:CallGSG() ~= 0 then
        return function() return nil end
    end
    local index = 0
    return function()
        local result = func(context, index, 0)
        index = index + 1
        return result
    end
end

function HtmlTags(html)
    local function iter(tagiter)
        return tagiter:GetNext()
    end
    return iter, html:GetTagIterator()
end

function HtmlAttrs(tag)
    local function iter(attriter)
        return attriter:GetNext()
    end
    return iter, tag:GetAttributesIterator()
end

function AddressBookEmails(context)
    local function iter(context)
        local parts = {}
        local email = context.GetAddressBookEmail and context:GetAddressBookEmail(0)
        string.gsub(email or "", "[^;]+", function(c) table.insert(parts, c) end)
        return parts[2] and parts[1], parts[2]
    end
    local start = context.AddressBookIteratorStart or function() end
    start(context)
    return iter, context
end

function ReceivedFields(context)
    local function iter(recviter)
        return recviter and recviter:next()
    end
    return iter, context.GetReceivedIterator and context:GetReceivedIterator()
end

function HeaderNames(headers)
    return ("\r\n" .. headers):gmatch("[\r\n]+(%S%S-):")
end

function FirstReceived()
    return #eml.first_received > 0 and eml.first_received
end

function RawHeaderNames(context)
    return HeaderNames(context:GetHeadersRAW(0) or "")
end

function InitializeEmlValue()
    local emlvalue = {} 
    local mt_value = {}
    mt_value.__index = function (t, v)
        t[v] = {type="value",
                name=v,}
        return t[v]
    end
    setmetatable(emlvalue, mt_value)
    return emlvalue
end

emlvalue = InitializeEmlValue()

--------------------------------- CREATE CHECK --------------------------------------
function InitializeEmlCheck()
    local check = {} 
    local mt_check = {}
    mt_check.__index = function (t, v)
        t[v] = {v}
        local mt = { }
        mt.__call = function (t, v)
            if type(v) == "table" then
                return CheckEml(eml[t[1]], v)
            else
              error("You should use check.smth only in rules. Perhaps you meant eml.smth.")  
            end 
        end
        setmetatable(t[v], mt)
        return t[v]
    end
    setmetatable(check, mt_check)
    return check
end

check = InitializeEmlCheck()

--------------------------------- ESSENTIALS --------------------------------------

function CheckEnvironment()
    environment_set = true
    use_cloud, use_uds2 = true, false
    use_moebius, use_cached_regexps, use_quarantine, use_mass_mail, use_ksn_notify = nil, nil, nil, nil, nil

    local ke_build = Context:GetAttribute(attrs.MAIL_ATTR_KAS_VERSION) or 'error'

    if ke_build == 'error' then
        Context:Logger(KAS_LOG_LEVEL.ERROR, "Error in CheckEnvironment(). Couldn't get attribute MAIL_ATTR_KAS_VERSION")
    end

    if string.find(ke_build, '^5%.0%.') ~= nil then
        uds2_protocol_version = 1
        GeneralParameters.CloudTimeLimit = 2000
        use_moebius             = false  
        use_cached_regexps      = false 
        use_quarantine          = false
        use_mass_mail           = false
    elseif string.find(ke_build, '^5%.1%.0') ~= nil then
        uds2_protocol_version = 1
        GeneralParameters.CloudTimeLimit = 2000
        use_moebius             = true
        use_cached_regexps      = false 
        use_quarantine          = false
        use_mass_mail           = false
    elseif string.find(ke_build, '^5%.[12]%.') ~= nil or string.find(ke_build, '^5%.3%.[012]') ~= nil then
        uds2_protocol_version   = Context:UDS2ProtocolVersion()
        use_moebius             = true  
        use_cached_regexps      = true 
        use_quarantine          = true
        use_mass_mail           = false
    else -- 5.3.3+
        uds2_protocol_version   = Context:UDS2ProtocolVersion()
        use_moebius             = true  
        use_cached_regexps      = true 
        use_quarantine          = true
        use_mass_mail           = true
    end

    if use_cached_regexps then RegexMatch = RegexMatchCached end

    local application_id = Context:GetAttribute(attrs.MAIL_ATTR_APPLICATION_ID)
    local application_version_maj = tonumber(Context:GetAttribute(attrs.MAIL_ATTR_APPLICATION_VERSION_MAJOR))

    if application_id and application_version_maj then
        if application_id == application_id_code['kis'] and application_version_maj <= 12 then -- KIS2012 and older
            use_utf8_cf = false
        else
            use_utf8_cf = true
        end
    end
    
    if application_id and (application_id == application_id_code['kse365'] or application_id == application_id_code['kse'] or application_id == application_id_code['klms'] or application_id == application_id_code['va'] or application_id == application_id_code['kassdk']) then
        use_ksn_notify = true
    else
        use_ksn_notify = false
        Context:Logger(KAS_LOG_LEVEL.INFO, "Cloud statistic notification is turned off for this product use_ksn_notify = " .. tostring(use_ksn_notify) .. " application_id = " .. tostring(application_id))
    end    
    
    collectgarbage("collect")
end

local function SetUds1Enabled()
    if type(Context.SetUds1Enabled) ~= 'function' then
        return
    end

    if not IsCloudVerdict() then
        return
    end

    if GetCloudTransportType() ~= 'udp' then
        return
    end

    Context:SetUds1Enabled(option.UDS1_ENABLED)
end

local function InitQRCode()
    local result
    if type(Context.SetQRCodeEnabled) == 'function' then
        result = Context:SetQRCodeEnabled(option.QRCODE_ENABLED)
    end
    if result == nil then
        Context:Logger(KAS_LOG_LEVEL.INFO, "QR codes are not supported: old engine version")
    elseif result == KasError.KAS_ERROR_NOT_IMPLEMENTED then
        Context:Logger(KAS_LOG_LEVEL.INFO, "QR codes are not supported: not implemented in this build")
    elseif result ~= KasError.KAS_OK then
        Context:Logger(KAS_LOG_LEVEL.ERROR, "QR code scanner is not initialized: " .. (KasErrorMsg[result] or ("Error code " .. tostring(result))))
    end
end

local function InitPdfQRCode()
    local result
    if type(Context.SetPdfQRCodeEnabled) == 'function' then
        result = Context:SetPdfQRCodeEnabled(option.QRCODE_ENABLED)
    end
    if result == nil then
        Context:Logger(KAS_LOG_LEVEL.INFO, "PDF QR codes are not supported: old engine version")
    elseif result == KasError.KAS_ERROR_NOT_IMPLEMENTED then
        Context:Logger(KAS_LOG_LEVEL.INFO, "PDF QR codes are not supported: not implemented in this build")
    elseif result ~= KasError.KAS_OK then
        Context:Logger(KAS_LOG_LEVEL.ERROR, "PDF QR code scanner is not initialized: " .. (KasErrorMsg[result] or ("Error code " .. tostring(result))))
    end
end

local function ResetAdvancedRulesContext(advancedRules)
    if advancedRules then
        advancedRules:ResetContext()
    end
end

function InitializeCheck()
    spam_rate = 0
    status = "not_detected"
    method = "none"
    quarantine_recommended = false
    worked_quarantine_rules = {}
    formal_found = false
    mass_mail_found = false
    cloud_quarantine_status = false
    deep_philter_status = false
    auth_header = nil
    uds_clean = false
    send_macro = false
    
    summary_rbl_result = 0
    
    methods_info = {}       -- stores info from methods
    
    attributes = {} -- nil means uninitialised, false means nonexistent
    blocks={}

    options_result={}

    worked_list_regexps={}

    moebius_gsg_status = {}

    hdr_from_email=nil
    smtp_from_email=nil
    whitelisted_from_email=nil
    blacklisted_from_email=nil

    InitializeEml()
    InitializeMacro()
    
    msg_size = nil
    msg_body_size = nil
    text_size = nil

    use_CF = nil
    
    shingles_built_ok = nil
    shingles_checked = nil

    hdr_from_email, smtp_from_email = GetFromEmail()

    SetUds1Enabled()
    InitQRCode()
    InitPdfQRCode()

    Dkim_Features = { IsReady = function () return false end, Signatures = function () return {} end }
    if SetAuthLocalPolicy3 then SetAuthLocalPolicy3(nil) end

    ResetAdvancedRulesContext(AsyncDnsRules)
    ResetAdvancedRulesContext(Office365AuthRules)
    ResetAdvancedRulesContext(KsnCloudRules)
    ResetAdvancedRulesContext(AutoXRules)
end


function GetVersionNumbers()
    local ke_build = Context:GetAttribute(attrs.MAIL_ATTR_KAS_VERSION) or 'error'

    local vernums = {}
    if ke_build ~= 'error' then
        for n in string.gmatch(ke_build,'%d+') do
            table.insert(vernums,n)
        end
    end

    local major    = vernums[1] 
    local minor    = vernums[2] 
    local crfix    = vernums[3] 
    local buildnum = vernums[4] 

    return major,minor,crfix,buildnum
end


function IsEngine553()
    local major,minor,crfix,buildnum = GetVersionNumbers()

    return 
          major ~= nil and tonumber(major) == 5 
      and minor ~= nil and tonumber(minor) == 5 
      and crfix ~= nil and tonumber(crfix) == 3
end

function IsEngine553Plus()
    local major,minor,crfix,buildnum = GetVersionNumbers()

    if major == nil or minor == nil or crfix == nil then return false end

    local major_num = tonumber(major) or 0
    local minor_num = tonumber(minor) or 0
    local crfix_num = tonumber(crfix) or 0

    return 
       major_num > 5 
       or (major_num == 5 and minor_num > 5)
       or (major_num == 5 and minor_num == 5 and crfix_num >= 3)
end
 
function IsEngine554Plus()
    local major,minor,crfix,buildnum = GetVersionNumbers()
    if major == nil or minor == nil or crfix == nil then return false end

    local major_num = tonumber(major) or 0
    local minor_num = tonumber(minor) or 0
    local crfix_num = tonumber(crfix) or 0

    return 
       major_num > 5 
       or (major_num == 5 and minor_num > 5)
       or (major_num == 5 and minor_num == 5 and crfix_num >= 4)

end


function DetectionEnabled ()
    if option.FILTRATION_ON
    then
        OptReport{option="FILTRATION_ON"}
        return true
    else
        status="trusted"
        method="detection_disabled"
        DoSetInfo{info="ALL CHECKS ARE DISABLED"}
        return false
    end
end

function CreateExecutedRulesHolder()
    local ret = {}
    ret.ExecutedRules = {}
    ret.AddExecutedRule = function(s,rule,weight) 
                            s.ExecutedRules[#s.ExecutedRules + 1] = CreateStatisticWriter():PushStr("rule_id",rule or 'unnamed')
                          end
    ret.FillStatistic = function(s)
                          if #s.ExecutedRules > 0 then
                            GetStatistic():PushFields(CreateStatisticWriter():PushDocumentsArray("rules", s.ExecutedRules))
                          end
                        end
    return ret
end

function CallRule(rule, ...)
    local success, result = pcall(Rule, rule, ...)
    if not success then
        Context:Logger(KAS_LOG_LEVEL.ERROR, table.concat{tostring(result), " in Rule with id ", tostring(rule.Id)})
    end
    return success and result
end

local function DetectByMethod(rules, name, handler,execRulesHolder)
    if handler.GroupStart() then
        return true 
    end
    for _, rule in ipairs(rules) do
        CallRule(rule, execRulesHolder)
        if handler.RuleFinish() then 
            break 
        end
    end
    return handler.GroupFinish(name)
end

StopOnWeightLimitReached = {
    GroupStart = function()
        StopOnWeightLimitReached.RateBeforeGroup = spam_rate
        return status ~= 'not_detected' or method ~= 'none' 
    end,

    RuleFinish = function() return spam_rate >= spam_weight_threshold[option.SPAM_RATE_LIMIT] end,

    GroupFinish = function(current_method)
        if status == 'not_detected' and spam_rate >= spam_weight_threshold[option.SPAM_RATE_LIMIT] then
            status = 'spam'
            if spam_rate - StopOnWeightLimitReached.RateBeforeGroup >= spam_weight_threshold[option.SPAM_RATE_LIMIT] then
                method=current_method
            else
                method='multiple'
            end
            return true
        end

        return false
    end,
}

local function DetectWithTimestamps(execRules)
    for _, method_table in ipairs(methods_tables) do
        local isFinished = false

        local groupRules = method_table[1]
        local groupName = method_table[2] or 'multiple'
        if GetTimeoutProcessor():IsTemporaryDisabled(groupRules) == false then
            local secondsStart, microsecondsStart = GetCurrentTime()
            isFinished = DetectByMethod(groupRules, groupName, StopOnWeightLimitReached, execRules)
            local secondsEnd, microsecondsEnd = GetCurrentTime()
            GetTimeoutProcessor():ProcessSpentTime(groupRules, CalculateTimeDiff(secondsStart, secondsEnd, microsecondsStart, microsecondsEnd))
        end

        if isFinished then
            break
        end
    end

    for _, method in ipairs(advanced_methods) do
        local stat, res = pcall(method.GetRules, method)
        if stat and DetectByMethod(res, method:GetName(), method:GetWorkflow(), execRules) then
            break
        elseif not stat then
            Context:Logger(KAS_LOG_LEVEL.ERROR, "Error in GetRules " .. tostring(res) .. " of method " .. method:GetName())
        end
    end
end

local function Detect(execRules)
    for _, method_table in ipairs(methods_tables) do
        if DetectByMethod(method_table[1], method_table[2] or 'multiple', StopOnWeightLimitReached, execRules) then
            break
        end
    end
    for _, method_table in ipairs(advanced_advanced_methods) do
        if DetectByMethod(method_table[1], method_table[2] or 'multiple', StopOnWeightLimitReached, execRules) then
            break
        end
    end
end

function CreateDetector()
    if IsTimeUtilsSupported() then
        return DetectWithTimestamps
    else
        return Detect
    end
end

function CallFeedbackRules()
    if type(Feedback_rules) ~= 'table' then return false end
    for _, stat_rule in ipairs(Feedback_rules) do
        Rule(stat_rule)
    end
end

function GetCurrentTime()
    local err, seconds, microseconds = 0, 0, 0
    err, seconds, microseconds = TimeUtils.GetTickCount(seconds, microseconds)
    if err ~= 0 then
        Context:Logger(KAS_LOG_LEVEL.ERROR, "TimeUtils.GetTickCount error code: " .. tostring(err))
        return 0, 0
    end
    return seconds, microseconds
end

function CalculateTimeDiff(secondsStart, secondsEnd, microsecondsStart, microsecondsEnd)
    local diff = secondsEnd - secondsStart
    diff = diff * 1000 * 1000 + microsecondsEnd - microsecondsStart
    return math.floor(diff / 1000)
end

function IsWhiteningAllowed()
    return method ~= "reputation"
end

function CheckWhiteRules(rules,execRules)
    for _, rule in ipairs(rules) do
        if not (status == "spam" or
                status == "not_detected" and spam_rate > 0 or
                status == "not_detected" and quarantine_recommended) then
            break
        end

        if CallRule(rule, execRules) then
            spam_rate = 0
            if status == "spam" then
                status = "not_detected"
                method = "none"
            end
            UndoQuarantineRecommend()
        end
    end
end

function CheckRules(rules, execRules)
    for _,rule in ipairs(rules) do
        CallRule(rule, execRules)
    end
end

function CheckMalformedMessage(execRules)
    if CheckOption{option = "MALFORMED_MESSAGES"} then
        CheckRules(Malformed_messages_rules or {}, execRules)
    end
end

function CallPreset()
    if type(Preset) == 'function' then
        local success, error_text = pcall(Preset, Context)
        if not success then Context:Logger(KAS_LOG_LEVEL.ERROR, "Error in Preset. "..tostring(error_text)) end
    end
end

function CallPredetect()
    if type(Predetect) == 'function' then
        local predetect_success, error_text = pcall(Predetect, Context)
        if not predetect_success then Context:Logger(KAS_LOG_LEVEL.ERROR, "Error in Predetect. "..tostring(error_text)) end
    end
end

function CallPostdetect()
    if type(Postdetect) == 'function' then
        local postdetect_success, error_text = pcall(Postdetect, Context)
        if not postdetect_success then Context:Logger(KAS_LOG_LEVEL.ERROR, "Error in Postdetect. "..tostring(error_text)) end
    end
end

function SetProbable()
    local probable_weight_threshold = probable_weight_threshold[option.SPAM_RATE_LIMIT]
    if option.PROBABLE_SPAM_ON and (status == 'not_detected' or status == 'mass_mail') and spam_rate >= probable_weight_threshold then
        status = 'probable_spam'
        method = 'probable'
        OptReport({option="PROBABLE_SPAM_ON"})
    end
end

function SetFormal()
    if status == 'not_detected' then
        local success, result = pcall(CategoryMatch, {category="Formal_Messages"})

        local success_eastern, result_eastern
        if use_utf8_cf then
            success_eastern, result_eastern = pcall(CategoryMatch, {category="Eastern/Formal"})
        end

        if formal_found or (success and result) or (success_eastern and result_eastern) or HasHeader{header="X-Test-KE-Formal-Status"} then
            status = 'formal'
            method = 'none'
        end
    end
end

function SetMassMail()
    if use_mass_mail and mass_mail_found and status == 'not_detected' 
        and not HeaderMatch{header = "Subject", regexp=[[\[(?:!!Mass Mail(?: KSE)?|MASSMAIL)\]{1}]]} then
        status = 'mass_mail'
        method = 'mass_mail'
    end
end

function SetQuarantine()
    if use_quarantine and quarantine_recommended and (status == 'not_detected' or status == 'probable_spam' or status == 'mass_mail' ) and not MimeWasAlreadyInQuarantine() 
        and string.find(eml.headers_sequence, "X-KLMS-", nil, true) == nil and string.find(eml.headers_sequence, "X-KSE-", nil, true) == nil then
        Context:SetRegister(register_code.REG_TO_QUARANTINE, 1)
    else
        Context:SetRegister(register_code.REG_TO_QUARANTINE, 0)
    end
end

function SetApMailHostAddressHeader()
    local ip = GetIpFrom()
    return ip and DoSetDynamicInfo{info = "ApMailHostAddress: " .. ip}
end

function ReportMimeInLog()
    -- Reports envelope From/To and first 30 characters from first Subject and MEssage-Id to INFO log level
    local smtp_from = Context:GetAttribute(attrs.MAIL_ATTR_MAIL_FROM) or "Error with "..attrs.MAIL_ATTR_MAIL_FROM
    local smtp_to = Context:GetAttribute(attrs.MAIL_ATTR_RCPTS_TO) or "Error with "..attrs.MAIL_ATTR_RCPTS_TO


    local first_subject = GetHeaderValue("Subject")() or "No Subject"
    local limited_subject = string.sub(first_subject, 1, 80)
    
    local first_msgid = GetHeaderValue("Message-Id")() or "No Message-Id"
    local limited_msgid = string.sub(first_msgid, 1, 80)

Context:Logger(KAS_LOG_LEVEL.INFO, "SCAN_RESULT From: "..smtp_from.."; To: "..smtp_to.."; Message-Id:"..limited_msgid.."; status: "..status.."; method: "..method.." ; rate: "..spam_rate.."; quarantine_recommended: "..tostring(quarantine_recommended).."; Subject:"..limited_subject.."; profiles: "..tostring(profiles_date))
end

function SetOutputResult()
    MessageHeaders:DelHeader("X-SpamTest-Info")
    local smtp_from = Context:GetAttribute(attrs.MAIL_ATTR_MAIL_FROM)
    local kas_version = Context:GetAttribute(attrs.MAIL_ATTR_KAS_VERSION) or "Error with "..attrs.MAIL_ATTR_KAS_VERSION
    local kas_plgs_version = Context:GetAttribute(attrs.MAIL_ATTR_KAS_PLUGINS_VERSION) or "Error with "..attrs.MAIL_ATTR_KAS_PLUGINS_VERSION

    if spam_rate >100 then spam_rate = 100 end

    local options_result_string='';
    for key, value in pairs(options_result) do
        options_result_string=options_result_string..option_code[key]..", " --ugly
    end

    AddInfoHeader(profiles_date)
    AddInfoHeader("Version: "..kas_version)

    if smtp_from then
        AddInfoHeader("Envelope from: "..smtp_from)
    end

    ReportDNSErrors()

    table.insert(methods_info, 1, "LuaCore: " .. tostring(BUILD_NUMBER or '') .. " " .. tostring(BUILD_ID or '') .. " " .. tostring(GIT_COMMIT or ''))
    local info_headers = KlmsApplicationId() and TruncateStringTable(methods_info, ", ", MAX_HEADER_LENGTH) or methods_info
    for key, info in ipairs(info_headers) do AddInfoHeader(info) end
    AddInfoHeader("Rate: "..spam_rate)
    AddInfoHeader("Status: "..status)
    AddInfoHeader("Method: "..method_title[method])

    if use_moebius then
        local moebius_offline, moebius_positive, moebius_negative = tonumber(Context:GetAttribute(attrs.MAIL_ATTR_MOEBIUS_OFFLINE_BASE_STAMP)), tonumber(Context:GetAttribute(attrs.MAIL_ATTR_MOEBIUS_POSITIVE_BASE_STAMP)), tonumber(Context:GetAttribute(attrs.MAIL_ATTR_MOEBIUS_NEGATIVE_BASE_STAMP))
        if moebius_offline and moebius_positive and moebius_negative and (moebius_offline > 0 or moebius_positive > 0 or moebius_negative > 0) then
            AddInfoHeader("Moebius-Timestamps: "..moebius_offline..", "..moebius_positive..", "..moebius_negative)
        end
    end

    if auth_header then
        AddInfoHeader("Auth:"..auth_header)
    end

    Context:SetRate(spam_rate)
    Context:SetRegister(register_code.REG_STATUS, status_code[status])
    Context:SetRegister(register_code.REG_METHOD, method_code[method])
    Context:SetRegister(register_code.REG_KE_PROFILES, profiles_id)
    Context:SetAttribute(attrs.MAIL_ATTR_FILTER_OPTIONS_RESULT, options_result_string)

    if Context.SetOutQuarantineContext and worked_quarantine_rules and #worked_quarantine_rules > 0 then
        Context:SetOutQuarantineContext(EncodeQuarantineContext(worked_quarantine_rules))
    end

  return true
end

function AddInfoHeader(info)
    if #info <= MAX_HEADER_LENGTH then
        MessageHeaders:AddHeader("X-SpamTest-Info",info)
    end
end

local pcre = setmetatable({}, {__index = function(t, k)
    t[k] = rex_pcre[k]
    t.flags = rex_pcre.flags().UTF8
    return t[k]
end})

local function PcreMatch(string, regex)
    return pcre.match(string, regex, nil, pcre.flags)
end

local function PcreCompile(regex)
    return pcre.new(regex, pcre.flags)
end

local pcre_cache = setmetatable({}, {__index = function(t, k)
    local result = pcre.new(k, pcre.flags)
    t[k] = result
    return result
end})

local function PcreMatchCached(string, regex)
    return pcre_cache[regex]:match(string)
end

RegexMatch = PcreMatch
CallCompileRegex = PcreCompile
RegexMatchCached_raw = PcreMatchCached

function RegexMatchCached(string, regex) --for 5.1.1 and higher
    local success, result = pcall(PcreMatchCached, string, regex)
    if not success then
        return false
    else
        return result
    end
end

-------------------------- RBL and other DNS stuff -------------------------------
function Lists_AddRBL(PreprocessContext, list, list_type)
    if(#list == 0) then return nil end
    for rbl_number, rbl in ipairs(list) do
        PreprocessContext:DNSChecker_AddRBL(rbl.zone, rbl.weight)
    end
    return PreprocessContext:DNSChecker_EndOfRBLs(list_type)
end

function PreprocessDNS(lua_context)
    PreprocessContext = lua_context

    DNS_check_id={}
    DNS_check_id[RBL_LIST_TYPE_DNSBL] = {}
    DNS_check_id[RBL_LIST_TYPE_SURBL] = {}
    DNS_check_id[RBL_LIST_TYPE_KASSURBL] = {}

    for list_counter=1, #RBLS do
        local list=RBLS[list_counter]
        DNS_check_id[list.list_type][list.name] = Lists_AddRBL(PreprocessContext, list, list.list_type)
    end

    for rule_number, rule in ipairs(DNS_based_rules)
    do
      for condition_number, condition in ipairs(rule.Conditions)
      do
        
        if condition[1] == nil then condition[1] = condition.execute end  -- Compatibility
          
        if condition[1] == MailFromRoutable then
            PreprocessContext:DNSChecker_AddMailFrom()
        end
        if condition[1] == IPFromNotInDNS then
            PreprocessContext:DNSChecker_AddIPFrom()
        end
        if condition[1] == ConditionIPHelo then
            PreprocessContext:DNSChecker_AddHELO()
        end
      end
    end
end

-------------------------------------------------------------------

function GenerateRuleId(info)
    if type(info) ~= "string" then
        error("Bad argument #1 to GenerateRuleId (string expected, got "..type(info)..")")
    end

    info = info:gsub("{Headers", "")
    info = info:gsub("{Crawler rules", "")
    info = info:gsub("[{}]", "")
    info = info:gsub("[^A-Za-z0-9_]+", "_")
    info = info:gsub("_+", "_")
    info = info:gsub("^_", "")
    return info
end

function Rule(rule,executedRulesHolder)
    local rule_id = rule.Id
    local rule_info = rule.Info
    if not rule_info and type(rule_id) == "string" then --old autorules
        rule_info = "{"..rule_id.."}"
    end

    if not rule_id or not tostring(rule_id) then
        if not rule_info or not tostring(rule_info) then
            Context:Logger(KAS_LOG_LEVEL.WARNING, "Some rule has no Id!")
            rule_id = '!Unnamed'
        else
            rule_id = GenerateRuleId(rule_info)
        end
    end

    local result, extra_info = CheckConditions(rule.Conditions, 'Rule '..rule_id)
    if result then
        if extra_info then 
            rule_id = rule_id.."_"..extra_info
            rule_info = string.sub(rule_info, 0, -2)..", "..extra_info.."}"
        end
        local spam_rate_before_rule_execution = spam_rate
        if rule.Actions then
            ExecuteActions(rule.Actions, rule_id)
        else
            DoSetInfo{info = rule_info}
            DoRateAdd{value = (rule.Rate or 100)}
        end
        Context:AddExecutedRule(rule_id,spam_rate - spam_rate_before_rule_execution)
        if executedRulesHolder then
            executedRulesHolder:AddExecutedRule(rule_id, spam_rate - spam_rate_before_rule_execution)
        end
        return true
    else 
        return false
    end

end


function InitializeMacro()
    local mt = {}
    mt.__index = function (table, key)
        table[key] = false
        if type(Macroconditions[key]) ~= 'table' then 
            error("[["..key.."]] can not be found in Macroconditions!") 
        end
        table[key] = CheckConditions(Macroconditions[key], "Macrocondition "..key)      
        return table[key]
    end    
    macro = {}
    setmetatable(macro, mt)
    return
end


function CheckConditions(conditions, where)
    local extra_info
    for condition_number, condition in ipairs(conditions) do
        local condition_result
        
        if type(condition) == "string" then
            condition_result = macro[condition]
        else
            if condition[1] == nil then condition[1] = condition.execute end -- Compatibility
            
            local success
            success, condition_result, extra_info = pcall(condition[1], condition, where)
            if not success then 
                Context:Logger(KAS_LOG_LEVEL.ERROR, tostring(condition_result).." condition #"..condition_number.." in "..where)
                return false
                --error(tostring(condition_result).." condition #"..condition_number.." in "..where) 
            else
                if condition.negative then condition_result = not condition_result end
            end
        end

        if not condition_result then return false end
    end 

    return true, extra_info    
end

function Any(named_conditions, where)
    if type(named_conditions) ~= "table" then
        error("Bad argument #1 to Any (table expected, got "..type(named_conditions)..")")
    end
    for name, or_condition in pairs(named_conditions) do
        local result = nil
        if type(name) ~= "string" then
            if name ~= 1 then
                error ("Invalid name type for some condition in Any condition. Expected: string, actual: "..type(name))
            end
        else
            if CheckConditions(or_condition, (where or '')..", aternative condition: "..name) then 
                return true, name
            end
        end
    end

    return false
end
            
function ExecuteActions(actions, rule_id)
    for action_number,action in ipairs(actions) do
        if action[1] == nil then action[1] = action.execute end -- Compatibility
        
        local success, result = pcall(action[1], setmetatable({rule_id = rule_id}, {__index=action}))
        if not success then
            error(tostring(result).." action #"..action_number, 0)
        end
    end
end

function CallCF()
    if use_CF ~= nil then return use_CF end
    if msg_size == nil then msg_size = tonumber(Context:GetMsgSize()) or -1 end
        
    attributes['msg_urls'] = -1 --default
    text_size = -1              --default

    --if option.CF_SIZE_LIMIT< msg_size then
    --    use_CF = false
    --else
    if Context:CallFilter() ~= 0 then
        use_CF = false
    else
        use_CF = true
        --OptReport({option="CF_SIZE_LIMIT"})
        attributes['msg_urls'] = tonumber(Context:GetMsgUrlsCount()) or -1
        text_size = tonumber(Context:GetAttribute('msg_body_txt_size')) or -1
    end
    return use_CF
end

--------------------------------- Flow Control --------------------------------------

function IfBlock(self)
    return blocks[self.block]
end

function DoSetBlockChecked(self)
    blocks[self.block]=true
    return true
end

function CheckOption(self)
    local option_value = option[self.option]
    assert(not(type(option_value) == "boolean" and self.value ~= nil), "value must be nil if option boolean")
    assert(not(type(option_value) == "number" and type(self.value) ~= "number"), "value must be number if option numeric")
    if type(option_value) == "number" then return option_value == self.value end
    return option_value 
end

function OptReport(self)
    options_result[self.option]=true
    return true
end

---------------------       RANGE AND SIZES     -----------------------------
function CheckRange(value, min_range, max_range)
    if value == false then return false end
    if tonumber(min_range) == nil and tonumber(max_range) == nil then error("CheckRange: bad range") end
    if tonumber(value) == nil then error("CheckRange: bad value") end

    if tonumber(min_range) ~=nil and tonumber(value) < tonumber(min_range) then return false end
    if tonumber(max_range) ~=nil and tonumber(value) > tonumber(max_range) then return false end

    return true
end

function TextSize(self)
    if not CallCF() then return false end
    return CheckRange(text_size, self.min, self.max)
end

function MessageSize(self)
    if msg_size == nil then msg_size=Context:GetMsgSize() end
    return CheckRange(msg_size, self.min, self.max)
end

function BodySize(self)
    if msg_body_size == nil then msg_body_size=Context:GetMsgBodySize() end
    return CheckRange(msg_body_size, self.min, self.max)
end


----------------------- Attributes -------------------------------

function InitializeAttribute(attribute_name)
    if attributes[attribute_name] ~= nil then return false end -- already initialised

    if attribute_name == 'msg_urls' then return CallCF() end

    local gsg_attributes =
    {
        corrupted_image_count       = true,
        frame_count                 = true,
        text_frame_count            = true,
        all_frames_symbols_count    = true,
        all_frames_words_count      = true,
        all_frames_lines_count      = true,
        best_frame_symbols_count    = true,
        best_frame_words_count      = true,
        best_frame_lines_count      = true,
        best_frame_text_percentage  = true,
        best_frame_width            = true,
        best_frame_height           = true,
        most_wide_img_width         = true,
        most_wide_img_height        = true,
        jpg_count                   = true,
        png_count                   = true,
        gif_count                   = true,
    }

    if gsg_attributes[attribute_name] then Context:CallGSG() end

    local attribute_value = Context:GetAttribute(attribute_name)

    if attribute_value == nil then attributes[attribute_name] = false -- designates initialised attribute
    else attributes[attribute_name] = attribute_value end

    return true
end

function AttributeRange(self)
    if attributes[self.attribute] == nil then InitializeAttribute(self.attribute) end
    return CheckRange(attributes[self.attribute], self.min, self.max)
end

function Attribute(self)
    if attributes[self.attribute] == nil then InitializeAttribute(self.attribute) end
    if tonumber(self.value) == nil then error("Bad value in Attribute condition") end
    return tonumber(attributes[self.attribute]) == tonumber(self.value)
end

function AttributeValue(self)
    if attributes[self.attribute] == nil then InitializeAttribute(self.attribute) end
    return(attributes[self.attribute])
end


-------------------------- New Lists -----------------------------
worked_list_regexps_filter = {
    ["B3"] = true,
    ["b3_anomalies"] = true,
    ["b3_cleaning_list"] = true,
    ["b3_fp"] = true,
    ["b3_regex"] = true,
    ["b3_stat"] = true,
    ["b3_xcat"] = true,
    ["b17"] = true,
    ["b52"] = true,
    ["urls_strict"] = true,
    ["urls_pdf_strict"] = true,
    ["urls_qr_strict"] = true,
    ["vip_s227_from"] = true,
    ["vip_s227_url"] = true,
}

function SetWorkedListRegexp(list_name, regexp)
    if worked_list_regexps and list_name and worked_list_regexps_filter[list_name] then
        local regexps = worked_list_regexps[list_name] or {}
        regexps[regexp] = true
        worked_list_regexps[list_name] = regexps
    end
end

function List(condition, list)
    local weight = 0
    local list_name = type(list) == 'string' and list
    
    if list_name then
        list = assert(RegexpLists[list_name], "List \""..list_name.."\" doesn't exist in RegexpLists table!")
    end
    
    for position, list_entry in ipairs(list)
    do
            if type(list_entry.regexp) ~= 'string' then
                error("Invalid regexp in list '"..tostring(list_name).."'. Condition number: "..tostring(position))
            end

            condition.regexp = list_entry.regexp

            if condition[1](condition) then -- condition succeeds -- checking weight
                SetWorkedListRegexp(list_name, list_entry.regexp)
                if not list_entry.weight then   -- no weight: immediate success
                    return true 
                else                            -- weight defined: checking
                    weight = weight + list_entry.weight 
                    if weight >= 100 then return true end
                end
            end
    end
    return false
end


RawList     = function() error "RawList in KE5!" end
BodyList    = function(self) return List({BodyMatch, where="body"}, self.list) end
UrlsList    = function(self) return List({BodyMatch, where="urls"}, self.list) end
TextList    = function(self) return List({BodyMatch, where="text"}, self.list) end
HeadersList = function(self) return List({BodyMatch, where="headers"}, self.list) end
FromList    = function(self) return List({HeaderMatch, header="From"}, self.list) end
MessageIdList    = function(self) return List({HeaderMatch, header="Message-Id"}, self.list) end
ReplyToList = function(self) return List({HeaderMatch, header="Reply-To"}, self.list) end
SubjectList = function(self) return List({HeaderMatch, header="Subject"}, self.list) end
HeaderMatchList = function(self) return List({HeaderMatch, header=self.header}, string.gsub(self.list, "%.regexp$", "")) end
BodyMatchList = function(self) return List({BodyMatch, where=self.where}, string.gsub(self.list, "%.regexp$", "")) end
AttributeMatchList = function(self) return List({AttributeMatch, attribute=self.attribute}, string.gsub(self.list, "%.regexp$", "")) end

function ListMatch(str, list)
    return List({function(self) return RegexMatch(str, self.regexp) end}, list)
end


-------------------------- Rules descriptions --------------------------

function PrintExtendedRulesDescriptions()
    if not enable_rules_descriptions then return false end
        
    if not extended_rules_descriptions then Context:Logger(KAS_LOG_LEVEL.ERROR, "No extended_rules_descriptions in function PrintExtendedRulesDescriptions!"); return false; end
    if not methods_rates then LoadRulesRates() end
    
    for _, info in ipairs(methods_info) do
        local description, rate, msgid
        local sep = " | "

        if info:find("^%{Headers:") then
            description = "Temporary rules"
        else
            description = extended_rules_descriptions[info] or info
        end
        
        rate = methods_rates[info] or -1

        MessageHeaders:SetIteratorStart()
        msgid = MessageHeaders:GetHeaderValue("Message-Id") or "No Message-Id"

        Context:Logger(KAS_LOG_LEVEL.INFO, "Message-Id: " .. msgid .. sep .. "Rule name: " .. info .." (".. rate ..  ")" .. sep .."Description: " .. description)
    end
end


function LoadRulesRates()
    methods_rates = {}
    
    for _, method_family in ipairs(methods_tables) do
        for _, rule in ipairs(method_family[1]) do 
            local info
            local rate = 0
            for _, action in ipairs(rule.Actions) do
                
                if action[1] == nil then action[1] = action.execute end
                
                if action[1] == DoSetSpamRate then
                    info = action.info
                    rate = 100
                elseif action[1] == DoSetInfo then
                    info = action.info
                elseif action[1] == DoRateAdd then
                    rate = action.value
                end
            end --action
            if info then methods_rates[info] = rate end
        end --rule
    end --method_family
end


-------------------------- User B&W Lists -----------------------------

function CheckBlackPhrasesRate(self)
    if type(Context.UserBlackPhrasesFoundInTextRate) == "function" then
        return Context:UserBlackPhrasesFoundInTextRate()
    else
        return Context:UserBlackPhrasesFoundInText() and 100 or 0
    end
end

function CheckWhitePhrases(self)
    return Context:UserWhitePhrasesFoundInText()
end

function CheckBlackIPList(self)
    return Context:IPInUserBlackIPList()
end

function CheckWhiteIPList(self)
    return Context:IPInUserWhiteIPList()
end

function CheckBlackEmailList(self)
    if hdr_from_email and Context:EmailInUserBlackEmailList(hdr_from_email) then
        blacklisted_from_email=hdr_from_email
        return true
    elseif smtp_from_email and Context:EmailInUserBlackEmailList(smtp_from_email) then
        blacklisted_from_email=smtp_from_email
        return true
    end

    return false
end

function CheckWhiteEmailList(self)
    if hdr_from_email and Context:EmailInUserWhiteEmailList(hdr_from_email) then
        whitelisted_from_email=hdr_from_email
        return true
    elseif smtp_from_email and Context:EmailInUserWhiteEmailList(smtp_from_email) then
        whitelisted_from_email=smtp_from_email
        return true
    end

    return false
end

function DoMarkWhitelistedMail()
    DoSetInfo{info="{received from trusted sender <"..whitelisted_from_email..">: white list}"}
end

function DoMarkBlacklistedMail()
    DoSetInfo{info="{received from blacklisted sender <"..blacklisted_from_email..">: black list}"}
end

function DoMarkMalformedMessage()
    return DoSetUniqInfo{info = "MalformedMessage"}
end

function ParseSecondLevelDomain(urlDomain)
    if urlDomain ~= '' then
        local success, secondLevelDomain = pcall(ParseOrganizationDomain,urlDomain)
        if success then
            return secondLevelDomain
        end
    end
    return urlDomain
end

function ParseOrganizationName(organization_domain)
    return organization_domain:match("([^.]+)%.")
end

function ExtractEmailDomain(Email)
    return select(3, EmailsIterator(Email)()) or ''
end

function GetEmailFromHeader(Header)
    for hdr in GetHeaderValue(Header) do
        local matched_email = {MatchEmail(hdr)}
        if matched_email[1] then return unpack(matched_email) end
    end
end

function EmailsIterator(s, last)
    local email_pattern = '(([^%s@<",]+)@([^%s@>",]+))'
    local last_email_pattern = '(.-)<?' .. email_pattern .. '>?%s*$'
    local iter = (s or ""):gmatch(last and last_email_pattern or email_pattern)
    return function()
        local matches = {iter()}
        local domain = matches[#matches]
        matches[#matches] = domain and domain:gsub('%.$', '') or domain
        return unpack(matches)
    end
end

function GetAllEmailsFromHeader(Header)
    local result_table = {}
    for hdr in GetHeaderValue(Header) do
        for email in EmailsIterator(hdr) do table.insert(result_table, email) end
    end
    return result_table
end

function MatchEmail(s)
    return EmailsIterator(s and s:match("%b<>") or s)()
end

function GetHdrFromEmail()
    for hdr in GetHeaderValue("From") do
        return select(2, EmailsIterator(hdr, true)())
    end
end

function GetHdrFromDisplayName()
    MessageHeaders:SetIteratorStart()
    local hdr_from = MessageHeaders:GetHeaderValue("From", KasCodePage.UTF8)
    return EmailsIterator(hdr_from or '', true)()
end

function GetHdrToEmail()
    return GetEmailFromHeader("To")
end

function GetSmtpFromEmail()
    return MatchEmail(Context:GetAttribute(attrs.MAIL_ATTR_MAIL_FROM))
end

function GetSmtpToEmail()
    return MatchEmail(Context:GetAttribute(attrs.MAIL_ATTR_RCPTS_TO))
end

function GetFromEmail()
    local hdr_from = GetHdrFromEmail()
    local smtp_from = GetSmtpFromEmail()
    return hdr_from, smtp_from
end

function GetReceivedForEmail()
    local result = {}
    for _, value in ipairs(eml.headers[0]["received"]) do
        local email = EmailsIterator(value:match("%sfor%s+<?[^%s;]+"))()
        if email then table.insert(result, email) end
    end
    return result
end

function GetReceivedByDomains()
    local result = {}
    for field in ReceivedFields(Context) do
        local domain = field:get_by_domain(0) -- only first value of get_by_domain() is used
        table.insert(result, type(domain) == "string" and domain:gsub('%.$', '') or domain)
    end
    return Table.Unique(result)
end

function CrcStr(s)
    return Hashes and Hashes.CRC32 and s and ("0x%X"):format(Hashes.CRC32(0, s))
end

function GetMessageID()
    for msgid in GetHeaderValue("Message-ID") do
        return msgid
    end
end
-------------------------- Match-conditions -----------------------------

function GetHeaderValue(header, part, charset)
    part = part or 0
    local MyHeaders = Context:GetHeaders(part)
    MyHeaders:SetIteratorStart()
    return function()
        return charset and MyHeaders:GetHeaderValue(header, charset)
            or MyHeaders:GetHeaderValue(header)
    end
end

function GetNextPart(data_size)
    Context:MsgPartsIteratorStart(MSG_PARTS_ITERATOR_TYPE_TEXT_RAW)
    return function() return Context:GetMsgPartData(data_size) end
end

function GetMsgPartQuantity()
    local part_count = 0
    local GetNextPart = GetNextPart(0)

    while GetNextPart() do
       part_count = part_count + 1
    end
    return part_count
end

function GetMimePartData(part_num)
    local part_count = GetMsgPartQuantity() - part_num

    if part_count >= 0 then
        local data, data_size = nil, 0
        local GetNextPart = GetNextPart(data_size)

        repeat
            data, data_size = GetNextPart()
            part_count = part_count - 1
        until data == nil or part_count == -1
        return data, data_size
    else
        return nil, 0
    end
end

function PartMatch(self)
    local RegexMatch = RegexMatch
    local data, data_size = GetMimePartData(self.part_num)
    return (RegexMatch(data, self.regexp, data_size) and true) or false
end

function HasHeader(self)
    return MessageHeaders:HasHeader(self.header)
end

function HeaderMatch(self)
    local header = self.header:lower()
    local match = RegexMatch
    if header == "received" and not self.full_received then
        return not not match(eml.first_received, self.regexp)
    else
        for _, value in ipairs(eml.headers[0][header]) do
            local result = match(value, self.regexp)
            if result then return true end
        end
        return false
    end
end

function Exception(self) 
    return not HeaderMatch(self)
end

function AttributeMatch(self)
    local attribute_value = Context:GetAttribute(self.attribute)
    if not attribute_value then return false end

    if self.attribute2 then
        local second_attribute_value = Context:GetAttribute(self.attribute2);
        if attribute_value == second_attribute_value then
            return true
        end
    else
        local result = RegexMatch(attribute_value, self.regexp)
        if result then
            return true
        end
    end
    return false
end


function BodyMatch(self)
    --  One should add initialize procedure and caching
    local RegexMatch=RegexMatch

    if self.where == "raw" or self.where == "body" then

        for data, data_size in MsgParts(Context, MSG_PARTS_ITERATOR_TYPE_TEXT_RAW) do
            if data and data_size and RegexMatch(data, self.regexp) then return true end
        end

    elseif self.where == "raw_content" then

        for data, data_size in MsgParts(Context, MSG_PARTS_ITERATOR_TYPE_RAW) do
            if data and data_size and RegexMatch(data,self.regexp) then return true end
        end

    elseif self.where == "headers" then

        local data, data_size = Context:GetHeadersRAW(0)

        if data and data_size and RegexMatch(data,self.regexp) then return true end

    elseif self.where == "rtf_raw" then

        for data in MsgRTFs(Context) do
            if data and RegexMatch(data,self.regexp) then return true end
        end

    elseif self.where == "urls" or self.where == "urls_original" then

        for _, data in ipairs(eml.urls_uniq) do
            if RegexMatch(data,self.regexp) then return true end
        end

    elseif self.where == "text" then
        if not CallCF() then return false end

        for data, data_size in MsgParts(Context, MSG_PARTS_ITERATOR_TYPE_TEXT_CF_UTF8) do
            if data and data_size and RegexMatch(data,self.regexp) then return true end
        end
    end

    return false
end

function CheckUrlsCount(self)
    if (not CallCF())
        or attributes['msg_urls'] == nil
        or attributes['msg_urls'] == false
        or attributes['msg_urls'] == 0
    then
        return false
    end

    local UrlsCount = UrlsCountMatch(self.regexp)

    if type(UrlsCount) ~= 'number' then
        return false
    end

    if tonumber(self.value) then
        return ((UrlsCount or 0) == tonumber(self.value))
    elseif tonumber(self.min) or tonumber(self.max) then
        return CheckRange((UrlsCount or 0), tonumber(self.min), tonumber(self.max))
    elseif type(self.all) == 'boolean' then
        if self.all then
            return ((UrlsCount or 0) == attributes['msg_urls'])
        else
            return ((UrlsCount or 0) ~= attributes['msg_urls'])
        end
    else
        error("AllCount: Invalid argument (value, min, max or all)!")
    end
    return false
end

function UrlsCountMatch(regexp) 
    if (not CallCF()) 
        or attributes['msg_urls'] == false
        or attributes['msg_urls'] == nil
        or attributes['msg_urls'] == 0
        or type(eml.urls_all) ~= "table"
    then
        return false
    end
        
    local UrlsCount = 0
    for i, url in ipairs(eml.urls_all) do
        if RegexMatch(url, regexp) then 
            UrlsCount = UrlsCount + 1 
        end
    end
    return UrlsCount
end
-- html match
function WhiteTextCount(self)
    if type(eml.white_text) ~= "table" or #eml.white_text == nil then return false end
    local block_count = #eml.white_text
    if tonumber(self.value) then 
        return (block_count == tonumber(self.value))
    elseif tonumber(self.min) or tonumber(self.max) then
    return CheckRange(block_count, self.min, self.max)
    else
        return error("AllCount: Invalid value or min and max!")
    end
    return false
end

function WhiteTextMatch(self)

    if type(eml.white_text) ~= "table" or #eml.white_text == nil or #eml.white_text == 0 then
        return false
    end

    if not self.regexp then
        return false
    end

    if self.value == nil and self.min == nil and self.max == nil then
        for _, text in ipairs(eml.white_text) do
            if RegexMatch(text, self.regexp) then
                return true
            end
        end
    else
        local RegexpCount = 0

        for _, text in ipairs(eml.white_text) do
            if RegexMatch(text, self.regexp) then
                RegexpCount = RegexpCount + 1
            end
        end

        if tonumber(self.value) then
            return ((RegexpCount or 0) == tonumber(self.value))
        elseif tonumber(self.min) or tonumber(self.max) then
            return CheckRange((RegexpCount or 0), tonumber(self.min), tonumber(self.max))
        else
            return error("AllCount: Invalid value or min and max in white text match!")
        end

    end

    return false
end

function CommentsTextCount(self)
    if type(eml.comments_text) ~= "table" or #eml.comments_text == nil then return false end 
    local block_count = #eml.comments_text

    if tonumber(self.value) then 
        return (block_count == tonumber(self.value))
    elseif tonumber(self.min) or tonumber(self.max) then
    return CheckRange(block_count, self.min, self.max)
    else
        return error("CommentsTextCount: Invalid value or min and max!")
    end 
    return false
end

function CommentsTextMatch(self)
    if type(eml.comments_text) ~= "table" or #eml.comments_text == nil or #eml.comments_text == 0 then
        return false
    end

    for _, text in ipairs(eml.comments_text) do
         if RegexMatch(text, self.regexp) then return true end 
    end 

    return false
end

function RegexpTagsCount(self)
    if (type(eml.tags_count) ~= "table" or not self.regexp) then
        return false
    end

    local MatchTag = function(tag)
        return RegexMatch(tag, self.regexp)
    end

    if tonumber(self.value) then
        return (Table.SumIf(eml.tags_count, MatchTag) == tonumber(self.value))
    elseif tonumber(self.min) or tonumber(self.max) then
        return CheckRange(Table.SumIf(eml.tags_count, MatchTag), tonumber(self.min), tonumber(self.max))
    else
        return Table.SumIf(eml.tags_count, MatchTag) > 0
    end
end

function TagsAttributeMatch(self)
    if not self.regexp or not self.tag or not self.attribute then
        error("TagsAttributeMatch: Invalid parameters.")
    end

    if type(eml.tags_count) ~= 'table' 
        or eml.tags_count[self.tag] == nil
        or eml.tags_count[self.tag] == 0
    then
        return false
    end


    local MSG_PARTS_ITERATOR_TYPE_TEXT_CF_UTF8 = 3
    Context:MsgPartsIteratorStart(MSG_PARTS_ITERATOR_TYPE_TEXT_CF_UTF8)

    local data_size = 0
    local data
    local html
    data, data_size = Context:GetMsgPartData(data_size)

    while data do
        html = Context:GetHtmlFeatures()
        if not html then
            data,data_size = Context:GetMsgPartData(data_size)
        else 
            data = nil        
        end
    end
    if not html then
        return false --no html
    end
---------
    local attribute_name, attribute_value

    local tagIterator = html:GetTagIterator()
    local tag = tagIterator:GetNext()

    while tag do
        if not tag:IsClosing() then
            local tag_name = tostring(tag:GetName())
            if tag_name:lower() == self.tag:lower() then
                attributeIterator = tag:GetAttributesIterator()
                attribute = attributeIterator:GetNext()
                while attribute do
                    attribute_name = attribute:GetName()
                    attribute_value  = attribute:GetValue()
                    if attribute_name:lower() == self.attribute:lower() and RegexMatch(attribute_value, self.regexp) then 
                        return true 
                    end
                attribute = attributeIterator:GetNext()
                end
            end
        end   
        tag = tagIterator:GetNext()
    end

    return false
end


function GSGMatch(self)
    if Context:CallGSG() ~= 0 then return false end
    local result, moebius_result
    result, moebius_result=Context:GSGCheck(self.number)
    moebius_gsg_status[self.number] = result and moebius_result
    return result
end

function CheckRecentTerms(self)
    local result, moebius_result
    if not CallCF() then return false end

    if use_moebius
    then
        result, moebius_result=Context:CheckRecentTerms()
    else
        result=CategoryMatch{category="Spam/Recent_Terms"}
    end

    if result and moebius_result
        then DoSetStatus{status="spam", method="moebius_terms"}
    elseif result
        then DoSetStatus{status="spam", method="content_terms"}
    end
    return result
end

function CategoryMatch(self)
    if not CallCF() then return false end

    local cat_id_from_string = Context:GetCategoryID(self.category)
    local res_cat_id
    local categories_num = 0

    Context:MsgPartsIteratorStart(MSG_PARTS_ITERATOR_TYPE_CF_RESULT);
    local filter_result,categories_num = Context:GetMsgPartCFResult(categories_num)
    while filter_result do
        for i=0, categories_num-1, 1 do
            res_cat_id = Context:GetCategoryIDFromMsgPartData(filter_result, i)
            if res_cat_id == cat_id_from_string then return true end
        end
        filter_result,categories_num = Context:GetMsgPartCFResult(categories_num)
    end
    return false
end

function AttachmentHeaderMatch(self)

    local mime_part = self.mime_part
    local one_mime_part,value,result
    local RegexMatch=RegexMatch

    if mime_part == nil or mime_part == 0 then
        one_mime_part = false
        mime_part = 1
    else
        one_mime_part = true
    end

    local headers = Context:GetHeaders(mime_part)
    while headers do
        headers:SetIteratorStart()
        value = headers:GetHeaderValue(self.header)
        while value do
            result = RegexMatch(value, self.regexp)
            if result then
--                  Context:SetAttribute(attrs.MAIL_ATTR_ATTACHMENT_HEADER_MATCH_RESULT, result)
--                  Context:SetAttribute(attrs.MAIL_ATTR_ATTACHMENT_HEADER_MATCH_PART, mime_part)
                attributes[attrs.MAIL_ATTR_ATTACHMENT_HEADER_MATCH_RESULT] = result
                attributes[attrs.MAIL_ATTR_ATTACHMENT_HEADER_MATCH_PART] = mime_part
                return true
            end
            value = headers:GetHeaderValue(self.header)
        end
        mime_part = mime_part + 1
        if one_mime_part then headers = nil
        else headers = Context:GetHeaders(mime_part)
        end
    end

    return false
end

function IsInLocalBase(self)
    if type(Context.CheckLocalBase) == 'function' then
        
        -- Only for 5.3.6+
        local ke_build = Context:GetAttribute(attrs.MAIL_ATTR_KAS_VERSION) or 'error'
        if string.find(ke_build, '^5%.[012]%.') ~= nil or string.find(ke_build, '^5%.3%.[012345]') ~= nil then 
            return false
        end

        local local_base_result = Context:CheckLocalBase()
        if local_base_result == 0 or local_base_result == false then
            return false
        else
            Context:Logger(KAS_LOG_LEVEL.INFO, "Local base result: "..tostring(local_base_result))
            return true
        end
    else
        return false
    end
end

function UrlVerdict(self)
    if not self.verdict then error("Invalid parameters to UrlVerdict. No verdict") end
   
   if CrawlerVerdict[self.verdict] or type(self.verdict) == 'number' or tonumber(self.verdict) then
       if type(eml.urls_verdicts) ~= 'table' then 
           return false 
       end
       
       for url, ver in pairs(eml.urls_verdicts) do
           if (CrawlerVerdict[self.verdict] or tostring(self.verdict)) == ver then
               if (not self.regexp) or RegexMatch(url, self.regexp) then 
                   return true
               end
            end
        end
   else
       error("Verdict \""..tostring(self.verdict).."\" doesn't exist") 
    end
    return false
end

--------------------  Network based -----------------------------


function KasSURBLMatch(self)
    local kas_surbl_result
    local cid = DNS_check_id[RBL_LIST_TYPE_KASSURBL][self.list]

    if(cid == nil) then return false end

    kas_surbl_result = Context:DNSChecker_KASSURBLResult(cid)
    return kas_surbl_result >= 100
end

function SURBLMatch(self)
    local surbl_result

    if self.list == "ke_user_surbl" then
        surbl_result = Context:DNSChecker_UserSURBLResult()
    else

    local cid = DNS_check_id[RBL_LIST_TYPE_SURBL][self.list]
    if(cid == nil) then return false end
        surbl_result = Context:DNSChecker_SURBLResult(cid)
    end
    return surbl_result >= 100
end

function IPFromDNSBlack(self)
    local rbl_result
    if self.list == "ke_user_dnsbl" then
        rbl_result = Context:DNSChecker_UserDNSBLResult()
    else
        local cid = DNS_check_id[RBL_LIST_TYPE_DNSBL][self.list]
        if cid == nil then return false end
        rbl_result = Context:DNSChecker_DNSBLResult(cid)
    end

    summary_rbl_result = summary_rbl_result + rbl_result

    if Context.GetDNSBLResultCount and rbl_result > 0 then
        local rbl_result_count = Context:GetDNSBLResultCount()
        if rbl_result_count > 0 then
            if rbl_result_count > 10 then rbl_result_count = 10 end -- Info header limit
            for iter = 0, rbl_result_count-1, 1 do
                local str_result = Context:GetDNSBLResult(iter)
                if type(str_result) == 'string' then
                    DoSetInfo({info="{Found in DNSBL: "..str_result.."}"})
                end
            end
        end
    end

    return rbl_result >= 100
end

function ReportDNSErrors(self)
    if Context.GetDNSErrorsCount then
        local dns_errors_count = Context:GetDNSErrorsCount()
        if dns_errors_count and dns_errors_count > 0 then
            DoSetInfo({info="{DNS response errors}"})
        end
    end
end

function CheckRBLResult (self)
    return CheckRange(summary_rbl_result, self.min, self.max)
end

function IPFromNotInDNS(self)
    return Context:DNSChecker_IPFromNotInDNS();
end


function MailFromRoutable(self)
    return Context:DNSChecker_IsMailFromRoutable();
end

function IPLocalOrZero(self)
    return Context:IsIPLocalOrZero();
end

function IsNotDeliveryReport()
    return HeaderMatch{regexp=[[multipart/report.*report-type=delivery-status]], header="Content-Type"}
end

function IsEugene()
    return not not (Macroconditions.IS_EUGENE and macro.IS_EUGENE)
end

--------------------------------- ACTIONS --------------------------------------

function DoSetPhishing()
    DoSetCategoryInfo{category = "phishing"}
end

function DoSetSpoofing()
    DoSetCategoryInfo{category = "spoofing"}
end

function DoSetBEC()
    DoSetCategoryInfo{category = "bec"}
end

function DoSetListLinking()
    DoSetCategoryInfo{category = "list_linking"}
end

function DoRateAdd(self)
    spam_rate = spam_rate + tonumber(self.value)
    return true
end

function DoOptionalRateAdd(self)
    return option[self.option] and DoRateAdd{value=self.value}
end

function DoSetSpamRate(self)
    DoSetInfo({info=self.info})
    spam_rate = spam_rate+100
    return true
end

function AddProbableRate()
    spam_rate = spam_rate + probable_weight_threshold[option.SPAM_RATE_LIMIT]
    return true
end

function AnnulSpamRate()
    spam_rate = 0
    return true
end

function DoSetStatus(self)
    status=self.status
    method=self.method
    return true
end

function MoebiusGSGStatus(number)
    return moebius_gsg_status[number] and true or false
end

function DoSetGSGSpam(self)
    local gsg_method_name = {
        [3] = "gsg2",
        [4] = "gsg2",
    }
    DoSetStatus{
        status = 'spam',
        method = MoebiusGSGStatus(self.number) and "moebius_gsg"
            or gsg_method_name[self.number]
            or "gsg" .. tostring(self.number)
    }
    DoRateAdd{value = 100}
    return true
end

function DoSetInfo(self)
    table.insert (methods_info, self.info)
    return true
end

function DoSetDynamicInfo(self)
    return option.DYNAMIC_HEADERS and DoSetInfo(self)
end

function DoSetUniqInfo(self)
    return not Table.FindByValue(methods_info, self.info) and DoSetInfo(self)
end

function DoSetCategoryInfo(self)
    return DoSetUniqInfo{info = assert(category_infos[self.category], "invalid category: " .. tostring(self.category))}
end

function DoMarkCategories()
    if not CallCF() then return false end
    local category_info = Context:GetAttribute("CATEGORY") or ''
    return DoSetInfo({info="Categories: "..category_info})
end

function DoSilentDetect(self)

    DoSetSpamRate(self) 

    if string.sub(self.info, -7,-2) == "dbscan" then
        DoSetInfo{info="{Autorules dbscan v.4}"}
    elseif string.sub(self.info, -7,-2) == "hclust" then
        DoSetInfo{info="{Autorules hclust v.4}"}
    else
        DoSetInfo{info="{Autorules v.4}"}
    end

    Context:Logger(KAS_LOG_LEVEL.DEBUG, "Silent detect: "..tostring(self.info))
    return true
end

function CheckUDSClean()
    return uds_clean
end

function DoSendMacroToKSN()
     send_macro = true
end

function DoSetFormal()
     formal_found = true
end

function DoSetMassMail()
     mass_mail_found = true
end

function DoQuarantineRecommend(self)
    quarantine_recommended = true
    if worked_quarantine_rules then
        table.insert(worked_quarantine_rules, self and self.rule_id or "unnamed")
    end
end

function UndoQuarantineRecommend(self)
    quarantine_recommended = false
    worked_quarantine_rules = worked_quarantine_rules and {}
end

function DoSetCloudQuarantine()
    cloud_quarantine_status = true
end

function CloudQuarantineStatus()
    return cloud_quarantine_status
end

function DoSetDeepPhilter()
    deep_philter_status = true
end

function DeepPhilterStatus()
    return deep_philter_status
end

function DmarcStatusFailed()
    return IsDmarcFailed()
end

function DoSetAuthHeader(value)
    auth_header = value
end

function SendToCrawlerHigh()
    --if Context.CloudSetRequestString then Context:CloudSetRequestString("n7_scan_target","0") end
end

function SetUrlVerdict(self)
   if type(self.verdict) == 'string' then
       if not CrawlerVerdict[self.verdict] then 
           if not tonumber(self.verdict) then
               error("Verdict \""..tostring(self.verdict).."\" doesn't exist") 
           else
               DoSetInfo{info="{Crawler: "..self.verdict.."}"}
               return true
           end
       else
           DoSetInfo{info="{Crawler: "..CrawlerVerdict[self.verdict].."}"}
           return true
       end
   
   elseif type(self.verdict) == 'number' then
       DoSetInfo{info="{Crawler: "..tostring(self.verdict).."}"}
       return true
   else
       error("Invalid parameters to SetUrlVerdict. No verdict") 
   end
end

--------------------------------- UDS2 --------------------------------------

function CloudMatch()
    if not use_cloud then return false end
    if not MakeShingles() then return false end --Couldn't build shingles
    if Context:SendToCloud(GeneralParameters.CloudTimeLimit) ~= 0 then return false end --Couldn't send shingles

    if CloudCheckAnswer1() then
        return true
    end
    
    if(Context:CloudGetUDS2Result() ~= 0) then return false end

    local cloud_result, cloud_method = CheckShingles()
    if not cloud_result then return false end

    if cloud_method == "short" or cloud_method == "long" then
        DoSetInfo({info="{Cloud: spam (UDS2: "..cloud_method..")}"})
        return false
    end
    return false -- impossible
end

function CloudCheckAnswer1()
    if not use_cloud then return false end
    if Context:SendToCloud(GeneralParameters.CloudTimeLimit) ~= 0 then return false end

    local answer1, err = 0
    err, answer1 = Context:CloudGetAnswer1(answer1)
    if CloudCheckAnswer(answer1) then
        DoSetInfo({info="Cloud: spam (answer)"})
        return true
    end
    return false
end

function CloudCheckAnswer(answer)
    if not use_cloud then return false end
    if answer == 24012011 then return true end --debug!
    return false
end

function CloudSURBL()
    if not use_cloud then return false end
    local surbl_answer=Context:CloudGetAnswerString("kas_surbl")
    if not surbl_answer then
--         Context:Logger(KAS_LOG_LEVEL.DEBUG, "CloudGetAnswerString('kas_surbl'): no answer!")
        return false
    else
        Context:Logger(KAS_LOG_LEVEL.DEBUG, "CloudGetAnswerString('kas_surbl'): "..surbl_answer)
    end

    for domain, ip in string.gmatch(surbl_answer,"([^,:]*)%.surblg?e?o?%.kaspersky%-labs%.com:([^,:]*),?")
    do
        if ip == "127.0.0.2" then
            DoSetInfo{info="{Cloud: spam ("..domain.." is listed in SURBL)}"}
            DoSetStatus{status="spam", method="cloud"}
            return true
        end
    end
    return false
end

function MakeShingles()
    if shingles_built_flag ~= nil then return shingles_built_ok end
    local shingles_version = 0

    if Context:UDSMakeShinglesFromMIME(shingles_version) ~= 0 then
        shingles_built_ok=false
    else
        shingles_built_ok=true
    end
    return shingles_built_ok
end

function CheckShingles()
    local query, hash_set, status
    local short_returned = false
    local probable_found = false
    local array_first_index = ARRAY_FIRST_INDEX or 0

    for query=0, MAX_QUERIES-1 do
        local query_result=Context:UDS2GetQuery(query)
        if query_result.status > 0 then
            for hash_set=array_first_index, MAX_HASHES_SETS+array_first_index-1 do

                if (uds2_protocol_version == 1) then
                    status = math.floor((query_result.hres[hash_set].flags - (query_result.hres[hash_set].flags % 16777216))/16777216) -- (flags)>>24, highest byte from flags = status
                else -- protocol == 2
                    status = query_result.hres[hash_set].status
                end

                if (query_result.hres[hash_set].clnum ~= 0
                    and tonumber(status) and status > 1
                    and tonumber(query_result.hres[hash_set].clnum)
                    and tonumber(query_result.hres[hash_set].clid))
                then
                    if (uds2_protocol_version == 1) then
                        Context:Logger(KAS_LOG_LEVEL.DEBUG, "["..query.."]["..hash_set.."]: clnum="..query_result.hres[hash_set].clnum..", clid="..string.format("0x%08X", query_result.hres[hash_set].clid)..", dist="..tostring(query_result.hres[hash_set].dist)..", protocol="..uds2_protocol_version..", status="..tostring(status))
                    else
                        Context:Logger(KAS_LOG_LEVEL.DEBUG, "["..query.."]["..hash_set.."]: clnum="..query_result.hres[hash_set].clnum..", clid="..string.format("0x%08X", query_result.hres[hash_set].clid)..", dist="..tostring(query_result.hres[hash_set].dist)..", hashes="..tostring(query_result.hset[hash_set].hh.nh_real)..", protocol="..uds2_protocol_version..", status="..tostring(status)..", hset_ver="..tostring(query_result.hset[hash_set].sh_ver)..", resp_ver="..tostring(query_result.sh_ver))
                    end
                end

                if status == uds2_status.CL_STAT_SPAM then
                    return true, "long"

                elseif status == uds2_status.CL_STAT_PROBABLE_SPAM then
                    probable_found = true
                    
                    if query_result.hres[hash_set].clnum > UDS2.MASS_MAIL_MINIMUM then
                        mass_mail_found = true
                    end
                elseif (status == uds2_status.CL_STAT_SHINGLES
                        and query_result.hres[hash_set].clnum > 0 -- number of elements > 0 => we have a cluster
                        and query_result.hres[hash_set].clid > 0
                        and CheckBitMask(FL_CLUST_EXP_HASHES, query_result.hres[hash_set].flags)) --We have short shingles in response
                then
                    local shingles_distance = Context:UDSShortShinglesDistanceForResponse(query,hash_set-array_first_index)

                    Context:Logger(KAS_LOG_LEVEL.DEBUG, "UDSShortShinglesDistanceForResponse: "..tostring(shingles_distance))

                    if (shingles_distance < UDS2.SHINGLES_DISTANCE_THRESHOLD) -- distance between local short shingles and short shingles from UDS2 answer
                    then
                        return true, "short" --so... YES IT'S SPAM!         ololo!
                    else
                        short_returned = "short"
                        if (shingles_distance < UDS2.QUARANTINE_DISTANCE_THRESHOLD)
                        then
                            quarantine_recommended = true
                            DoSetInfo({info="{UDS2 short probable}"})
                        end
                    end
                elseif status == uds2_status.CL_STAT_CLEAN then
                    uds_clean = true
                end
            end
        end
    end

    if probable_found then
        quarantine_recommended = true
        --DoRateAdd{value=penalty_weight.UDS2_PROBABLE}
        DoSetInfo({info="{UDS2 probable}"})
        return false, "long_probable"
    end

    return false, short_returned -- Second result 'false' is used for testing
end

function CheckBitMask(mask, number)
    while (mask > 0) do
        local mask_last = math.fmod(mask,2)
        local number_last = math.fmod(number,2)
        if number_last<mask_last then return false end
        mask = (mask - mask_last)/2
        number = (number-number_last)/2
    end
    return true
end

function GetPartShinglesIterator(context)
    if not (context.GetBuiltShingles and MakeShingles()) then
        return function() return nil end
    end
    local shingles = context:GetBuiltShingles()
    local index = 0
    return function()
        if index >= shingles.mShinglesCount then return nil end
        local part_shingle = shingles:GetShingle(index).sh
        index = index + 1
        return part_shingle
    end
end

function GetShingleIterator(part_shingle)
    local index = 0
    return function()
        if index >= part_shingle.num then return nil end
        local hash = part_shingle:GetShingle(index)
        index = index + 1
        return string.format("%x", hash.hv)
    end
end

function KlmsApplicationId()
    local application_id = Context:GetAttribute(attrs.MAIL_ATTR_APPLICATION_ID)
    if application_id and application_id_code 
        and (application_id == application_id_code['klms'] 
             or application_id == application_id_code['va']) then
        Context:Logger(KAS_LOG_LEVEL.DEBUG, "Product id is KLMS or VA")
        return true
    end
    Context:Logger(KAS_LOG_LEVEL.DEBUG, "Product id is neither KLMS nor VA")
    return false
end

function Ksmg21FamilyApplicationId()
    local application_id = Context:GetAttribute(attrs.MAIL_ATTR_APPLICATION_ID)
    local version_major = tonumber(Context:GetAttribute(attrs.MAIL_ATTR_APPLICATION_VERSION_MAJOR)) or 0
    local version_minor = tonumber(Context:GetAttribute(attrs.MAIL_ATTR_APPLICATION_VERSION_MINOR)) or 0
    local version_matched = version_major > 2 or version_major == 2 and version_minor >= 1
    return application_id == application_id_code['va'] and version_matched
end

function KseApplicationId()
    local application_id = Context:GetAttribute(attrs.MAIL_ATTR_APPLICATION_ID)
    return application_id and application_id_code and (application_id == application_id_code['kse'] or application_id == application_id_code['kse365'])
end

function IsKse365()
    return application_id_code['kse365'] and Context:GetAttribute(attrs.MAIL_ATTR_APPLICATION_ID) == application_id_code['kse365'] or false
end

function IsEnterpriseApplication()
    return KseApplicationId() or KlmsApplicationId()
end

function IsUnknownApplicationId()
    local application_id = Context:GetAttribute(attrs.MAIL_ATTR_APPLICATION_ID)
    return not application_id
       or (application_id ~= application_id_code['kis']
       and application_id ~= application_id_code['old_kis']
       and application_id ~= application_id_code['kse']
       and application_id ~= application_id_code['klms']
       and application_id ~= application_id_code['crawler']
       and application_id ~= application_id_code['va'])
end

function MimeWasAlreadyInQuarantine()
    if not KlmsApplicationId() then return false end
    if not use_quarantine then return false end

    local crc=tonumber(table.concat(eml.headers[0]["received"], "\n"):match("Quarantine[^\n]*crc=(%d+)"))
    if not crc then
        return false
    end

    if Context:CheckQuarantineCRC(crc) == 0 then
        Context:Logger(KAS_LOG_LEVEL.DEBUG, "Mime from kas klms quarantine")
        return true
    else
        Context:Logger(KAS_LOG_LEVEL.DEBUG, "Mime was not in kas klms quarantine")
        return false
    end
end

function SetProbableAfterQuarantine()
    if status == 'not_detected' and MimeWasAlreadyInQuarantine() then
        DoSetInfo({info="Quarantined"})
        DoRateAdd{value=probable_weight_threshold[option.SPAM_RATE_LIMIT]}
    end
end

function EncodeQuarantineContext(rules)
    return '{"rules":"' .. table.concat(rules, ";")  .. '"}'
end

function DecodeQuarantineContext(str)
    str = string.match(str, '^{"rules":"([^"]+)"}$') or ""
    local result = {}
    for m in string.gmatch(str, "[^;]+") do
        table.insert(result, m ~= "" and m or nil)
    end
    return result
end

--------------------------------- ext --------------------------------------

function ext_SafeUrl(input_url)
    local safe_pattern = "^[^?]+"
    local start, finish = string.find(input_url, safe_pattern)
    if start ~= nil then return start-1, finish
    else return 0, 0 end
end

function ext_GetConfigParameter(parameter)
    return GeneralParameters[parameter];
end

local function CompileRegex(regexp, where)
    local s, r = pcall(CallCompileRegex, regexp)
    if not s then
        Context:Logger(KAS_LOG_LEVEL.ERROR, "Error while compiling regexp. Regexp: [["
            ..regexp.."]], "..where..", error: "..r)
    end
end

local function CompileRegexConditions(conditions, where)
    for condition_num, condition in ipairs(conditions) do
        local base_where = where..", condition number: "..condition_num
        if type(condition.regexp) == 'string' then
            CompileRegex(condition.regexp, base_where)
        elseif type(condition) == 'table' and condition[1] == Any then
            for name, group in pairs(condition) do
                if name ~= 1 then
                    CompileRegexConditions(group, base_where..", any: "..name)
                end
            end
        end
    end
end

function ForceRegexCompile()
    for _, method in ipairs(methods_tables) do
        for _, rule in ipairs(method[1]) do
            CompileRegexConditions(rule.Conditions, "rule: "..(rule.Info or rule.Id))
        end
    end
   
    for list_name, regexes in pairs(RegexpLists) do
        for regex_num, regex in ipairs(regexes) do
            CompileRegex(regex.regexp, "list name: "..list_name
                ..", regex number: "..regex_num)
        end
    end

    for macro_name, macro in pairs(Macroconditions) do
        CompileRegexConditions(macro, "macro name: "..macro_name)
    end

    for _, advanced_method in ipairs(advanced_methods) do
        for _, rule in ipairs(advanced_method:GetRules()) do
            CompileRegexConditions(rule.Conditions, "advanced method name: "..advanced_method:GetName()
                ..", rule: "..(rule.Info or rule.Id))
        end
    end

    return true
end

function MatchUUID(uuid)
    if uuid then
        return uuid:match("(%x%x%x%x%x%x%x%x)%-(%x%x%x%x)%-(%x%x%x%x)%-(%x%x%x%x)%-(%x%x%x%x%x%x%x%x%x%x%x%x)")
    end
end

function GetNodeID(uuid)
    return select(5, MatchUUID(uuid))
end

function GetPCID()
    if EkaEnvironment and type(EkaEnvironment.GetEnvironmentVar) == 'function' then
        return EkaEnvironment:GetEnvironmentVar("%PCID%")
    end

    local installId = os.getenv("INSTALL_ID")
    if installId ~= nil and installId ~= '' then
        return tostring(installId)
    end

    return nil
end

function GetPCIDFirstLetter()
    local pcid = GetPCID()
    return pcid and pcid:sub(1, 1) or ""
end

function InRelayList(relay_list, getid)
    getid = getid or GetPCID
    local clientId = relay_list and getid()
    if clientId ~= nil then
        for _,pcid in pairs(relay_list) do
            if string.lower(pcid) == string.lower(clientId) then return true end
        end
    end
    return relay_list == nil
end

function IsRelayFirstLetterInList(self)
    return InRelayList(self.letters or {}, GetPCIDFirstLetter)
end

---------------------------------- KSN ----------------------------------

function ScheduleStatistic()
    if not use_ksn_notify then return false end

    KSNReportLanguage()
    KSNReportTLD()
    KSNReportCategories()
end

function SendStatistic()
    if not use_ksn_notify then return false end

    UDSNotify()
    CloudNotify()
    Context:Logger(KAS_LOG_LEVEL.DEBUG, "Notification sent")
end

function UDSNotify()
    local method_code = method_code[method] or method_code["error"]
    return Context:UDSSendNotify(method_code, spam_rate)
end


function CloudNotify()
    local method_code = method_code[method] or method_code["error"]
    return Context:CloudSendNotify(status_code[status], method_code, spam_rate)
end


function KSNReportLanguage()
    if not use_CF then return false end

    local root_languages = "Internal-LGS/"

    local language_categories = {
        de = "DE",
        en = "EL",
        fr = "FR",
        it = "IT",
        pt = "PG",
        ru = "RL",
        sp = "SP_1",

    }

    local report_string = '';
    for lang, category_name in pairs(language_categories)
    do
        if CategoryMatch{category=root_languages..category_name} then
            report_string = report_string .. lang .. ','
        end
    end

    Context:CloudSetNotifyString("Lang", report_string)
end


function KSNReportCategories()
    if not use_CF then return false end

    local category_info = Context:GetAttribute("CATEGORY") or ''
    local report_string = '';

    for category in string.gmatch(category_info, "Content/[^ ;]+") do
        report_string = report_string .. category .. ','
    end
    for category in string.gmatch(category_info, "Tricks/[^ ;]+") do
        report_string = report_string .. category .. ','
    end

    Context:CloudSetNotifyString("Category", report_string)
end


function KSNReportTLD()
    local TLD_pattern_http = '^https?://[%w.-]+%.([a-z]+)';
    local TLD_pattern_simple = '^[%w.-]+%.([a-z]+)';

    local tld_found = {}
    for _, data in ipairs(eml.urls_uniq) do
        local data_lc = string.lower(data)

        if not string.match(data_lc, "^%s-mailto:") and not string.find(data_lc, "^%s-cid:") then
            local TLD = string.match(data_lc, TLD_pattern_http) or string.match(data_lc, TLD_pattern_simple)
            if TLD and
                TLD ~= 'jpg' and
                TLD ~= 'gif' and
                TLD ~= 'png'
            then
                tld_found[TLD]=true
            end
        end
    end

    local report = {};
    for tld,_ in pairs(tld_found)
    do
        table.insert(report, tld)
    end
    table.insert(report, '')

    Context:CloudSetNotifyString("TLD", table.concat(report, ','))

end

local function InternalMailNotSpam()
    return Context:GetAttribute(attrs.MAIL_ATTR_APPLICATION_ID) == application_id_code['kse365']
       and CheckOption{option = "INTERNAL_MAIL"}
       and status ~= 'spam'
end

local function ApplicationVersionLessEq(app, major, minor)
    if Context:GetAttribute(attrs.MAIL_ATTR_APPLICATION_ID) == app then
        local app_major = tonumber(Context:GetAttribute(attrs.MAIL_ATTR_APPLICATION_VERSION_MAJOR)) or 0
        local app_minor = tonumber(Context:GetAttribute(attrs.MAIL_ATTR_APPLICATION_VERSION_MINOR)) or 0
        if (app_major > 0 or app_minor > 0) and (app_major < major or (app_major == major and app_minor <= minor)) then
            return true
        end
    end
    return false
end

function IsDocStatAllowed()
    return true
       and not option.NO_SEND_STATISTICS
       and not InternalMailNotSpam()
       and not ApplicationVersionLessEq(application_id_code['kse'], 9, 5)
end

----------------------------- INTERNAL BEC -----------------------------

JaroWinkler = {
    matches = function(left, right)
        assert(#left <= #right)
        local left_matches = {}
        local right_matches = {}
        local range = math.max(0, math.floor(#right / 2) - 1)
        for l = 1, #left do
            for r = math.max(l - range, 1), math.min(l + range, #right) do
                if left:byte(l) == right:byte(r) and not right_matches[r] then
                    left_matches[l] = true
                    right_matches[r] = true
                    break
                end
            end
        end
        return left_matches, right_matches
    end,

    make_sequence = function(str, matches)
        local sequence = {}
        for i = 1, #str do
            table.insert(sequence, matches[i] and str:byte(i))
        end
        return sequence
    end,

    transpositions = function(left_sequence, right_sequence)
        assert(#left_sequence == #right_sequence)
        local transpositions = Table.CountIf(left_sequence, function(i) return left_sequence[i] ~= right_sequence[i] end)
        return math.floor(transpositions / 2)
    end,

    prefix_len = function(left, right, maxlen)
        local bound = math.min(#left, #right) < maxlen and 0 or maxlen
        local len = 1
        while len <= bound and left:byte(len) == right:byte(len) do
            len = len + 1
        end
        return len - 1
    end,

    jaro_distance = function(left, right)
        if #left > #right then left, right = right, left end
        local left_matches, right_matches = JaroWinkler.matches(left, right)
        local left_sequence, right_sequence = JaroWinkler.make_sequence(left, left_matches), JaroWinkler.make_sequence(right, right_matches)
        local transpositions = JaroWinkler.transpositions(left_sequence, right_sequence)
        local matches = #left_sequence
        return matches ~= 0 and (matches/#left + matches/#right + (matches - transpositions) / matches) / 3 or 0
    end,

    distance = function(left, right)
        local distance = JaroWinkler.jaro_distance(left, right)
        return distance > 0.7 and distance + (0.1 * JaroWinkler.prefix_len(left, right, 4) * (1 - distance)) or distance
    end,
}

function GetMaxStringDistance(str, strs, threshold, distance)
    local result = 0
    for k,v in pairs(strs) do
        local dist = distance(str, v)
        result = math.max(dist < threshold and dist or 0, result)
    end
    return result
end

function MaxFromDistanceMatched(self)
    return GetMaxStringDistance(eml.from_organization, eml.organizations, 1, JaroWinkler.distance) > self.min
end

function MaxToDistanceMatched(self)
    return GetMaxStringDistance(eml.to_organization, eml.organizations, 1, JaroWinkler.distance) > self.min
end

function FromToDistanceMatched(self)
    local distance = JaroWinkler.distance(eml.from_organization, eml.to_organization)
    return self.min < distance and distance < 1
end

function FromDomainDistanceMatched(self)
    local distance = JaroWinkler.distance(eml.from_domain, self.value)
    return self.min < distance and distance < 1
end

function FromOrganizationDistanceMatched(self)
    local distance = JaroWinkler.distance(eml.from_organization, self.value)
    return self.min < distance and distance < 1
end

----------------------------- AD SPOOF -----------------------------

function GetAddressBook()
    local result = {}
    for name, email in AddressBookEmails(Context) do
        name = ConvertToLower(name)
        local emails = result[name] or {}
        emails[email:lower()] = true
        result[name] = emails
    end
    return result
end

function GetRealName(display_name)
    return (display_name:match("([^<]+)<?") or ""):gsub("\"",""):gsub("^%s+", ""):gsub("%s+$", "")
end

function SpoofADName()
    address_book = address_book or GetAddressBook()
    local name = GetRealName(eml.from_display_name)
    name = ConvertToLower(name)
    local emails = address_book[name]
    return emails and eml.from and not emails[eml.from:lower()] or false
end

----------------------------- AI TEXT DETECTION -----------------------------

AIText = {
   SentencesWordCount = function(text)
       if not rex_pcre.flags().UCP then return {} end
       local result = {}
       local word_count = 0
       local sentence_ending = "[.?!]"
       local pcre_flags = rex_pcre.flags().UTF8 + rex_pcre.flags().UCP
       for token in rex_pcre.gmatch(text, "\\w+|" .. sentence_ending, pcre_flags) do
           local is_ending = token:match(sentence_ending)
           table.insert(result, is_ending and word_count > 0 and word_count or nil)
           word_count = is_ending and 0 or word_count + 1
       end
       table.insert(result, word_count > 0 and word_count or nil)
       return result
   end,

   Average = function(array)
       local result = 0
       for _,v in ipairs(array) do result = result + v end
       return result / #array
   end,

   Variance = function(array, average)
       local result = 0.
       for _,v in ipairs(array) do result = result + (v - average) ^ 2 end
       return math.sqrt(result / #array)
   end,

   Burstiness = function(sentences_word_count)
       if #sentences_word_count < 2 then return nil end
       local average = AIText.Average(sentences_word_count)
       local variance = AIText.Variance(sentences_word_count, average)
       local perelman = variance + average ~= 0 and (variance - average) / (variance + average) or nil
       return perelman and {burstiness = variance, perelman = perelman}
   end,
}

function GetMessageBurstiness()
    for part in MsgParts(Context, MSG_PARTS_ITERATOR_TYPE_TEXT_CF_UTF8) do
        return #part <= 2048 and AIText.Burstiness(AIText.SentencesWordCount(part)) or nil
    end
end

---------------------------------- EML ----------------------------------

function SetFeatures (key)
    local gsg_attributes =
    {
        corrupted_image_count       = true,
        frame_count                 = true,
        text_frame_count            = true,
        all_frames_symbols_count    = true,
        all_frames_words_count      = true,
        all_frames_lines_count      = true,
        best_frame_symbols_count    = true,
        best_frame_words_count      = true,
        best_frame_lines_count      = true,
        best_frame_text_percentage  = true,
        best_frame_width            = true,
        best_frame_height           = true,
        most_wide_img_width         = true,
        most_wide_img_height        = true,
        jpg_count                   = true,
        png_count                   = true,
        gif_count                   = true,
    }
        
    local use_CF_attributes =
    {
        msg_urls = true,              --/* number of urls from mime */
        msg_body_txt_size = true, --/* size of text part of message body. old style. for compatibility */
    }
        
    local other_attributes_number =
    {
        message_size = true,          --/* size of message */
        msg_body_size = true,         --/* size of full raw message body */
        msg_body_txt_size = true, --/* size of text part of message body. old style. for compatibility */
        att_number = true,            --/* number of attachments (mime parts without first one) */

    }
    local other_attributes =
    {
        client_address = true,         --/* client address */
        client_name = true,           --/* client hostname */

        ip_from_resolved_name = true, --/* PTR record of ip_from (envelope-ip) */

        peer_address = true,          --/* full network address of client side: unix:string or IP:string (DEPRECATED) */
        os = true,                    --/* operation system ("linux" or "freebsd"+OS_VERSION) */
        crypted = true,               --/* crypted message or not ("true" or "false") */
        KAS_VERSION = true,           --/* kas engine version */
        KAS_PLGS_VERSION = true, --/* kas plugins version string */

--/* KAS 3.0 mechanism support */
        FROM = true,                 --/* = mail_from */
        CATEGORY = true,              --/* string with categories' names from cflib */

--/* application numbers */
        application_id = true,
        application_version_maj = true,
        application_version_min = true,
        application_version_build = true,

--/* GSG attributes */
        processed_frames_count= true,
        
--/* Matches results */
        attachment_header_match_result = true,
        attachment_header_match_part = true,
        options_result = true,

        moebius_positive_base_stamp = true,
        moebius_negative_base_stamp = true,
        moebius_offline_base_stamp = true,
        
    }

    if gsg_attributes[key] then 
        Context:CallGSG() 
        return tonumber(Context:GetAttribute(key)) or -1 -- or false
    elseif use_CF_attributes[key] then
        return eml.CF and tonumber(Context:GetAttribute(key)) or -1 -- or false
    elseif  other_attributes_number[key] then
        return tonumber(Context:GetAttribute(key)) or -1 --or false
    elseif  other_attributes[key] then
        return Context:GetAttribute(key) or -1 --or false or ''???

    elseif HtmlFeatures[key] then
        --if not Context.GetHtmlFeatures then return false end
        local build = Context:GetAttribute(attrs.MAIL_ATTR_KAS_VERSION) or 'error'
        if string.find(build, '^5%.[01234]%.') ~= nil then return false end
        --if not string.find(build, '^5%.5%.') then return false end -- no html in engine
        if type(HtmlFeatures[key]) ~= 'function' then 
            Context:Logger(KAS_LOG_LEVEL.ERROR, "Calling Html Feature. HtmlFeatures["..tostring(key).."] is not function!") 
            return false
        end
        local MSG_PARTS_ITERATOR_TYPE_TEXT_CF_UTF8 = 3
        Context:MsgPartsIteratorStart(MSG_PARTS_ITERATOR_TYPE_TEXT_CF_UTF8)
    
        local data_size = 0
        local data
        data, data_size = Context:GetMsgPartData(data_size)
    
        while data do
            local html = Context:GetHtmlFeatures()
            if html then
                return HtmlFeatures[key](html)
            end
            data,data_size = Context:GetMsgPartData(data_size)
        end
        return false --no html

    else        
        if type(EmlFeatures[key]) ~= 'function' then 
            Context:Logger(KAS_LOG_LEVEL.ERROR, "Calling nonexistent EmlFeatures["..tostring(key).."]!") 
            return -1 
        end
        return EmlFeatures[key]()
    end
     
end

function InitializeEml()
    local mt = {}
    mt.__index = function (table, key)
        table[key] = SetFeatures(key)        
        return table[key]
    end    
    eml = {}
    setmetatable(eml, mt)
    return
end

function CheckEml(entity, conditions)
    if type(entity) == 'boolean' then return entity end -- returns false if it's imposible to use the feature in current version
    
    if conditions.count then
        assert(type(entity) == "table", "Bad conditions for eml object in rule. Count should be used with table only")
        entity = #entity
    end

    if type(entity) == "table" then
        if conditions[2] then 
            if entity[conditions[2]] ~= nil then
                if CheckEml(entity[conditions[2]], conditions) then
                    return true
                else
                    return false
                end
            else
                return false
            end
        else
            if conditions.all then
                return not Table.FindByValue(entity, conditions, BindNot(CheckEml)) and #entity > 0
            end
            return not not Table.FindByValue(entity, conditions, CheckEml)
        end
    else
        if conditions.value then
            local value = conditions.value
            if type(conditions.value) == "table" then
                if conditions.value.type=="value" then 
                    value = eml[conditions.value.name]
                else
                    error("Bad conditions for eml object in rule. You can't use table as value. Use string or number instead of table")
                end
            end
            if conditions.caseless and type(value) == "string" and type(entity) == "string" then
                value = value:lower()
                entity = entity:lower()
            end
            return entity == value
        elseif conditions.substr then
            if type(entity) ~= 'string' then error("Bad conditions for eml object in rule") end

            local value
            if type(conditions.substr) == "table" then
                if conditions.substr.type=="value" then 
                    value = eml[conditions.substr.name]
                    if value ~= false and type(value) ~= 'string' then
                        error("Bad conditions for eml object in rule. "..conditions.substr.name.." isn't string feature.")
                    end
                else
                    error("Bad conditions for eml object in rule. You can't use table as substr. Use string instead of table")
                end
            elseif type(conditions.substr) == 'string' then
                value = conditions.substr
            else
                error("Bad conditions for eml object in rule")
            end
            if value and conditions.caseless then
                value = value:lower()
                entity = entity:lower()
            end
            return not not (value and string.find(entity, value, nil, true))
        elseif conditions.min or conditions.max then
            return CheckRange (entity, conditions.min, conditions.max)
        elseif conditions.regexp or conditions.list then
            if conditions.regexp and not CheckEmlRegexp(entity, conditions) then
                return false
            end
            if conditions.list and not CheckEmlList(entity, conditions) then
                return false
            end
            return true
        elseif conditions.hash then
            if type(conditions.hash) ~= 'string' then error("Bad conditions for eml object in rule") end
            if type(entity) ~= 'string' then error("Bad conditions for eml object in rule") end
            return md5 and md5.hash and md5.hash(entity:lower()) == conditions.hash or false
        else
            error("Bad conditions for eml object in rule")
        end
    end
end

function CheckEmlRegexp(entity, conditions)
    assert(type(conditions.regexp) == 'string', "Bad conditions for eml object in rule: regexp must be string")
    assert(type(entity) == 'string', "Bad conditions for eml object in rule: entity must be string")
    return not not RegexMatch(entity, conditions.regexp)
end

function CheckEmlList(entity, conditions)
    assert(type(conditions.list) == 'string', "Bad conditions for eml object in rule: list must be string")
    assert(type(entity) == 'string', "Bad conditions for eml object in rule: entity must be string")
    local list_name = string.gsub(conditions.list, "%.regexp$", "")
    return List({function(self) return not not RegexMatch(entity, self.regexp) end}, list_name)
end

local mime_headers = {
    ["to"] = true,
    ["from"] = true,
    ["subject"] = true,
    ["date"] = true,
    ["content-type"] = true,
    ["content-transfer-encoding"] = true,
    ["message-id"] = true,
    ["user-agent"] = true,
    ["x-mailer"] = true,
    ["organization"] = true,
    ["content-disposition"] = true,
    ["precedence"] = true,
    ["priority"] = true,
    ["list-unsubscribe"] = true,
    ["errors-to"] = true,
    ["list-owner"] = true,
    ["list-help"] = true,
    ["list-id"] = true,
    ["list-archive"] = true,
    ["content-description"] = true,
    ["feedback-id"] = true,
    ["bounces-to"] = true,
}

EmlFeatures = {
    msgid_domain = function()
        MessageHeaders:SetIteratorStart()
        return (RegexMatch((MessageHeaders:GetHeaderValue("Message-Id") or ''), [[(?<=@)[^>\s\r\n]+]]) or ''):gsub('%.$', '')
    end,

    msgid_second_level_domain = function()
        return ParseSecondLevelDomain(eml.msgid_domain)
    end,
    
    from_domain = function()
        return GetFromDomain()
    end,

    from_domain_rfc5322 = function()
        return GetFromDomainRfc5322()
    end,

    from_second_level_domain = function ()
        return GetFromOrganizationDomain()
    end,
    
    from_organization = function()
        return ParseOrganizationName(eml.from_second_level_domain) or ""
    end,

    from_public_suffix = function()
        return string.gsub(eml.from_second_level_domain,"([^%.]+%.)",'',1)
    end,

    from_display_name = function()
        return GetHdrFromDisplayName() or ""
    end,

    from = function ()
        return GetHdrFromEmail() or false
    end,

    from_trusted = function()
        return IsDomainDmarcTrusted()
    end,

    sender = function()
        return GetEmailFromHeader("Sender") or false
    end,

    sender_domain = function()
        return ExtractEmailDomain(eml.sender)
    end,

    sender_second_level_domain = function()
        return ParseSecondLevelDomain(eml.sender_domain)
    end,

    reply_to = function()
        return GetEmailFromHeader("Reply-To") or false
    end,

    reply_to_domain = function()
        return ExtractEmailDomain(eml.reply_to)
    end,

    reply_to_second_level_domain = function()
        return ParseSecondLevelDomain(eml.reply_to_domain)
    end,

    to_second_level_domain = function()
        return ParseSecondLevelDomain(eml.to_domain)
    end,
            
    to_organization = function()
        return ParseOrganizationName(eml.to_second_level_domain) or ""
    end,

    to_domain = function()
        return ExtractEmailDomain(eml.to)
    end,
    
    to = function ()
        return GetEmailFromHeader("To") or false
    end,
            
    smtp_from = function ()
        local smtp_from = Context:GetAttribute(attrs.MAIL_ATTR_MAIL_FROM)
        return smtp_from and MatchEmail(smtp_from) or false
    end,

    smtp_from_domain = function()
        return ExtractEmailDomain(eml.smtp_from)
    end,

    smtp_from_second_level_domain = function()
        return eml.smtp_from_domain and ParseSecondLevelDomain(eml.smtp_from_domain) or false
    end,

    helo = function()
        local helo_attribute = Context:GetAttribute(attrs.MAIL_ATTR_HELO_NAME)
        return type(helo_attribute) == 'string' and helo_attribute:gsub('%.$', '') or false
    end,

    helo_second_level_domain = function()
        return eml.helo and ParseSecondLevelDomain(eml.helo) or false
    end,

    rcpts_to = function()
        local result = {}
        local rcpts_to = Context:GetAttribute(attrs.MAIL_ATTR_RCPTS_TO) or ""
        string.gsub(rcpts_to, "[^;]+", function(value) table.insert(result, MatchEmail(value) or nil) end)
        return result
    end,

    rcpts_to_count = function()
        return #eml.rcpts_to
    end,

    rcpts_to_domains = function()
        return Table.Unique(Table.Transform(eml.rcpts_to, ExtractEmailDomain))
    end,

    rcpts_to_second_level_domains = function()
        return Table.Unique(Table.Transform(eml.rcpts_to_domains, ParseSecondLevelDomain))
    end,

    size = function () return tonumber(Context:GetMsgSize()) or -1 end, 
    
    body_size = function () return tonumber(Context:GetMsgBodySize()) or -1 end,
    
    text_size = function () return eml.CF and tonumber(Context:GetAttribute('msg_body_txt_size')) or -1 end,

    urls = function () return eml.CF and tonumber(Context:GetMsgUrlsCount()) or -1 end,

    CF = function ()
        --if option.CF_SIZE_LIMIT < eml.size then
        --    return false --
        --else
        if Context:CallFilter() ~= 0 then
            return false
        else
            --OptReport({option="CF_SIZE_LIMIT"}) 
            return true
        end
        return false
    end, 
            
    last_received = function ()
        MessageHeaders:SetIteratorStart()
        local received
        received = MessageHeaders:GetHeaderValue("Received")
        return received or ''
    end,

    first_received = function ()
        MessageHeaders:SetIteratorStart()
        local current_received, received
        local current_received = MessageHeaders:GetHeaderValue("Received")
        if not current_received then 
            return ''
        end

        while current_received do  
            received = current_received
            current_received = MessageHeaders:GetHeaderValue("Received")
        end
        return received
    end,

    first_received_from_is_black = function()
        return not not IsFirstReceivedFromReputationBlack()
    end,

    black_received_from = function()
        return FindBlackReceivedFromAddress() or false
    end,

    received_from_black = function()
        return not not eml.black_received_from
    end,

    black_url_host = function()
        return FindBlackUrlHost() or false
    end,

    url_host_is_black = function()
        return not not eml.black_url_host
    end,

    sender_ip = function()
        return GetIpFrom() or ''
    end, 
            
    any_from_email = function () -- From: "sveta@mail.ru" <olya@mail.ru> >> [1] = 'sveta@mail.ru', [2] = 'olya@mail.ru'
        return GetAllEmailsFromHeader("From")
    end,

    any_to_email = function () -- To: "sveta@mail.ru" <olya@mail.ru> >> [1] = 'sveta@mail.ru', [2] = 'olya@mail.ru'
        return GetAllEmailsFromHeader("To")
    end,

    received_for_email=function()
        return GetReceivedForEmail()
    end,

    received_for_domains = function()
        return Table.Unique(Table.Transform(eml.received_for_email, ExtractEmailDomain))
    end,

    received_for_second_level_domains = function()
        return Table.Unique(Table.Transform(eml.received_for_domains, ParseSecondLevelDomain))
    end,

    received_by_domains = function()
        return GetReceivedByDomains()
    end,

    received_by_second_level_domains = function()
        return Table.Unique(Table.Transform(eml.received_by_domains, ParseSecondLevelDomain))
    end,

    headers = function()
        local context = Context
        local function headerValues(headers, name)
            headers:SetIteratorStart()
            return function()
                return headers:GetHeaderValue(name)
            end
        end
        local values = {__index = function(self, name)
            local key = name:lower()
            if name == key then
                local result = {}
                for v in headerValues(self[1], name) do table.insert(result, v) end
                self[name] = result
                return result
            else
                return self[key]
            end
        end}
        local headers = {__index = function(self, part)
            local headers = context:GetHeaders(part)
            local result = headers and setmetatable({headers}, values) or nil
            self[part] = result
            return result
        end}
        return setmetatable({}, headers)
    end,
          
    headers_sequence = function () --Build headers sequence for the current message
        local result = {}
        for name in RawHeaderNames(Context) do
            table.insert(result, name)
        end
        table.insert(result, "")
        return table.concat(result, ":")
    end, 

    short_headers_sequence = function()
        local result = {}
        for name in RawHeaderNames(Context) do
            table.insert(result, name:sub(1, 1):lower():match("[b-ce-hj-qs-wy-z]"))
        end
        return table.concat(result)
    end,

    mime_headers_sequence = function()
        local result = {}
        for name in RawHeaderNames(Context) do
            name = string.lower(name)
            if mime_headers[name] then table.insert(result, name) end
        end
        table.insert(result, "")
        return table.concat(result, ":")
    end,

    mime_headers_sequence_md5 = function()
        local hash = md5 and md5.hash
        local sequence = eml.mime_headers_sequence
        return hash and sequence:len() > 0 and hash(sequence) or ""
    end,

    urls_verdicts = function ()
        if not Context.CloudGetAnswerString then return { } end 
        local n7_answer=Context:CloudGetAnswerString("kas_n7") 
        --local n7_answer="bla.com|1; na.ru|2;to.to|1;"
        local res = { }
        if type(n7_answer) == 'string' then
            for ans in string.gmatch(n7_answer, "[^|]+|[^;]+;") do 
                local url, ver = string.match(ans, "%s*([^|%s]+)%s*|%s*(-?%d+)%s*;") 
                if (not url) or (not ver) then
                    Context:Logger(KAS_LOG_LEVEL.ERROR, "Error with eml.urls_verdicts. Invalid crawler answer. Answer: "..tostring(n7_answer))
                    return { }
                end
                res[url] = ver
            end
        end
        return res
    end,
                   
    urls_uniq = function ()
        if not CallCF() then return { } end
    
        if not attributes['msg_urls'] or attributes['msg_urls'] == 0 then return { } end
        local urls = { }

        for data, data_size in MsgUrls(Context, true) do
            if data and data_size then
                table.insert(urls, data)
            end
        end
        return urls
    end,
    
    urls_all = function ()
        if not CallCF() then return { } end
    
        if not attributes['msg_urls'] or attributes['msg_urls'] == 0 then return { } end
        local urls = { }
    
        for data, data_size in MsgUrls(Context, false) do
            if data and data_size then
                table.insert(urls, data)
            end
        end
        return urls
    end,
    
    urls_uniq_hosts = function ()
        local all_domains_table = { }
        for i, url in ipairs (eml.urls_uniq or {}) do
            local domain = ParseUrl(url).host
            if type(domain) == "string" then
                domain = string.gsub(domain, "?", "")
                all_domains_table[domain] = true
            end
        end
        local hosts = { }
        for key, val in pairs(all_domains_table) do
            table.insert(hosts, key)
        end
        return hosts
    end,
        
    urls_domains = function ()
        local all_domains_table = { }
        for i, url in ipairs (eml.urls_uniq_hosts) do
            local domains = { }
            local _ = string.gsub(url, "([^%.]+)", function(str) table.insert(domains, str) return "" end)
            all_domains_table[i] = domains
        end
        return all_domains_table
    end,
    
    second_level_domains = function ()
        local second_domains_tmp = { }
        for i, domain in ipairs(eml.urls_uniq_hosts) do
            second_domains_tmp[ParseSecondLevelDomain(domain)] = true
        end
        local second_domains = { }
        for key, val in pairs(second_domains_tmp) do
            table.insert(second_domains, key)
        end
        return second_domains
    end,
    
    first_level_domains = function ()
        local first_domains = { }
        for i, domain in ipairs(eml.second_level_domains) do
            local tld = string.gsub(domain,"([^%.]+%.)",'',1)
            table.insert(first_domains, tld)
        end
        return first_domains
    end,

    organizations = function()
        return Table.Unique(Table.Transform(eml.second_level_domains, ParseOrganizationName))
    end,

    short_url_hosts = function()
        if type(ShortUrlTable) ~= "table" then return false end
        local short_url_hosts = { }
        for _, domain in pairs(eml.second_level_domains) do
            if ShortUrlTable[domain] then
                table.insert(short_url_hosts, domain)
            end
        end
        return short_url_hosts
    end,

    non_av_domains = function()
        return #Table.DeleteIf(eml.second_level_domains, IsUrlAntivirus)
    end,

    av_domains = function()
        return #eml.second_level_domains - eml.non_av_domains
    end,

    uniq_non_av_urls = function()
        return #Table.DeleteIf(eml.urls_uniq, IsUrlAntivirus)
    end,

    uniq_av_urls = function()
        return #eml.urls_uniq - eml.uniq_non_av_urls
    end,

    pdf_urls = function()
        return GetPdfUrls(Context)
    end,

    pdf_urls_hosts = function()
        return Table.Unique(Table.Transform(eml.pdf_urls, function(url) return ParseUrl(url).host end))
    end,

    pdf_urls_second_level_domains = function()
        return Table.Unique(Table.Transform(eml.pdf_urls_hosts, ParseSecondLevelDomain))
    end,

    qr_texts = function()
        local result = {}
        for data in QrCodeIterator(Context, Context.GetQRCodeText) do
            table.insert(result, data)
        end
        return result
    end,

    qr_urls = function()
        local result = {}
        for data in QrCodeIterator(Context, Context.GetQRCodeUrl) do
            table.insert(result, data)
        end
        return Table.Unique(result)
    end,

    qr_urls_hosts = function()
        return Table.Unique(Table.Transform(eml.qr_urls, function(url) return ParseUrl(url).host end))
    end,

    qr_urls_second_level_domains = function()
        return Table.Unique(Table.Transform(eml.qr_urls_hosts, ParseSecondLevelDomain))
    end,

    archive_filenames=function()
        if type(mime) ~= "table" then return false end
        if type(mime.attachments) ~= "function" then return false end
	    local res = { }

	    for a in mime.attachments(Context) do
		    local path
		    local name = a:GetName() 

		    for f in mime.files(a) do
			    path = f:GetPath()
			    if type(path)=="string" then
				    table.insert(res, path)			
			    end
		    end

		    if path then
			    res.archive=name
			    break
		    end
	    end

	    if res[1] == nil then return false end
	    return res
    end,

    archive_name=function()
	    if type(eml.archive_filenames)=="table" and type(eml.archive_filenames.archive)=="string" then return eml.archive_filenames.archive end
	    return false
    end,

    filenames_from_archive=function()
	    if type(eml.archive_filenames)=="table" and type(eml.archive_filenames.archive)=="string" then
		    local res = {}
		    for i, name in ipairs(eml.archive_filenames) do
			    table.insert(res, name)
		    end 
		    return res
	    end
	    return false
    end,

    files_from_archive_count=function()
	    if type(eml.filenames_from_archive)=="table" then return #eml.filenames_from_archive end
	    return false
    end,

    html_sequence = function()
        local function attr_sequence(tag, result)
            local count = 0
            for attr in HtmlAttrs(tag) do
                if count < 1000 then count = count + 1 else break end
                local name = attr:GetName():lower()
                table.insert(result, name)
                if name ~= 'href' and name ~= 'src' then
                    table.insert(result, attr:GetValue():lower())
                end
            end
        end
        local function tag_sequence(html, result)
            local count = 0
            for tag in HtmlTags(html) do
                if count < 1000 then count = count + 1 else break end
                local name = tag:GetName():lower()
                if name ~= 'meta' then
                    table.insert(result, name)
                    attr_sequence(tag, result)
                end
            end
        end
        local result = {}
        for html in MsgHtmls(Context) do
            tag_sequence(html, result)
        end
        return #result > 0 and table.concat(result):gsub('%W', '') or ''
    end,

    html_full_md5 = function()
        return md5 and md5.hash and eml.html_sequence:len() > 0 and md5.hash(eml.html_sequence) or false
    end,

    most_wide_img_area = function()
        local width = math.max(eml.most_wide_img_width, 0)
        local height = math.max(eml.most_wide_img_height, 0)
        return width * height
    end,

    spam_log_reg_prediction = function()
        return SpamWordsIdfLogRegPrediction()
    end,

    spam_log_reg_train_prediction = function()
        return SpamWordsIdfLogRegTrainPrediction()
    end,

    phishing_log_reg_prediction = function()
        return PhishingTermsIdfLogRegPrediction()
    end,

    reputation_lists = function()
        return GetMatchedReputationLists()
    end,

    raw_reputation_lists = function()
        return GetRawMatchedReputationLists()
    end,

    spoof_body_part = function()
        for part in MsgParts(Context, MSG_PARTS_ITERATOR_TYPE_TEXT_CF_UTF8) do
            return SpoofCheckAddress(part:sub(1, 500)) and true or false
        end
        return false
    end,

    burstiness = function()
        local result = GetMessageBurstiness()
        eml.perelman_burstiness = result and result.perelman or false
        return result and result.burstiness or false
    end,

    perelman_burstiness = function()
        local result = GetMessageBurstiness()
        eml.burstiness = result and result.burstiness or false
        return result and result.perelman or false
    end,

    in_quarantine_context = function()
        return Context.GetInQuarantineContext and Context:GetInQuarantineContext() or false
    end,

    from_quaran_rules = function()
        return DecodeQuarantineContext(eml.in_quarantine_context or "")
    end,

    mailer_type = function()
        return CheckMailerType() or false
    end,

    useragent_type = function()
        return CheckUserAgentType() or false
    end,

    msgid_type = function()
        return CheckMsgidTypes()[1] or false
    end,

    boundary_type = function()
        return CheckBoundaryTypes()[1] or false
    end,

    boundary_info = function()
        local result = CheckBoundaryTypes()
        return #result > 0 and table.concat(result, ",", 2) or false
    end,

    subject_md5 = function()
        local first_subject = GetHeaderValue("Subject")() or ""
        return md5 and md5.hash and first_subject:len() > 4 and md5.hash(first_subject) or ""
    end,

    s_att_sz = function()
        local md5, sz = TraverseContentEntities(GetAttachMD5)
        eml.s_att_md5 = md5 or false
        return sz or false
    end,

    s_att_md5 = function()
        local md5, sz = TraverseContentEntities(GetAttachMD5)
        eml.s_att_sz = sz or false
        return md5 or false
    end,

    s_html_md5 = function()
        local md5 = TraverseContentEntities(GetHtmlMD5)
        return md5 or false
    end,

    s_txt_md5_sz = function()
        local md5, sz = TraverseContentEntities(GetTextPlainMD5)
        eml.s_txt_md5 = md5 or false
        return sz or false
    end,

    s_txt_md5 = function()
        local md5, sz = TraverseContentEntities(GetTextPlainMD5)
        eml.s_txt_md5_sz = sz or false
        return md5 or false
    end,

    shingles = function()
        local result = {}
        for part in GetPartShinglesIterator(Context) do
            for shingle in GetShingleIterator(part) do
                table.insert(result, shingle)
            end
        end
        return result
    end,
}

HtmlFeatures = { 
    tags_count = function(html)
        local tags_count = { }
        local tagIterator = html:GetTagIterator()
        local tag = tagIterator:GetNext()
        while tag do
            local tag_name = ''
            if tag:IsClosing() then
                tag_name = "/"..tostring(tag:GetName())
                tags_count[tag_name] = (tags_count[tag_name] or 0) + 1
            else
                tag_name = tostring(tag:GetName())
                tags_count[tag_name] = (tags_count[tag_name] or 0) + 1
            end
            tag = tagIterator:GetNext()
        end
        return tags_count
    end,

    all_tags_count = function(html)
        local tags_count = 0
        local tagIterator = html:GetTagIterator()
        local tag = tagIterator:GetNext()
        while tag do
            if not tag:IsClosing() then
                tags_count = tags_count +1
            end
            tag = tagIterator:GetNext()
        end
        
        return tags_count
    end,

    unique_tags_count = function(html)
        local tags_count = 0
        local tags = { }
    
        local tagIterator = html:GetTagIterator()
        local tag = tagIterator:GetNext()
        while tag do
            if not tag:IsClosing() then
                local tag_name = tostring(tag:GetName())
                if not tags[tag_name] then
                    tags_count = tags_count + 1
                    tags[tag_name] = true
                end
            end   
            tag = tagIterator:GetNext()
        end
        return tags_count
    end,

    unique_tags_sequence = function(html)
        local tags_seq = ''
        local tags = { }
    
        local tagIterator = html:GetTagIterator()
        local tag = tagIterator:GetNext()
        while tag do
            if not tag:IsClosing() then
                local tag_name = tostring(tag:GetName())
                if not tags[tag_name] then
                    tags_seq = tags_seq .. tag_name .. ','
                    tags[tag_name] = true
                end
            end   
            tag = tagIterator:GetNext()
        end
        if tags_seq ~= '' then tags_seq = tags_seq:sub(0, -2) end
        return tags_seq
    end,

    tags_sequence_short = function(html)
        local tags_seq = ''
        local previous = ''
        local same_tags_count = 0
        local tagIterator = html:GetTagIterator()
        local tag = tagIterator:GetNext()
        while tag do
            if not tag:IsClosing() then
                local tag_name = tostring(tag:GetName())
                if tag_name ~= previous then 
                    if same_tags_count > 1 then
                        tags_seq = tags_seq:sub(0, -2)
                        tags_seq = tags_seq .. '['..tostring(same_tags_count)..'],'
                    end
                    same_tags_count = 1
                    tags_seq = tags_seq .. tag_name .. ','
                else 
                    same_tags_count = same_tags_count + 1
                end
                previous = tag_name
            end   
            tag = tagIterator:GetNext()
        end
        if same_tags_count > 1 then
            tags_seq = tags_seq:sub(0, -2)
            tags_seq = tags_seq .. '['..tostring(same_tags_count)..'],'
        end
        if tags_seq ~= '' then tags_seq = tags_seq:sub(0, -2) end
        return tags_seq
    end,

    html_errors = function(html)
        local errors = { }
        local errorIterator = html:GetErrorIterator()

        local errorInfo = errorIterator:GetNext()
        if not errorInfo then
            return false
        end
        while errorInfo do
            local err_code = errorInfo:GetCode()
            if not err_code or not HtmlErrorCode[err_code] then
                Context:Logger(KAS_LOG_LEVEL.DEBUG, "No HTML error code or unknown HTML error code.")
            else
                table.insert(errors, HtmlErrorCode[err_code])
            end
            errorInfo = errorIterator:GetNext()
        end

        return errors
    end,

    invalid_tags_count = function (html)  
        if type(eml.tags_count) ~= "table" 
        then
            return {0, 0, 0, 0}
        end
    
        local valid_html5_tags = {
            aside = true, audio = true, article = true, bdi = true, canvas = true, command = true, datalist = true, details = true, figcaption = true, figure = true, footer = true, header = true, hgroup = true, keygen = true, main = true, mark = true, menu = true, meter = true, nav = true, output = true, progress = true, rp = true, rt = true, ruby = true, section = true, source = true, summary = true, time = true, wbr = true, video = true, }
    
        local valid_tags = {['!doctype'] = true, a = true, abbr = true, acronym = true, address = true, applet = true, area = true, b = true, base = true, basefont = true, bdo = true, bgsound = true, blockquote = true, big = true, body = true, blink = true, br = true, button = true, caption = true, center = true, cite = true, code = true, col = true, colgroup = true, comment = true, dd = true, del = true, dfn = true, dir = true, div = true, dl = true, dt = true, em = true, embed = true, fieldset = true, font = true, form = true, frame = true, frameset = true, h1 = true, h2 = true, h3 = true, h4 = true, h5 = true, h6 = true, head = true, hr = true, html = true, i = true, iframe = true, img = true, input = true, ins = true, isindex = true, kbd = true, label = true, legend = true, li = true, link = true, map = true, marquee = true, meta = true, nobr = true, noembed = true, noframes = true, noscript = true, object = true, ol = true, optgroup = true, option = true, p = true, param = true, plaintext = true, pre = true, q = true, s = true, samp = true, script = true, select = true, small = true, span = true, strike = true, strong = true, style = true, sub = true, sup = true, table = true, tbody = true, td = true, textarea = true, tfoot = true, th = true, thead = true, title = true, tr = true, tt = true, u = true, ul = true, var = true, xmp = true, htm = true, xml = true}
        local other_strange_tags = {multiline = true, repeater = true, layout = true, personname = true, smarttagtype = true, singleline = true, ["img editable"] = true, imgeditable = true, tableofcontents = true, repeatertitle = true, }
        local html5_count = 0
        local other_count = 0
        local empty_count = 0
        local invalid_count = 0
        for tag, count in pairs(eml.tags_count) do
            local curr_tag = tag:lower()
            if RegexMatch(curr_tag, [[^[/?\\]{1}]]) then
                curr_tag = curr_tag:sub(2)
            elseif RegexMatch(curr_tag, [[.[=/?\\]$]]) then
                curr_tag = curr_tag:sub(0, -2)
            elseif RegexMatch(curr_tag, [[.[=/?\\]["']$]]) then
                curr_tag = curr_tag:sub(0, -3)
            elseif RegexMatch(curr_tag, [[.[=/?\\]["']["']$]]) then
                curr_tag = curr_tag:sub(0, -4)
            end
            if not (valid_html5_tags[curr_tag] or valid_tags[curr_tag] or other_strange_tags[curr_tag]) then
                if RegexMatch(curr_tag, [[^[a-z0-9]++:[a-z0-9]++$]]) then
                    other_count = other_count + count
                elseif RegexMatch(curr_tag, [[^="{2}$]]) then
                    empty_count = empty_count + count
                else
                    --pr int("Invalid tag found! Tag:", curr_tag, count)
                    invalid_count = invalid_count + count
                end
            end
            if valid_html5_tags[curr_tag] then html5_count = html5_count + count end
        end
        return {invalid_count, empty_count, other_count, html5_count}
    end,

    white_text = function (html)
        local text_list = { }
        local invisibleTextIterator = html:GetInvisibleTextIterator()
        if invisibleTextIterator then
            local invisibleText = invisibleTextIterator:GetNext()
            while invisibleText do
                table.insert(text_list, invisibleText:GetText())
                invisibleText = invisibleTextIterator:GetNext()
            end
    
        --pr int("Numbers of blocks of an invisible text = ", #text_list)
            return text_list
        end
        return { }
    end,

    comments_text = function (html)
        local comments_list = { } 
        local commentIterator = html:GetSpecialTextIterator(Features.CommentType)
        if commentIterator then
            local commentText = commentIterator:GetNext()
        --pr int(commentText)
            while commentText do
                table.insert(comments_list, commentText:GetText())
                commentText = commentIterator:GetNext()
            end 
            return comments_list
        end 
        return { } 
    end,
    white_text_count = function (html)
        if type(eml.white_text) ~= "table" or #eml.white_text == nil then return 0 end
        return #eml.white_text
    end,


    comments_text_count = function (html)
        if type(eml.comments_text) ~= "table" or #eml.comments_text == nil then return 0 end 
        return #eml.comments_text
    end,

}
---------------------------------- OPTIONS ----------------------------------
--todo: further refactoring this code

local function ApplyValue2Option(value,option)
    local convertedValue = value or option.default
    if (option.valuetype ~= "bool" and
       option.valuetype ~= "int" and
       option.valuetype ~= "uint") then
        return convertedValue
    end
    if option.valuetype == "bool" then 
        if convertedValue < option.min or convertedValue > option.max then
            return option.default == 1 
        else 
            return convertedValue == 1 
        end
    end
    if option.valuetype == "uint" then
        local UINT32_MAX = 4294967295
        convertedValue = convertedValue >=0 and convertedValue or UINT32_MAX + 1 + convertedValue
    end
    if convertedValue >= option.min and convertedValue <= option.max then 
        return convertedValue
    else
        return option.default
    end 
end

local function OptionIndex(self, key)
    if rawget(self, "OptionsDefault") ~= OptionsDefault or rawget(self, "Options") ~= Options then
        local options = {}
        for i, o in pairs(Options) do
            options[o.opt_id] = tonumber(o.opt_value)
        end
        local values = {}
        for i, o in pairs(OptionsDefault) do
            values[o.key] = ApplyValue2Option(options[o.id], o)
        end
        rawset(self, "OptionsDefault", OptionsDefault)
        rawset(self, "Options", Options)
        rawset(self, "Values", values)
    end
    return rawget(self, "Values")[key] or false
end

option = setmetatable({}, {__index = OptionIndex}) 
 
-----------------------------------------------------------------------------
function IsIpAnalyzerEnabled()
    return false
end

function IsDkimEnabled()
    return option.DKIM_ENABLED
end

function GetSpamRate()
    return spam_rate
end

function IsAsyncResolverSupported() return Resolver ~= nil end
function IsDkimSupported() return DkimParser ~= nil end
function IsSpfSupported() return Context.ResolveSpf ~= nil end
function IsTimeUtilsSupported() return TimeUtils ~= nil end

local function IsConfigFlagEnabled(attrName) return tonumber(Context:GetAttribute(attrName) or '0') ~= 0 end

function IsDnsEnabled()   return IsConfigFlagEnabled(attrs.MAIL_ATTR_CONFIG_USE_DNS) end
function IsDnsblEnabled() return IsConfigFlagEnabled(attrs.MAIL_ATTR_CONFIG_USE_DNSBL_DEFAULT) end
function IsSurblEnabled() return IsConfigFlagEnabled(attrs.MAIL_ATTR_CONFIG_USE_SURBL_DEFAULT) end
function IsSpfEnabled()   return IsConfigFlagEnabled(attrs.MAIL_ATTR_CONFIG_USE_SPF) end
function IsCloudVerdict() return IsConfigFlagEnabled(attrs.MAIL_ATTR_CONFIG_USE_CLOUD_VERDICT) end
function IsCloudNotificationOn() return IsConfigFlagEnabled(attrs.MAIL_ATTR_CONFIG_USE_CLOUD_NOTIFICATION) end
function GetCloudTransportType() 
    local transportType = Context:GetAttribute(attrs.MAIL_ATTR_CONFIG_CLOUD_TRANSPORT_TYPE) or '0'
    if transportType == '1' then
        return 'ksn'
    elseif transportType == '2' then
        return 'udp'
    end
    
    return 'none'
end

function RunAuth()
    if AsyncDnsRules then
        AsyncDnsRules:RunAuth()
    end
end

function IsOffice365AuthEnabled()
    return option.OFFICE365_AUTH and application_id_code and Context:GetAttribute(attrs.MAIL_ATTR_APPLICATION_ID) == application_id_code['kse365']
end

function IsUrlAntivirus(url)
    return RegexpLists["urls_antivirus"] and List({function(self) return RegexMatch(url, self.regexp) end}, "urls_antivirus")
end

local function GetFromAlignment(smtp_from_domain, helo, from_domain)
    local domain = smtp_from_domain ~= '' and smtp_from_domain or helo
    return domain ~= '' and from_domain ~= '' and CheckAlignment(from_domain, domain) or 'n'
end

function SetFromAlignmentHeader()
    local helo = Context:GetAttribute(attrs.MAIL_ATTR_HELO_NAME) or ''
    DoSetInfo{info="FromAlignment: " .. GetFromAlignment(eml.smtp_from_domain, helo, eml.from_domain)}
end

function ConvertToULabel(domain)
    return KasUtf8 and KasUtf8.ConvertToULabel and KasUtf8:ConvertToULabel(domain)
        or domain:lower()
end

function ConvertToALabel(domain)
    return KasUtf8 and KasUtf8.ConvertToALabel and KasUtf8:ConvertToALabel(domain)
        or domain:lower()
end

function ConvertToLower(str)
    local invalid_symbols_replacement = nil
    return KasUtf8 and KasUtf8.ConvertToLower and KasUtf8:ConvertToLower(str or '', invalid_symbols_replacement)
        or (str or ''):lower()
end

local BnfParseResult = {}

function BnfParseResult.Success(range)
    return {success = true, range = range}
end

function BnfParseResult.Failure()
    return {success = false}
end

local BnfParser = {}
BnfParser.__index = BnfParser

function BnfParser.New(parse_fn)
    return setmetatable({parse = parse_fn}, BnfParser)
end

BnfRule = {}

function BnfRule.Char(c)
    assert(type(c) == "string" and #c == 1, "invalid character")
    return BnfParser.New(function(input, position)
        if position <= #input and input:sub(position, position) == c then
            return BnfParseResult.Success({start = position, finish = position})
        end
        return BnfParseResult.Failure()
    end)
end

function BnfRule.CharRange(first, last)
    assert(type(first) == "number" and type(last) == "number" and first <= last and first >= 0 and last <= 255, "invalid character range")
    return BnfParser.New(function(input, position)
        if position <= #input then
            local c = input:sub(position, position):byte()
            if c >= first and c <= last then
                return BnfParseResult.Success({start = position, finish = position})
            end
        end
        return BnfParseResult.Failure()
    end)
end

function BnfRule.CharChoice(chars)
    assert(type(chars) == "string" and #chars > 0, "invalid character choice")
    local char_set = {}
    for i = 1, #chars do
        char_set[chars:sub(i, i)] = true
    end
    return BnfParser.New(function(input, position)
        if position <= #input then
            local c = input:sub(position, position)
            if char_set[c] then
                return BnfParseResult.Success({start = position, finish = position})
            end
        end
        return BnfParseResult.Failure()
    end)
end

function BnfRule.Sequence(...)
    local parsers = {...}
    assert(#parsers > 1, "invalid parser sequence")
    return BnfParser.New(function(input, position, callback)
        local start, finish, current = position, position, position
        for _, parser in ipairs(parsers) do
            local result = parser.parse(input, current, callback)
            if not result.success then
                return BnfParseResult.Failure()
            end
            current = result.range.finish + 1
            finish = result.range.finish
        end
        return BnfParseResult.Success({start = start, finish = finish})
    end)
end

function BnfRule.Choice(...)
    local parsers = {...}
    assert(#parsers > 1, "invalid parser choice")
    return BnfParser.New(function(input, position, callback)
        for _, parser in ipairs(parsers) do
            local result = parser.parse(input, position, callback)
            if result.success then
                return result
            end
        end
        return BnfParseResult.Failure()
    end)
end

function BnfRule.ZeroOrMore(parser)
    assert(type(parser) == "table", "invalid parser")
    return BnfParser.New(function(input, position, callback)
        local start, finish, current = position, position - 1, position
        local result = parser.parse(input, current, callback)
        while result.success do
            finish = result.range.finish
            current = result.range.finish + 1
            result = parser.parse(input, current, callback)
        end
        return BnfParseResult.Success({start = start, finish = finish})
    end)
end

function BnfRule.OneOrMore(parser)
    assert(type(parser) == "table", "invalid parser")
    return BnfRule.Sequence(parser, BnfRule.ZeroOrMore(parser))
end

function BnfRule.Optional(parser)
    assert(type(parser) == "table", "invalid parser")
    return BnfParser.New(function(input, position, callback)
        local result = parser.parse(input, position, callback)
        if result.success then
            return result
        end
        return BnfParseResult.Success({start = position, finish = position - 1})
    end)
end

function BnfRule.Callback(parser, name)
    assert(type(parser) == "table", "invalid parser")
    return BnfParser.New(function(input, position, callback)
        local result = parser.parse(input, position)
        if callback and result.success and result.range.start <= result.range.finish then
            callback(name, input:sub(result.range.start, result.range.finish))
        end
        return result
    end)
end

function BnfParser:Callback(name)
    return BnfRule.Callback(self, name)
end
