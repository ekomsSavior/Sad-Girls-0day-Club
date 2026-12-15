function CreateRulesToAdnavcedRulesWrapper(rules, name, workflow)
    local wrapper = {} wrapper.rules = rules wrapper.name = name wrapper.workflow = workflow wrapper.GetRules = function(self) return self.rules end wrapper.GetName = function(self) return self.name end wrapper.GetWorkflow = function(self) return self.workflow end
    return wrapper
end

SHIKARI_RULES_WRAP         = {{}, "shikari_rule"        }
SHIKARI_MOEBIUS_RULES_WRAP = {{}, "shikari_moebius_rule"}

function SetMethods() 
    local application_id = Context:GetAttribute(attrs.MAIL_ATTR_APPLICATION_ID)
    if application_id == '46881' then
        methods_tables = {
            {Crawler_rules or { }, "multiple"},
        }
        advanced_methods = { }
        advanced_advanced_methods={ }

    elseif CheckOption{option = "INTERNAL_MAIL"} then
        methods_tables = {
            {Content_rules},
            {Internal_BEC_rules or { }, "headers_plus"},
        }
        advanced_methods = {
            AutoXRules,
        }
        advanced_advanced_methods = {}
    else
        methods_tables={
            {Reputation_rules, "reputation"},
            SHIKARI_RULES_WRAP,
            SHIKARI_MOEBIUS_RULES_WRAP,
            {Statistic_based_rules or { }, "headers_plus"},
            {SMTP_rules},
            {Lists_rules},
            {Standard_hdr_only_rules, "headers"},
            {Hdr_only_rules or { }, "headers"},
            {Content_rules},
            {Template_rules, "headers_plus"},
            {Template_add_rules or { }, "headers_plus"},
            {Content_based_rules, "headers_plus"},
            {Content_based_add_rules or { }, "headers_plus"},
            {GSG_rules},
            {Gsg_based_rules, "headers_plus"},
            {Standard_hdr_plus_rules, "headers_plus"},
            {Standard_hdr_plus_add_rules or { }, "headers_plus"},
            {HTML_rules, "content_html"},
            {Multiple_based_rules, "headers_plus"},
            {Multiple_based_add_rules or { }, "headers_plus"},
            {Silent_rules or { }, "headers_auto"},    
            {UDS_rules},
            {DNS_based_rules},
            {Sdk_workaround_rules or {}, "shikari_sdk"},
            {Unicode_spoof_rules},
            {BEC_rules},
            {SenderCategorization_rules, "sender_categorization_rules"},
            {New_standard_rules, "headers_plus"},
        }

        advanced_methods={
            AutoXRules,
            KsnCloudRules,
            AsyncDnsRules,
            Office365AuthRules,
            CreateRulesToAdnavcedRulesWrapper(Feature_based_rules or { }, "features", StopOnWeightLimitReached),
            CreateRulesToAdnavcedRulesWrapper(Crawler_based_rules, "headers_crawler", StopOnWeightLimitReached),
            CreateRulesToAdnavcedRulesWrapper(Advanced_test_rules, "headers", StopOnWeightLimitReached)
        }
        advanced_advanced_methods={ -- for 5.3.7 and earlier
            {Advanced_test_rules, "headers"},
        }
    end
    return
end

local function safeCall(func, name)
    local success = pcall(func)
    if not success then
        Context:Logger(KAS_LOG_LEVEL.INFO, "error during " .. name)
    end
end

local function FillStatistics(execRules)
    if not IsCloudNotificationOn() then
        return
    end

    safeCall(FillIpExtractorStatistics, "FillIpExtractorStatistics")
    safeCall(FillShinglesStatistics, "FillShinglesStatistics")
    safeCall(FillDBStatistics, "FillDBStatistics")
    safeCall(Bind1(FillScanStatistics,execRules), "FillScanStatistics")
    --safeCall(FillConfigStatistics, "FillConfigStatistics")
    safeCall(FillQuarantineStatistics, "FillQuarantineStatistics")
    safeCall(FillHeadersStatistics, "FillHeadersStatistics")
    safeCall(FillMacroStatistics, "FillMacroStatistics")
    safeCall(FillHtmlStatistics, "FillHtmlStatistics")
    safeCall(FillOddUrls, "FillOddUrls")
    safeCall(FillHeaderSeq, "FillHeaderSeq")
    safeCall(FillFullHeaderSeq, "FillFullHeaderSeq")
    safeCall(FillStatisticsForSget, "FillStatisticsForSget")
    safeCall(FillSearchHeadersStatistics, "FillSearchHeadersStatistics")
    safeCall(FillSearchAttachStatistics, "FillSearchAttachStatistics")
    safeCall(FillOpenRateStatistics, "FillOpenRateStatistics")
    safeCall(FillShikariStats, "FillShikariStats")
    safeCall(FillShikariSigs, "FillShikariSigs")
    safeCall(FillExtraHeadersStatistics, "FillExtraHeadersStatistics")
    safeCall(FillAttributesStatistics, "FillAttributesStatistics")
    safeCall(FillPdfUrlsStatistic,"FillPdfUrlsStatistic")
    safeCall(FillWorkedTermsStatistics,"FillWorkedTermsStatistics")
    safeCall(FillModelGradientsStatistics, "FillModelGradientsStatistics")
    safeCall(FillSampleIdsStatistics, "FillSampleIdsStatistics")
    safeCall(FillWorkedListRegexpsStatistics, "FillWorkedListRegexpsStatistics")
    --safeCall(FillSgetExtraHeadersStatistics,"FillSgetExtraHeadersStatistics")
end

local function InitAllShikariRules()
    Context:Logger(KAS_LOG_LEVEL.INFO, "Shikari activated")

    for k,v in pairs(SHIKARI_RULES_WRAP) do 
        if type(v) == 'table' then
            if _G["ShikariRules"] and type(_G["ShikariRules"]) == 'table' then
                SHIKARI_RULES_WRAP[k] = _G["ShikariRules"]
            end
        end
    end

    for k,v in pairs(SHIKARI_MOEBIUS_RULES_WRAP) do 
        if type(v) == 'table' then
            if type(Context.InitShikariRules) == 'function' then
                Context:InitShikariRules()
                if MoebiusShikariBlackRules then
                    SHIKARI_MOEBIUS_RULES_WRAP[k] = MoebiusShikariBlackRules
                end
            end
        end
    end
end

function DoInterpret(context)

    Context = context
    SetMethods()
    local statistic = CreateStatistic()
    MessageHeaders = Context:GetHeaders(0)
    
    if not environment_set then 
        CallPreset()
        CheckEnvironment() 
    end
    
    InitializeCheck()
    if EkaEnvironment and type(EkaEnvironment.GetEnvironmentVar) == 'function' then
        local clientId = EkaEnvironment:GetEnvironmentVar("%PCID%")
        Context:Logger(KAS_LOG_LEVEL.INFO, "Product install id="..tostring(clientId or "none"))
    else
        Context:Logger(KAS_LOG_LEVEL.INFO, "No environment provided")
    end
    
    if DetectionEnabled() then
        CallPredetect()
        safeCall(InitAllShikariRules, "InitAllShikariRules")
        local Detect = CreateDetector()
        local execRules = CreateExecutedRulesHolder()
        Detect(execRules)
        RunAuth()
        CheckMalformedMessage(execRules)
        CheckWhiteRules(White_builtin_rules, execRules)
        if IsWhiteningAllowed() then
            CheckWhiteRules(White_rules or {}, execRules)
        end
        CheckRules(Tracking_rules or {},execRules)
        CallPostdetect()
        SetProbable()
        SetFormal()
        PrintExtendedRulesDescriptions()
        SetMassMail()
        SetQuarantine()
        SetFromAlignmentHeader()
        safeCall(SetApMailHostAddressHeader, "SetApMailHostAddressHeader")
        local stat_success, error_text = pcall(FillStatistics,execRules)
        if not stat_success then 
          Context:Logger(KAS_LOG_LEVEL.ERROR, "Error in FillStatistics. "..tostring(error_text))
        end
        if IsDocStatAllowed() then
            statistic:Send()
            ScheduleStatistic()
        end
    end

    ReportMimeInLog()
    SetOutputResult()
end

function StackTraceErrorHandler(err) 
    local err = debug.traceback(err)
    return  string.gsub(err, "[\'\"\n\r]", "")
end

function CollectGarbage()
    CollectGarbageCount = CollectGarbageCount and CollectGarbageCount + 1 or 1
    if CollectGarbageCount >= 15 or (collectgarbage("count") or 0) > 1048576 then
        collectgarbage("collect")
        CollectGarbageCount = nil
    end
end

function Interpret(context)
    collectgarbage("stop")
    local success, result = xpcall(Bind1(DoInterpret,context), StackTraceErrorHandler)
    if not success then
        local statistic = CreateStatistic()
        statistic:PushFields(CreateStatisticWriter():PushStr("interpret_error", result or ''))
        statistic:Send()
        SendStatistic()
        context:Logger(KAS_LOG_LEVEL.ERROR, "Error occured in Interpret " .. result)
    elseif IsDocStatAllowed() then
        SendStatistic()
    end
    CollectGarbage()
end
