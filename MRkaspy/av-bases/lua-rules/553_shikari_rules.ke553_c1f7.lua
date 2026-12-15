local function MatchTermsByCategory(cat)

    if not CallCF() then return false,false end

    if Context and type(Context.CheckTermsByCategory) == 'function'  then
        return Context:CheckTermsByCategory(cat)
    end

    return false,false
end

function IsShikariTermsMatchedInBigUpdate()
    local result, moebius_result = MatchTermsByCategory("Auto_Terms")

    return result and not moebius_result
end

function IsShikariTermsMatchedInMoebius()
    if not use_moebius then return false end

    local result, moebius_result = MatchTermsByCategory("Auto_Terms")

    return result and moebius_result
end

local function CheckCustomGsg(id, worker, only_moebius)
    if type(Context.GsgCheckCustomSignature) ~= 'function' then
        return false
    end

    local value = worker()
    if not value then
        return false
    end

    local matched,moebius = false,false
    matched,moebius = Context:GsgCheckCustomSignature(value, id)

    return matched and ( not( moebius or only_moebius) or moebius and only_moebius)
end

local function PrintShikariId(getter)
    local sig = getter()
    sig = string.sub(tostring(sig), 1, 7)
    DoSetInfo{info="{AutoxID="..sig.."}"}
    DoSetInfo{info="{AutoX: ST_1}"}
end

local function HasArchiveAttachment()
    if type(mime) ~= "table" then return false end
    if type(mime.attachments) ~= "function" then return false end
    for a in mime.attachments(Context) do
        local name, size, data = a:GetName(), a:GetSize(), a:GetData()
        for f in mime.files(a) do
            local path, size, data = f:GetPath(), f:GetSize(), f:GetData()
            return true
        end
    end
    return false
end

function GetHtmlFullMd5()
    return eml.html_full_md5
end

local IN_UPDATE = false
local IN_MOEBIUS = true

SHIKARI_WAR_VERDICT = true
SHIKARI_IRO = false
SGET_SHIKARI_MODE = false

local function SetIroLogs(name, hash_calculator)
    local hash_value = ''
    if hash_calculator then
        hash_value = hash_calculator() or ''
    end
    Context:Logger(KAS_LOG_LEVEL.ERROR, 
        'Error - this is not error, IRO logs. Internal Message-ID : ' .. (GetHeaderValue("Message-Id")() or "No Message-Id")
        .. ' From : ' .. (GetHeaderValue("From")() or "No From")
        .. ' To : ' .. (GetHeaderValue("To")() or "No To")
        .. ' Subject : ' .. (GetHeaderValue("Subject")() or "No Subject")
        .. ' IP : ' .. tostring(GetIpFrom() or '')
        .. ' Rate : ' .. tostring(spam_rate)
        .. ' Name : ' .. (name or '')
        .. ' Hash : ' .. (hash_value)
    )
end

function SetIroLogsSafe(name, hash_calculator)
    if SHIKARI_IRO and (spam_rate < 100) then
        local success = pcall(SetIroLogs,name, hash_calculator)
        if not success then
            Context:Logger(KAS_LOG_LEVEL.ERROR, 'SetIroLogsSafe return error code')
        end
    end
end

function DoShikariRate()
    if SHIKARI_WAR_VERDICT then
        DoRateAdd{value=100}
    end
end

function DoShikariStatus(method_spec)
    if SHIKARI_WAR_VERDICT then
        DoSetStatus{status="spam", method=method_spec}
    end
end

PERSONAL_VERDICT = true

function DoPersonalStatusTest1(method_spec)
    if PERSONAL_VERDICT then
        DoSetStatus{status="spam", method=method_spec}
    end
end

function DoPersonalRateTest1()
    if PERSONAL_VERDICT then
        DoRateAdd{value=100}
    end
end

function DoPersonalStatus(method_spec)
    DoSetStatus{status="spam", method=method_spec}
end

function DoPersonalRate()
    DoRateAdd{value=100}
end

DoPersonalStatusTest = DoPersonalStatus
DoPersonalRateTest = DoPersonalRate

ShikariTermsRules = {
    {
        Id="autox_terms_big_update",
        Conditions=
        {
            {IsShikariTermsMatchedInBigUpdate},
        },
        Actions=
        {
            {DoSetInfo, info="{AutoX: shikari_terms_big_update}"},
            {DoSetInfo, info="{AutoX: ST_1}"},
            {Bind2(SetIroLogsSafe, 'shikari_terms', nil)},
            {Bind1(DoShikariStatus, 'shikari_terms')},
            {DoShikariRate},
        }

    },
    {
        Id="autox_terms_moebius",
        Conditions=
        {
            {IsShikariTermsMatchedInMoebius},
        },
        Actions=
        {
            {DoSetInfo, info="{AutoX: shikari_terms_moebius}"},
            {DoSetInfo, info="{AutoX: ST_1}"},
            {Bind2(SetIroLogsSafe, 'shikari_terms_moebius', nil)},
            {Bind1(DoShikariStatus, 'shikari_terms_moebius')},
            {DoShikariRate},
        }
    },
    {
        Id="autox_html_full_md5",
        Conditions=
        {
            {Bind3(CheckCustomGsg, 21, GetHtmlFullMd5, IN_UPDATE)},
        },
        Actions=
        {
            {DoSetInfo, info="{AutoX: html_full_md5}"},
            {Bind2(SetIroLogsSafe, 'shikari_gsg21', GetHtmlFullMd5)},
            {DoShikariRate},
            {Bind1(DoShikariStatus, 'shikari_gsg')},
            {Bind1(PrintShikariId, GetHtmlFullMd5)},

        }
    },
    {
        Id="autox_html_full_md5_moebius",
        Conditions=
        {
            {Bind3(CheckCustomGsg, 21, GetHtmlFullMd5, IN_MOEBIUS)},
        },
        Actions=
        {
            {DoSetInfo, info="{AutoX: html_full_md5}"},
            {Bind2(SetIroLogsSafe, 'shikari_gsg_moebius21', GetHtmlFullMd5)},
            {DoShikariRate},
            {Bind1(DoShikariStatus, 'shikari_gsg_moebius')},
            {Bind1(PrintShikariId, GetHtmlFullMd5)},
        }
    },
    {
        Id="autox_attach_md5",
        Conditions=
        {
            {Bind3(CheckCustomGsg, 22, GetAttachMd5Sig, IN_UPDATE)},
        },
        Actions=
        {
            {DoSetInfo, info="{AutoX: attach_md5}"},
            {Bind2(SetIroLogsSafe, 'shikari_gsg22', GetAttachMd5Sig)},
            {Bind1(DoShikariStatus, 'shikari_gsg')},
            {DoShikariRate},
            {Bind1(PrintShikariId, GetAttachMd5Sig)},
        }
    },
    {
        Id="autox_attach_md5_moebius",
        Conditions=
        {
            {Bind3(CheckCustomGsg, 22, GetAttachMd5Sig, IN_MOEBIUS)},
        },
        Actions=
        {
            {DoSetInfo, info="{AutoX: attach_md5}"},
            {Bind2(SetIroLogsSafe, 'shikari_gsg_moebius22', GetAttachMd5Sig)},
            {Bind1(DoShikariStatus, 'shikari_gsg_moebius')},
            {DoShikariRate},
            {Bind1(PrintShikariId, GetAttachMd5Sig)},
        }
    },
    {
        Id="autox_html_md5",
        Conditions=
        {
            {Bind3(CheckCustomGsg, 23, GetHtmlMd5Sig, IN_UPDATE)},
        },
        Actions=
        {
            {DoSetInfo, info="{AutoX: html_md5}"},
            {Bind2(SetIroLogsSafe, 'shikari_gsg23', GetHtmlMd5Sig)},
            {DoShikariRate},
            {Bind1(DoShikariStatus, 'shikari_gsg')},
            {Bind1(PrintShikariId, GetHtmlMd5Sig)},

        }
    },
    {
        Id="autox_html_md5_moebius",
        Conditions=
        {
            {Bind3(CheckCustomGsg, 23, GetHtmlMd5Sig, IN_MOEBIUS)},
        },
        Actions=
        {
            {DoSetInfo, info="{AutoX: html_md5}"},
            {Bind2(SetIroLogsSafe, 'shikari_gsg_moebius23', GetHtmlMd5Sig)},
            {DoShikariRate},
            {Bind1(DoShikariStatus, 'shikari_gsg_moebius')},
            {Bind1(PrintShikariId, GetHtmlMd5Sig)},

        }
    },
    {
        Id="autox_txt_md5",
        Conditions=
        {
            {Bind3(CheckCustomGsg, 24, GetTxtMd5Sig, IN_UPDATE)},
        },
        Actions=
        {
            {DoSetInfo, info="{AutoX: txt_md5}"},
            {Bind2(SetIroLogsSafe, 'shikari_gsg24', GetTxtMd5Sig)},
            {DoShikariRate},
            {Bind1(DoShikariStatus, 'shikari_gsg')},
            {Bind1(PrintShikariId, GetTxtMd5Sig)},
        }
    },
    {
        Id="autox_txt_md5_moebius",
        Conditions=
        {
            {Bind3(CheckCustomGsg, 24, GetTxtMd5Sig, IN_MOEBIUS)},
        },
        Actions=
        {
            {DoSetInfo, info="{AutoX: txt_md5}"},
            {Bind2(SetIroLogsSafe, 'shikari_gsg_moebius24', GetTxtMd5Sig)},
            {DoShikariRate},
            {Bind1(DoShikariStatus, 'shikari_gsg_moebius')},
            {Bind1(PrintShikariId, GetTxtMd5Sig)},
        }
    },
}

NeverStop = {
    GroupStart = function()
        return false
    end,

    RuleFinish = function() 
        return false 
    end,

    GroupFinish = function(current_method)
        return false
    end,
}

AutoXRules = {}
setmetatable(AutoXRules, {__index = Table.DeepCopy(AdvancedRulesBase)})

local function IsShikariSupported()
    return type(Context.GsgCheckCustomSignature) == 'function'
end

function AutoXRules:GetRules()
    self:ResetContext()

    if IsShikariSupported() then
        return ShikariTermsRules
    else
        return {}
    end
end

function AutoXRules:GetName()
    return "none"
end

function AutoXRules:GetWorkflow()
    return NeverStop
end
