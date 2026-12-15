local tostring = CompatToString

local function SHGetHeaderValue(header)
    MessageHeaders:SetIteratorStart()
    local header = MessageHeaders:GetHeaderValue(header)
    return header
end


function cType()
    local ct = SHGetHeaderValue("Content-type")
    if ct then
        _,_,ct_type = string.find(ct, "^%s*([^;]+);?")
        if not ct_type then
            return "none"
        end
        if string.find(ct_type, "^[%w/]+$") then
            return ct_type
        end
    end
    return "none"
end


function CheckMailerType()
    local mailer = SHGetHeaderValue("X-Mailer")

    if not mailer then
        return "none"
    end

    if string.find(mailer, "^%s*$") then
        return "empty"
    end

    local eudora = string.find(mailer, "Eudora")
    if eudora then
        return "eudora"
    end

    local foxmail = string.find(mailer, "Fox[Mm]ail")
    if foxmail then
        return "foxmail"
    end

    local microsoft = string.find(mailer, "Microsoft")
    if microsoft then
        return "microsoft"
    end

    local bat = RegexMatch(mailer, "The Bat!|SecureBat!|Voyager")
    if bat then
        return "the_bat"
    end

    local lotus = RegexMatch(mailer, "(?:Lotus|IBM) (?:Notes|Domino)")
    if lotus then
        return "lotus"
    end

    local evolution = string.find(mailer, "Evolution")
    if evolution then
        return "evolution"
    end

    local zimbra = string.find(mailer, "Zimbra")
    if zimbra then
        return "zimbra"
    end

    local incmail = string.find(mailer, "IncrediMail")
    if incmail then
        return "incmail"
    end

    local edmail = string.find(mailer, "EDMAIL")
    if edmail then
        return "edmail"
    end

    local oracle = string.find(mailer, "Oracle Communications Messenger")
    if oracle then
        return "oracle"
    end

    local zimbra = string.find(mailer, "ZIMBRA")
    if zimbra then
        return "zimbra"
    end

    local coremail = string.find(mailer, "Coremail")
    if coremail then
        return "coremail"
    end

    local apple_mail = RegexMatch(mailer, "(?:Apple|iPad|iPhone) Mail")
    if apple_mail then
        return "apple_mail"
    end
 
    local blackberry = string.find(mailer, "BlackBerry")
    if blackberry then
        return "blackberry"
    end

    local airmail = string.find(mailer, "Airmail")
    if airmail then
        return "airmail"
    end

    local sparrow = string.find(mailer, "[Ss]parrow")
    if sparrow then
        return "sparrow"
    end

    local single_word = string.find(mailer, "^%s*[a-z]+%s*$")
    if single_word then
        return "lsingle_word"
    end

    local web = RegexMatch(mailer, "aspNetEmail|MyBB|vBulletin|\\{bukva\\}Mail|^\\s*[A-Z]?[a-z]{1,3}Mail\\s*$|Kayako|EDMAIL|^\\s*$|[Pp][Hh][Pp]|CodeIgniter|^\\s*Yamail\\s*$|mPOP Web-Mail")
    if web then
        return "web_forum"
    end

    local diy = RegexMatch(mailer, "MIME::Lite|[Ss][Mm][Tt][Pp]|git-send-email|^\\s*[0-9.]+\\s*$|[Ss]ending [Ss]ystem|ASNW Composer|\\.(?:com|net)\\s*$|[r]elay|[Cc]reate [Ss]end|nlserver|sendhtml|[Pp][Oo][Pp]3|Chilkat|Framework::Mail|swaks")
    if diy then
        return "diy"
    end

    local yahoo = string.find(mailer, "YahooMailWebService")
    if yahoo then
        return "yahoo"
    end

    local mailru = string.find(mailer, "Mail%.Ru Mailer")
    if mailru then
        return "mailru"
    end

    local aol = string.find(mailer, "AOL")
    if aol then
        return "aol"
    end

    local rambler = string.find(mailer, "Rambler")
    if rambler then
        return "rambler"
    end

    local facebook = string.find(mailer, "ZuckMail")
    if facebook then
        return "facebook"
    end

    local yandex = string.find(mailer, "Yamail")
    if yandex then
        return "yandex"
    end

    local tech = RegexMatch(mailer, "SAP (?:NetWeaver|Web)|1C:Enterprise|CommuniGate|Zoniac Mailer System|Novell GroupWise Internet Agent|Xerox Mailer|Windows SharePoint Services|PRTG Network Monitor|MRS Internet Mail APL|MailDaemon|Contao Open Source|OTRS Mail Service|IceWarp Web Mail|Professional Routing Service|Network Scanner System|Firewall Notification System")
    if tech then
        return "tech"
    end

    local marketing = RegexMatch(mailer, "eC-Messenger|Sendinblue|Mail Minion Mailer|Email Marketer|MailChimp Mailer|BME Mailer|Webgalamb|StreamSend|Inxmail|Zendesk|GreenArrow Studio|Cabestan DMS|GetResponse|Edatis Mailing Software|AWeber|NIHI CRM Mailer|TargetMail|WhatCounts")
    if marketing then
        return "marketing"
    end

    return "unknown"
end


function CheckUserAgentType()
    local user_agent = SHGetHeaderValue("User-Agent")

    if not user_agent then
        return "none"
    end

    if string.find(user_agent, "^%s*$") then
        return "empty"
    end

    local squirrel = string.find(user_agent, "SquirrelMail")
    if squirrel then
        return "squirrel_mail"
    end

    local roundcube = string.find(user_agent, "Roundcube Webmail")
    if roundcube then
        return "roundcube_webmail"
    end

    local mutt = string.find(user_agent, "Mutt")
    if mutt then
        return "mutt"
    end

    local gnus = string.find(user_agent, "Gnus")
    if gnus then
        return "gnus"
    end

    local alpine = string.find(user_agent, "Alpine")
    if alpine then
        return "alpine"
    end

    local kn = string.find(user_agent, "KNode")
    if kn then
        return "knode"
    end

    local pegasus = string.find(user_agent, "Pegasus")
    if pegasus then
        return "pegasus"
    end

    local opera = string.find(user_agent, "Opera Mail")
    if opera then
        return "opera"
    end

    local thunderbird = RegexMatch(user_agent, "Thunderbird|Mozilla")
    if thunderbird then
        return "thunderbird"
    end

    return "unknown"
end

local function TypeTableInsert(tab, type_flag, len, dtc, dsc, ldsc, dlc)
    table.insert(tab, type_flag)
    table.insert(tab, len)
    table.insert(tab, dtc)
    table.insert(tab, dsc)
    table.insert(tab, ldsc)
    table.insert(tab, dlc)
    return tab
end

function CheckMsgidTypes()
    local msgid_elab = {}
    local msgid = SHGetHeaderValue("Message-Id")
    if not msgid then
        return TypeTableInsert(msgid_elab, "no_msgid", 0, 0, 0, 0, 0)
    end

    local msgid_empty = string.find(msgid,"^%s*$")
    if msgid_empty then
        return TypeTableInsert(msgid_elab, "empty", 0, 0, 0, 0, 0)
    end

    local _,_,msgid_between = string.find(msgid,"^%s*<?([^%s<@]+)@?")
    if not msgid_between then
        return TypeTableInsert(msgid_elab, "emty_between", 0, 0, 0, 0, 0)
    end

    local msgid_between_len = string.len(msgid_between)
    local _,dot_count = string.gsub(msgid_between, "%.", "")
    local _,dash_count = string.gsub(msgid_between, "%-", "")
    local _,low_dash_count = string.gsub(msgid_between, "_", "")
    local _,dollar_count = string.gsub(msgid_between, "%$", "")

--msgid_date
    local msgid_start_date = string.find(msgid, "^%s*<?20[12][0-9]")
    if msgid_start_date then
        return TypeTableInsert(msgid_elab, "msgid_start_date", msgid_between_len, dot_count, dash_count, low_dash_count, dollar_count)
    end

    local msgid_end_date = string.find(msgid_between, "%.20[12][0-9]")
    if msgid_end_date then
        return TypeTableInsert(msgid_elab, "msgid_end_date", msgid_between_len, dot_count, dash_count, low_dash_count, dollar_count)
    end
--
    
    local sh_msgid_all_low_hex = RegexMatch(msgid_between, "^[a-f0-9]++$")
    if sh_msgid_all_low_hex then
       return TypeTableInsert(msgid_elab, "msgid_all_low_hex", msgid_between_len, dot_count, dash_count, low_dash_count, dollar_count)
    end

-- msgid_outlook
    local sh_msgid_outlook_old = RegexMatch(msgid_between, "^[a-f0-9]+\\$[a-f0-9]+\\$[a-f0-9]+\\$$")
    if sh_msgid_outlook_old then
       return TypeTableInsert(msgid_elab, "msgid_outlook_old", msgid_between_len, dot_count, dash_count, low_dash_count, dollar_count)
    end

    local sh_msgid_outlook_v1 = RegexMatch(msgid_between, "^[a-f0-9]+\\$[a-f0-9]+\\$[a-f0-9]+$")
    if sh_msgid_outlook_v1 then
       return TypeTableInsert(msgid_elab, "msgid_outlook_v1", msgid_between_len, dot_count, dash_count, low_dash_count, dollar_count)
    end

    local sh_msgid_outlook_v2 = RegexMatch(msgid, "^\\s*<?[A-F0-9]{32}@")
    if sh_msgid_outlook_v2 then
       return TypeTableInsert(msgid_elab, "msgid_outlook_v2", msgid_between_len, dot_count, dash_count, low_dash_count, dollar_count)
    end

--
    local sh_msgid_thunderbird = RegexMatch(msgid, "^\\s*<?[A-F0-9]{4,8}\\.[A-F0-9]{4,8}@")
    if sh_msgid_thunderbird then
       return TypeTableInsert(msgid_elab, "msgid_thunderbird", msgid_between_len, dot_count, dash_count, low_dash_count, dollar_count)
    end

-- msgid_simple
    local msgid_send_msg = string.find(msgid, "^%s*<SENDMSG")
    if msgid_send_msg then
       return TypeTableInsert(msgid_elab, "msgid_send_msg", msgid_between_len, dot_count, dash_count, low_dash_count, dollar_count)
    end

    local msgid_hotmail = string.find(msgid_between, "^COL")
    if msgid_hotmail then
       return TypeTableInsert(msgid_elab, "msgid_hotmail", msgid_between_len, dot_count, dash_count, low_dash_count, dollar_count)
    end

    local msgid_gmail = string.find(msgid_between, "^CA")
    if msgid_gmail then
       return TypeTableInsert(msgid_elab, "msgid_gmail", msgid_between_len, dot_count, dash_count, low_dash_count, dollar_count)
    end

    local msgid_bounce = string.find(msgid_between, "^bounce")
    if msgid_bounce then
       return TypeTableInsert(msgid_elab, "msgid_bounce", msgid_between_len, dot_count, dash_count, low_dash_count, dollar_count)
    end

    local msgid_postfix = string.find(msgid_between, "^postfix")
    if msgid_postfix then
       return TypeTableInsert(msgid_elab, "msgid_postfix", msgid_between_len, dot_count, dash_count, low_dash_count, dollar_count)
    end

    local msgid_win = string.find(msgid_between, "^WIN")
    if msgid_win then
       return TypeTableInsert(msgid_elab, "msgid_win", msgid_between_len, dot_count, dash_count, low_dash_count, dollar_count)
    end

    local msgid_auto = string.find(msgid_between, "^auto")
    if msgid_auto then
       return TypeTableInsert(msgid_elab, "msgid_auto", msgid_between_len, dot_count, dash_count, low_dash_count, dollar_count)
    end

    local msgid_daemon = string.find(msgid_between, "^MDAEMON")
    if msgid_daemon then
       return TypeTableInsert(msgid_elab, "msgid_daemon", msgid_between_len, dot_count, dash_count, low_dash_count, dollar_count)
    end

    local msgid_java = string.find(msgid_between, "%.Java")
    if msgid_java then
       return TypeTableInsert(msgid_elab, "msgid_java", msgid_between_len, dot_count, dash_count, low_dash_count, dollar_count)
    end

    local msgid_sim = string.find(msgid_between, "%.SIM_")
    if msgid_sim then
       return TypeTableInsert(msgid_elab, "msgid_sim", msgid_between_len, dot_count, dash_count, low_dash_count, dollar_count)
    end

    local msgid_squirrel = string.find(msgid_between, "%.squirrel")
    if msgid_squirrel then
       return TypeTableInsert(msgid_elab, "msgid_squirrel", msgid_between_len, dot_count, dash_count, low_dash_count, dollar_count)
    end

    local msgid_coremail = string.find(msgid_between, "%.Coremail%.")
    if msgid_coremail then
       return TypeTableInsert(msgid_elab, "msgid_coremail", msgid_between_len, dot_count, dash_count, low_dash_count, dollar_count)
    end

    local msgid_qmail = string.find(msgid_between, "%.qmail")
    if msgid_qmail then
       return TypeTableInsert(msgid_elab, "msgid_qmail", msgid_between_len, dot_count, dash_count, low_dash_count, dollar_count)
    end

    local msgid_generator = string.find(msgid_between, "generator")
    if msgid_generator then
       return TypeTableInsert(msgid_elab, "msgid_generator", msgid_between_len, dot_count, dash_count, low_dash_count, dollar_count)
    end
--

    local msgid_double_zero_start = string.find(msgid_between, "^0&.0&.")
    if msgid_double_zero_start then
       return TypeTableInsert(msgid_elab, "msgid_double_zero_start", msgid_between_len, dot_count, dash_count, low_dash_count, dollar_count)
    end

    local sh_msgid_double_hex_start = RegexMatch(msgid_between, "^[A-F0-9]{2}\\.[A-F0-9]{2}\\.")
    if sh_msgid_double_hex_start then
       return TypeTableInsert(msgid_elab, "msgid_double_hex_start", msgid_between_len, dot_count, dash_count, low_dash_count, dollar_count)
    end

    local sh_msgid_three_four = RegexMatch(msgid_between, "-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-")
    if sh_msgid_three_four then
       return TypeTableInsert(msgid_elab, "msgid_three_four", msgid_between_len, dot_count, dash_count, low_dash_count, dollar_count)
    end

    local msgid_hex_high = string.find(msgid_between, "^[A-F0-9]+$")
    if msgid_hex_high then
       return TypeTableInsert(msgid_elab, "msgid_hex_high", msgid_between_len, dot_count, dash_count, low_dash_count, dollar_count)
    end

    local non_date_digits_long = string.find(msgid_between, "^[0-9.]+$")
    if non_date_digits_long then
       return TypeTableInsert(msgid_elab, "non_date_digits_long", msgid_between_len, dot_count, dash_count, low_dash_count, dollar_count)
    end

    -- non_date_digits_short detection removed due to it is always recognized as msgid_all_low_hex

    local msgid_dollar_high_letters = string.find(msgid_between, "^[A-Z]+%$[A-Z]+$")
    if msgid_dollar_high_letters then
       return TypeTableInsert(msgid_elab, "msgid_dollar_high_letters", msgid_between_len, dot_count, dash_count, low_dash_count, dollar_count)
    end

    local msgid_dollar_low_letters = string.find(msgid_between, "^[a-z]+%$[a-z]+$")
    if msgid_dollar_low_letters then
       return TypeTableInsert(msgid_elab, "msgid_dollar_low_letters", msgid_between_len, dot_count, dash_count, low_dash_count, dollar_count)
    end

    local msgid_two_digit_start = string.find(msgid_between, "^%d%.%d%.")
    if msgid_two_digit_start then
       return TypeTableInsert(msgid_elab, "msgid_two_digit_start", msgid_between_len, dot_count, dash_count, low_dash_count, dollar_count)
    end

    local sh_msgid_digit_hex_hex = RegexMatch(msgid_between, "^[0-9]++-[a-f0-9]++-[a-f0-9]++$")
    if sh_msgid_digit_hex_hex then
       return TypeTableInsert(msgid_elab, "msgid_digit_hex_hex", msgid_between_len, dot_count, dash_count, low_dash_count, dollar_count)
    end

    local sh_msgid_mix_sensi_letters = RegexMatch(msgid_between, "[A-Z][a-z][A-Z]|[a-z][A-Z][a-z]|[a-z][A-Z][A-Z]")
    if sh_msgid_mix_sensi_letters then
       return TypeTableInsert(msgid_elab, "msgid_mix_sensi_letters", msgid_between_len, dot_count, dash_count, low_dash_count, dollar_count)
    end

    local msgid_non_hex_high = string.find(msgid_between, "^[A-Z0-9]+$")
    if msgid_non_hex_high then
       return TypeTableInsert(msgid_elab, "msgid_non_hex_high", msgid_between_len, dot_count, dash_count, low_dash_count, dollar_count)
    end

    local msgid_non_hex_low = string.find(msgid_between, "^[a-z0-9]+$")
    if msgid_non_hex_low then
       return TypeTableInsert(msgid_elab, "msgid_non_hex_low", msgid_between_len, dot_count, dash_count, low_dash_count, dollar_count)
    end

    local sh_msgid_double_five_dig_start = RegexMatch(msgid_between, "^[0-9]{5}-[0-9]{5}-")
    if sh_msgid_double_five_dig_start then
       return TypeTableInsert(msgid_elab, "msgid_double_five_dig_start", msgid_between_len, dot_count, dash_count, low_dash_count, dollar_count)
    end

    return TypeTableInsert(msgid_elab, "unknown", msgid_between_len, dot_count, dash_count, low_dash_count, dollar_count)
end

function CheckBoundaryTypes()
    local boundary_elab = {}
    local ctype = SHGetHeaderValue("Content-type")
    if not ctype then
        return TypeTableInsert(boundary_elab, "no_ctype", 0, 0, 0, 0, 0)
    end

    local cont_empty = string.find(ctype, "^%s*$")
    if cont_empty then
        return TypeTableInsert(boundary_elab, "empty", 0, 0, 0, 0, 0)
    end

    local _,_,sh_boundary = string.find(ctype,"boundary=\"?([^\"]+)\"?")
    if not sh_boundary or sh_boundary == nil then
        return TypeTableInsert(boundary_elab, "no_boundary", 0, 0, 0, 0, 0)
    end

    local boundary_len = string.len(sh_boundary)
    local _,dot_count = string.gsub(sh_boundary, "%.", "")
    local _,dash_count = string.gsub(sh_boundary, "%-", "")
    local _,low_dash_count = string.gsub(sh_boundary, "_", "")
    local _,eq_count = string.gsub(sh_boundary, "=", "")
    local rm_boundary = sh_boundary:gsub('%W','')

    -- TODO: fix invalid regexp (^%-%-%-%-=_...). Left for ML compatibility
    local bound_outlook = string.find(sh_boundary, "^----=_NextPart_000_[A-Z0-9]+_[A-Z0-9][A-Z0-9][A-Z0-9][A-Z0-9]")
    if bound_outlook then
        return TypeTableInsert(boundary_elab, "outlook_boundary", boundary_len, dot_count, dash_count, low_dash_count, eq_count)
    end

    -- TODO: fix invalid regexp (Apple%-Mail). Left for ML compatibility
    local bound_apple = string.find(sh_boundary, "Apple-Mail")
    if bound_apple then
        return TypeTableInsert(boundary_elab, "apple_boundary", boundary_len, dot_count, dash_count, low_dash_count, eq_count)
    end

    local all_digits = string.find(rm_boundary, "^%d+$")
    if all_digits then
        return TypeTableInsert(boundary_elab, "all_digits_boundary", boundary_len, dot_count, dash_count, low_dash_count, eq_count)
    end

    local b1 = string.find(rm_boundary, "^b1")
    if b1 then
        return TypeTableInsert(boundary_elab, "b1_boundary", boundary_len, dot_count, dash_count, low_dash_count, eq_count)
    end

    local mpart = string.find(sh_boundary, "_MC?Part_")
    if mpart then
        return TypeTableInsert(boundary_elab, "mpart_boundary", boundary_len, dot_count, dash_count, low_dash_count, eq_count)
    end

    local part = string.find(sh_boundary, "_Part_")
    if part then
        return TypeTableInsert(boundary_elab, "part_boundary", boundary_len, dot_count, dash_count, low_dash_count, eq_count)
    end

    local mimepart = string.find(sh_boundary, "_mimepart_")
    if mimepart then
        return TypeTableInsert(boundary_elab, "mimepart_boundary", boundary_len, dot_count, dash_count, low_dash_count, eq_count)
    end

    local mimeboundary = string.find(sh_boundary, "MIMEBoundary")
    if mimeboundary then
        return TypeTableInsert(boundary_elab, "mimeboundary_boundary", boundary_len, dot_count, dash_count, low_dash_count, eq_count)
    end

    local balt = string.find(rm_boundary, "^BALT")
    if balt then
        return TypeTableInsert(boundary_elab, "balt_boundary", boundary_len, dot_count, dash_count, low_dash_count, eq_count)
    end

    local asp = string.find(sh_boundary, "aspNetEmail")
    if asp then
        return TypeTableInsert(boundary_elab, "asp_boundary", boundary_len, dot_count, dash_count, low_dash_count, eq_count)
    end

    local low_hex = string.find(rm_boundary, "^[a-f0-9]+$")
    if low_hex then
        return TypeTableInsert(boundary_elab, "low_hex_boundary", boundary_len, dot_count, dash_count, low_dash_count, eq_count)
    end

    local high_hex = string.find(rm_boundary, "^[A-F0-9]+$")
    if high_hex then
        return TypeTableInsert(boundary_elab, "high_hex_boundary", boundary_len, dot_count, dash_count, low_dash_count, eq_count)
    end

    local fake_outlook = RegexMatch(sh_boundary, "----=_(?:(?:Ne[^x]tPart)|(?:NexPart)|(?:NextPart_[a-z]++_))")
    if fake_outlook then
        return TypeTableInsert(boundary_elab, "fake_outlook_boundary", boundary_len, dot_count, dash_count, low_dash_count, eq_count)
    end

    local exchange = RegexMatch(sh_boundary, "[Ee]xchange|EX")
    if exchange then
        return TypeTableInsert(boundary_elab, "exchange_boundary", boundary_len, dot_count, dash_count, low_dash_count, eq_count)
    end

    local pseudo_low_hex = string.find(rm_boundary, "^[a-z0-9]+$")
    if pseudo_low_hex then
        return TypeTableInsert(boundary_elab, "low_words_boundary", boundary_len, dot_count, dash_count, low_dash_count, eq_count)
    end

    local pseudo_high_hex = string.find(rm_boundary, "^[A-Z0-9]+$")
    if pseudo_high_hex then
        return TypeTableInsert(boundary_elab, "high_words_boundary", boundary_len, dot_count, dash_count, low_dash_count, eq_count)
    end

    -- TODO: fix invalid regexp (_swift%-[0-9]). Left for ML compatibility
    local swift = string.find(sh_boundary, "_swift-[0-9]")
    if swift then
        return TypeTableInsert(boundary_elab, "swift", boundary_len, dot_count, dash_count, low_dash_count, eq_count)
    end

    return TypeTableInsert(boundary_elab, "unknown", boundary_len, dot_count, dash_count, low_dash_count, eq_count)

end

local function IterateInnerHeaders(header, func)
    local mime_part = 1
    local headers = Context:GetHeaders(mime_part)
    while headers do
        headers:SetIteratorStart()
        local value = headers:GetHeaderValue(header)
        while value do
            func(value)
            value = headers:GetHeaderValue(header)
        end
        mime_part = mime_part + 1
        headers = Context:GetHeaders(mime_part)
    end
end

function GetAttachType()
    local attach_types = {
        {name = "pdf"        , regex = "application/pdf|\\.pdf"},
        {name = "executable" , regex = "(?:ms-?dos|program|executable|x-unknown|x-shockwave-flash)|(?:\\.(?:cmd|pif|dat|exe|scr|bat|js|php|vbs))"},
        {name = "txt"        , regex = "\\.txt"},
        {name = "xls"        , regex = "ms-?excel|\\.xls|spreadsheet"},
        {name = "doc"        , regex = "ms-?word|\\.doc|rtf"},
        {name = "archive"    , regex = "(?:\\.(?:rar|zip|tar|7z))|(?:x-compressed)"},
    }

    local function collect_attach_types(storage, value)
        local _,_,result = string.find(value, "^%s*(.*)")
        if result then
            for _, v in ipairs(attach_types) do
                if RegexMatch(result, v.regex) then
                    storage[v.name] = true
                end
            end
        end
    end

    local full_cont = {}
    local full_disp = {}

    IterateInnerHeaders("Content-Type", Bind1(collect_attach_types, full_cont))
    IterateInnerHeaders("Content-Disposition", Bind1(collect_attach_types, full_disp))

    for _, v in ipairs(attach_types) do
        if full_cont[v.name] or full_disp[v.name] then
            return v.name
        end
    end

    return "none"
end

local function GetTagAttributes(tag)
    local result = {}
    for attr in HtmlAttrs(tag) do result[attr:GetName()] = attr:GetValue() end
    return result
end

function FindOpenRateUrl()
    for html in MsgHtmls(Context) do
        for tag in HtmlTags(html) do
            local img = tag:GetName() == "img" and GetTagAttributes(tag)
            if img and img.src and img.width == "1" and img.height == "1" then
                return img.src
            end
        end
    end
end

function MsgidDomainExtType()
    local msgid = SHGetHeaderValue("Message-Id")

    if not msgid then
        return "no"
    end

    if string.find(msgid, "^%s*$") then
        return "emp"
    end

    local _,_,msgid_end = string.find(msgid, "@([^>]+)>")

    if not msgid_end then
        return "emp_e"
    end

    if string.find(msgid_end, "^[Hh]ome[Pp][Cc]$") then
        return "hpc"
    end

    if string.find(msgid_end, "^[Ll]ocal[Hh]ost$") then
        return "lh"
    end

    if string.find(msgid_end, "^[Pp][Cc]") then
        return "pc"
    end

    if RegexMatch(msgid_end, "(?:^|\\.)[A-Z]{3}$") then
        return "tb"
    end

    if string.find(msgid_end, "^[A-Z][a-z]+$") then
        return "sw_hs"
    end

    if string.find(msgid_end, "^[a-z0-9]+$") then
        return "sw_ls"
    end

    if string.find(msgid_end, "^[0-9]+$") then
        return "dg"
    end

    if string.find(msgid_end, "^[A-Z0-9]+$") then
        return "fh"
    end

    if string.find(msgid_end, "%.static%.") then
        return "dstc"
    end

    if RegexMatch(msgid_end, "^[0-9]{1,3}\\.[0-9]{1,3}\\.[0-9]{1,3}\\.[0-9]{1,3}$") then
        return "ip"
    end

    if string.find(msgid_end, "%.local$") then
        return "dl"
    end

    return "ni"

end

function GetMailerType()
    return eml.mailer_type
end

function UserAgentType()
    return eml.useragent_type
end

function GetMsgidType()
    return eml.msgid_type
end

function GetBoundaryType()
    return eml.boundary_type
end

function GetBoundaryInfo()
    return eml.boundary_info
end

function FillSearchHeadersStatistics()
    local statWriter = CreateStatisticWriter()

    local success, mailer_type = pcall(GetMailerType)
    if success and mailer_type then
        statWriter:PushStr("mailer_name", mailer_type)
    end

    local success, ua_type = pcall(UserAgentType)
    if success and ua_type then
        statWriter:PushStr("useragent_type", ua_type)
    end

    local success, cont = pcall(cType)
    if success and cont ~= nil then
        statWriter:PushStr("content_type", cont)
    end

    local success, msgid_type = pcall(GetMsgidType)
    if success and msgid_type then
        statWriter:PushStr("msgid_type", msgid_type)
    end

    local success, boundary_type = pcall(GetBoundaryType)
    statWriter:PushStr("boundary_type", success and boundary_type or 'error')

    local success, boundary_info = pcall(GetBoundaryInfo)
    statWriter:PushStr("boundary_info", success and boundary_info or 'error')

    GetStatistic():PushFields(statWriter)
end

function FillSearchAttachStatistics()
    local statWriter = CreateStatisticWriter()
    local success, attach = pcall(GetAttachType)
    if success then
        statWriter:PushStr("attach", attach)
        GetStatistic():PushFields(statWriter)
    end
end 


function FillOpenRateStatistics()
    local statWriter = CreateStatisticWriter()
    local success, url = pcall(FindOpenRateUrl)
    if success then
        statWriter:PushStr("opr", tostring(not not url))
        for k,v in ipairs(GetStatUrls()) do
            if v == url then statWriter:PushInt("opr_url", k); break end
        end
        GetStatistic():PushFields(statWriter)
    end
end

local function GetSgetHeaderValue(header)
    MessageHeaders:SetIteratorStart()
    return MessageHeaders:GetHeaderValue(header)
end

local function ReceivedArr()
    MessageHeaders:SetIteratorStart()
    local received = MessageHeaders:GetHeaderValue("Received")
    if not received then
        return false
    end
    local received_array = {}
    while received do
        table.insert(received_array, received)
        received = MessageHeaders:GetHeaderValue("Received")
    end
    return received_array
end

local function GetReceivedFrom(received)
   local _,_,received_from = string.find(received, "%s*from%s+([^%s]+)%s")
   if received_from then
       return received_from
    end
end

local function GetReceivedBy(received)
   local _,_,received_by = string.find(received, "%sby%s+([^%s]+)%s")
   if received_by then
       return received_by
   end
   return nil
end

local function MatchMX(rec_part)
    return RegexMatch(rec_part, "mail|smtp|mrelay|bounce|pop|imap|[A-Z][A-Z0-9]+\\.")
end

local function CheckMXServer()
    local rec_arr = ReceivedArr()
    if rec_arr == false then
        return false
    end

    local first_received = rec_arr[#rec_arr]
    local second_received = rec_arr[#rec_arr-1]
    local first_rec_from = GetReceivedFrom(first_received)
    local first_rec_by = GetReceivedBy(first_received)

    local f_from_mx = nil
    if first_rec_from ~= nil then
        f_from_mx = MatchMX(first_rec_from)
    end
    local by_mx = nil
    if first_rec_by ~= nil then
        by_mx = MatchMX(first_rec_by)
    end
    local second_rec_from = nil
    local s_from_mx = nil
    if second_received ~= nil then
        local second_rec_from = GetReceivedFrom(second_received)
        if f_from_mx == nil and by_mx == nil then
            s_from_mx = MatchMX(second_rec_from)
        end
    end
    if (f_from_mx or by_mx or s_from_mx) ~= nil then
        return true
    end
    return false
end

local function ReceivedLocalhost()
    local received = FirstReceived()
    if not received or received == '' then
        return false
    end
    local localhost = RegexMatch(received, "localdomain|localhost")
    if localhost then 
        return true
    else
        return false
    end
end

local function CheckMailer()
    local mailer = GetSgetHeaderValue("X-Mailer")
    if not mailer then
        return false
    end
    if string.find(mailer, "^%s*$") then
        return false
    end
    if not string.find(mailer, "Microsoft") then
        return false
    end
    return true
end

local function AntiZombie()
    local msgid_32_hex = GetFirstHeaderValue("Message-Id")
    if not msgid_32_hex then
        return "none"
    end

    local _,_,hex_msgid = string.find(msgid_32_hex, "<([A-F%d]+)@")
    if not hex_msgid then
        return "none"
    end

    local _,_,idoctet = string.find(hex_msgid, "([A-F%d])", 17)
    if not idoctet then
        return "none"
    end

    if idoctet == '8' or idoctet == '9' or idoctet == 'A' or idoctet == 'B' then
        return "valid"
    end

    return nil
end

function SHWhiteOutlook()
    local org_head = SHGetHeaderValue("Organization")
    if not CheckMailer() or AntiZombie() == "none" or org_head ~= nil then
        return "none"
    end
    if AntiZombie() == "valid" then
        return "valid"
    end
    return "invalid"
end

function InnerContentType()
    local function collect_content_types(storage, value)
        local result = (value:match("^%s*([^;]*);?") or ""):gsub("\"", "")
        if result ~= "" then
           storage[result] = true
        end
    end
    local ict = {}
    IterateInnerHeaders("Content-Type", Bind1(collect_content_types, ict))
    local arr = {}
    for k,_ in pairs(ict) do
        table.insert(arr, k)
    end
    return table.concat(arr, ',')
end

local function GetCategory()
    if not CallCF() then 
        return '' 
    end
    local category_info = Context:GetAttribute("CATEGORY") or ''
    return category_info
end

local function IsAtattachPresent()
    local mime_part = 0
    
    local headers = Context:GetHeaders(mime_part)
    while headers do
        headers:SetIteratorStart()
        value = headers:GetHeaderValue('Content-Disposition')
        if value then
            return true
        end
        mime_part = mime_part + 1
        headers = Context:GetHeaders(mime_part)
    end

    return false
end

local function CalculateLastPartSize()
    local data, data_size, last_data_size,prev_last_data_size = 0,0,0,0
    Context:MsgPartsIteratorStart(1)
    data, data_size = Context:GetMsgPartData(0)
    while data do
        prev_last_data_size = last_data_size
        last_data_size = data_size
        data, data_size = Context:GetMsgPartData(0)
    end
    return prev_last_data_size,last_data_size
end

local function CalculateAttachSize()
    if not IsAtattachPresent() then
        return nil
    end
    -- workaround for postamula
    local prev,last = CalculateLastPartSize()
    return tostring(prev > last and prev or last)
end

function SubjectLen()
    local first_subject = GetHeaderValue("Subject")()
    return first_subject and tostring(first_subject:len()) or ""
end

function SubjectMd5()
    return eml.subject_md5
end

local function SafeDomainMatch(d1,d2)
    local ret = ParseOrganizationDomain(d1) == ParseOrganizationDomain(d2)
    return ret
end

local function IsDkimMatchFrom()
    local parser = DkimParser
    if parser == nil then
        return nil
    end
    
    local fromDomain = GetFromDomain()
    if fromDomain == '' then
        return nil
    end

    local noDkim = nil

    local signaturesIterator = parser:GetResults()
    local signature = signaturesIterator:GetNext()
    while signature do
        noDkim = false
        local domain = signature:GetDomain()
        if domain ~= '' then
            local success, matched = pcall(SafeDomainMatch,domain, fromDomain)
            if success and matched then
                return true
            end
        end
        
        signature = signaturesIterator:GetNext()
    end

    return noDkim
end

function HasShortUrl()
    local urls = eml.urls_uniq
    if next(urls) == nil then
       return tostring(false)
    end

    for _,url in pairs(urls) do
        local short_urls =  "(?i)(?<![a-z:.])(bit\\.ly|(goo\\.gl/(?!forms|maps|photos))|tinyurl\\.com|clck\\.ru|ow\\.ly|is\\.gd|u\\.to|tiny\\.cc|6url\\.ru|twixar\\.me|just\\.as|j\\.mp|po\\.st|go-url\\.ru|os7\\.biz|alturl\\.com|t\\.co|is\\.gd|zi\\.ma|adf\\.ly|tr\\.im|vk\\.cc|mcaf\\.ee|qoo\\.by|tinyurl\\.pl|bit\\.do|xth\\.me|fw\\.to|t\\.cn)"
        if RegexMatch(url, short_urls) then
           return tostring(true)
        end
    end
    return tostring(false)
end

local function FindMsAttributes(tag)
    local attributeIterator = tag:GetAttributesIterator()
    local attribute = attributeIterator:GetNext()

    local ret = ''
    local counter = 0
    while attribute and counter < 1000 do
        ret = ret .. attribute:GetName() .. attribute:GetValue()
        attribute = attributeIterator:GetNext()
        counter = counter + 1
    end
    return string.find(string.lower(ret), 'microsoft', 1, true) ~= nil
end

local function FindTag(htmlfeatures)
    if htmlfeatures == nil then
        return nil
    end

    local tagIterator = htmlfeatures:GetTagIterator()
    local tag = tagIterator:GetNext()

    local counter = 0
    while tag and counter < 1000  do
        if string.lower(tag:GetName()) == 'html' then
            return tag
        end
        tag = tagIterator:GetNext()
        counter = counter + 1
    end
    return nil
end

function IsOutlookHtml()
    Context:MsgPartsIteratorStart(MSG_PARTS_ITERATOR_TYPE_TEXT_CF_UTF8)

    local data, data_size = nil, 0
    data,data_size = Context:GetMsgPartData(data_size)

    local ret = ''
    while data do
        local html = FindTag(Context:GetHtmlFeatures())
        if html ~= nil then
            return FindMsAttributes(html)
        end
        

        data,data_size = Context:GetMsgPartData(data_size)
    end

    return false
end

function FillShikariStats()
    GetStatistic():PushFields(CreateStatisticWriter():PushStr("msg_size", tostring(Context:GetMsgSize())))
    GetStatistic():PushFields(CreateStatisticWriter():PushStr("msg_body_size", tostring(Context:GetMsgBodySize())))

    local success, result = pcall(CheckMXServer)
    if success and result then
        GetStatistic():PushFields(CreateStatisticWriter():PushStr("received_mx", tostring(result)))
    end

    local success, result = pcall(ReceivedLocalhost)
    if success and result then
        GetStatistic():PushFields(CreateStatisticWriter():PushStr("rcv_localhost", tostring(result)))
    end

    local success, result = pcall(InnerContentType)
    if success and result then
        GetStatistic():PushFields(CreateStatisticWriter():PushStr("inner_content_type", tostring(result)))
    end

    local success, result = pcall(GetCategory)
    if success and result then
        GetStatistic():PushFields(CreateStatisticWriter():PushStr("categories", tostring(result)))
    end
    
    local success, result = pcall(CalculateAttachSize)
    if success and result then
        GetStatistic():PushFields(CreateStatisticWriter():PushStr("attach_size", tostring(result)))
    end

    local success, result = pcall(SubjectLen)
    if success and result then
        GetStatistic():PushFields(CreateStatisticWriter():PushStr("subject_len", tostring(result)))
    end

    local success, result = pcall(SubjectMd5)
    if success and result then
        GetStatistic():PushFields(CreateStatisticWriter():PushStr("subject_md5", tostring(result)))
    end

    local success, result = pcall(IsDkimMatchFrom)
    if success and result ~= nil then
        GetStatistic():PushFields(CreateStatisticWriter():PushStr("simple_dmarc", tostring(result)))
    end
end

local function gem_sg()
    local x_sg_e = SHGetHeaderValue("X-SG-EID")
    local x_sg_id = SHGetHeaderValue("X-SG-ID")
    local x_sg_m = SHGetHeaderValue("Message-Id")
    if not (x_sg_e and x_sg_id and x_sg_m) then
        return false
    end

    local xm_val = string.find(x_sg_m, "sendgrid%.net")
    if not xm_val then
        return false
    end

    local f_received = FirstReceived()
    if not f_received then
        return false
    end

    local received_sg = string.find(f_received, "%.sendgrid%.net %(SG%)")
    if received_sg then
       return true
    end

    return false
end

local function gem_mch()

    local x_mc_l = SHGetHeaderValue("List-Unsubscribe")
    local x_mc_ci = SHGetHeaderValue("X-campaignid")
    local x_mc_m = SHGetHeaderValue("X-Mailer")

    if not (x_mc_l and x_mc_ci and x_mc_m) then
         return false
    end

    local id_val = string.find(x_mc_ci, "mailchimp")
    if not id_val then
        return false
    end

    local li_val = string.find(x_mc_l, "mcsv%.net")
    if not li_val then
        return false
    end

    local xm_val = string.find(x_mc_m, "MailChimp Mailer")
    if not xm_val then
        return false
    end

    local f_received = FirstReceived()
    if not f_received then
        return false
    end

    local received_mc = string.find(f_received, "bounce-mc%.")
    if received_mc then
       return true
    end

    return false

end

local function gem_bm()
    local x_bm_i = SHGetHeaderValue("X-Feedback-ID")
    local x_bm_u = SHGetHeaderValue("X-BM-User")
    local x_bm_m = SHGetHeaderValue("X-Mailer")
    local x_bm_mi = SHGetHeaderValue("Message-Id")
    if not (x_bm_i and x_bm_u and x_bm_m and x_bm_mi) then
         return false
    end

    local mi_val = string.find(x_bm_mi, "bmsend%.com")
    if not mi_val then
        return false
    end

    local id_val = string.find(x_bm_i, ":benchmarkemail")
    if not id_val then
        return false
    end

    local xm_val = string.find(x_bm_m, "BME Mailer")
    if not xm_val then
        return false
    end

    local f_received = FirstReceived()
    if not f_received then
        return false
    end

    local received_bm = string.find(f_received, "bmsend%.com")
    if received_bm then
       return true
    end

    return false

end

local function gem_pp()
    local x_pp_i = SHGetHeaderValue("X-Feedback-ID")
    local x_pp_ra = SHGetHeaderValue("X-Report-Abuse-Sent-By")
    local x_pp_m = SHGetHeaderValue("Message-Id")
    if not (x_pp_i and x_pp_ra and x_pp_m) then
         return false
    end

    local id_val = string.find(x_pp_i, "%.mypinpointe%.com")
    if not id_val then
        return false
    end

    local ms_val = string.find(x_pp_m, "%.mypinpointe%.com>")
    if not ms_val then
        return false
    end

    local f_received = FirstReceived()
    if not f_received then
        return false
    end

    local received_pp = string.find(f_received, "%.mypinpointe%.com")
    if received_pp then
       return true
    end

    return false
end


local function gem_mg()
    local x_mg_i = SHGetHeaderValue("X-Feedback-ID")
    local x_mg_c = SHGetHeaderValue("X-campaignid")
    local x_mg_m = SHGetHeaderValue("X-Mailer")
    local x_mg_mg = SHGetHeaderValue("Message-Id")
    if not (x_mg_i and x_mg_c and x_mg_m and x_mg_mg) then
         return false
    end

    local id_val = string.find(x_mg_mg, "mlgn")
    if not id_val then
        return false
    end

    local xm_val = string.find(x_mg_m, "MailiGen Mailer")
    if not xm_val then
        return false
    end

    local f_received = FirstReceived()
    if not f_received then
        return false
    end

    local received_mg = string.find(f_received, "mlgn")
    if received_mg then
       return true
    end

    return false
end

function NoQuotes()
    local ct = SHGetHeaderValue("Content-type")
    if not ct then return tostring(false) end
    if string.find(ct, "\"") or not string.find(ct, "charset") then return tostring(false) end
    return tostring(true)
end

function UrlsCountS()
    return tostring(#eml.urls_uniq)
end

function GetRatwareMailer()
    local mailer = SHGetHeaderValue("X-Mailer")

    if not mailer then
        return tostring(false)
    end

    if string.find(mailer, "^%s*$") then
        return tostring(false)
    end

    local ratware = RegexMatch(mailer, "(?:Microsoft Windows Live Mail 1[65]\\.4\\.35[2305][852]\\.)|(?:Microsoft Windows Mail 6\\.0\\.)")
    if ratware then
        return tostring(true)
    end
end

function InvalidFrom()
    local from = SHGetHeaderValue("From")

    if not from then
        return tostring(false)
    end

    if string.find(from, "^%s*$") then
        return tostring(true)
    end

    if string.find(from, "@") or string.find(from, "%.") then
        return tostring(false)
    end

    return tostring(true)
end

function ZmbOld()
    if GetMailerType() ~= 'microsoft' then
        return tostring(false)
    end
    local msgid = SHGetHeaderValue("Message-Id")
    if not msgid then
        return tostring(false)
    end
    if RegexMatch(msgid, "<[0-9]{12}\\$[0-9]{8}\\$[0-9]{8}@") then
        return tostring(true)
    end
    return tostring(false)
end

function GetCharset()
    local ct = SHGetHeaderValue("Content-Type")
    if ct then
        local _,_,ct_charset = string.find(ct, "charset=\"?([A-Za-z0-9_-]+)\"?")
        if not ct_charset then
            return "none"
        end
        return ct_charset
    end
    return "none"
end

function SubjectObfus()
    local subj = SHGetHeaderValue("Subject")
    if subj then
        if RegexMatch(subj, "[а-я][a-z][а-я]|[a-z][а-я][a-z]") then
            return tostring(true)
        end
    end
    return tostring(false)
end

function GoodOutlookBuilds()
    local mailer = SHGetHeaderValue("X-Mailer")
    if not mailer or string.find(mailer, "^%s*$") then
        return tostring(false)
    end

    local good_builds = {"Microsoft Outlook 14\\.0\\s*$", "Microsoft Outlook 15\\.0\\s*$", "Microsoft Outlook 16\\.0\\s*$", "Microsoft CDO for Windows 2000", "Microsoft CDO for Exchange 2000", "Microsoft SharePoint Foundation 2010", "Microsoft Outlook Express 6\\.00\\.2900\\.5843\\s*$", "Microsoft Outlook Express 6\\.00\\.2600\\.5888\\s*$", "Microsoft Outlook Express 6\\.00\\.2800\\.5104\\s*$", "Microsoft Outlook Express 6\\.00\\.2900\\.3664\\s*$", "Microsoft Outlook Express 6\\.00\\.3790\\.4657\\s*$", "Microsoft Windows Mail 6\\.0\\.6000\\.16480\\s*$", "Microsoft Office Outlook, Build 11\\.0\\.", "Microsoft Outlook IMO Build 9\\.0\\.", "Microsoft Windows Live Mail 16\\.4\\.3528\\.0331\\s*$", "Microsoft Windows Live Mail 16\\.4\\.3564\\.1216\\s*$", "Microsoft Windows Live Mail 15\\.4\\.3502\\.922\\s*$", "Microsoft Windows Live Mail 15\\.4\\.3555\\.0308\\s*$", "Microsoft Windows Live Mail 14\\.0\\.8064\\.206\\s*$", "Microsoft Windows Live Mail 14\\.0\\.8117\\.416\\s*$"}

    for _,build in pairs(good_builds) do
        if RegexMatch(mailer, build) then
            return tostring(true)
        end
    end
    return tostring(false)
end

function FlowFormat()
    local ct = SHGetHeaderValue("Content-Type")
    if ct then
        if string.find(ct, "format=flowed") and string.find(ct, "reply%-type=original") then
            return tostring(true)
        end
    end
    return tostring(false)
end

function ThunderWrongTime()
    local date = SHGetHeaderValue("Date")
    local msgid = SHGetHeaderValue("Message-Id")

    if UserAgentType() ~= 'thunderbird' then
        return tostring(false)
    end

    if not msgid or not date then
        return tostring(false)
    end

    local thb_format = RegexMatch(msgid, "<[A-Z0-9]{4,8}\\.[A-Z0-9]{4,8}@")

    if not thb_format then
        return tostring(false)
    end

    local _,_,df = string.find(msgid, "<([A-Z0-9]+)%.")
    local hexstamp = "0x" .. df
    local dt = os.date("*t", hexstamp)

    if not dt then
        return tostring(false)
    end

    local yearstamp = dt["year"]

    if not yearstamp then
        return tostring(false)
    end

    yearstamp = tonumber(yearstamp)

    local _,_,yeardate = string.find(date, "[A-Z][a-z]+%s(%d%d%d%d)%s%d%d:%d")
    if not yeardate then
        return tostring(false)
    end

    if yearstamp ~= tonumber(yeardate) then
        return tostring(true)
    end

    return tostring(false)
end

local function GetFirstUrl()
    return eml.urls_uniq[1]
end

function CheckUrlforWorm()
    local url = GetFirstUrl()

    if url == nil then
        return tostring(false)
    end

    local _,_,worm_p = string.find(url, "[a-z]+%.php%?[a-z]=[0-9][0-9][0-9]?%&(.+)$")

    if not worm_p then 
        return tostring(false)
    end

    local _,_, worm_p1, worm_p2 = string.find(worm_p, "([A-Za-z0-9]+)=[^&]+%&([A-Za-z0-9]+)=")

    if not worm_p1 or not worm_p2 then
        return tostring(false)
    end

    if RegexMatch(worm_p1, "[a-z][A-Z][a-z]|[a-z][A-Z][A-Z]|[A-Z][A-Z][a-z0-9]|[A-Z][a-z][A-Z]|[0-9][A-Z][A-Z]") then
        return tostring(true)
    end

    if not RegexMatch(worm_p1, "^[a-z]+$") and not RegexMatch(worm_p2, "^[a-z]+$") and RegexMatch(worm_p2, "^.{3}$") then
        return tostring(true)
    end

    return tostring(false)
end

local function GetRawCharset()
    local ct = SHGetHeaderValue("Content-type")
    MessageHeaders:SetIteratorStart()
    local headers = Context:GetHeadersRAW(1)

    if not headers or not ct then
        return false, nil, nil, nil    
    end

    local _,_,raw_from_code = string.find(headers, "From:%s*=%?([^?]+)%?")
    local _,_,raw_subj_code = string.find(headers, "Subject:%s*=%?([^?]+)%?")
    local _,_,ct_charset = string.find(ct, "charset=\"?([A-Za-z0-9_-]+)\"?")

    return true, raw_from_code, raw_subj_code, ct_charset

end


function RawCharsetNotMatch()
    local flag, from_charset, subj_charset, charset = GetRawCharset()

    if flag == false or not charset then
        return tostring(false)
    end

    local charset = string.lower(charset)

    if from_charset and string.lower(from_charset) ~= charset then
        return tostring(true)
    end

    if subj_charset and string.lower(subj_charset) ~= charset then
        return tostring(true)
    end

    return tostring(false)

end



function FillExtraHeadersStatistics()
    local success, result = pcall(GetCharset)
    if success and result ~= nil then
        GetStatistic():PushFields(CreateStatisticWriter():PushStr("charset", tostring(result)))
    end

    local success, result = pcall(IsEugene)
    if success and result ~= nil then
        GetStatistic():PushFields(CreateStatisticWriter():PushStr("e_kas", tostring(result)))
    end
end

function FillSgetExtraHeadersStatistics()
    if option.SEND_EXTENDED_STATISTICS then
        if type(eml.from) == "string" then 
            GetStatistic():PushFields(CreateStatisticWriter():PushStr("from_email", tostring(eml.from)))
        end

        if type(eml.to) == "string" then 
            GetStatistic():PushFields(CreateStatisticWriter():PushStr("to_email", tostring(eml.to)))
        end

        if type(eml.from_domain) == "string" then 
            GetStatistic():PushFields(CreateStatisticWriter():PushStr("from_domain", tostring(eml.from_domain)))
        end

        if type(eml.to_domain) == "string" then 
            GetStatistic():PushFields(CreateStatisticWriter():PushStr("to_domain", tostring(eml.to_domain)))
        end

        local success, result = pcall(SHGetHeaderValue, "Subject")
        if success and type(result) == "string" then
            result=result:sub(0, 255)  -- cut hdr
            GetStatistic():PushFields(CreateStatisticWriter():PushStr("subj", tostring(result)))
        end
    end
end
