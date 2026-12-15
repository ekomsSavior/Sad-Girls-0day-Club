local tostring = CompatToString

local function FillShinglesFromPart(part_shingle)
    local result = {}

    for shingle in GetShingleIterator(part_shingle) do
        table.insert(result, shingle)
    end

    return table.concat(result, ",")
end

local function FillParts()
    local result = {}
    local len = 0

    for part in GetPartShinglesIterator(Context) do
        local part_shingles = FillShinglesFromPart(part)
        table.insert(result, part_shingles)
        len = len + #part_shingles + 1 -- unit is for ';' separator

        if len > 1000 then
            break
        end
    end

    return table.concat(result, ";")
end

function FillShinglesStatistics()
    local info = FillParts()
    if info == '' then return end

    local statWriter = CreateStatisticWriter()
    statWriter:PushStr("shingles", info)
    GetStatistic():PushFields(statWriter)
end

function FillMacroStatistics()
    if not send_macro then 
        return 
    end

    if (status == "spam" or status == "trusted" or status == "blacklisted") then
        return
    end
    
    if type(diagnostic_to_statistic_full)~='function' then
        return
    end

    local success, info = pcall(diagnostic_to_statistic_full, "P")
    if not success then 
          Context:Logger(KAS_LOG_LEVEL.WARNING, "Error in full diagnostic. Error text: "..tostring(info))
          return 
    end
    
    local statWriter = CreateStatisticWriter()
    statWriter:PushStr("macro_str", info)
    GetStatistic():PushFields(statWriter)
end

function FillDBStatistics()
    if not Database or not Database.GetTimestamp then
        return
    end

    local statWriter = CreateStatisticWriter()
    statWriter:PushStr("db_time", tostring(Database:GetTimestamp()))
    GetStatistic():PushFields(statWriter)
end

function FillAttributesStatistics()
    local application_id = Context:GetAttribute(attrs.MAIL_ATTR_APPLICATION_ID) or 0
    local ke_build = Context:GetAttribute(attrs.MAIL_ATTR_KAS_VERSION) or 'error'
    local statWriter = CreateStatisticWriter()
    statWriter:PushStr("app_id", tostring(application_id))
    statWriter:PushStr("ke_build", ke_build)
    GetStatistic():PushFields(statWriter)
end

function FillConfigStatistics()
    local statWriter = CreateStatisticWriter()
    statWriter:PushStr("use_dns", tostring(IsDnsEnabled()))
    statWriter:PushStr("use_dnsbl_default", tostring(IsDnsblEnabled()))
    statWriter:PushStr("use_surbl_default", tostring(IsSurblEnabled()))
    GetStatistic():PushFields(statWriter)
end


local function MakeUrlSafe(data)
   return data:gsub("mailto:([^@]+)","mailto:x")
end


function UrlHasPersonalInfo(url)
    local parsed = ParseUrl(url) or {}
    return parsed.userinfo or parsed.scheme == "file"
end

function MatchMetaUrl(str)
    return (str or ""):lower():match([=[<meta[^>]+content%s*=%s*['"]%s*%d+%s*;%s*url%s*=%s*['"]?%s*([^%s'">]+)]=])
end

function GetHtmlMetaUrls(max_body_size)
    local result = {}
    for data, size in MsgParts(Context, MSG_PARTS_ITERATOR_TYPE_RAW) do
        if size < max_body_size and Context:GetHtmlFeatures() then
            table.insert(result, MatchMetaUrl(data))
        end
    end
    return result
end

function GetStatUrls()
    local urls = {}
    for _, url in ipairs(Table.Slice(Table.Unique(Table.UnionAll(eml.urls_uniq, GetHtmlMetaUrls(1024))), 1, MAX_STATISTICS_URLS)) do
        table.insert(urls, not UrlHasPersonalInfo(url) and url or nil)
    end
    return urls
end

function  FillStatisticsForSget()
    if option.SEND_EXTENDED_STATISTICS then
        local statWriter = CreateStatisticWriter()
        statWriter:PushInt("sget_msgid_high", option.SGET_MESSAGE_ID_HIGH or 0)
        statWriter:PushInt("sget_msgid_low" , option.SGET_MESSAGE_ID_LOW or 0)
        statWriter:PushInt("sget_stream_id" , option.SGET_STREAM_ID or 0)
        statWriter:PushInt("sget_lang_id"   , option.SGET_LANG_ID or 0)
        GetStatistic():PushFields(statWriter)
    end
end

function FillScanStatistics(execRules)
  local statWriter = CreateStatisticWriter()
  statWriter:PushInt("status", status_code[status] or "error")
  statWriter:PushInt("method", method_code[method] or "error")
  statWriter:PushInt("rate", GetSpamRate() or "error")
  GetStatistic():PushFields(statWriter)
  local urls = {}
  for _, data in ipairs(GetStatUrls()) do
    table.insert(urls,CreateStatisticWriter():PushStr("url",MakeUrlSafe(data or 'error') or 'error'))
  end
  if #urls then
    GetStatistic():PushFields(CreateStatisticWriter():PushDocumentsArray("urls", urls))
  end
  GetStatistic():PushFields(CreateStatisticWriter():PushInt("urlsQty", #urls))
  if execRules then
    execRules:FillStatistic()
  end
end

function FillOddUrls()
  for _, data in ipairs(eml.urls_uniq) do
    local url_obf = string.match(string.lower(data), '%.google%.com.*https?://([^/&#%?]+)/?')
    if url_obf ~= nil then
      local success, orgDomain = pcall(ParseOrganizationDomain,url_obf)
      if success then 
          local statWriter = CreateStatisticWriter()
          statWriter:PushStr("url_obf", orgDomain)
          GetStatistic():PushFields(statWriter)
          return
      end
    end
  end
end

function FillHeaderSeq()
    local sequence = eml.short_headers_sequence
    if sequence:len() <= 0 then
        return
    end

    local statWriter = CreateStatisticWriter()
    statWriter:PushStr("hdr_seq", sequence)
    GetStatistic():PushFields(statWriter)
end

function GetFullHeaderSeq()
    local sequence = eml.mime_headers_sequence
    return sequence:len() > 0 and sequence or nil
end

function GetFullHeaderSeqMd5()
    local md5 = eml.mime_headers_sequence_md5
    return md5:len() > 0 and md5 or nil
end

function FillFullHeaderSeq()
    local seg_md5 = GetFullHeaderSeqMd5()
    if not seg_md5 then
        return
    end

    local seq = GetFullHeaderSeq()
    if not seq then
        return
    end

    local statWriter = CreateStatisticWriter()
    statWriter:PushStr("hdr_seq2", seq)
    statWriter:PushStr("headermd5", seg_md5)
    GetStatistic():PushFields(statWriter)
end


local function ParseDomainFromMsgId(msgid)
    local _,_,hdr_msgid_match = string.find(msgid, "<[^@]+@([^>]*)>")
    return hdr_msgid_match and hdr_msgid_match or "none"
end

function FillHeadersStatistics()
    local statWriter = CreateStatisticWriter()
    local msgid = GetHeaderValue("Message-Id")() or "none"
    local xmailer = GetHeaderValue("X-Mailer")() or "none"
    statWriter:PushStr("msgid",string.sub( msgid, 1, 80) or 'error');
    statWriter:PushStr("msgid_domain",ParseDomainFromMsgId(msgid));
    statWriter:PushStr("xmlr",string.sub( xmailer, 1, 80) or 'error');
    GetStatistic():PushFields(statWriter)
end

function FillFromQuaranRules()
    local rules = {}
    for _, rule in ipairs(eml.from_quaran_rules) do
        table.insert(rules, CreateStatisticWriter():PushStr("rule_id", rule))
    end
    if #rules > 0 then
        GetStatistic():PushFields(CreateStatisticWriter():PushDocumentsArray("from_quaran_rules", rules))
    end
end

function FillQuarantineStatistics()
  local statWriter = CreateStatisticWriter()
  statWriter:PushInt("from_quaran", MimeWasAlreadyInQuarantine() and 1 or 0)
  statWriter:PushInt("to_quaran", quarantine_recommended and 1 or 0)
  GetStatistic():PushFields(statWriter)
  if Ksmg21FamilyApplicationId() then
    FillFromQuaranRules()
  end
end

local function CombineComments(htmlfeatures)
    local commentIterator = htmlfeatures:GetSpecialTextIterator(Features.CommentType)

    local ret = ''
    local counter = 0
    local commentInfo = commentIterator:GetNext()
    while commentInfo and counter < 1000 do
        ret = ret .. commentInfo:GetText()
        commentInfo = commentIterator:GetNext()
        counter = counter + 1
    end
    return ret
end

function FillHtmlStatistics()
    if eml.html_full_md5 then
        GetStatistic():PushFields(CreateStatisticWriter():PushStr("html_full_md5", eml.html_full_md5))
    end
end

local GoogIpsForTest = {
["202.7.195.30"] = true,
}

local function CheckIpIsGood(ip)
    return ip ~= nil and GoogIpsForTest[ip] == true
end

CheckAllIpsIsGoodActive = true
function CheckAllIpsIsGood()
    if not CheckAllIpsIsGoodActive then return false end

    local ipStr = GetIpFrom()
    if CheckIpIsGood(ipStr) then return true end

    for _,v in pairs(Table.Slice(Table.Unique(GetExternalIpsStrings()),1,5)) do
        if CheckIpIsGood(v) then return true end
    end

    return false
end

local function IsAttachHeader(header)
    return string.find(header, 'content-disposition', 1, true) and string.find(header, 'filename=', 1, true) or 
        string.find(header, 'content-type', 1, true) and string.find(header, 'application/', 1, true)
end

function GetAttachMD5(ce)
    local header, hdr_size = nil, 0
    header, hdr_size =  ce:get_original_headers_str(hdr_size)
    local _, body_size = nil, 0
    _, body_size=  ce:get_original_body_str(body_size)

    if body_size < 50 then
        return nil
    end

    local headers = string.lower(header or '')
    if IsAttachHeader(headers) and not string.find(headers, 'image/', 1, true) then
        return ce:get_original_body_md5(),body_size
    end

    return nil
end

local function CalculateTextSize(body)
    local insideUrl = false
    local textSize = 0
    for c in body:gmatch(".") do
        if insideUrl == false then
            textSize = textSize + 1
        end
        if c == '{' then
            insideUrl = true
        end
        if c == '}' then
            insideUrl = false
        end
    end
    return textSize
end

function GetHtmlMD5(ce)
    local hdr_size = 0
    local header,hdr_size=  ce:get_original_headers_str(hdr_size)
    local body_size = 0
    local body,body_size=  ce:get_cf_body_str(body_size)
    -- too small
    if body_size < 40 then
        return nil
    end

    local headers = string.lower(header or '')
    if string.find(headers, 'text/html', 1, true) and CalculateTextSize(body) > 40 then
        return ce:get_cf_body_md5(),body_size
    end

    return nil
end

local function HasReceived(text)
    return string.find(text, 'received', 1, true) ~= nil
end

local function HasContentType(text)
    return string.find(text, 'content-type', 1, true) ~= nil
end

local function TextPlain(text)
    return string.find(text, 'text/plain', 1, true) ~= nil
end

function GetTextPlainMD5(ce)
    local hdr_size = 0
    local header,hdr_size=  ce:get_original_headers_str(hdr_size)
    local body_size = 0
    local body,body_size=  ce:get_cf_body_str(body_size)

    assert(body, "stop content entity iteration")
    if body_size < 100 then
       if string.find(body, 'message', 1, true) or string.find(body, 'compatible', 1, true) or string.find(body, 'view', 1, true) or string.find(body, 'html', 1, true) then
           return nil
       end
    end

    local headers = string.lower(header or '')
    if TextPlain(headers) or (not HasContentType(headers) and HasReceived(headers)) then
        return ce:get_cf_body_md5(),body_size
    end

    return nil
end

function FillShikariSigs()
    local success, att, att_size = pcall(function() return eml.s_att_md5, eml.s_att_sz end)
    if success and att then
        GetStatistic():PushFields(CreateStatisticWriter():PushStr("s_att_sz", tostring(att_size)):PushStr("s_att_md5", tostring(att)))
    end
    
    local success, htm = pcall(function() return eml.s_html_md5 end)
    if success and htm then
        GetStatistic():PushFields(CreateStatisticWriter():PushStr("s_html_md5", tostring(htm)))
    end

    local success, txt, txt_size = pcall(function() return eml.s_txt_md5, eml.s_txt_md5_sz end)
    if success and txt then
        GetStatistic():PushFields(CreateStatisticWriter():PushStr("s_txt_md5_sz", tostring(txt_size)):PushStr("s_txt_md5", tostring(txt)))
    end
end

function GetAttachMd5Sig()
    return eml.s_att_md5 or nil
end

function GetHtmlMd5Sig()
    return eml.s_html_md5 or nil
end

function GetTxtMd5Sig()
    return eml.s_txt_md5 or nil
end

function HasPdfAttach()
    return MsgPDFs(Context)() ~= nil
end

function HasPdfAttachDomains()
    local pdfAttachDomains = GetDomainsFromPdfAttaches()
    return #pdfAttachDomains > 0
end

function GetOrgDomainFromUrl(url)
    return ParseOrganizationDomain(ParseUrl(url).host)
end

function GetDomainsFromPdfAttaches()
    local pdf_domains = {}
    local pdf_urls = {}
    for _, url in ipairs(eml.pdf_urls) do
            local success, orgDomain = pcall(GetOrgDomainFromUrl, url)
            if success and orgDomain and ValidateDomain(orgDomain) then 
                table.insert(pdf_domains,orgDomain)
                table.insert(pdf_urls,string.sub(tostring(MakeUrlSafe(url or 'error') or 'error'), 1, 300))
            end
    end
    return Table.Slice(Table.Unique(pdf_domains),1,5), Table.Slice(Table.Unique(pdf_urls),1,5)
end

function FillPdfUrlsStatistic()
    local domainStats = {}
    local urlStats = {}
    local pdf_domains, pdf_urls = GetDomainsFromPdfAttaches()
    for _,d in ipairs(pdf_domains) do
        table.insert(domainStats,CreateStatisticWriter():PushStr("d",d))
    end
    for _,u in ipairs(pdf_urls) do
        if not UrlHasPersonalInfo(u) then
            table.insert(urlStats,CreateStatisticWriter():PushStr("u",u))
        end
    end

    if #domainStats > 0 then
        GetStatistic():PushFields(CreateStatisticWriter():PushDocumentsArray("pdf_d", domainStats))
    end
    
    if #urlStats > 0 then
        GetStatistic():PushFields(CreateStatisticWriter():PushDocumentsArray("pdf_u", urlStats))
    end

    GetStatistic():PushFields(CreateStatisticWriter():PushInt("pdfuQty", #eml.pdf_urls))
end

function HasPdfExecutables()
    for _, url in ipairs(eml.pdf_urls) do
            if RegexMatch(url, "\\.(exe|ace|bat|bin|cgi|ps1|dll|cab|jse?|vbs|vbe?|wsf|cmd|msi|msu|scr)$") then return true end
    end
    return false
end

function HasPdfJavaScript()
    for part in MsgPDFs(Context) do
        if string.match(part, "/S /JavaScript") then return true end
    end
    return false
end


function TermsToDocumentsArray(terms)
    local result = {}
    for term in string.gmatch(terms, "%S+") do
        table.insert(result, CreateStatisticWriter():PushStr("md5", term))
    end

    return result
end

function FillWorkedTermsByCategory(fieldName, termsCategory)
    if Context.GetMD5OfWorkedTermsByCategory then
        local terms = Context:GetMD5OfWorkedTermsByCategory(termsCategory) or ""
        GetStatistic():PushFields(CreateStatisticWriter():PushDocumentsArray(fieldName, TermsToDocumentsArray(terms)))
    end
end

WorkedTermsStatisticsCategories = {
    ["RecentTerms"] = "Spam > Recent Terms",
    ["AutoTerms"] = "Auto_Terms",
    ["WordBearer"] = "Content/WordBearer",
}

function FillWorkedTermsStatistics()
    for f, c in pairs(WorkedTermsStatisticsCategories) do
        FillWorkedTermsByCategory(f, c)
    end
end

local spam_log_reg_relays = {
    "6d2997c3-388d-4c19-89f7-487599b34ee5",
    "ee47ad5f-9d2f-4f4d-b0c9-4fdcd5cbcb4a",
    "ed597d95-0c24-4272-a1d2-3bf3ceda986a",
    "d7d24494-8981-4e28-b4a6-0c6b5b5c54fe",
    "e5aa8e84-2bca-4228-92f7-f9e32492b673",
    "c0cbefa6-4ad1-46dc-ac92-d95f75e3179e",
    "f1e609db-090f-47e6-887b-a13c3ab6565d",
    "007ad34c-3a7b-46fc-ae3f-6ec4e28f0bca",
    "a7b7796e-da04-4f54-8184-d7f559327bd4",
    "022e43ff-8fbb-4588-bb61-5a3c76bb617e",
    "06ebb0c4-7c18-4bd3-b978-5cff406f1b70",
    "a7eaf6ff-a60b-41ed-b725-5190b1d1c166",
    "65eb59d5-0b38-4d6d-8add-cae57013242c",
    "337807e0-b03f-44b6-a92f-ed27ddb376d0",
    "9403dcd4-8119-4eb9-9a54-426e2f4e3ab6",
    "46312892-aae6-47ba-a341-0bb554d4f38f",
    "f3149e05-55e3-4095-abac-4689d3859da4",
    "08c15599-28f7-4c79-8b46-b2a03c15a89e",
    "59c4911e-0991-4a13-9dfd-676c9e4caa0c",
    "b8509f1c-78d1-43ae-afd2-881a7e9a8307",
    "A436FEF3-327E-6CB4-E448-CEFB500B58B5",
    "DE5C34C6-8404-EAB2-B54B-9B46324C7E0F",
    "9C6870B2-378F-E8A8-D347-7A7DFF733B16",
    "A1111A04-9A9B-5E85-2947-0F7829E44DE3",
    "3F142A86-2552-6A9F-6C45-DAD1DE2D6F27",
    "B8202E9A-DC39-8AA3-F94B-2687B069914C",
    "61FC9E61-CB2B-4CBA-7541-D82F0A0535A0",
    "83BD5061-BF97-1BB1-524A-CEFDC3D178D6",
    "A8802A5E-C58A-AD99-5545-04EF89A80F3F",
    "00CB0392-3E60-658D-B84F-103914C8A85B",
    "C04BF515-05CC-20A9-AE4F-BECA4D3E4199",
    "EE17E11D-F9E2-189E-C24B-BFD5DCB088E1",
    "EBFC596B-43FB-E5BA-C34A-24DB475C63C0",
}

function FilterMsgByMsgid(p)
    local msgid = GetMessageID()
    local norm_value = 199
    local th = (1 - p) * norm_value
    return p >= 1 or msgid and CalculateCrc32Hash(msgid) % norm_value > th
end

function ModelGradientsStatisticsEnabled()
    return (IsKse365() and (status == 'spam' or FilterMsgByMsgid(0.05))) or (InRelayList(spam_log_reg_relays) and (status == 'spam' or FilterMsgByMsgid(0.2)))
end

function FillModelGradientsStatistics()
    if ModelGradientsStatisticsEnabled() then
        SpamWordsIdfLogRegUpdateGradients(status == 'spam')
        local train_state = SpamWordsLogRegTrainState()
        if train_state.num_train_iter == 100 then
            local result = {}
            table.insert(result, CreateStatisticWriter():PushStr("version", tostring(train_state.version)))
            table.insert(result, CreateStatisticWriter():PushStr("loss", tostring(train_state.loss)))
            table.insert(result, CreateStatisticWriter():PushStr("num_spam", tostring(train_state.num_spam)))
            for k, v in pairs(train_state.sparce_grad) do
                table.insert(result, CreateStatisticWriter():PushStr(tostring(k), tostring(v)))
            end
            GetStatistic():PushFields(CreateStatisticWriter():PushDocumentsArray("spam_log_reg", result))
        end
    end
end

function ParseSampleIds(str)
    local result = {}
    for v in str:gmatch("%S+") do
        local id = v:gsub("^0+", "")
        table.insert(result, #id > 0 and id or nil)
    end
    return result
end

function FillSampleIdsStatistics()
    local ids = ParseSampleIds(Context.GetMD5OfRecentSamples and Context:GetMD5OfRecentSamples() or "")
    local docs = {}
    for _,id in ipairs(ids) do
        table.insert(docs, CreateStatisticWriter():PushStr("id", id))
    end
    if #docs > 0 then
        GetStatistic():PushFields(CreateStatisticWriter():PushDocumentsArray("sample_ids", docs))
    end
end

function FillWorkedListRegexpsStatistics()
    local docs = {}
    for list, regexps in pairs(worked_list_regexps or {}) do
        for regexp in pairs(regexps) do
            local doc = md5 and md5.hash and CreateStatisticWriter():PushStr("list", list):PushStr("id", md5.hash(regexp))
            table.insert(docs, doc or nil)
        end
    end
    if #docs > 0 then
        GetStatistic():PushFields(CreateStatisticWriter():PushDocumentsArray("list_regexps", docs))
    end
end
