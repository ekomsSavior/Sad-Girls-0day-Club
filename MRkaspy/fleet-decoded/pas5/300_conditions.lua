local unpack = unpack or table.unpack

------------------------------ complex conditions ---------------------------------------

function MailerOther()
    reg_mailers = {"MAILER_MISSED", "MAILER_OE", "MAILER_MPOP_WEB_MAIL", "MAILER_EXCHANGE", "MAILER_OFFICE_OUTLOOK", "MAILER_THE_BAT", "MAILER_THUNDERBIRD", "MAILER_EUDORA", "MAILER_PHP", "MAILER_CYRILLIC", "MAILER_MISSED_MS", "MAILER_WINMAIL"}

    for _, macro_name in ipairs(reg_mailers) do
        if CheckConditions{macro_name} then return false end
    end
    return true
end

local function Plainfind(where, what)
    return string.find(where, what, 1, true)
end

function ToMatchesFrom()
    if not hdr_from_email then return false end
    MessageHeaders:SetIteratorStart()
    local hdr_to = MessageHeaders:GetHeaderValue("To")
    while hdr_to do
        local result = Plainfind(hdr_to, hdr_from_email)
        if result then return true end
        hdr_to = MessageHeaders:GetHeaderValue("To")
    end
    return false
end

function FromRusOrNoReal()
    return PopCondition{condition="FROM_RUS_LETTER"} or PopCondition{condition="FROM_NO_REAL"}
end


function ImageAnimatedGif()
    if Context:CallGSG() ~= 0 then return false end
    if not AttributeRange{attribute="jpg_count", max="0"} 
        or not AttributeRange{attribute="png_count", max="0"}
        or not AttributeRange{attribute="gif_count", min="1"}
        or not AttributeRange{attribute="frame_count", min="2"}
    then 
        return false
    end
    
    local gif_count = attributes.gif_count
    local frame_count = attributes.frame_count

    if not gif_count or not frame_count then
        return false
    end

    return gif_count < frame_count
end

--! @brief Message-Id: <SomeMsgId@blabla>; Url: http://something.com/smth/SomeMsgId/index.php
--! @return boolean
function MsgIdInUrl()
    MessageHeaders:SetIteratorStart()

    local msgid = MessageHeaders:GetHeaderValue("Message-ID")
    if not msgid then return false end

    local _,_,hdr_msgid_match = string.find(msgid, "<([^@]+)@[^>]*>")
    if not hdr_msgid_match then return false end

    for _,url in ipairs(eml.urls_uniq) do
        local _,_,url_part = string.find(url, "http://[^/]+/[%w_-]+/([%w_-]+).%w")
        if url_part and hdr_msgid_match == url_part then return true end
    end

    return false
end

--! @brief Message-Id: <SomeMsgId@blabla>; Url: http://something.com/smth&e=SomeMsgId
--! @return boolean
function AnotherMsgIdInUrl()
    MessageHeaders:SetIteratorStart()

    local msgid = MessageHeaders:GetHeaderValue("Message-ID")
    if not msgid then return false end    

    local _, _, hdr_msgid_match = string.find(msgid, "<([^@]+)%d%d%d@[^>]*>")
    if not hdr_msgid_match then return false end

    for _,url in ipairs(eml.urls_uniq) do
        local _,_,url_part = string.find(url, "&e=(%w+)")
        if url_part and hdr_msgid_match == url_part then return true end
    end

    return false
end


function CheckContentFilenamesNotEqual()
    local mime_part = 1
    local headers = Context:GetHeaders(mime_part)

    while headers do
        repeat
            headers:SetIteratorStart()
            local c_disposition = headers:GetHeaderValue("Content-Disposition")
            if not c_disposition then break end

            headers:SetIteratorStart()
            local c_type = headers:GetHeaderValue("Content-Type")
            if not c_type then break end

            local _,_,c_disposition_name = string.find(c_disposition, "name=\"?([^\";\r\n]+)")
            if not c_disposition_name then break end

            local _,_,c_type_name = string.find(c_type, "name=\"?([^\";\r\n]+)")
            if not c_type_name then break end

            if c_disposition_name ~= c_type_name then return true end
        until true

        mime_part = mime_part + 1
        headers = Context:GetHeaders(mime_part)
    end
    return false
end

    
function SenderDomainInHelo()
    MessageHeaders:SetIteratorStart()
    local hdr_from_email = MessageHeaders:GetHeaderValue("From")
    if not hdr_from_email then return false end

    local _,_,domain = string.find(hdr_from_email, "<[^@]+@([^>]+)>")
    if not domain then return false end

    MessageHeaders:SetIteratorStart()
    local hdr_received = MessageHeaders:GetHeaderValue("Received")

    while hdr_received do
        local _,_,sender = string.find(hdr_received, "[Hh][Ee][Ll][Oo][ =]([%w.-]+)")
        
        if sender and domain == sender then return true end
        hdr_received = MessageHeaders:GetHeaderValue("Received")       
    end
    return false
end

function FromNotMatchesReplyTo()
    if not hdr_from_email then return false end
    MessageHeaders:SetIteratorStart()
    local hdr_reply = MessageHeaders:GetHeaderValue("Reply-To")
    if not hdr_reply then return false end
    while hdr_reply do
        local result = Plainfind(hdr_reply, hdr_from_email)
        if not result then return true end
        hdr_reply = MessageHeaders:GetHeaderValue("Reply-To")
    end
    return false
end

--! @brief From: blabla@FromDomain; To: ToName@ToDomain; Message-Id: <SomeMsgIdToDomain@ToName.FromDomain>
--! @return boolean
function SpammyMsgId()
    MessageHeaders:SetIteratorStart()
    if not hdr_from_email then return false end

    local _,_,domain_from = string.find(hdr_from_email, "@([^>]+)")
    if not domain_from then return false end
    
    MessageHeaders:SetIteratorStart()
    local msgid = MessageHeaders:GetHeaderValue("Message-ID")
    if not msgid then return false end
    
    local from_in_msgid = Plainfind(msgid, domain_from)
    if not from_in_msgid then return false end
    
    MessageHeaders:SetIteratorStart()
    local hdr_to = MessageHeaders:GetHeaderValue("To")
    if not hdr_to then return false end
    
    local email_pattern, to_eml, reverse_to, to_in_msgid = "[\\w.!#$%&'*+/=?^_`{|}~\\\\-]+@[A-z0-9.-]+"

    while hdr_to do 
        to_eml = RegexMatch(hdr_to, email_pattern)
    if not to_eml then return false end
    reverse_to = string.gsub(to_eml, "([^@]+)@([^>]+)", "%2@%1")
    
    to_in_msgid = Plainfind(msgid, reverse_to)
        
        if to_in_msgid then return true end
        hdr_to = MessageHeaders:GetHeaderValue("To")
    end
    return false
end

function MsgIdContainsFromDomainPart()
   if not hdr_from_email then return false end
   MessageHeaders:SetIteratorStart()
   local msgid = MessageHeaders:GetHeaderValue("Message-ID")
   if not msgid then return false end

   local _,_,part_from = string.find(hdr_from_email, "@([%w-]+)")
   if not part_from then return false end
   local _,_,part_msgid = string.find(msgid, "@([%w-]+)%.[%w-]+%.%w")
   if not part_msgid then return false end

   if part_msgid==part_from then return true end
   return false
end

function ToLocalPartInSubject()
    local email_pattern = "[\\w.!#$%&'*+/=?^_`{|}~\\\\-]+@[A-z0-9.-]+"

    MessageHeaders:SetIteratorStart()
    local hdr_subj = MessageHeaders:GetHeaderValue("Subject")
    if not hdr_subj then return false end
    local hdr_subj_lower = string.lower(hdr_subj)

    MessageHeaders:SetIteratorStart()
    local hdr_to = MessageHeaders:GetHeaderValue("To")
    while hdr_to do
        local hdr_to_email = RegexMatch(hdr_to, email_pattern)

        if hdr_to_email then
            local _, _, hdr_to_local_part = string.find(string.lower(hdr_to_email), "([^@]+)@")
            if Plainfind(hdr_subj_lower, hdr_to_local_part) then return true end
        end
        
        hdr_to = MessageHeaders:GetHeaderValue("To")
    end
    return false
end

function FromRealNameInSubject()
    MessageHeaders:SetIteratorStart()
    
    local hdr_subj = MessageHeaders:GetHeaderValue("Subject")
    if not hdr_subj then return false end
    
    MessageHeaders:SetIteratorStart()
    local hdr_from = MessageHeaders:GetHeaderValue("From")
    if not hdr_from then return false end
    
    local _,_,real_from = string.find(hdr_from, "^%s*\"?%s*(%w[%w%s]+%w)%s*\"?%s*<")
    if not real_from then return false end

    local result = Plainfind(hdr_subj, real_from)
    if result then return true end
    return false
end

function FromLocalPartMatchesMsgIdDomain()
   if not hdr_from_email then return false end
   local _,_,hdr_from = string.find(hdr_from_email, "([^@]+)@")
   if not hdr_from then return false end

   MessageHeaders:SetIteratorStart()
   local hdr_msgid = MessageHeaders:GetHeaderValue("Message-ID")
   if not hdr_msgid then return false end
   local _,_,domen_msgid = string.find(hdr_msgid, "@([%w._-]+)>")
   if not domen_msgid then return false end

   if domen_msgid==hdr_from then return true end
   return false
end

function FromDomainInMailer()
  if not hdr_from_email then return false end

  local _,_,domain_from = string.find(hdr_from_email, "@([^@]+)")
  if not domain_from then return false end

  MessageHeaders:SetIteratorStart()
  local hdr_mailer = MessageHeaders:GetHeaderValue("X-Mailer")
  if not hdr_mailer then return false end

  local result = Plainfind(hdr_mailer, domain_from)
    if result then return true end
  return false
end 

function SpamPatternPhp()

    MessageHeaders:SetIteratorStart()
    local received, first_received = MessageHeaders:GetHeaderValue("Received")
    if not received then return false end

    while received do  
        first_received = received
        received = MessageHeaders:GetHeaderValue("Received")
    end
    
    local _,_,first_received_domain1,first_received_domain2 = string.find(first_received, "from apache by ([a-z]+)%.([%w.-]+)")
    if not first_received_domain1 or not first_received_domain2 then return false end
    
    MessageHeaders:SetIteratorStart()
    local msgid = MessageHeaders:GetHeaderValue("Message-Id")
    if not msgid then return false end

    local _,_,msgid_domain1,msgid_domain2 = string.find(msgid, "@([a-z]+)%.([%w.-]+)")
    if not msgid_domain1 or not msgid_domain2 then return false end
    
    if first_received_domain1 == msgid_domain1 and first_received_domain2 ~= msgid_domain2 then return true end
    
    return false
    
end

function BigEndianIPInOutlookMsgid()
    MessageHeaders:SetIteratorStart()
    local msgid = MessageHeaders:GetHeaderValue("Message-ID")
    if not msgid then return false end
    
    local _,_,msgid_ip_octet = string.find(msgid, "%$([a-f0-9]+)@")
    if not msgid_ip_octet then return false end
        
    local OCTET = 256
    local octets_num = 4
    local octets = {0}
    local ip_hex = tonumber("0x" .. msgid_ip_octet)
    
    for i = 0, octets_num - 1 do
        octets[octets_num - i - 1] = ip_hex % OCTET
        ip_hex = math.floor(ip_hex / OCTET)
    end
         
    local wrongip = octets[0] .. '.' .. octets[1] .. '.' .. octets[2] .. '.' .. octets[3]

    MessageHeaders:SetIteratorStart()
    local hdr_received = MessageHeaders:GetHeaderValue("Received")
    if not hdr_received then return false end
    
    while hdr_received do

        local _,_,cur_received = string.find(hdr_received,"[@%[](%d+%.%d+%.%d+%.%d+)")
       
        if cur_received and wrongip == cur_received then return true end
        hdr_received = MessageHeaders:GetHeaderValue("Received")
    end
    
    return false
end

function ChangelogHtmAttach()
    return (AttachmentHeaderMatch{header="Content-Type", regexp="text/html;\\s++name=\"(?i)changelog\\.htm\""} or AttachmentHeaderMatch{header="Content-Disposition", regexp="attachment;\\s++filename=\"(?i)changelog\\.htm\""})
end 

function EmptyZip()
    if AttachmentHeaderMatch {header="Content-Type", regexp = "\\.zip\\b"}
        or AttachmentHeaderMatch {header="Content-Disposition", regexp = "\\.zip\\b"}
    then
        local empty_zip_bytes = {80, 75, 5, 6, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0}
        return AttachmentBinaryMatch(empty_zip_bytes)
    end
    return false
end

function AttachmentBinaryMatch(bytes)
    -- Matches attachment by its raw binary content
    -- Usage: AttachmentBinaryMatch {1, 2, 3, 4}

    if type(bytes) ~= 'table' then return false end

    local bytes_length = #bytes
    if bytes_length == 0 then return false end
    
    local data, data_size
    Context:MsgPartsIteratorStart(MSG_PARTS_ITERATOR_TYPE_RAW)
    data, data_size = Context:GetMsgPartData(0)
    while data do
        if data_size == bytes_length then
            if string.char(unpack(bytes)) == data then return true end
        end
        data, data_size = Context:GetMsgPartData(0)
    end
    
    return false
end

function ObfusSubjUTF()
  
    MessageHeaders:SetIteratorStart()    
    local hdr_subj = MessageHeaders:GetHeaderValue("Subject")
    if not hdr_subj then return false end
    
    --языковые проверки
    ---латиница
    local all_ascii_subj = RegexMatch(hdr_subj, "^[\\x{0000}-\\x{007F}]++$")
    if all_ascii_subj then return false end
    
    ---кириллица
    local all_subj_cir = RegexMatch(hdr_subj, "^[\\p{Cyrillic}\\s\\t]++$")
    if all_subj_cir then return false end
    
    ---азиатчина
    local all_subj_asian = RegexMatch(hdr_subj, "\\p{Han}{2,5}")
    if all_subj_asian then return false end
    
    ---таки иврит
    local all_subj_hebrew = RegexMatch(hdr_subj, "^[\\p{Hebrew}\\s\\t]$")
    if all_subj_hebrew then return false end
    
    ---греческий
    local all_subj_greek = RegexMatch(hdr_subj, "^[\\p{Greek}\\s\\t]++$")
    if all_subj_greek then return false end
    
    ---арабщина
    local all_subj_arabic = RegexMatch(hdr_subj, "^[\\p{Arabic}\\s\\t]++$")
    if all_subj_arabic then return false end
    
    -- унылая проверка на длинный сабдж (можно и убрать)
    --local _,_,long_subj = RegexMatch(hdr_subj, "^.{15,200}$")
    --if long_subj then return false end
    
    -- ещё более унылый поиск диакритики (не, можно со свистелками-перделками переписать)
    -- здесь только диакритика и системщина, никаких символов(стрелки и т.п.)
    -- блоки не пашут, только \\p{скрипт} если что
    -- string.find формата \(\d{3}) и до \255
    
    local diacritic = "[\\x{00C0}-\\x{00DD}\\x{0080}-\\x{00FF}\\x{0100}-\\x{017F}\\x{0180}-\\x{024F}\\x{0453}-\\x{04FF}\\x{1E00}-\\x{1EFF}\\x{2C60}-\\x{2C7F}\\x{A720}-\\x{A7FF}\\x{FF00}-\\x{FFEF}\\x{10300}-\\x{1032F}\\x{10330}-\\x{1034F}\\x{1D400}-\\x{1D7FF}\\x{02B0}-\\x{02FF}\\x{0300}-\\x{036F}\\x{1D00}-\\x{1D7F}\\x{1D80}-\\x{1DBF}\\x{1DC0}-\\x{1DFF}\\x{FB00}-\\x{FB4F}\\x{FFF0}-\\x{FFFF}\\x{0500}-\\x{052F}\\x{0750}-\\x{077F}\\x{1380}-\\x{139F}\\x{1F00}-\\x{1FFF}\\x{0250}-\\x{02AF}\\x{2D00}-\\x{2D2F}\\x{2D80}-\\x{2DDF}\\x{2DE0}-\\x{2DFF}\\x{31A0}-\\x{31BF}\\x{A640}-\\x{A69F}\\x{A8E0}-\\x{A8FF}\\x{A960}-\\x{A97F}\\x{AA60}-\\x{AA7F}\\x{AB00}-\\x{AB2F}\\x{D7B0}-\\x{D7FF}\\x{FB50}-\\x{FDFF}\\x{FE70}-\\x{FEFF}\\x{18B0}-\\x{18FF}\\x{1CD0}-\\x{1CFF}\\x{2100}-\\x{214F}]"
    local system = "[\\x{2000}-\\x{200F}\\x{2028}-\\x{202F}\\x{205F}-\\x{206F}\\x{20BA}-\\x{20FF}\\x{3000}\\x{FE00}-\\x{FE0F}\\x{FE20}-\\x{FE2F}\\x{E0100}-\\x{E01EF}]"
    local systemobfus = diacritic..system..diacritic
    local doubleobfus = diacritic..diacritic
 
    local result = RegexMatch(hdr_subj, systemobfus)
    local doubleresult = RegexMatch(hdr_subj, doubleobfus)
    if result or doubleresult then return true end
    
    return false
    
end

function Chinese_Charcode()
    MessageHeaders:SetIteratorStart()    
    local hdr_subj = MessageHeaders:GetHeaderValue("Subject")
    if not hdr_subj then return false end
    
    MessageHeaders:SetIteratorStart()    
    local hdr_from = MessageHeaders:GetHeaderValue("From")
    if not hdr_from then return false end
   
    local from_chinese_symbol = RegexMatch(hdr_from, "\\p{Han}")  
    local subj_chinese_symbol = RegexMatch(hdr_subj, "\\p{Han}")
    if from_chinese_symbol or subj_chinese_symbol then return true end
    
    return false
    
end

function Base64inTextPart()
    local mime_part = 1
    local headers = Context:GetHeaders(mime_part)

    if not AttachmentHeaderMatch{header="Content-Type", regexp="text/"} then return false end

    while headers do
        repeat
            headers:SetIteratorStart()
            local c_t_encoding = headers:GetHeaderValue("Content-Transfer-Encoding")
            if not c_t_encoding then break end

            headers:SetIteratorStart()
            local c_type = headers:GetHeaderValue("Content-Type")
            if not c_type then break end
                              
            if string.find(c_t_encoding, "[Bb]ase64") and (string.find(c_type, "text/plain") or string.find(c_type, "text/html")) then return true end
        until true

        mime_part = mime_part + 1
        headers = Context:GetHeaders(mime_part)
    end
    return false
end

function AnotherSpammyMsgId()
    if not hdr_from_email then return false end
    
    MessageHeaders:SetIteratorStart()
    local msgid = MessageHeaders:GetHeaderValue("Message-ID")
    if not msgid then return false end
    
    local from_in_msgid = Plainfind(msgid, hdr_from_email)
    if from_in_msgid then return true end
     
    return false
end

function GetAllMsgUrls(Context)
    local data_size, data = 0
    local max_urls_numb, final_urls = 0
    
    Context:MsgPartsIteratorStart(MSG_PARTS_ITERATOR_TYPE_TEXT_CF_UTF8)
    data, data_size = Context:GetMsgPartData(data_size)
    while data do
        local part_urls = {}
        for url in data:gmatch("http://[%w./?@#$%%&+:\\|,~_'=-]+") do
            table.insert(part_urls, url)
        end
        if part_urls ~= nil and #part_urls > max_urls_numb then         -- return urls from mimepart
           final_urls = part_urls                                       -- with maximum number of urls
           max_urls_numb = #final_urls
        end
        data, data_size = Context:GetMsgPartData(data_size)
    end 
    
    return final_urls
end

function WrongTimeInBoundary() -- Use only with MAILER.OE
    MessageHeaders:SetIteratorStart()
    local content_type = MessageHeaders:GetHeaderValue("Content-Type")
    if content_type == nil then return false end
    
    MessageHeaders:SetIteratorStart()
    local date_header = MessageHeaders:GetHeaderValue("Date")
    if date_header == nil then return false end
    
    -- boundary="----=_NextPart_000_094A_016ADFA6.1A772450"
    local _,_,cont_boundary_date = string.find(content_type, "=_NextPart_000_[A-Z0-9]+_([A-Z0-9][A-Z0-9][A-Z0-9][A-Z0-9])")
    if cont_boundary_date == nil then return false end
    
    local _,_,yeardate = string.find(date_header, "%s+(%d%d%d%d)%s+%d%d:%d")
    if yeardate == nil then return false end
    
    local zeroyear = 1551 --хак
    local pseudo_stamp = tonumber("0x"..cont_boundary_date) -- not long = pass, вот так будет работать всегда
    if (pseudo_stamp == nil or type(pseudo_stamp)~='number') then return false end  
    local boundary_year = zeroyear + pseudo_stamp
    yeardate = tonumber(yeardate)
    if (yeardate == nil or type(yeardate)~='number') then return false end  
    
    if math.abs(boundary_year - yeardate) < 3 then return false end         -- less than 2 years difference
    
    return true   
end  

function CheckChinaEncHeaders()
    local victims = {"From", "Subject", "Reply-To"}
    local china_regex = "[\\x{4E00}-\\x{9FFF}\\x{3400}-\\x{4DFF}\\x{20000}-\\x{2A6DF}\\x{F900}-\\x{FAFF}\\x{2F800}-\\x{2FA1F}]"
    
    for _, header_name in ipairs(victims) do
        MessageHeaders:SetIteratorStart()
        local header = MessageHeaders:GetHeaderValue(header_name);
        if header ~= nil then
            if RegexMatch(header, china_regex)then
                return true
            end
        end
    end
    return false    
end

function ConvertRfcTimeToTimeStamp(rfctime) -- string which contains rfcdate
  if type(rfctime)=='string' and RegexMatch(rfctime, "[0-9][0-9]?\\s+(?:Jan|Feb|Ma[ry]|Apr|Ju[nl]|Aug|Sep|Oct|Nov|Dec)\\s+[12]\\d{3}\\s+[0-2][0-9]:[0-5][0-9]:[0-5][0-9]\\s+[+-]\\d{3}0") then
    local month_number={Jan=1, Feb=2, Mar=3, Apr=4, May=5, Jun=6, Jul=7, Aug=8, Sep=9, Oct=10, Nov=11, Dec=12}
    local luatime={}, offset, sign, timestamp
    
    luatime.day, luatime.month, luatime.year, luatime.hour, luatime.min, luatime.sec, sign, offset = string.match(rfctime, "(%d+)%s+(%a+)%s+(%d+)%s+(%d+):(%d+):(%d+)%s+([%+%-])(%d+)")
    luatime.month=month_number[luatime.month]
    timestamp=os.time(luatime)
    if type(timestamp) ~= 'number' and tonumber(timestamp) == nil then return nil end
    offset=tonumber(offset:sub(1, 2))*3600+tonumber(offset:sub(3, 4))*60
    if sign=='+' then 
      timestamp=timestamp-offset 
    else 
      timestamp=timestamp+offset 
    end
    return timestamp
  end
end  

function DateAndReceivedTimeMismatch(threshold) -- in sec
  MessageHeaders:SetIteratorStart()
  local time_from_date = ConvertRfcTimeToTimeStamp(MessageHeaders:GetHeaderValue("Date"))
  if time_from_date == nil then return false end
  
  local time_from_rcvd = ConvertRfcTimeToTimeStamp(eml.first_received)
  if time_from_rcvd == nil then return false end
  
  if type(threshold)=='number' then 
    if os.difftime(time_from_rcvd, time_from_date)>threshold then return true end
  end
  
  return false
end

--! @param limit Date in string format: DateLimit("13.09.2013") or DateLimit("13.9.2013")
--! @return boolean
function DateLimit(limit)
    if type(limit)~='string' then return false end
    
    local _, _, day_limit, month_limit, year_limit = string.find(limit, "^(%d+)%.(%d+)%.(%d+)")
    if not day_limit or not month_limit or not year_limit then return false end
    
    -- getting a 'Date' header from a message
    MessageHeaders:SetIteratorStart()
    local date_header = MessageHeaders:GetHeaderValue("Date")
    if not date_header then return false end
    
    local _, _, day, month, year = string.find(date_header, "^%s*[A-Z][a-z]+,%s+(%d+)%s+([A-Z][a-z]+)%s+(%d+)")
    if not day or not month or not year then return false end
    
    local month_numbers = { Jan = 1, Feb = 2, Mar = 3, Apr = 4, May = 5, Jun = 6, Jul = 7, Aug = 8, Sep = 9, Oct = 10, Nov = 11, Dec = 12 }
    month = month_numbers[month]
    year, year_limit, month, month_limit, day, day_limit = tonumber(year), tonumber(year_limit), tonumber(month), tonumber(month_limit), tonumber(day), tonumber(day_limit)

    -- checking date
    if year > year_limit then return false end
    if year < year_limit then return true 
    else
        if month > month_limit then return false end
        if month < month_limit then return true
        else
            if day > day_limit then return false end
            return true
        end
    end
    
    return true
end

function MailFromFuture()  
    MessageHeaders:SetIteratorStart()
    local received = MessageHeaders:GetHeaderValue("Received")
    if not received then return false end
    
    local time_from_rcvd, time_from_next_rcvd
    while received do
      time_from_rcvd = ConvertRfcTimeToTimeStamp(received)
      if time_from_rcvd then
        if time_from_next_rcvd then
          if os.difftime(time_from_next_rcvd, time_from_rcvd) < -60 then return true end
        end
        time_from_next_rcvd=time_from_rcvd
      end
      received = MessageHeaders:GetHeaderValue("Received") 
    end
    
    return false
end

function OldMycomSpamAbuse()
    if not HasHeader{header="Received"} then return false end
    MessageHeaders:SetIteratorStart()
    local current_received
    local current_received = MessageHeaders:GetHeaderValue("Received")
    if not current_received then 
        return false
    end
    local compl_received, delivered_received
    local compl_date, delivered_date

    while current_received do  
        if RegexMatch(current_received, [[my\.com with local \(envelope-from <spamabuse\.noreply@corp\.mail\.ru>\)]]) then
            compl_received = current_received
            compl_date = ConvertRfcTimeToTimeStamp(compl_received)
            if not compl_date then
                return false
            end
            delivered_received = MessageHeaders:GetHeaderValue("Received")
            if RegexMatch(delivered_received, [[(?:by (?:\d{1,3}\.){3}\d{1,3} with IMAP4 \(i;\d++:\d++\)|by (?:f|mx)\d++\.my\.com with (?:esmtp|local) \(envelope-from)]]) then
                if RegexMatch(delivered_received, [[\d{2}:\d{2}:\d{2}\s*+$]]) then -- mailru bug: no time zone in IMAP receiveds
                    delivered_received = delivered_received.." +0000"
                end
                delivered_date = ConvertRfcTimeToTimeStamp(delivered_received)
                if not delivered_date then
                    return false
                end
                if os.difftime(compl_date, delivered_date) > 172800 then -- 2 days
                    return true
                else
                    return false
                end
            else
                return false
            end
        end
        current_received = MessageHeaders:GetHeaderValue("Received")
    end
    return false
end

function OldMailruSpamAbuse()
    if not HasHeader{header="Received"} then return false end
    MessageHeaders:SetIteratorStart()
    local current_received
    local current_received = MessageHeaders:GetHeaderValue("Received")
    if not current_received then 
        return false
    end
    local compl_received, delivered_received
    local compl_date, delivered_date

    while current_received do  
        if RegexMatch(current_received, [[mail\.ru with local \(envelope-from <spamabuse\.noreply@corp\.mail\.ru>\)]]) then
        --if RegexMatch(current_received, [[my\.com with local \(envelope-from <spamabuse\.noreply@corp\.mail\.ru>\)]]) then
            compl_received = current_received
            compl_date = ConvertRfcTimeToTimeStamp(compl_received)
            if not compl_date then
                return false
            end
            delivered_received = MessageHeaders:GetHeaderValue("Received")
                                                --by smtp31.i.mail.ru with esmtpa (envelope-from <julij.romanov.1973@mail.ru>)
            if RegexMatch(delivered_received, [[(?:by (?:\d{1,3}\.){3}\d{1,3} with IMAP4 \(i;\d++:\d++\)|by (?:f|mx|smtp)\d++(?:\.i)?\.(?:my\.com|mail\.ru) with (?:e?smtpa?|local) \(envelope-from)]]) then
                if RegexMatch(delivered_received, [[\d{2}:\d{2}:\d{2}\s*+$]]) then -- mailru bug: no time zone in IMAP receiveds
                    delivered_received = delivered_received.." +0000"
                end
                delivered_date = ConvertRfcTimeToTimeStamp(delivered_received)
                if not delivered_date then
                    return false
                end
                if os.difftime(compl_date, delivered_date) > 10800 then -- 3 hours
                    return true
                else
                    return false
                end
            else
                return false
            end
        end
        current_received = MessageHeaders:GetHeaderValue("Received")
    end
    return false
end

function OldDateInFirstReceived ()
    if not eml.first_received or eml.first_received == '' then return false end
    local time_from_first_received = ConvertRfcTimeToTimeStamp (eml.first_received)
    if time_from_first_received == nil then return false end
    if os.difftime (os.time (), time_from_first_received) > 172800 then  -- 48 hours
      return true
    end
    return false
end



function UrlRf() -- don't use! for festi only!
    local url = eml.urls_uniq[1] or ""
     _,_,url_part = string.find(url, "(%.\209\128-\209\132)") -- convert2lua utf. = .рф
    if url_part then return true end

    return false
    
end

--! @brief similar List-Unsubscribe and X-Unsubscribe-Web headers with different domains.
--! @return boolean
function DomainInListUnsubNotEqualDomainInXUnsubWeb()
   MessageHeaders:SetIteratorStart()
   local list_unsub = MessageHeaders:GetHeaderValue("List-Unsubscribe")
   if not list_unsub then return false end

   MessageHeaders:SetIteratorStart()
   local unsub_web = MessageHeaders:GetHeaderValue("X-Unsubscribe-Web")
   if not unsub_web then return false end

   local _,_,part_list_unsub = string.find(list_unsub, "<https?://%w+%.([a-f0-9]+)%.")
   if not part_list_unsub then return false end
   
   local _,_,part_unsub_web = string.find(unsub_web, "<https?://%w+%.([a-f0-9]+)%.")
   if not part_unsub_web then return false end

   if part_list_unsub ~= part_unsub_web then return true end
   return false
end

--! @brief particular spam pattern in text, see sget 63159
--! @return boolean
function SameWordsAfterLinksInText()
    if not CallCF() then return false end
    if eml.text_size > 600 then return false end

    local data
    local data_size = 0 
    
    Context:MsgPartsIteratorStart(MSG_PARTS_ITERATOR_TYPE_TEXT_CF_UTF8)
    data, data_size = Context:GetMsgPartData(data_size)
    while data do
        if data then
            words = { } 
            local url1_pos, url2_pos
            for word in string.gmatch(data, "[^%s]+") do table.insert(words, word) end
            for i, word in ipairs(words) do
                if string.find(word, "http://", nil, true) ~= nil then
                    if url1_pos == nil then
                        url1_pos = i
                    elseif url2_pos == nil then
                        url2_pos = i
                    end
                end
            end
            if url1_pos and url2_pos and words[url1_pos+2] and words[url2_pos+2] then
                if words[url2_pos+1] == words[url1_pos+1]
                    and string.find(words[url1_pos+2], words[url2_pos+2], nil, true) == 1 
                    and words[url2_pos+2] ~= words[url1_pos+2] then
                    return true
                end
            end

            data,data_size = Context:GetMsgPartData(data_size)
        end
    end

    return false
end

function Sender_bl_EK()

    local from_domain = GetFromDomain()
    if not from_domain then return false end

    local black_list = {"wijnig.nl", "reverbnationapp.com", "readwrite.us", "tatryportal.sk", "fondazioneaugustapini.it", "e.kari.com", "officeshoesnews.com", "prevc.si", "netjets.com", "newsweek-mail.com", "h1.hilton.com", "asp24.ru", "wellnessday.eu", "telekom.de", "internetaptieka.lv", "aspenInstitutece.org", "gogobufearu.hu", "thewsie.org", "go.cleverbridge.com", "quickmobile.com", "uiltrasporti.it", "magnor.no", "sztukarnia.pl", "aller.se", "mandalafestival.com", "newsletter-inesdelafressange.fr", "ces.uc.pt", "20kleague.com", "aanf.lv", "abiresearch.com", "access-group.ca", "andersonandvines.com", "apogeeits.com", "avanteducation.com", "bbc.consulting", "betterdecisions.it", "bewustmeppel.nl", "blackline.com", "bladen.nl", "bluedivingustica.it", "briefingmedia.com", "businessmanagementmails.com", "californiatechnology.org", "camperandnicholsons.com", "cards-expo.com.br", "cestujme.sk", "cityandfinancial.com", "cmp.dotmailer.co.uk", "collex.pt", "compleatsoftware.com", "core-strengths.com", "dalarnabusiness.se", "dalosovi.hu", "digitspayments.com", "duzyjobalerts.com", "dynatrace.com", "eaglecrk.com", "echidnainc.com", "ed-events.com", "e.foehn.co.uk", "e.landingtoday.ru", "emmi-nail.nl", "e-news.co.za", "enterprisetv.com.my", "envoca-training.uk", "epro-consulting.com", "feminint.se", "feriehus.no", "ferrarisboutique.it", "flexisit.com", "forestravel.com", "gainsight.com", "goglobalevents.com", "govdata-email.co.uk", "growthod.com", "healthybusinesses.co.uk", "hexacorp.com", "hotels-sale.ru", "howardlee1.com", "ikbenzomooi.nl", "imailframe.net", "impellus.com", "informa.com", "itpgsecure.com", "izooto.com", "jamaranema.com", "joinclothes.eu", "jsh-hotels.com", "knect365.com", "krais-neft.ru", "lalungavitaterapie.it", "lendit.com", "liveinternet.ru", "m16.bz", "mailer-leaders.com", "mail.giuseppezanottidesign.com", "mail.hclokomotiv.ru", "masuccihotelsrimini.it", "mdtsthlm.se", "mindtickle.com", "minirockstar.nl", "moovweb.com", "moviestore.nl", "msystechnologies.com", "myopportunity.email", "nofibayu.com", "nsslabs.com", "oasis-open.org", "objectivasoftware.co", "optimalist.nl", "ostoya.pl", "outboundassist.com", "pagbrasil.com", "pancomm.com", "paymotion.com", "pei-mail.com", "pnk.kg", "polachi.com", "postgresvision.com", "progresspartners.com", "prohreducator.com", "projectmanagementemails.com", "pr-pr.ru", "pythondigest.ru", "qubevents.com", "questevents.com.au", "quickstart.com", "r1.dotmailer-email.com", "ravedmusthaves.com", "rdpusa.co", "reedglobal.com", "rentberry.com", "roz.ru", "safeguardworld.com", "showmarkmedia.com", "sikich.com", "sixwarestech.com", "softwebsolutions.com", "stabiplan.nl", "stibosystems.com", "studiumvholandsku.sk", "tec-deutschland.de", "tegelzetshop.nl", "tele2.nl", "the-global-executive-network.com", "thesiliconreview.com", "theskillsconnection.com", "thundershirt.com", "tipalti.com", "toaberlin.com", "trafficforme.com", "training.compliancekey.net", "tribalvisionteam.com", "tribepictures.com", "unifiedpatents.com", "unija.com", "vaimo-email.com", "vertoanalytics.com", "visualartscentre.sg", "wrs.ru", "zaptechnologies.com", "club-prima.si", "enterprisesg.com", "postbeeld.com", "onwardsearch.com", "multiview.com", "itu.int", "hjarnfonden.se", "pulsesecure.net", "magazine-racines.fr", "email.kommersant.ru", "cleverdigital.com", "piwoszarnia.pl", "ikf-ai-research.com", "research-iknowfirst.com", "sikich.net", "justhype.co.uk", "teamviewer.com", "stephens.com", "vedomosti.ru", "engage.vmware.com", "bmwmotorradcampanhas.pt", "vitagenum.pl", "swedencare.se", "bevco.dk", "rcth.nl", "email.szallas.hu", "jobmail.co.za", "combonianos.pt", "dietox.com", "ntxe-news.com", "mojaobcina.si", "niik.ru", "smartling.com", "szallas.hu", "harpa.is", "captaindash.com", "ikf-ai-research.com", "souvenirdvor.ru", "mfrom", "unverified.beget.ru", "vakgarage.nl", "implebot.net", "mag2.jp", "moava.no", "hbmonique.nl", "r99umailer.ru", "srv1.zoeken.net", "test.ru", "umi-cms.ru", "wanadoo.fr", "cabelclive.ru", "admin.com", "jetenglish.ru", "oktrucks.com", "shoplo.com", "solangeballroom.ro", "xcom.ro", "pcmonteurnodig.nl", "sistemaznaniy.ru", "oxgroup.co.uk", "pogoda.spb.ru", "infolettre.com", "itargeting.ru", "purevip.com", "depsite.org.ru", "hetnet.nl", "hotell152.bysant.no", "staelduinsebos.nl", "homedefender.it", "buff.es", "heelnederlanddeelt.nl", "avernus.ru", "cbscg.ru", "junglegym.com", "admin.ru", "babysupershop.eu", "mdlnk.se", "luel.ru", "poczta.fm", "spasgrad.ru", "12gobiking.nl", "datingportal.datingfactory.com", "enterjoy-shopping.com", "huidadvieswinkel.nl", "flatsome.dev", "bagobag.fr", "lt.mailstudiomoderna.com", "newsletter.foxmovies.com", "vaimo.com", "kundenserver.de", "beka.ru", "nnovo.ru", "ledlamps.ru", "seat.it", "trekform.com", "yoursite.com", "denksport.nl", "dating-zamuzh.ru", "cards-oh.ru", "td-sanmarket.ru", "news.wip.pl", "athenashop.fr", "domfarfora.ru", "smiledrive.in", "nouin.ru", "site.ru", "ivtextil-opt.ru", "detuinmachine.nl", "geboo.nl", "abhika.it", "meo.de", "gr-shop.ru", "thehouseofmusic.nl", "keramoteka.si", "zeinahotels.com", "samsebesadovod.ru", "fpv-fly.fr", "wakacje2.chorwacja.com", "sun.advert.co.il", "panna.ru", "avyna-shop.nl", "kenmerk.nl", "bodrostbz.ru", "lampenbazaar.nl", "competitivite.gouv.fr", "dateandreport.com", "szamalk.hu", "ville-avion.fr", "asianinstitutions.com", "teaktuinhout.nl", "acorproducts.nl", "sexymailing.net", "b.com", "borsa.nl", "filtriecartine.it", "vonino.ro", "alanrori.com", "shetland.hu", "bmbullet.ru", "enviarte.mx", "abc02.octosquid.com", "biolor.fr", "medafarm.ru", "lavr.ru", "laguiadelasalud.es", "domovanje.com", "textsex.ru", "zeelandnet.nl", "reseller03.octosquid.com", "taurasfitness.ru", "co-workers.fr", "converterman.nl", "e1.quelle.ru", "boodee.fr", "banshee.nwscloud.net", "my-designer.me", "logistiekconcurrent.nl", "svetflora.ru", "moccklad.ru", "fun23.nl", "abc03.octosquid.com", "xdesign.ie", "excluso.nl", "inijsselstein.nl", "tattooland.com", "dragenaanzee.nl", "copywriter4you.it", "radhusgruppen.se", "medily.nl", "rollecate.nl", "eilandvanmaurik19.nl", "marketinggroup.hu", "mylogoped.ru", "viagginfiniti.it", "hollywoodsmile.fi", "surfbussen.nu", "weltevree.nl", "kelgin.nl", "lafeemaraboutee.fr", "homecontrolstore.nl", "slavic-jewerly.ru", "zgarapara.pl", "viphearts.ru", "blogtrottr.com", "deregahs.nl", "smartcmd04.ad.aruba.it", "fotosmart.gr", "ruspar.ru", "juliette-shop.ru", "valutec.anpdm.com", "detroitredwings.pl", "augustynzlocieniec.pl", "boneter.pl", "homahome.ir", "oceanpointtackshop.com", "trikotag-lv.ru", "manskligsakerhet.se", "alveola.hu", "spillsjappa.no", "kubuswinkel.nl", "ville-vezinlecoquet.fr", "jivilegko.ru", "xenophone.gr", "roboshop.pl", "naturogfritid.no", "zigo.nl", "stileanoleggio.it", "style.se", "podiumbike.it", "amarket-model.ru", "loco.ie", "svenskakyrkan.se", "droneland.nl", "igopost-info.ie", "ccas-rueilmalmaison.fr", "aces.rs", "news.e-leclerc.pl", "roxaneyoung.com", "wozkikrasnal.pl", "smtp-out5.jino.ru", "master-case.com", "pappatest.se", "ramatuelle.eu", "retrogame.it", "eu.mainfreight.com", "postbeeld.nl", "retetepescaresti.ro", "dmd.idg.se", "kohersen.pl", "gumball3000rally.nl", "printwear.ie", "stamparesutela.it", "bluedolphinhotel.eu", "chocolatesdirect.ie", "pietersdortu.nl", "happpy.ru", "aggeiopathia.gr", "bagz.se", "gaus.si", "physa.pl", "flamingo-shop.eu", "lampochki.ru", "relay04.otys.nl", "kadoshophebbeding.nl", "eict.de", "cogm.ru", "albamotorparts.com", "armsoptics.ru", "granclick.com.mx", "zoomus.ru", "detpsycholog.ru", "wallaboo.nl", "mobilibrianza.it", "redshop.si", "kurierstryszawski.com.pl", "napli.nazwa.pl", "flywings.sk", "totsrl.it", "interfoods.mx", "syberplace.com", "vitaminpharmacy.com", "abstrading.nl", "paulini.lt", "hotelkuracyjny.pl", "biznesrealnost.ru", "tehnoligadevice.ru", "rabotaizdoma.com", "startupireland.ie", "mobidisco.ru", "mediacenter.hu", "royalcopenhagen.jp", "clati.ru", "kuranda.eu", "hotelaurora.hu", "kraanfotografie.nl", "profi-post.org", "igotoworld.com", "ip-novosti.top", "comdis.com.pl", "neuf.fr", "saltashop.nl", "gunshies.nl", "cosmetic24.pl", "smtp-s001b.hostnordic.com", "mutations-fonctionnaires.fr", "livingston63.ru", "dieselrepairs.nl", "xpto.pt", "klimacommando.hu", "accuautoshop.nl", "anmexporegistration.com", "zakupkihelp.ru", "aum108.ru", "club-internet.fr", "orbistour.eu", "boomerang.se", "seniortoo.se", "leisner.dk", "hallali.it", "halle.se", "kreativum.se", "hobby4men.com", "anzena.pl", "agenziaeservizi.it", "lauraashleyshop.gr", "njutningsframjandet.se", "otenet.gr", "spb.gs.ru", "sendigo.com", "ammaralkhatibofficial.com", "bokasverige.se", "tanusha.msk.ru", "wojcikfashion.com", "cardiolife.se", "fiorinmaurizio.it", "agovie.fr", "saveware.eu", "paulsaarhelp.zendesk.com", "valentina.sk", "demo.com", "webshoppunte.nl", "pracownia.org.pl", "baranski.com.pl", "ksoft.nichost.ru", "syll.fr", "irynagiblett.com", "nieuwland.nl", "rczbikeshop.com", "elenabelik.biz", "ha-juweliers.nl", "coduriro.ro", "rosvesta.ru", "batsboem.nl", "concretex.pt", "mediagate.hu", "anderswel.nl", "q2shop.pt", "aigle.com", "asgaia.it", "aljevragen.nl", "stars-s.ru", "joepolish.com", "mercatodelgusto.it", "plc-peche.fr", "carparts-onlineshop.com", "yensaodonga.vn", "time4tattoo.pl", "zeltentorium.ru", "bizandsoft.ru", "velospecials.nl", "alantaggartlawfirm.com", "labottegadellanonna.it", "nika-web.ru", "babelando.pl", "sportmaat.nl", "christengemeente-immanuel.nl", "500days.ru", "so-commerce.de", "chasingtales.nl", "sorbatti.it", "oslovvssenter.no", "fajciaren.sk", "inglesina.com", "sqy.fr", "storyschool.ru", "rao-offshore.ru", "begenius.it", "fietskoffer.nl", "hoekvanholland.eu", "enaturalnie.pl", "meidanis.gr", "okjastrowie.pl", "kulturhjaltarna.se", "aa.aa", "koffiedomein.nl", "rb-x.ru", "muhlow.se", "bobobelle.nl", "coreman.jp", "stabletransit.com", "lindt.com", "antishop.fi", "cannail.jp", "digitalsatelit.ro", "inirvana.ru", "kora.pl", "biologischeslagerij.nl", "al-bohacen.hu", "geertsemaequipment.nl", "guidospedito.it", "elektrofull.pl", "smoldersschoenen.com", "drvozivota.com", "redham.ru", "alprod.ro", "feelfunky.nl", "mysensorium.ru", "localizz.fr", "inter-france.com", "akcja-dermatolog.pl", "ro03.octosquid.com", "grupaglasso.pl", "yabloki.ua", "dualsnowboardshop.nl", "bellness.sk", "husky-vakantie.nl", "optilux.pl", "maretermalebolognese.it", "objetrama.fr", "viktorvilma.se", "superpohod.ru", "jbks.ru", "lmtravel.ru", "mijnplein.nl", "adaptive-clothing.eu", "qrkonyv.hu", "acropol.gr", "puberty.ru", "eurosalt.nl", "debutorebro.se", "golguz.sk", "ledshopzutphen.nl", "nordnet.fr", "zdravimkuspechu.sk", "oilseal.com", "samara777.ru", "viscount.nl", "konsalting2.ru", "vozvodi.ru", "otrip.ir", "hobbywinkel.nl", "doremistore.com", "magicompta.fr", "raritan.com", "tardus.org", "fisiohomeassistance.it", "tinker.ro", "jahndelpest.hu", "tkjmedia.se", "nogrey.sk", "nordstrandjff.no", "smartcmd03.ad.aruba.it", "agrozavod.ru", "yourgarden.se", "mac-jeans.com", "luxstahl.ru", "hemochbastu.se", "vitaminbutiken.com", "subwoofr.com", "vojensdream.dk", "joostwest.nl", "ericambi.com", "macinfogroup.gr", "sisvend.pt", "degaleriedenhaag.nl", "themeinjection.com", "server96.hosting.reg.ru", "rosmu.ru", "replica-iphone5s.ru", "webaudytor.pl", "fratellimarchesi.it", "gospelverkstaden.se", "vp.pl", "batenburg-bevestigingstechniek.nl", "goudkuil.com", "montsecequipements.com", "dezibel.nl", "megamir.ru", "russianboracay.ru", "atelierdedrouot.fr", "eokuliare.sk", "vaubanhumanis.com", "herbes-et-traditions.fr", "excel.md", "hitcom.nl", "alanphotographie.com", "insight.travel", "apanto.se", "datingnotificatie.nl", "disotech.it", "oliodelgargano.it", "volume.nl", "majakoi.nl", "sureshot.nu", "gosport.nl", "interprom.rs", "arboliza.es", "zweedsefakkelonline.nl", "auriege.com", "blanke.nl", "vecchiabottega.it", "galeriaspa.pl", "colony.fr", "kippenhuis.nl", "novanews.nl", "easykey.uk", "ablysoft.com", "sdu.nl", "ekoryniec.com.pl", "verfwinkel.nl", "tatianabadya.ru", "dao-love.ru", "motoshock.it", "luftmiljobutiken.zendesk.com", "nanodepot.mx", "fushi.co.uk", "s16.hostia.name", "alexa-onik.de", "job123.jp", "healthnet.eu", "axxon.se", "ltuzolto.hu", "akasyaacibademdanismani.com", "aleksandrbekk.ru", "afrostore.biz", "farmaciapezzullo.it", "endurancesport.dk", "teamotep.com", "baranyavidek.hu", "outwards.nl", "saimandirnoida.in", "leadinlife.info", "pneu.ma", "konferens.nu", "kopalnia-bochnia.pl", "sanditlibri.it", "salehot.pe", "huppatam.ru", "300gp.ovh.net", "micheldestot.fr", "verdungroup.com", "newsletter.hibike.com", "news-fr.dremeleurope.com", "melayno.nl", "astonishingnails.ru", "britishshoes.fr", "debestestek.nl", "jackmurphy.ie", "kirovsport.ru", "planet.nl", "availcomp.ru", "shopkund.com", "austria.sk", "heartclinic.jp", "cadrephoto.fr", "medkey.ru", "smtpauth1.wk.se", "adventure-store.nl", "passion-confiserie.fr", "powertools.nl", "combiframe.nl", "sklep-ogrzewanie.eu", "sate-man.nl", "dentotal.ro", "nadezdasorokina.ru", "logiscenter.com", "deleukstetaartenshop.nl", "estoestele.es", "info.sispro.es", "ploneres.pl", "nico-flash.fr", "janebitel.ir", "chioskamasticha.sk", "rossmoreeng.ie", "massera.nu", "h10.ihc.ru", "zizzz.ch", "poczta.onet.pl", "handtransport.nl", "writersworld.co.uk", "press-aktuell.de", "ripani.com", "gurmart.ru", "restaurantlatortue.fr", "shedfactoryireland.ie", "o-detstve.ru", "invitel.hu", "vollmaxdistribution.ro", "glassogruppen.no", "93ru.ru", "bimix.pl", "detska-vybavicka.sk", "denieuweboekerij.nl", "scheideanstalt.de", "producersinc.jp", "h-and-i.net", "afgeprijsd.nl", "krovli.ru", "olivas.ru", "oovb.nl", "dtkcomputer.hu", "promo3000.ru", "arnoldproducts.es", "profit-studio.pl", "gafalandia.com", "dyade.de", "angrycreative.se", "fietstas.nu", "forbikes.it", "paperplanes.ro", "unisender.ru", "sumki5.ru", "bricoflor.it", "hotell108.bysant.no", "swedol.se", "ophis-dentaire.com", "hoblit-kralen.nl", "smokestory.pl", "maw-sapporo.com", "herknic.jp", "vivinforma.com", "parfumforyou.nl", "polischukigor.ru", "duebuoi.it", "ldsiberia.ru", "maler.it", "photosmurales.fr", "gag.it", "keraseeds.com", "web-music-school.fr", "healthcare.se", "citycompass.ru", "kokenkoken.nl", "girodmedical.com", "metod2014.ru", "caballoshop.nl", "geforester.ru", "area-shopping.it", "amicosvapo.it", "hvdsg.nl", "nemesi", "getalamp.it", "op.pl", "voetbalfanwinkel.nl", "trudo.nl", "bystricak.sk", "bananboardshop.ru", "tczanami.ru", "eshoes.no", "optic-city.ru", "vitstore.com", "ruedelanature.fr", "teslaelectric-eu.com", "skoro-skoro.ru", "suavinex.com", "alfa-shopping.ru", "attitudesnews.fr", "n.oxymat.com", "skate7.nl", "kunstvaginawebshop.nl", "skyelectronics.nl", "admina.sk", "shopbarcode.it", "logovostore.com", "reply.jako-o.de", "rouxa365.gr", "egeszsegderuje.hu", "ns9.hostrs.com", "karitaszveszprem.hu", "blanchon.pl", "emacer.it", "alexeybogachev.ru", "silence.com.pl", "beefirst.ru", "ricambiperauto.it", "anglomotywator.pl", "pitemedia.nl", "jfcreatief.nl", "interwellness.pl", "artwall.ru", "fitnesseverybody.com", "plastidip.it", "buttplugwebshop.nl", "maplusbelledeco.com", "eiwitdieet-online.nl", "apnagrocers.com", "cable.su", "4ideas.ro", "darkarmada.nl", "kirub.se", "teachingit.nl", "men-sangar.ru", "enterhost.ru", "mediexpo.ru", "skitotaal.nl", "176.223.126.172", "lisboastorycentre.pt", "mediss.es", "siebeljuweliers.nl", "hypersell.ru", "superparchet.ro", "sousvidetools.com", "tafelgoud.nl", "serueda.es", "droomdomein.nl", "rm59.ru", "surprisehighway.com", "location-aventure-extreme.fr", "poleznoda.ru", "deltisza.hu", "dbcgroup.ie", "dogma.info", "hotell9.bysant.no", "nolive.pt", "mtk.hu", "vodelca.nl", "grupachrobry.pl", "andywinson.com", "jansen2wielers.nl", "kodap.cz", "paolozorzanstore.it", "eglon.net", "astridentherese.nl", "server125.managedns.org", "heimann.hu", "mozaiekreizen.nl", "swankyitaly.it", "timingtools.ie", "ashburtonmeats.com.au", "organisatieburodelang.nl", "olip.it", "xlglas.nl", "cruise-life.pro", "sud-croquettes.fr", "sklepaeg.pl", "witgoedparts.nl", "abeln.nl", "seobond.ru", "reply.picanova.com", "terstal.nl", "observator24.ro", "t-sborki.ru", "tjmstores.nl", "alcovamortgage.com", "twigos.ru", "ekolog.pl", "notisend.ru", "oscarproperties.se", "petpark-news.sk", "happymainland.ru", "profuomo.com", "psdmaster.ru", "motolight.hu", "mirror-ds.ru", "kaffebrenneriet.no", "redline888.ru", "skleprubin.pl", "arfi.ru", "apple-obzor.ru", "shooos.sk", "jm500.jp", "la-beaute-chez-vous.fr", "tortpro.ru", "ucia.fr", "sitomastro.com", "acs.hr", "skilltrade.nl", "klasterzi.pl", "bakaxel.se", "pompycieplack.pl", "galderma.com", "hijabalmia.id", "4bourse.ir", "tourfile.ru.nichost.ru", "asfalt-stroi.ru", "beton2000.ru", "triptelnik.pl", "j-ed.jp", "valdeboutonne.fr", "topmaking.hu", "alleytothevalley1.com", "signall.nl", "digitalindependence.nl", "medickeforum.sk", "advancedalternativenews.com", "montres-et-plus.com", "biegpoznaniaka.com", "embryopub.gr", "dorel.eu", "megeweek.nl", "prtrend.ru", "everta.lk", "pozeraczka.pl", "rontmc.nl", "ferramentacentrale.it", "top-tun.pl", "zielonemaszyny.pl", "bellatrix.sk", "satenai.lt", "origami.ua", "3kl.ru", "lachianalea.it", "nehudeem.ru", "aps.sy", "s4.domenam.ru", "smart-accessories.ru", "umberto.pl", "grupabrowar.pl", "moksha.fr", "avenuemod.ru", "borkorzo.hu", "sygneto.pl", "reportertv.tv", "medeflyonrhone.com", "netprovod.ru", "tuby.ru", "kinheimdigitaal.nl", "bartbloemwerken.nl", "syumin.jp", "petejghea.ro", "balatoninyugalom.hu", "newsmagazine.it", "carmes-village.fr", "shopkredit.ru", "batterypack.gr", "mostostal-sa.pl", "eughoffman.lu", "comes.com.pl", "cervam.nl", "klasteris.dev", "arbreamots.fr", "osteriadelcardinale.it", "c6.hu", "occhialidasole.it", "ustinova.pro", "wijnservices.nl", "sitechco.ru", "edenstore.se", "czspacemilanofiera.com", "antakalnioterasos.lt", "autocad-master.ru", "airsus.nl", "basticom-pjuktoernooi.nl", "ouestlyonnaisprimeur.fr", "totallyscuba.nl", "jschoolfua.com", "dewederverkoper.nl", "global-energy.eu", "cp.org.pl", "agriturismovillagaia.com", "orkla.se", "educaops.eu", "none.com", "cis-info.it", "bellacom.se", "ws16.xn04.provider.nl", "igrisimpsony.ru", "netcsemege.hu", "pultek.ru", "dller.com", "fancydresscastle.co.uk", "om-market.ru", "ktph.nl", "festadellabarbera.it", "cbcppu.ie", "tehsila-nn.ru", "support81.es", "halaltec.ir", "electronauts.ge", "weyergans.de", "pookwear.nl", "passy1avenir.fr", "sibtel.ru", "joza.nl", "webshoplittlefriends.nl", "mhoshyar.ir", "autocom.lv", "apksaurus.com", "beatmakerz.ru", "heavyduty.pl", "shurshim.ru", "para.sk", "lilexa.ru", "gdiapers.se", "river-amico.ru", "colti.ru", "lojadascozinhas.com", "bcsh.fr", "all-products.nl", "dilshod-hakimov.uz", "grandway.ua", "modevakschool-coutura.nl", "freefood.it", "lupus2.multiserver.gr", "farwater.ua", "ringi.no", "wamataudio.pl", "babyboom.pl", "hhpl.in", "virago.ro", "agromoto.ru", "3dvision.com.ve", "zdorovye-zubki.ru", "parfumista.ru", "serviceassa.ro", "aermacchi.nl", "kulturbelysning.se", "cdhal.nl", "royalsafetygroup.nl", "hotelmomentpost.nl", "sadfwsf.ru", "computerkopen.nl", "jascon.in", "linksmarkt.nl", "galinatrening.ru", "akify.com", "jangoedwards.fr", "tecnorem.pt", "quetec.dk", "yoga-kundalini-cours-en-ligne.fr", "jeromedavideloi.fr", "tidningensyre.se", "icdi.ru", "mlim.it", "demolink.org", "introals.eu", "tatarek.com.pl", "neorubai.ru", "studio-luna.jp", "yachtclubverona.it", "geresteijntimmerbedrijf.nl", "pirktipigu.lt", "limburgse-koemest.nl", "zigoratsoft.com", "szptom.webd.pl", "internetmedialab.es", "bigline.nl", "dakcom.vn", "w3market.in", "red-portal.ru", "gutten.ru", "jurist-gp.ru", "unissons.fr", "reginox.com", "toenderbb.dk", "sbedirect.com", "keramos.pl", "vipdeva.ro", "ideallain.lv", "stoeckelwild.eu", "discostore.se", "newartshop.it", "monrachatdecredits.fr", "sulimo.pl", "zobacztutaj.pl", "cukierniazpasja.pl", "anderekoekmagazine.nl", "khabdesign.ru", "hotovo.sk", "bigcitybeats.de", "lakeweb.it", "kredietcoachagrifood.nl", "camvsman.ru", "lazduona.lt", "rhome.in", "bigzipper.ru", "like-to-trade.ru", "parfum-tomsk.ru", "restaurant-all54-lyon.fr", "digitech-ind.ro", "dao-trans.ru", "vse-strahovki.ru", "kabinotie.ru", "vvemanagementnh.nl", "mailserver.it", "naxosdirect.no", "perfektkonyha.hu", "farecla.hu", "orpheus-gallery.gr", "autovision.nl", "rauwrauw.nl", "marecreation.fr", "roshanwellness.nl", "ministryofpinball.com", "teamverband.nl", "camperreiswinkel.nl", "srbland.ru", "ostec.ru", "realrent.es", "meitanm.ru", "katravel.hr", "alegraorganics.com", "techdepo.ro", "htc-cs.com", "tennisotadoya.ru", "bond-shop.ru", "amlak031.ir", "alfa-tool.ru", "mellgrens.se", "barnakidz.com", "3dl.ru", "balticom.lv", "veckansgratis.se", "oiseaudeparis.fr", "organii.com", "autosportcompany.nl", "ping24.pl", "cc-creonnais.fr", "nbvv.nl", "snigdha.ru", "sevademesteacan.ro", "buytools.gr", "naturalbeauty.it", "ard-ekb.ru", "xn-----8kcimbkmb3azdgixddgt8e6h.xn--p1ai", "the1878.ie", "park72.pjtsu.com", "lajterautobonto.hu", "ingel-jobagency.eu", "lachtitepatissiere.fr", "yurytarasov.ru", "zdjeciahd.pl", "haftmarket.pl", "vmcs-group.com", "cristalida.ru", "all-porn-videos.com", "imac.pl", "barghshirazfc.com", "tdvoronov.ru", "air-techniques.fr", "aikibudo-neudorf.fr", "compuland.gr", "vilmaopt.ru", "4allsports.nl", "babor-spa.lt", "arbuzowo.ru", "server3.hostingweb.rs", "naosi.pl", "e-fitnessweb.nl", "tryggokonomi.no", "jeymaster.com", "driba.ma", "yvesmichel.org", "serveur72.heberjahiz.com", "mti-sat.hr", "travelget.ru", "svensom.se", "avto-av.ru", "asztaltanc.hu", "master-klass2012.ru", "skutecznyprogramrozwoju.pl", "tunnel-trade.ru", "isoc.rs", "miloserdie.ru", "mainstream.ua", "jewelspick.com", "next77.pl", "haazenstratenmakersbedrijf.nl", "systemeasyjoint.com", "salsabil.ru", "trendspace.ru", "mamin-journal.ru", "lesenfantsdemadagascar.com", "ieq.ro", "calsado.mn", "2x9studio.ru", "mihalitsianosmusic.gr", "starmix.nu", "clienddev.ru", "boznerfc.it", "beinbalance.ru", "medisave.eu", "villagewineryclub.nyc", "03armavir.ru", "drplaster.sk", "0-700.pl", "victoriatravel.pl", "anahitascarf.com", "giannipitta.it", "iriscc.es", "elitepulse.in", "keukenwinkelintilburg.nl", "avtospa24.ru", "stepanid.com", "ritar.com", "masop.ru", "belanews.ru", "z-sky.ru", "ural54.ru", "bef.ru", "patissiersdanslemonde.fr", "pavelomasazai.lt", "punctulpevin.ro", "mundgesund.eu", "lerockdecerise.fr", "springriver.lv", "kkzav.ru", "ricostruiamoilpaese.it", "coltelleriacollini.it", "the-shoes.ru", "bakkerbuitenleven.nl", "hobbi-smoke.ru", "ville-soa.fr", "want-child.ru", "vshpz.ru", "ahlanbeekom.com", "inspiring.travel", "ontwikkeljeverder.nl", "resorki.pl", "manamauto.lv", "americantools.se", "yogacatalog.ru", "alphadirtoffroad.com", "logo-magnit.ru", "mygoose.ru", "merca-hael.fr", "kostryukova.ru", "best4iphone.ru", "enekoktatas.hu", "viva-fitness.fr", "krasavrn.ru", "podatki-doradca.pl", "semalion.ru", "defender.pw", "kartcent.ru", "sikland.cz", "twojpodatek.com.pl", "appaman.no", "ccinews.hn", "cleaner.no", "yadex.ru", "hernadnemeti.hu", "lkm-ug.ru", "gckrytwiany.pl", "dewijdeaa.nl", "sitauto.ru", "agence-abccom.fr", "buxuskopen.nl", "ahmadkandeel.com", "rotomrent.nl", "apprendrelamusique.fr", "coloresaturo.it", "jandoktermotors.nl", "gyeregyalog.hu", "hair-pro.ru", "taxiservicedrechtsteden.nl", "coloredigitale.it", "mmsnews.org", "aspireflex.fr", "sverigeresor.se", "badiettapis.fr", "rupogoda.ru", "klokkebutikken.no", "kontaktlecas24.lv", "siards.lv", "severova-psy.ru", "muay.ru", "shop4-werkschoenen.nl", "hosters.pk", "profootball24.ru", "tin.it", "arendomat.ru", "kitajskie-planshety.ru", "futuraingrosso.it", "russia.ru", "amaispublicidade.com.br", "netfusion.si", "60gp.ovh.net", "conspecs.sg", "tortiknazakaz.ru", "mkc-service.loc", "unagency.pl", "ca-betonne-le-film.fr", "dolgolife.ru", "catharinavanmijdrecht.nl", "budu-koroleva.com", "plantenbakonline.nl", "gwardiawroclaw.pl", "mera-sp.com.pl", "savpol.pl", "inpayment.ru", "ernest-turc.fr", "ristorantealgaleone.it", "trendin.ru", "svenskaamb.se", "jeremymedia.ru", "quirumed.com", "saranka354.ru", "invazija.lt", "baikalterra.com", "worldgeneric.ru", "mumemotion.com", "kafdl.in", "mysmartdeco.nl", "ioanapielescu.ro", "hearing.jo", "jupke.com", "orsa-net.com", "comfitel.ru", "wirtualnysieradz.pl", "sweethelp.ru", "patrida.ru", "222.333", "digikabel.hu", "europe-diffusion.fr", "bollig.lu", "sro-russtroy.ru", "automotivexpert.pl", "delis.pro", "studiogrounding.it", "novintandis.ir", "joom.nl", "moonsfera.pl", "sad-lub.ru", "discus.gr", "endepo.nl", "winsun.hu", "xxlplan.ovh.net", "ysterografonews.gr", "greektaste.ro", "pgkimhrubieszow.pl", "pepitepertutti.it", "i-netcontact.nl", "obelle.fr", "e-kamini.si", "mniami.pl", "la-cense.fr", "boblennon.fr", "reply.kickz.com", "onderdelinden-horenenzien.nl", "transatlanticfitness.nl", "noosa-amsterdam.com", "burlight.nl", "glasnevinorthodontics.ie", "freshtoys.ru", "cocmotors.ro", "asfasf.com", "samaltower.kz", "forex-trading-software.ws", "kluizen.nl", "eshopgamouvaptisis.gr", "kettoslatas.hu", "abbyhotel.my", "biasicom.ro", "doitatschool.nl", "remstroiblog.ru", "o2s.vn", "serpla.pt", "karada-note.jp", "vizit.mk.ua", "algeria-sport.com", "veche-nsk.ru", "pet-online.ru", "zaggora.com", "protsenko2.ru", "naturel74.ru", "ideiasconcertadas.pt", "blk.pl", "stone-auto.ru", "ofiraso.es", "univalue.sk", "paardcare.nl", "variantuspeha.ru", "pieseautomix.ro", "food-today.ru", "4krestika.ru", "profi-scenario.ru", "narisuy-ka.ru", "tanssipuoti.fi", "brothers-company.ru", "animalfoodexpress.nl", "gallienoteca.it", "saptamanidesarcina.ro", "adirectdeals.com", "smtpcmd06.ad.aruba.it", "greenwave.nl", "biomedmo.ru", "on-linestore.ru", "titanshop.ro", "pays-langres.fr", "broker.lv", "velocentr.ru", "kokos.pro", "viartstudia.ru", "huygens.fr", "osrodekpolonez.pl", "reoxy.ru", "op4725.ru", "ludinet.fr", "racquetballsupplies.ie", "propravo.ru", "ordelmanbv.nl", "tsigenis.website", "avon.sklep.pl", "hotelamazonka.pl", "drama-sklep.pl", "allegeschenke.com", "ohmannleather.com", "areadomus.gr", "goroh.tv", "medcentrnorma.ru", "sochi-school18.ru", "service.shopotam.ru", "fispo.pl", "elephantbags.gr", "zooset.ru", "svet-duha.ru", "wlosyonline.pl", "programishka.ru", "kpp68.ru", "scampomatto.it", "bwasieradz.pl", "auto-active.ru", "dogs4walk.nl", "znakigame.ru", "al-mostachar.com", "schetvbanke.ru", "sabat.lublin.pl", "glutamina-odzywki.pl", "gsr-technology.fr", "acquistoimmobiliare.com", "nuzoli.mu", "vendecasa.eu", "minsk-samarkand.se", "moviesecrets.ru", "markom2020.no", "rent4sale.ru", "decco.ro", "genxtreme.de", "nezel.fr", "pzchiopoznan.pl", "kerkentoerisme.nl", "greenlink.com", "prima-plus.tv", "technook.ru", "coregames.nl", "fjordnansen.pl", "nicolettasipos.it", "tech-trade.ru", "virtu-desk.fr", "dotart.it", "srv2.pingpersonal.eu", "boschcarserviceheino.nl", "obeyyourbody.ru", "cameliashus.no", "pensiondafni.gr", "kraujas.lt", "top-mmog.ru", "themensclub.ru", "naturalharmony.ru", "recondo.pl", "roxin.de", "alebuduj.pl", "fitleader.ru", "dino.vc", "michelpenterman.nl", "ccleaners.ru", "marphi.ma", "varia.weterze.pl", "rydsbilglass.no", "tinnitus.hu", "gaetanimoto.it", "evenkijkenmeubelshop.nl", "recette-pancakes.fr", "hmd.it", "lab-8.ru", "archea.it", "matrasdv.ru", "rivistaslow.it", "stop-irc-bullying.eu", "olmeca-5.dvfx.ru", "press.acisport.it", "bratyger.se", "sicurezzalab.it", "hethoofdkwartierhoreca.nl", "linko-trans.ru", "fair2.org", "kartasrbije.rs", "aditisolar.in", "ahrar.ps", "lockdownproduction.ru", "norwayabroad.no", "hetn.fr", "soctime.ru", "skyland.gr", "ugolovnykodeks.ru", "mag-irk.ru", "tini.sk", "orgpros.ru", "morganline.it", "altconnect.pl", "radixco.ir", "iocucino.ru", "boj.blog.ustc.edu.cn", "volgograd-job.ru", "alekseykrayevsky.com", "allamericanpaydayloans.com", "agraris.ro", "elpulgardenintendo.es", "sunexpress.nl", "brylla-reisen.de", "mediterraneandiet.gr", "electropac.nc", "macinedeltrasimeno.it", "pereplet-sochi.ru", "myfehu.ru", "sianie45.ru", "bevela.nl", "landshaftexpert.ru", "resopharma.fr", "imenabratska.ru", "e-laborat.si", "posuda96.ru", "norskavis.no", "lagrandecoutellerie.fr", "strategiacommunications.com", "infotao.es", "boxbet.ru", "takoydesign.it", "areal-hunting.ru", "perspektiva-inva.ru", "negoziomusicale.it", "spitzbergen-reisen.ch", "strelkovadizain.ru", "sergiocapone.com", "milotanya.ru", "aleinikov.ru", "speelgoedkikabo.nl", "power.lv", "pkswalcz.pl", "parkminiatur.pl", "winkelenhorecawijzer.nl", "restaurant-7art.fr", "babanata.ru", "onoranzefunebri-italia.it", "tourisme-cambresis.fr", "monoriborut.hu", "generation.uz", "topigsnorsvin.com", "scuolanaturopatiasardegna.it", "ambasciatoritravel.it", "kormoglot.ru", "beskidmedia.pl", "presilo.pl", "justphones.nl", "akapel.com", "jeannette-cuisine.fr", "deharingkraam.nl", "jezykipodroze.pl", "psicologiasalerno.it", "vattensport.nu", "lastminuteshop.ru", "carprof.nl", "andersekborg.nu", "ahmetodabasi.com", "dujancourt-architecte.fr", "ogothic.ru", "jakienarzedzia.pl", "ligetsziget.hu", "mach.ie", "puokstes.lt", "vetenskapenshus.se", "wijnsteijn.nl", "zuiderster.nl", "ieku.nl", "mazarindesign.se", "syndromeludique.fr", "tbesz.hu", "podiumpingjum.nl", "de-bandenman.nl", "indiagovjobs.in", "medplant.ru", "lepka.kz", "charged.io", "polap.lv", "lamarana.es", "belleshoes.se", "pomocinformatyka.pl", "bilgisayar.name", "klaxon.gr", "datoriki.lv", "petanque-bruguieres.fr", "ptindru.in", "inktpatronen.nl", "ornestationmors.dk", "jum.ru", "bluejaymarketing.com", "viniciopajaro-russia.ru", "3-16.ru", "shmelle.ru", "nordeafondsmagasinet.no", "anshulsarinphotography.com", "trafic.com", "rentalstudio.it", "monokrom.fr", "creole.fr", "revistacruzada.pt", "pochtamp.ru", "mcsaka.ru", "wobble.fr", "knvvl.nl", "coccispeed.fr", "publica.ro", "agitecs.com", "b-skidka.ru", "blackorwhite.pl", "slawko.ehost.pl", "campodecriptana.info", "woravel.ru", "ay.ua", "autorally-events.nl", "qualityaustria.com.pl", "alzahraclub.ir", "getonline.ie", "news34.ru", "cateringeszkozok.hu", "farmacia-verde.it", "quintessence-community.fr", "camerahurennederland.nl", "octopas.nl", "motox.com.pl", "swaping.ru", "slf24.fr", "moskito.nl", "lashcity.ru", "visa.su", "iq-auto.gr", "amytheme.com", "stopmigraine.be", "barsprofi.ru", "nakit-m.si", "abbaye-saint-savin.fr", "feuvert.pt", "oasis-restaurant.fr", "nostalgicacalcio.it", "sugarmama.fr", "mijnsuresupply.nl", "partybox.pl", "brscarparts.nl", "carlincarlota.it", "shisha-import.nl", "tecnofree.it", "vpl.sk", "drupal.lv", "projectenbankvenray.nl", "skellefteaairport.se", "spec-nar.pl", "magazzino26.it", "domhobbyogrod.pl", "1gb.ru", "nordiskyoga.se", "boermansjuwelier.nl", "reussite-et-richesse.fr", "ichess.net", "cpanel1.ihc.ru", "autonp.ru", "titans.sk", "alledubd.com", "graciya.net", "m-case.eu", "skaaningmedia.dk", "bruceandcompany.co", "kvalitet-v.ru", "quitoque.fr", "jetbit.it", "loyolapublicschool.in", "kortingcity.nl", "vbelt.eu", "bureau-eigenwijs.nl", "targetcars.eu", "crea-tor.ru", "nlpcity.ru", "colormondays.ru", "protingareklama.lt", "karpervoordeel.nl", "maxdiary.ru", "chinawsm.com", "jcsportline.ru", "granddian.ru", "lnyanye-ryady.ru", "carlab.se", "leto2000.ru", "strelniky.sk", "saporidellarocca.it", "muwo.pl", "molduraminuto.pt", "road-bike.ru", "sievishop.fi", "hdebruijn.nl", "veneto.ua", "mrol.com.pl", "copildrag.ro", "lebaiser.ru", "adevas28.fr", "kk-automatisering.nl", "travelevents.it", "witwedding.nl", "albarokah-pesantren.com", "kaliber200volt.pl", "9191.co.jp", "servethecityrotterdam.nl", "marinesport.ie", "numero21.it", "scimitar-tvrcentre.nl", "radioamorenapoli.it", "paginevesuviane.it", "dufa.md", "big-kanalization.ru", "ortos.com.pl", "downgrade.me", "rsonlineshop.nl", "samara-treningi.ru", "commentreparer.com", "jessyss.com", "aiigabruzzo.it", "artemistudio.pl", "espaceyoung.it", "buyerpoint.it", "sensaisan.jp", "rembal.ru", "hospicehaz.hu", "kuckoovoda.hu", "maxroy.com", "christophe-durand-creations.fr", "tajekabir.ir", "hondenschoolede.nl", "ekohigiena.pl", "soundpressure.no", "agrosil.ru", "travelmart.ru", "vostok-instrument.ru", "transport.no", "fotopro24.nl", "citizensmedia.eu", "gastrotech.se", "garethmorgan.tv", "e-bookweb.nl", "wspieranierozwoju.pl", "ilovemyreadingglasses.com", "skora24.pl", "wd174.ru", "olmegateakmeubelen.nl", "tom73.hu", "trigos.nl", "e-kleidaras.gr", "prive2000.nl", "predprin.ru", "culinarysuperstore.com", "cantinhodosmimos.pt", "ladyline.nl", "cakedecor.co.uk", "cyclades-pharmacy.gr", "reklamosprekes.lt", "multisalaplanet.it", "zampol24.pl", "loisibike.fr", "dsusib.ru", "rh-partners.ru", "fundoacar.pt", "uralremdetal.ru", "optomtapochki.ru", "musthave1.ru", "stonhard.es", "nerudiy.ru", "7football.it", "booknl.nl", "anoekdevoogd.nl", "ivushka-mebel.ru", "equiday.nl", "turboru.ru", "oliverspencer.co.uk", "steklorezplus.ru", "sakhbook.ru", "netisse.fr", "luminuxcreation.com", "inecscomp.ru", "kotodom.ru", "audiometr.ru", "unipas.si", "swietneceny.pl", "eurohosta.com", "surena3d.ir", "jodo.lv", "ecoairsystem.it", "intercettazioni.eu", "1tv.pl.ua", "piscinasdesmontable.es", "cecilehalleydesfontaines.fr", "castech.ir", "visdeal.nl", "xtremesports.fi", "all4i.nl", "onemovement.com", "magazino.eu", "rapidorosso.nl", "igei.it", "animali.it", "compareenergyprices.ng", "hodinky-dolce-gabbana.eu", "rem-battalion.ru", "hercules.webd.pl", "akrifazeer.com", "boddies.nl", "nuteczka.pl", "ecopharmsrl.it", "lagrandcosmetics.pl", "webqam.fr", "promitheas2.multiserver.gr", "dealsouk.pk", "nimrah.ru", "asesoresyauditoresgdm.es", "dequoijememele.fr", "inventia.es", "sedspb.ru", "asvapbrianza.it", "hulpvanhetjaar.nl", "aqua-light.ru", "piermont-ny.gov", "clicksox.nl", "editions-solo.fr", "gts72.ru", "mtbtrail.it", "longliverocknroll.it", "delkomtech.pl", "wtmp.ru", "kudashova.ru", "fagyottvilag.hu", "jollyauto.it", "rachanaajain.com", "geokert.hu", "polistom.ru", "goji.it", "kaartenhobby.nl", "sonnoesogno.nl", "agromare.it", "opmaatpluswoning.nl", "villaklarendal.nl", "pseurotrade.sk", "aphpeugeot.nl", "viacrcovia.pl", "imac.ru", "flashissue.com", "detroitrestaurantweek.com", "photo3.ru", "jackstore.ru", "3zen.si", "millionclub.co.jp", "laticinese.it", "kvalitazamalo.sk", "caifaenza.it", "spzarszyn.strony-sanok.pl", "olympicstar.ru", "mainstaf.ru", "tractorsave.ru", "parfumuri-celebre.eu", "hadexdevelopment.pl", "colorutrecht.nl", "rfid-projects.ru", "opizze.ru", "drabinka.sk", "zozef.gr", "aguaslibres.com", "partijhal-rotterdam.nl", "mypersonaltrainer.gr", "kawaleria-ochotnicza.pl", "elmarswereld.nl", "chmuranamiare.pl", "demetra.com.mk", "paracadutistifirenze.it", "justowin.it", "stratic.es", "attica-prepaidcards.gr", "ftech.it", "ribb.ru", "kynel.ru", "f1journaal.be", "yasinnor.ir", "popkantor.tv", "ignitesolutions.ie", "bijoulia.fr", "primal-performance.fr", "bavaria24.pl", "hamper2u.my", "risicosinbeeld.nl", "alittletothewrite.com", "waterbusiness.ru", "henkfransen.nl", "pigeoncenter.ro", "nowthings.fr", "ohm-electrocare.nl", "cartaorobicapoloni.net", "egrivizilabda.hu", "adona.ro", "pro-vitamin.ru", "imigranti.ro", "buvaruszokert.hu", "lifetraining.ru", "ru-z.ru", "zyskndf.pl", "boka-boka.ru", "beck-service.eu", "perevodmsk.ru", "luboznayki.ru", "27ruejacob.fr", "meblehm.pl", "climb1.si", "startnummerfabriek.nl", "bikehotel.com", "amiibosteal.com", "alllmedia.ru", "synergia-corsi.it", "timpani.it", "grezd.ru", "trattamentosuperfici.eu", "newsletter.skipass.com", "studio-gid.ru", "kwebek.ru", "idomusic.se", "planeta-budowlana.pl", "tonyrobbinsrussia.ru", "ps-likers.ru", "allaboutbespoke.com", "sborki.ru", "plastem.com", "apexautolines.com", "miracolulplantelor.ro", "polskastancja.pl", "svietidla.sk", "parfum-lady.ru", "5ruedeseine.fr", "biodupays.fr", "siteunderconstruction.ro", "lucrin.com", "morningafter.tv", "muba.it", "elian.sk", "webtvpuglia.it", "hobabcomputer.com", "vechnurg.ru", "sunsolo.ru", "sexy4you.se", "vilagmagyarsaga.hu", "rbt.mr", "swiatlosc.pl", "financeuniverse.pl", "kwekerijonline.nl", "algizasport.com", "ipsis.nl", "openwind.jp", "iris-apart.ru", "eupt.fr", "glosmilicza.pl", "lighthousemontessori.ie", "kserownia.pl", "theabe.tv", "cwlaguna.pl", "parisianouj.gr", "bbtshop.nl", "ahojhome.pl", "al2getherfit.com", "eijlander.nl", "vila-corbeanca.ro", "kleertjesonline.nl", "xengalega.eu", "erlac.gr", "hotelmalomkert.hu", "scacco.it", "mokkishop.no", "candidat2014.fr", "eugene", "arenafortillvaxt.se", "gmss.gr", "paviljongencity.se", "cometh.ru", "medicina.ferozo.com", "fun2bulgaria.nl", "factoryprice.pl", "oci.fr", "onlinekinderkledingkopen.nl", "tobebetter.ru", "biznesda.ru", "araiconsulting.es", "onlinediscounters.nl", "creativ-point.eu", "idei-decora.ru", "pdsanvincenzo.it", "hosting02.flexyz.com", "partnerteam.eu", "tyr59.ru", "lawdocument.ru", "qsm.cat", "syscont.ro", "eletdesign.hu", "csempedoktor.hu", "hitelfelmondas.hu", "danieledanieli.it", "mirabelle.tv", "pravmolyar.ru", "socialelephant.nl", "tcdekikkers.nl", "boostercenter.ir", "wmmt.ru", "zoogiganten.se", "fashionavenue.ma", "romacheap.it", "yesdeli.fi", "lucacazzani.it", "uptosport.ru", "joshualoman.nl", "ilsuccessoviencambiando.it", "logoballshop.eu", "just-working.ru", "mynthuset.se", "ppcefekt.pl", "canali.com", "localinfo.hu", "open-zone.fr", "k-school1.nichost.ru", "elettronicabacchi.it", "vetshop.rs", "komtelkotlas.ru", "777online.ru", "autoallapotfelmeres.hu", "tvsoustons.fr", "giuseppesignorino.it", "neuron-group.ru", "broteria.pt", "primalingua.ru", "i-discount.ru", "chinamaster.ru", "dekornik.pl", "perado.pl", "hacienda.pl", "comunquemilan.it", "amuleto.hu", "hakimara.ir", "regulacontraregulam.eu", "goedkoopbeamerhuren.nl", "ditieri.it", "kartarenamotorsport.com", "oren-vesta.ru", "titano.ru", "vasie.fr", "kesy.ru", "victoriacoburg.pl", "netzhira.ru", "amaiurelizari.com", "fittarena.hu", "jogositvany1.hu", "mam-a.ru", "ialt.ie", "detali812.ru", "bestboxspring.nl", "blikmotors.ru", "ema.hr", "allureharderwijk.nl", "studiopixel.in", "hetawikurdistan.it", "studiofonkel.nl", "akademiparenting.com", "aravistrail.fr", "gruppogransi.it", "vns0161.iberstation.com", "irnashop.ir", "weightwatchers.fr", "erallis.com", "bildstudio.in.rs", "udavske.sk", "rotom.nl", "ertesites.malacodvan.hu", "h2020.lt", "vangils.nl", "gertsfeestwinkel.nl", "gronlandklima.hu", "arancom.ru", "2banoyedameshgh.ir", "news.fokusad.ro", "studyworkabroad.ru", "labibledusport.fr", "palava.co", "deiverbumchorus.it", "blinkshop.in", "gamesmasters.pl", "etrzoda.pl", "veledis.hu", "5and4.ru", "giornalismoscientifico.it", "appcleiria.pt", "vendsyssel.nu", "bpcseoh.hu", "moto-berloga.ru", "gyermekruhashop.hu", "pyrotechniki.gr", "sarafannoeradio.org", "newsletter.emp-shop.no", "kybun.ch", "conanima.ru", "twish.nl", "robertreed.me", "vairuokpats.lt", "avendanogiraldoasociados.com", "padangupartneris.lt", "lettiszalon.eu", "igrokvpoker.ru", "batsboempijnacker.nl", "irs1.dnswebhost.com", "chichome.it", "buildit.pl", "seorembo.ru", "gm2000.ro", "atphotographies.com", "kijkophvo.nl", "consumatorimarano.it", "server74.hosting.reg.ru", "nrblog.ru", "librariesigma.ro", "spire.io", "beauty-hit.ru", "goscom-vaslui.ro", "sltnet.lk", "kijanaa.ir", "universalcorp.ru", "morethanwords.fr", "salamancaaldia.es", "plugandwork.fr", "piecesplomberie.com", "maxisport.com", "bsc.global", "matrax.bg", "sige-spa.it", "ital-konditer.ru", "clean-world.ru", "restaurant-kieny.com", "servizon.ru", "carinlife.ru", "swisslineshop.nl", "primato.gr", "smi-vidnoe.ru", "alsacefreerideacademy.fr", "heleenverkerk.nl", "righettoexpress.it", "plakfoliewebshop.nl", "pro.host-fhi.net", "dacco.jp", "quomi.it", "fluedirect.co.uk", "tvoyaobuv.ru", "aritayaki.jp", "massplaza.ru", "show-ya.jp", "darvishvand.ir", "avaigo.vn", "haarstudio053.nl", "wedkarz.pro", "staros.nl", "glintinc.com", "fabiopozzati.it", "judopam.fr", "portalmanagement.ro", "5code.se", "prima.webkaravay.ru", "kristbjorg.is", "popertyfirst.co", "maltima.ru", "hanzevastverhuur.nl", "feestfirma.nl", "buscandoenmadrid.es", "cloedanglade.fr", "ampmmarketing.eu", "server64.romania-webhosting.com", "stokertje.nl", "izhmedcentr.ru", "crystalaudio.com", "icredit.ir", "green-future.ro", "midiapolis.com", "palindrome-edition.fr", "aandagt.nl", "gattonet.ga", "alabamainvestorloans.com", "dietox.pt", "accessoires-de-mariage.fr", "shared7.kuche.ir", "janbulhak.pl", "loclight.fr", "salzilloimagen.es", "pilnet.org", "kom-lab.com", "diaplasibooks.gr", "terrapi.ru", "alkor.net", "airsoftpro.nl", "conpait.it", "podologia.gr", "mazzdrav.ru", "robertmarciniak.pl", "e.rebeccataylor.com", "plesnicoctail.si", "zoloto-urala.ru", "neeq.ru", "dietox.es", "haupa.com", "arhimed-spb.ru", "nikophoto.fr", "timriordan.me", "vololiberocarnia.it", "halsingehonung.se", "vieux-garcon.fr", "smartentrepreneur.fr", "adplus.ru", "eplstad.se", "hagby.nu", "conseils-cap-patisserie.fr", "hotell222.bysant.no", "babloo.it", "spyshop.pl", "ch-charcot56.fr", "ambicom.pt", "prodima.ru", "tajgenconsul-ek.ru", "caritas.lu", "andreyvenediktov.com", "ile-rodrigues.mu", "tili-dom.ru", "presswb.ma", "galinaplus.ru", "moskovskiy27.ru", "floorschuttevaer.nl", "deltaglass.ir", "gf.ru", "canapoe.com", "trucdefoot.fr", "agenciasimobiliarias.pt", "tea-adventure.com", "ijscafeholland.nl", "vci.ru", "alicefullyalive.com", "korsa-sib.ru", "elasticstudio.fr", "attract-your-man-today.com", "veldadealer.nl", "stanicasrednyaya.ru", "sujmasinas.lv", "zakupyzpolski.nl", "horizonblue.jp", "infocity.pl", "spletnitsa.ru", "fesica.it", "arenda-spectekhniky.ru", "sandbywestern.se", "icsb.hu", "proteaminfo.nl", "submachine.pl", "madinjapan.fr", "cablestar.ru", "interbook-vrn.ru", "piazzasanpantaleo.it", "lefleavecludovic.fr", "orator2.ru", "nodak.ir", "biserlife.ru", "larmaiolo.it", "hqservice.ru", "airukradio.com", "basser.pl", "blancz.pl", "indianspices.su", "apower.ru", "formazionepnl.it", "homefitness.ru", "alzahra-chamran.ir", "anybaby.nl", "alternatifs81.fr", "skuteczneuwodzenie.com", "colorgame.ru", "kronvoda.ru", "comfort-bt.ru", "piezus.ru", "studiodurando.it", "greendrive.hu", "invest-pro.nichost.ru", "delaprt.nov.ru", "kampeerboer.nl", "enumbers.es", "farmaciasantannabrunico.it", "fond-blagoda.ru", "wp.aspodelk.fr", "kznlife.ru", "loca-villa.fr", "fensterplast.hu", "trionix.biz", "beyou-dameskleding.nl", "nfinanse.pl", "deuillabarre.fr", "itovari.ru", "watercenter.me", "petcountryshop.it", "rvsgrepen.nl", "novatron.se", "pietra-webgen.hu", "axande-sourcing.fr", "playbook.me", "minielectronica.ru", "investproperty.ph", "ezoteria.hu", "na-lab.ru", "techniqa.ir", "cdk.ru", "sarmz.ru", "cnt-plus.ru", "carptravel.pl", "dionnecommunication.fr", "biznes18.ru", "simple-mobile.ru", "crystalcave.nl", "cando.eu", "aramiz.mx", "alessiodambrosio.it", "idealklima.gr", "ekomaraton.si", "maxspa.ru", "sharefactory.nl", "cucinadocitaliana.it", "creoplay.ru", "jivoi-mir.ru", "domkonfetka.ru", "mazputneni.lv", "web.e-prawnik.pl", "hervormdoudetonge.nl", "eisygeian.gr", "karmashek-chydes.ru", "c.berito.ru", "bestfriend.com", "massovkastory.ru", "operatorivideo.it", "realitymgm.sk", "lesgameuses.eu", "latesa.it", "schoulsleiden.nl", "wbcom.in", "hairshow.si", "wills-vegan-shoes.com", "ocommande.fr", "aliceoutlet.com", "proximus-it.pl", "au-jardin-paysan.com", "creative-w.jp", "mshop.se", "undftd.jp", "o2v.ru", "pizza-mario.ru", "befam.ru", "web-environnement.fr", "seimatau.lt", "dogg.cz", "casio-lipetsk.ru", "partaharju.fi", "histoiredevapoter.fr", "4en5meiamsterdam.nl", "fcgt.mx", "lcp11.creativeon.net", "netelsklep.pl", "mos-grand.nichost.ru", "bytplast.ru", "qwe.ru", "sprawdzonakuchnia.pl", "e.infoclub.info", "biozero.cz", "zwierciadlo.pl", "artnum.com", "stareleech.nl", "duragadget.com", "tutobwim.fr", "c-okinawa.co.jp", "leadergroup.ru", "sititek.ru", "abaris.com.pl", "cesargoirle.nl", "fepicop.pt", "francecollection.fr", "arbeitsschuetzer1.timmeserver.de", "belfilm.ro", "kiryashkin.ru", "koloroweskarpetki.pl", "voet-ballen.nl", "fiets-wielen.nl", "krasnodar.23x.ru", "sinistradem.it", "ufa-arenda.ru", "zininshop.nl", "wirtschaftswunder-now.de", "podjedlami.pl", "zamowkanapki.pl", "rottner-security.ro", "vrbox.ru", "maisons-rennaises.fr", "proserclinic.es", "rustiande.ru", "bolbecvttaventure.fr", "persoonlijkehomepage.nl", "sprzetmedyczny.pl", "infonarod.ru", "epsihoterapie.ro", "hippepatronen.nl", "si.mailstudiomoderna.com", "psiholog-chelny.ru", "wikafirany.pl", "sudobalt.ru", "funplace.ie", "ccsend.net", "sanatoriumglinik.pl", "gnezdo-mall.ru", "enterprise2n.ptservidor.net", "chaponbressan.fr", "itural.ru", "veistokone.fi", "duomo.gr", "dreadshop.nl", "marketingconsultant.gr", "childrearing.jp", "gal-oltrepo.it", "ispresov.sk", "elektrozysk.pl", "agafonovstudio.ru", "serveur75.heberjahiz.com", "pribor-ohrana.ru", "domekb.ru", "finar.ru", "mobelnet.se", "olicomputer.it", "sherwoodschool.ru", "sophiarose.no", "biovasa.fi", "regalandiabylagolosina.it", "prodohodvmlm.ru", "operatorius.lt", "persian-firmware.ir", "aleia.si", "tofi.hu", "luchtplantjes.nl", "nationallighting.ie", "blog-sovet.ru", "izpatika.hu", "clinicadentaria.pt", "wildliferocks.co.uk", "server29ssd.hostx.ro", "alaabalhaddad.com", "flamilluminazione.it", "flykafeen.no", "sustrainability.nl", "menandwomenscare.nl", "ljs-creations.fr", "sator.es", "korcula.ws", "prodam.ru", "csacparma.it", "positivemaman.fr", "jaszalsoszentgyorgy.hu", "povesteauneinatiuni.ro", "gabinetrefleksoterapii.pl", "advokatsonline.ru", "extrascuola.it", "haardmaterialen.nl", "piercingmania.nl", "krasnalorto.pl", "iexist.it", "neoglory.ru", "bunkerstalin.ru", "laserartist.ru", "bluetribe.nl", "haveli.sg", "islamicstore.ru", "health-job.eu", "farmaworld.it", "borgodelgusto.it", "twinkelkidz.com", "veenpoort.nl", "eco-projects.ru", "rosato.it", "olymping.hu", "fauretrucks.fr", "hetlinnenhuis.nl", "yousuccess.ru", "japancoins.ru", "doksa.fr", "hoesjesdirect.nl", "hbtvt.fr", "isabellamore.com", "mdkradomsko.pl", "program-linia.pl", "sveikinimai24.lt", "terramagic.ru", "inter-dizain.ru", "ellenjenny.fr", "claim.it", "babydilemma.nl", "reply.em.home24.it", "traditionalproducts.gr", "copar-dev.fr", "lognes.fr", "logensrl.it", "ascendclouds.ru", "stjameshospital.hu", "veneziavision.it", "newsletter.huawei.ru", "spisiacik.sk", "cercacasaimmobiliare.it", "compadres.nl", "softpme.fr", "tiparg.ro", "pigulkiwiedzy.tv", "nexitel.pl", "zanimoboutik.re", "biznes-woman88.ru", "salonsspot.nl", "agproj.ru", "anastasiaitalmebel.ru", "alcycle.com", "gruppirock.it", "bespaaroptijd.nl", "deandereoever.nl", "muzcomp.ru", "uteserveringen.se", "biasov.pl", "kolsrud-group.com", "bvmedia.hu", "glenrich.ru", "limtrade.nl", "shopingeconom.ru", "lysvag.ru", "nikan-stroy.ru", "unareceta.com", "martiniprofessionale.it", "cchobby.dk", "moscow-graphology.ru", "woko.cz", "rosakokboken.se", "nicolinimotori.it", "esoftking.pl", "itwpenta.ru", "intopassion.com", "info.tropicalement-votre.fr", "sommaroykirke.no", "sleekdesign.fr", "artsy.pk", "kooperation-international.de", "sandrapos.nl", "littlerockstore.it", "escueladedanzapabloreyes.es", "zaislaivaikams.lt", "tuinartikeltotaal.nl", "sklep.lorin.eu", "diveshop.ru", "mojasoljica.rs", "alcafashion.nl", "pr-buzz.ru", "pro-nedvizhku.ru", "opplevsorum.no", "newatv.ru", "idn.id", "miskolcholding.hu", "ressources-formation.com", "orgrabota.ru", "vasutmodellklub.hu", "apsi.sd", "cpmpssbie.com", "afullhouse.nl", "sosped.fi", "autokamera.lt", "scena-ibm.hr", "zdravljeizprirode.hr", "mymonki.pl", "geokomora.mk", "olivomatto.it", "besshabash.ru", "cotequartiers.fr", "sossanocalcio.it", "menuiserie-ramus.fr", "post.com", "parohia.md", "mollotutto.eu", "vostok-avto74.ru", "eltim.eu", "decohobby.ru", "loffredo.eu", "sevkniga.ru", "fsdl.fr", "ristoranterapsodia.it", "veterina-tynec.eu", "euro-symbiose.fr", "lodki-motory.ru", "strigmafoto.pl", "racio.ru", "modsminecraft.ru", "lizardmedia.pl", "dallicani.it", "ante.pro", "regali.it", "dealss.gr", "zuuz.nl", "tancredi.it", "caltron.sg", "seimosteise.lt", "csireland.ie", "opowiastki.eu", "kkc.lt", "djshepherd.hu", "xn--n8jv14s8wn.jp", "theartofgallo.com", "hirethebest.ru", "pmfural.ru", "tails.se", "dansimon.co", "show-it.ru", "epublic.es", "santamelania.it", "oemparts.no", "hammaroram.se", "elektrische.nl", "praktischidealisme.nl", "axa-trading.pl", "salladsbaren.com", "ristomartino.it", "vostok-ngp.ru", "kulturawzasiegu.pl", "otkorobki.ru", "markcon.hu", "diaridiviaggievacanze.it", "elitdomareklubben.se", "kamagra-advies.nl", "solca.ro", "lekkerslim.nl", "visualgold.ru", "airsoftguns.ie", "studentskecasy.sk", "al3eyada.com", "globusspzoo.pl", "komedie.no", "sklad-man.ru", "xxid.ru", "delovoypartners.ru", "frokungen.se", "advid.pt", "fokuszpromo.hu", "shahimag.ru", "profiweboldalkeszito.eu", "adeltech.gr", "durema.nl", "tekpoint.ru", "videosurveillance-boutique.fr", "12air.ru", "vernyk.ru", "tolkuchca.ru", "ardaco.com", "autosencampers.nl", "teatrodelbeau.it", "event-media.se", "infodia.eu", "teckeldecheara.es", "ckis-ziemowit.pl", "ultra-mart.ru", "premierbus.hu", "ideabiznesa.ru", "gemalen.nl", "hello-android.ru", "monkeysports.se", "katolicka-szkola.pl", "sklep-ogrzewanie.pl", "miticavivencial.es", "hotbox.ru", "hot-mexico.ru", "perception.gr", "petitemanufacture.fr", "teploezoloto.ru", "aliciastudent.com", "antraks.pl", "lampdesigne.pl", "fa-rom.ir", "teamup.pl", "gratisverhuren.nl", "rodiradostno.ru", "mv-decor.nichost.ru", "viva.presse.fr", "aheartforwisdom.com", "gimnasztrada.hu", "polycarbonat-chelny.ru", "all-sortsdirect.co.uk", "artofwar.fr", "serv46.hostland.ru", "rousseau-automobile.fr", "passionevegan.it", "hvarertu.is", "befoot.fr", "balasa.com.pl", "cataniabeachsoccer.it", "unnik.no", "soccershop.ru", "guesti.ru", "sv1.weblx-1.net", "woomanclub.ru", "theomspace.lk", "userfactory.nl", "elephant-group.ru", "phenomen.ru", "ctrus.ru", "pu.t-com.hr", "gobbihotel.fr", "ixustrade.nl", "katastat.ru", "asmedias.fr", "myinternetbiznes.ru", "toptiti.com", "bocskay.hu", "antikvariatspb.ru", "1quality.ru", "aqua-spark.nl", "ardatov.nichost.ru", "safediving.nl", "ssba.nl", "braciolemessinesi.it", "victorromero.tv", "ellow.nl", "nodera.net", "seagateautomation.ie", "pramoleum.at", "j-fan.ru", "saynomorewebshop.nl", "evelinawidman.se", "blaumacher.eu", "tufanomaterialeelettrico.it", "stenders.hu", "ori-motivator.ru", "casema.nl", "andreykrasnobaev.ru", "nra.pl", "ccdolt.ro", "handelskantoor.de", "bijuterie-online.ro", "n-sh.ru", "jatekfarm.hu", "mylifemyrules.ru", "nirmitspaces.com", "outdoorbound.tv", "bluexplore.it", "mediashopsk.eu", "mirbbq.ru", "mueblesamerica.mx", "srv156-h-st.jino.ru", "pampuha-bulat.ru", "tankardstore.ie", "aivrnews.com", "lasquadraparis.com", "tabletapp.ir", "margreetjonker.nl", "rock-n-doc.ru", "snooker.my", "miladtorabifans.ir", "hess-linq.nl", "zarteka.hu", "creation-site-internet-lille.fr", "centrophoenix.it", "ipm.my", "trendyshop.ru", "ledest.ru", "piknikdoma.ru", "investordaily.ru", "hrforum.ua", "asortie.ro", "honki.com.pl", "iquitos.pl", "enef.rs", "agzillabeats.com", "naturalmall.ro", "apartamentosgamonedo.com", "cucinadalsud.it", "metaforiki-hampezis.gr", "uwodzenieipodryw.pl", "sellesmp.com", "archik3d.ru", "freshtilledsoil.com", "irishdeal.ie", "logopedieverdaat.nl", "engelholmsterrangryttare.se", "eventhotels.com", "valhallafestival.nl", "vps324856.ovh.net", "abiova.com", "giptronic.ro", "tahtipyora.fi", "mediaburse.ru", "credit-stories.ru", "investgdynia.pl", "webshop-analytics.pl", "profiauto.pl", "meixner.hu", "tverfish.ru", "aquahobby.gr", "dreamintim.ru", "apartmaji.eu", "teasenz.com", "honda.hu", "nayralaise.it", "dozatorapa.ro", "activeswimwear.nl", "susu.ac.ru", "alhamadfam.com", "zurschmitte.nl", "no-ice.nl", "alisonstrials.ro", "jaimerigoler.fr", "japan-cosmetics.ru", "les3ours-mobilier-creche.fr", "vsopbrands.pl", "jessika-atelier.nl", "info.bumbac100.ro", "majorpro.ru", "puertodeportivogijon.es", "aquamania.ru", "gulapressan.is", "hotelkentriccione.it", "magalidemaistre.it", "frel.pl", "acehomoeopathy.in", "itvist.ru", "a3dm-magazine.com", "hausdorfer.eu", "kancelaria-finansowa.biz", "goldwallet.ru", "promotion-quarre-morvan.fr", "satplus.gr", "thebeautyinsider.tv", "sklepogrodniczy.pl", "shape-me.se", "almaswallart.com", "sprintika.ru", "nebo.hr", "vitorlasberles.hu", "webdomus.net", "penelopelingerie.fr", "spnowerybie.pl", "okna-balkony-moskva.ru", "green-street.ru", "loizoshouse.gr", "raparoshoes.it", "kartatalanta.ru", "comunilog.com", "stgiethoorn.nl", "energiemedical.fr", "otodokekun.jp", "lec.ie", "tyr66.ru", "geniusmarketing.me", "webinnova.it", "incompliance.fr", "amedelan.eu", "narodnapokladnica.sk", "finderz.in", "parking.biz.pl", "trol.pl", "babyboefjes.nl", "bestfits.ru", "musicorama.tv", "wildtrail.ru", "motivator.sk", "stylfm.gr", "wroclaw2016.pl", "paritetweb.ru", "absa.com.pt", "olaline.ru", "conceptory.tv", "allafolsom.ru", "brykandmore.pl", "elflearning.jp", "mizbanco.com", "manai.it", "solobonsairoma.it", "b-bars.ru", "sysservice.ru", "1yoga.tv", "karelia-life.ru", "frf-ajf.ro", "lumentron.eu", "davincikids.es", "thegraffitiguyz.com", "sh-online.nl", "interflex-blokhutten.nl", "websrl.smtp3.net", "gardesmash.com", "ls3.globehosting.net", "cucumber.kz", "catalog.hr", "kenigvision.ru", "tooralamoot.ir", "passion-beagle.fr", "laparisboutique.com", "kerstoplandgoedkeukenhof.nl", "conference-service.ru", "balearic.ru", "bead-it.nl", "slorenzo.it", "sever33.ru", "brendbonus.ru", "aleyu.ru", "nspower.ru", "naszawioska.pl", "resines-composites-direct.fr", "papercraft.gr", "linkonmobile.ru", "notariusze-torun.pl", "califarulalb.ro", "freedomblog.co", "teampro.nl", "inessport.pl", "harrys-boutique.fr", "lescobrasidf.fr", "nems-et-caillettes.fr", "metpromko.ru", "s8.webindex.ro", "101lovesecret.ru", "kitaevat.ru", "sitedish.nl", "boccadamo.com", "librariabizantina.ro", "grafdartagnan.kz", "otwarteklatki.pl", "bq-inc.jp", "server1.heuvelman.cloud.shockmedia.nl", "mzxglobal.pl", "clarussecure.eu", "be-together.ru", "tk-bagira.ru", "voisine.fr", "szklopol.eu", "steamgiftcard.ir", "gamesidestory.com", "the-disq.ru", "agnex.pl", "24domstroy.ru", "artworksblv.com", "cattery-makandra.nl", "budowlany24h.pl", "zao-ant.ru", "riksteatern.se", "broodjes2day.nl", "sunburstguitars.it", "icomera.com", "banku-naujienos.lt", "drukkerij-knoef.nl", "assokappa.it", "hdtvcontent.ru", "watco.co.uk", "verorama.gr", "newswire.ms", "baby-dutch.nl", "starrysky.fr", "faustomoda.it", "shirtvriendjes.nl", "mebul.ru", "b-autoclaaf.nl", "wiosna.org.pl", "babyhearts.jp", "topicrem.ru", "milqart.fr", "adamczyk-law.pl", "exta.club", "slavonska-kosarica.hr", "morogenoe.ru", "adorcenter.eu", "almapharm.ru", "autoport.pl", "artmusica.ru", "almbur.ru", "yngmedia.com", "krasatvoya.ru", "educum.nl", "educoporti.es", "zinsfrei.de", "tattooprime.eu", "ostium.pt", "l-pily.ru", "paris-dawah.fr", "modgid.ru", "al-abaya.com", "qspproducts.com", "first-limousine.com", "geffenproducts.nl", "flint.pt", "burdanet.ru", "penninkx.nl", "econokit.fr", "artzych-stone.com.pl", "kayakcommunication.fr", "lemonshop.it", "skylive.ru", "coffeeisland.gr", "atbbank.ru", "kraso.de", "urbancanyons.tv", "kolosvet.ru", "smartsocialmedia.fr", "chronopub.ma", "agro-sk.ru", "viveroscamaratoledo.com", "snowboardpro.ro", "stageimage.fr", "helmutrauch.it", "maastrichtbusinessplaza.nl", "produsesanatoase.ro", "takioki.ru", "magiaesboszorkanysag.hu", "pack.ly", "profitinweb.ru", "zonnet.nl", "charlottephinney.com", "prilleven.nl", "pasagair.ro", "signomat.pl", "politietest.nl", "ck.t-com.hr", "mediaporras.com", "legrenierdorely.fr", "lifecoachtanfolyam.hu", "123vaikai.lt", "newsletter-muenchen.de", "pavgeo.kz", "museeduvinbordeaux.com", "osmo.nu", "milaneza.pt", "top-t-trans.ru", "opencafe.jp", "flatdist.ru", "smmlike.ru", "budownictwob2b.pl", "insat.ru", "castings.tn", "bailacd.fr", "bort-ok.ru", "faumcs.pl", "federconvenzione.it", "podolsklogos.ru", "studiya.ru", "ferlippo.it", "ortuzzi.ru", "teaeapae.gr", "wiseenglish.hu", "marcllado.es", "alviale.com", "sprositeivanova.ru", "amoraz.no", "akakristianto.com", "trattoriatoscanadaluigi.it", "aleconcept.com", "formazionespa.it", "aldehwi.com", "feelgoodies.nl", "reclamebureauram.nl", "vip4group.ru", "lumispirit.no", "cspinternational.it", "vlkova.sk", "raidactions-photos.fr", "eurokangas.fi", "myfacade.ru", "probistiens.ru", "ronkbutor2000.hu", "elkraft.no", "miroras.hr", "stadsherstelwoerden.nl", "sadponovomu.ru", "badcare.nl", "ecamp.ro", "happy-gift.ru", "adatine.lt", "lafeuilledor.eu", "nexelo.pl", "dierendoktersshop.nl", "obag.eu", "bidakas-toys.gr", "katavuprcom.ru", "mlfr.ru", "portridge.uk", "musikmedel.se", "gyvenimoguru.lt", "comex.wroc.pl", "direktx.hu", "hs-system.pl", "masped.hu", "curacaofreemovers.nl", "irpol.pl", "tolnalev.hu", "reggaelive.eu", "kravter.pl", "subarumir.ru", "reviziemercedes.ro", "portalazamericaazbox.tv", "otta.no", "teploblock.ru", "multivarka-klub.ru", "corpo.si", "okna-norilska.ru", "web4you.pro", "saysource.it", "pixers.ru", "voyoo.fr", "ma-mode.com", "artgallery-lev.ru", "poisson-jaune.fr", "newsletter.glossybox.com", "greatgraphics.se", "albannegollari.com", "390rub.ru", "pureconferences.pl", "tractoracademie.nl", "oxido.pl", "zitzakkenstore.nl", "inva-kolesnica.ru", "tortytorty.pl", "renderedtext.com", "carlowood.com", "techno-style.ru", "nostyle.jp", "alessandronaccarato.it", "involve.eu", "nordkapp.it", "rimonim.ru", "pgpasociados.es", "materialesdeconstruccion.eu", "creosaveur.fr", "daniloamoruso.it", "vughtsmuseum.nl", "asei-equitazione.it", "glutera.id", "yogin.ru", "poptents.eu", "hot-maldives.ru", "flymir.ru", "alyasheva.ru", "aguamarinablog.com", "mairie-fronton.fr", "chelalp.ru", "bouwbedrijfvosman.nl", "secteurpastoraldelyvette.fr", "exploitation.tv", "e-butydladzieci.pl", "minecraft-hacks.eu", "burenie-tosno.ru", "ouvrirunmagasin.fr", "rgo-chistopol.ru", "jean-gaborit.com", "casadibianca.nl", "korvet-stanki.ru", "online-fengshui.ru", "ipadapplications.it", "sistema-pro.ru", "discovertuscany.com", "suvenir54.ru", "interpumps.ru", "ubiquid.es", "slumbersac.fr", "aklinik.sk", "vipmodaitaly.ru", "wydawnictwokobiece.pl", "ttteam.ir", "sos.frankwards.ro", "coelhouse.nl", "ghanaati41.ir", "cssegito.hu", "alexanderquiroga.com", "wijnhuisbest.nl", "adminpedia.ro", "tdbmk.ru", "alkodesign.ru", "jibdoor.ru", "speedcook.pl", "poistovne.sk", "beauxparents.fr", "organicdesigner.me", "marineworld.gr", "white-roads.com", "turism.ws", "gerduva.lt", "e-sintages.gr", "a.com", "udrugazvono.hr", "airshipcurator.com", "politykawsieci.pl", "tothetopis.nl", "richteampro.ru", "dalio.it", "madlilies.nl", "conectoo.ro", "lunnyikalendar.ru", "alexetxea.it", "tixx.lt", "vertrekdirect.nl", "larepubliquedesenfants.eu", "kondratoff.ru", "hookah.softintergroup.ru", "aniesbrand.pl", "budgetplant.nl", "antiga.ru", "host32.fptdata.vn", "storvik.nl", "gatewayit.co", "ovl-med.ru", "fillmoreharvard.tv", "sunfish.no", "iqhost.ru", "pioner-k.ru", "delarom.fr", "banditsagor.se", "i-shkoda.ru", "server7.servera.info", "livas-fashion.nl", "luxury-furniture.ru", "oxyneo.com", "gratistrafik.nu", "gianottenprintedmedia.nl", "12-346.com", "zasypianko.pl", "cedaspa.it", "zhenskiiclub.ru", "nezhnaya-odezhda.ru", "badweather.ru", "alisplayground.com", "gardaochrona.pl", "gdanskiyzp.ru", "trasformazionesociale.it", "zwemmenenzo.nl", "kate.hostnet.nl", "eeths.gr", "makita-9910.ru", "artelioni.pl", "jelektro.ru", "wpfokus.se", "portionpack.be", "livesocial.it", "greenwalls.ro", "infomixx.ru", "baucentr.ru", "olmebygden.se", "magga.it", "speedometerofficial.com", "utopia.ps", "idfr.net", "chemphysics.ru", "gipszkarton-shop.hu", "mmtnews.it", "zwrotpodatkuniemcy.pl", "handecor.in", "tradeworks.io", "paul-christophe.gr", "versatel.nl", "safeko.ru", "tillmobil.se", "terra8.it", "eandy.ru", "rankmyhouse.nl", "tafeltenniswebshop.nl", "andoburg.com", "rhinoroofracks.co", "xterior.nl", "ajtelecombd.com", "online-diagnos.ru", "exiterra.ru", "especiasyletras.es", "biurobrzeska.pl", "badsi.ro", "kop.is", "libreriadistoria.it", "ville-tourcoing.fr", "art-teacher.ru", "skala-cafe.ru", "server2.caymandns.com", "divatorakuzlete.hu", "mytouzla.gr", "medline.pl", "apkstars.ir", "blpro.hu", "media-street.co.uk", "avilight.ru", "tools.it-ernity.nl", "digishots.pl", "ru123.ru", "roboitalia.com", "caoracla.ie", "paranoiac.ru", "ahoraingles.com", "qodo.biz", "fredani.com", "cccom.fr", "prezikai.lt", "targowy.com", "kupongid.ru", "pinkzebra.si", "economicsguide.me", "kvartz-bor.ru", "filouphone.fr", "easygrow.no", "dienst-en-zo.nl", "portugalproperty.ru", "panelhost.pl", "coedil99.it", "imuzyczny.pl", "mandala.ro", "consultagiovani.it", "allodium.eu", "le-managemental.fr", "climbing247.com", "cactusoase.nl", "dishadirect.in", "basicmovement.hu", "kpnplanet.nl", "kostamjapan.jp", "like123.com", "hoesch.de", "vanzorg.nl", "romafix.ru", "edyand.ro", "deviatichi.ru", "animal.se", "tm-26.tv", "imedcenter.ru", "timeleader.ru", "neo-xylokastro.gr", "bestpriceparts.gr", "adrenalin.ru", "stroydelta.ru", "kelvin.hu", "trigliceridiecolesterolo.it", "nybergs.se", "rbvotkinsk.ru", "x-wing.pl", "loureiro.fr", "yakovlev.pro", "sklepbrugi.pl", "kastilla.es", "aallaa.ru", "avei.lt", "volociki.ru", "discounderground.pl", "defibisca.fr", "akheradmand.com", "kamrad.ru", "oltreverso.com", "centrofm.lt", "ditcom.nl", "rockout.pro", "interclubungheria.hu", "mordick.com", "podruzhkanevesti.ru", "sg.booking.com", "vehiculefarapilot.ro", "araujomesquita.pt", "lilleba.no", "galoshi.ru", "terrasport.ro", "vihan.vn", "pinasse.fr", "5apl.ru", "balzerfish.nichost.ru", "babymontessori.fr", "omovies.it", "byfarma.it", "ttt.ru", "protrening.sk", "mrcap.ru", "rocker.mx", "het-heerenhuys.nl", "infopusk.ru", "ckatt.ru", "bpsplus.ru", "arabecoloquial.com", "24qq.ru", "cnst.vn", "allfitnessfactory.net", "alaminuut.com", "uneimagesurlemur.fr", "pixxio.eyepinnews.com", "lasertagincentro.it", "bestlanding.ru", "pokupaemstok.ru", "meerdanhelder.nu", "spellucci.it", "msoh2014.ru", "bestchampagne.fr", "staredobremexiko.sk", "sbor-trav.ru", "telttamaailma.fi", "santexpomosh.ru", "graciebarra.se", "ventaygestiondefincascmsl.es", "kortingpakkers.nl", "egmonthm.no", "ad.il24.net", "makelaaronline.nl", "rubberry.ru", "k9lis.ru", "ema-elektro.sk", "askm.ir", "staragency.ro", "hamono.pl", "gemerland.sk", "kazachia-lavka.ru", "officegalaxy.ro", "siteklv.ru", "prohibita.pl", "maiortek.it", "stucadoor-hoofddorp.nl", "llantasenventa.mx", "noreplay.ru", "redbra.in", "bob.spletna-postaja.com", "linkmoletu.eu", "matic2.it", "alex-kurteev.ru", "hopitaltrend.fr", "pluto.ignitionserver.net", "vm5875.seewebcloud.it", "creasource.org", "pilotshop.nyc", "scribblers.ru", "2best.ro", "anticoborgosanlorenzo.it", "support.com", "jobstop.ru", "ternit-group.hu", "jupiter-travel.ru", "26detsad.ru", "unverified.lite-host.in", "climbshop.pl", "stan-ok.pro", "2hills.nl", "cyclingitaly.eu", "viteksa.lv", "outnews.ru", "kniecare.nl", "ukrn.com.ua", "codesign-web.fr", "inkivaarikauppa.fi", "mscake.ru", "womankaleidoscope.ru", "kraftmedia.no", "virtualcom.hu", "monsawa.es", "webtvconversano.it", "olesyakuklina.ru", "vip-fashions.ru", "infodesign.ru", "healthyskin.ph", "open-xchange.com", "jersey53.se", "miro-vesely.sk", "dbr-bv.nl", "gdite.ws", "kennew.it", "babyzzz.ru", "carlesrever.com", "irkmama.ru", "reviver.io", "superlekker.es", "clubfamilyhotel.it", "sport-gear.kz", "encipher.it", "vzakroma.ru", "funnyvideos.tv", "lekker.pl", "kontur78.ru", "netlink24.pl", "psi-faktor.ru", "copimatica.pt", "willsoor.lt", "rednsk.ru", "viudademanuelvicente.es", "online-piano.eu", "wafin.sa", "vip.sklep.pl", "iopossoiosono.it", "zecouillon.fr", "tangibiliemozioni.it", "capital-anapa.ru", "verschuur.nl", "krushifm.lk", "bx2.luxurygadgets.1r381.spectrum.myjino.ru", "operaslovakia.sk", "vamshtorka.ru", "valueofdesign.nl", "vicenzaipasvi.it", "regalowebdiensten.nl", "echevarria.fr", "rebweb.li", "nos.vc", "maxxparts.gr", "stao.ir", "sacastar.com", "buldog.hr", "stoof-online.nl", "dpm.la", "livebmx.ru", "nonnaonline.it", "qmed.ngo", "gbplange.es", "fundita.ro", "svenskahockeyskolan.se", "vuoksa.ru", "labdotnet.ru", "gardenbio.ro", "centrulheidi.ro", "selros.ru", "allvoda.ru", "gharehbolagh.ir", "myfashioncity.ru", "paradkolyasok.ru", "unikkal.lv", "velodrome.nu", "hotspring.be", "aconautocross.nl", "albaytresort.com", "p-poverenny.ru", "stock-center.pl", "hochuposudu.ru", "caseincantate.it", "inspirona.ru", "shinka178.ru", "melatidua.nl", "kamonhus.hu", "it-hour.fr", "amo-sports.com", "ikron.hu", "brezova.sk", "mohrjam.ir", "koopmijnmotorhome.nl", "earnwith.me", "newbyteas.nl", "e-d-w.gr", "spl49.hosting.reg.ru", "distribution.cision.com", "ilyb.nl", "cvanderhoek.nl", "amac.nl", "4ili.ru", "eprint.nl", "wishpel-bloempotten.nl", "pksleczyca.pl", "hotelstellaalpina.it", "barcza.hu", "webtailor.pl", "tangramverona.it", "spamenmoins.com", "fleurclassic.ru", "ufcw.ca", "3rent.ru", "artpilot.ru", "itcron.ru", "aidahdesigns.com", "vinoforumstore.com", "dompetroff.fr", "svmaxima.ru", "juve-news.it", "avventura.hu", "nabchelny.com", "altoadigeinnovazione.it", "daneshamoz.ir", "hide-hide.ru", "sfera34.ru", "pdformia.it", "legion27.ru", "dcm-info.com", "ecoloft.ru", "dialogcampus.hu", "izanagiworks.jp", "vz.t-com.hr", "mitsubishi-motors.si", "musiclife.pl", "mailengine.nl", "rhone-ventoux.fr", "alvecchiotagliere.it", "anip.fr", "termy-mszczonow.eu", "przykladowecv.eu", "krby-rady.sk", "ankaracheckup.com", "csotipati.hu", "giaonhanvantai.vn", "memorial-verdun.fr", "km20.ru", "bikepont.hu", "akesifarms.com", "akratech.it", "pro-modo.it", "mtzalkatresz-webaruhaz.hu", "aguademarmuebles.com", "kassistanceconseil.fr", "socshop.ru", "trinit.sk", "myinspect.ru", "hortpress.com", "green-tehnika.ru", "collum.se", "enfermeriarespira.es", "specspb.ru", "teahaven.ru", "rolluikopmaat.nl", "abt-sportsline.de", "musicalaurentius.nl", "loire-aventure.fr", "guk-elets.ru", "oxygenpizza.hu", "like-eat.ru", "amber-magnets.ru", "interkultur.com", "oscarherreroediciones.es", "al-meem.com", "prolocovietrisulmare.it", "speceodkasy.pl", "studioreklamybm.pl", "yo-kino.ru", "venditaingrossobigiotteria.it", "teleservizi.it", "massimotartaglia.it", "cliff-guild.ru", "scdizajn.com", "android-travel.ru", "totalmedia.md", "marketinvest.pl", "northseatournament.nl", "printmemo.lt", "tcline-irk.ru", "blackmarketing.ru", "lejeanmouloud.fr", "excelsiorpesaro.it", "soligostore.it", "oxtools.nl", "lesce.it", "expovalve.it", "mrpc.se", "jotnet.pl", "aoirrb.ru", "scoala-de-fotografie.ro", "easy2cake.com", "itprofessionalacademy.in", "tsdyut.ru", "bekendenederlandersnaakt.nl", "wierook.nl", "fytotrade.nl", "euromapconsult.ro", "maxsignorello.it", "aliensandinstruments.com", "kollevold.no", "v16.valuehost.ru", "przenikaniekultur.pl", "imedsnab.ru", "slevy4u.cz", "rossco.vg", "himkonvers.ru", "ippoz.pl", "stepbaas.nl", "paydayloanaffiliate.com", "rabattert.no", "publicpolicy.ie", "drgiorgini.com", "pugachevskoevremya.ru", "joomla.ru", "uhho.ru", "businesselements.eu", "bender.nl", "inreal.realat.lv", "indiaplantation.in", "spbimpulse.ru", "shahrejafang.ir", "papertalk.ng", "capoeiraangola.se", "marine-hedgehog.ru", "kartarosta.ru", "domacepotreby.eu", "vip.hr", "meipos.nl", "electri-city.gr", "gleco.nl", "logixglobal.com", "blinddesign.nl", "onlinezoo.si", "toysavers.nl", "techman.it", "e-act.nl", "xktattoo.ru", "zurmx.com", "fitnesspride.ru", "alexswebstore.com", "centersun.ru", "bukbmc.ru", "2dgame.ru", "ratedx.com.au", "ssm-invest.ru", "ageta.hu", "audra.lt", "cas.tn", "mailhandler.ru", "osppuck.pl", "fact-finder.com", "tipware.de", "webstep.info", "euroitaliapet.it", "mdprint.ru", "inazzio-tours.fr", "iliakos-solarstar.gr", "academiadeltango.eu", "carducci76.it", "tourlearn.ru", "subaruparts.ru", "decimaofficialstore.it", "swedenbikeexpo.se", "camerashop24.nl", "aquaserv.ro", "vectorexpo.ru", "zivaci.eu", "spyexpert.ro", "vamvakakis.gr", "morgiardini.it", "adnetpolska.pl", "skybum.no", "cine-asie.fr", "vogelnet.nl", "fensterbistrita.ro", "nowaelektro.pl", "livemaths.ie", "scrapcollection.es", "simplymagazine.ru", "cambridgeexams.pk", "tommot.hu", "toegangshop.nl", "goplus.es", "poliday.pl", "isgc.fr", "energielabel-drenthe.nl", "ecdo.pl", "rkruf.ru", "medecin-gay-friendly.fr", "familytour.pl", "ideal-line.com", "crowdcredit.net", "kushaite-na-zdorovie.ru", "mfore.fi", "totalpartyproducts.nl", "rubbici.it", "q-das.fr", "poultrylight.ru", "ujlendulet.hu", "spominski-kovanci.si", "idro.ie", "womprat", "c2i.net", "aston-druk.pl", "tosclavgiur.it", "iespejukarte.lv", "elettrixweb.it", "folinki.nl", "adheprint.fr", "maxarnold.me", "dkt.kiev.ua", "steva.hu", "jeanssymphony.ru", "doornekamp.nl", "e-optyk24.eu", "guarnicioneriaonline.es", "larhumeriedantoine.fr", "isel.com", "thymishome.gr", "mojmaznacik.sk", "italvinus.it", "bakkendebakkers.nl", "viscount.kr", "hetpinpoint.nl", "sivana.nl", "kapten-son.com", "promosportvallibresciane.it", "alekz.ru", "baiyok.nl", "2pelikana.ru", "oliviers-co.dk", "templus.se", "confartigianatosenese.it", "hronolab.com", "partnjorki.ru", "shoppinghouse.pk", "thebbqfactory.nl", "acp-online.it", "rhangelxs.ru", "achturda.ro", "rb-media.ru", "net-news.ir", "pullup.tv", "michaeltapper.se", "pok-ter.pl", "balira-new.ru", "avontroitsk.ru", "pr.hu", "alfa-trening.ru", "dan.ru", "systemyalarmowe.pl", "ninjaturtles.ru", "svedernikov.ru", "e-monitorizareflota.ro", "solopiante.it", "inzynieriamarketingu.pl", "7715400.ru", "bo-studio.ro", "volt-spb.ru", "barteljo.nl", "onhairdiffusionfrance.fr", "quat-rues.com", "anversa.com", "afodraszat.hu", "mommycare-russia.ru", "btours.co", "wineandexcellence.eu", "tonerhuset.se", "seltron.si", "adatyne.lt", "lavea.pl", "cucinariciclona.it", "izolexpert.ru", "designmeubelenstyle.nl", "grupojham.mx", "kbe-master.ru", "leggimionline.it", "cafekonkur.ir", "kissuomo.it", "parkandgo.co.uk", "herbnet.ir", "adacademy.ro", "szumisie.pl", "hot-emirates.ru", "ostrovhobby.ru", "tonic.lu", "golitzyn.com", "malachowski.pl", "primosoft.ru", "site.com", "daszk.hu", "chopstickx.nl", "goswamibooks.ru", "dubinski.ru", "riwaboating.nl", "rubazis.ru", "ormeoutlet.it", "pizzasi-ivrea.it", "lada-print.ru", "cafegoos.nl", "tietheknots.hk", "flairfood.nl", "apex.com", "vh14.sweb.ru", "ecostar.nl", "treningi.me", "jatme.jp", "maxmf.nl", "vin-bordeaux-fournial-62.fr", "uncle-l.ru", "quovadis-gemert.nl", "wallcolors.pl", "activemailer.pro", "bestmassage.fr", "hondoshotel.gr", "tecnichenuove.com", "cnsp.es", "axxl.jp", "aisabruzzo.it", "prokonpack-webshop.nl", "akkupmakina.com", "testedruns.ru", "jasienica24.pl", "rtck.pl", "munet.mx", "impartnow.ru", "slyszymy.pl", "sirkoonline.hu", "cacao-lab.it", "osnastkapro.ru", "sms5gor.ru", "waterlib.ir", "photorecepty.ru", "wetsklep.pl", "ideadnya.ru", "aemotion.com", "consetrus.ru", "invamade.kz", "sport-trening.ru", "foodkitchen.nl", "vanzarianimale.ro", "albrittonday.com", "klusidee.nl", "ratravelling.ru", "christophemasse.fr", "shirataki.ru", "mcsunweb.nl", "sushielite.ru", "magazinulcupiese.ro", "lunifera.ru", "biamaith.ie", "varkens.nl", "soundshop.si", "monamoon.es", "gzkodeks.ru", "herzwild.com", "pressence.com.pl", "elfdecaemer.nl", "udig.tv", "lamoureale.fr", "hsaracing.eu", "fotoplastikon.art.pl", "comment-apprendre-le-chinois.fr", "station191.com", "front.ru", "nn-skpartner.ru", "nordynski.pl", "packandthings.es", "club88.eu", "moywindows.ru", "torpol.no", "bonyszkoleniowe.pl", "nsg-life.ru", "iliochrom.gr", "definancieleorde.nl", "profexonline.pl", "web-monolit.ru", "thardevooruit.nl", "wijnhuisweert.nl", "alalsarchive.com", "bemasport.pl", "shespot.nl", "coredev.ph", "ekgroup.pl", "radicchiodoro.it", "lesnik1.ru", "hafjellhotel.com", "campigliowrooom.it", "migrena.rs", "rustaagh.nl", "intsg.ru", "chtts.ru", "balfala.pl", "queencyfashionmode.fr", "fotomurales.es", "mirstereofoto.ru", "aceinnavative.in", "vfc.com", "iprofumatori.it", "oooviko.ru", "equip-pro.fr", "superlogotip.ru", "mescomp.pl", "orienter.hu", "dostavkavann.ru", "jacobboer.nl", "garage-letellier.fr", "shogun.nl", "orenmilo.ru", "larselstad.no", "barncox.fr", "harriervrazbor.ru", "newsletter.emp.de", "hctbv.nl", "x2capital.ru", "zfpgroup.cz", "librairie-classique.fr", "pellet-asc.fr", "groupino.it", "woon-discounter.nl", "uni-t.fr", "nauticamare.it", "itineducation.ru", "publicom.lu", "jm-p.nl", "adamequipment.co.uk", "leborsedielisa.it", "gaganews.ru", "kursograd.com", "literun.ru", "eastconsulting.it", "aranysarkanypatika.hu", "stenders.ch", "lakascenterbt.hu", "hittube.ru", "interesimir.ru", "f-o-u-r.com", "een-bro.nl", "majorden.com", "koni.gr", "thanh-binh.com", "brickshop.it", "mobil-tartozekok.hu", "huisdierzaak.nl", "linde-hydraulics.com", "caop.nl", "ougiaina.jp", "sileplaisirmetaitcompte.fr", "divingblueworld.it", "hastbiten.se", "ecotech.com.ro", "ooovirt.ru", "rzhevkabread.ru", "carwashleeuwarden.nl", "pastelmsk.ru", "onlinestore.it", "service.but-news.fr", "xenon-72.ru", "nnb-service.ru", "tuinkussengigant.nl", "triathlontoulteam.fr", "metall-sachverstaendiger.de", "ipistacchio.it", "rexbo.nl", "tsproducts.nl", "kleinebolletjes.nl", "osaca.nl", "motocam.it", "zbehy.sk", "dietox.it", "boki.fr", "dlakieszeni.pl", "ahvenisto.fi", "itaksi.ru", "coolegem.nl", "reforma.pk", "grawerolkusz.pl", "capacite.se", "bluegreen.nl", "zootrofia.gr", "b.hu", "korelcoon.ru", "mylubov.ru", "conventusmedia.se", "radiopobeda.ru", "debeheermakelaar.nl", "friendlyfoodshop.pl", "bali-toko.de", "ozds-nn.ru", "preppers.se", "zerog2.jp", "davron.fr", "smtp.mx3.infracom.nl", "tidm.ru", "lentica.pl", "arbeiter-zimmer.com", "bazzara.it", "petrovic.co", "milieufocus.nl", "turbigo-gourmandises.fr", "ionion.com", "erond.ir", "arhsvoboda.ru", "domy-mieszkania-dzialki.pl", "habitatsolutions.eu", "glosz.hu", "lider-nv.ru", "creomaster.ru", "psychoanalyst.tv", "dongelek.nl", "gxsolutions.eu", "brigitabrigita.lt", "jocando.it", "ego-yoga.com", "datoavisos.pe", "hotelericevalletrapani.it", "masevents.ru", "flgaspar.pt", "kultivera.com", "enigma-webdesign.nl", "nfo.nu", "spb-kites.ru", "espaces-paysagers.fr", "sundaynightsyndrome.fr", "businessclass-mailings.nl", "brogaz.pl", "jubiler24h.eu", "radiodetali.by", "infoshell.ru", "kemomed.si", "colombodimaresso.it", "warpstyle.ru", "ivnet.pl", "nebosvodufa.ru", "studiogonzo.fr", "toymart.ru", "sibhoster.ru", "girlwish.ru", "aedvoordelig.nl", "churchmarketing.is", "havkroa.no", "warforge.ru", "autoassistita.com", "webdev.p-os.ru", "topticketshop.ru", "quickplaysverige.com", "winhouse.ro", "kelme.nl", "zg.t-com.hr", "imprevo.hu", "rks-stroi.ru", "myspirit.si", "caudalie.com", "alex-detective.ru", "loodgietervechtstreek.nl", "ug-pantoprodukt.ru", "bencsikkft.hu", "ragstore.it", "mirpozitiva.ru", "vitrina89.ru", "edenstea.in", "donaracing.it", "autopotahy.sk", "galeriedebeaute.gr", "miguitarra.ru", "alkamal-rose.com", "schaakengo.nl", "trottel.ru", "damemarteau-online.fr", "kapterka-nn.ru", "sintava.sk", "jdengineers.nl", "gotech.vc", "ekosek.si", "respektmebel.ru", "ispb.pl", "plainchem.ru", "tangotango.ru", "gabion-schanskorven.nl", "coteauxdusaillant.fr", "sabrinaesteticashop.it", "drevoroda.ru", "lestoquesblanches.fr", "antoniopaciello.it", "sportauto.fi", "szafarnia10.pl", "brillenkopen.nl", "13comuni.it", "sponetashop.nl", "prunelle-et-bigoudi.fr", "piese-anvelopecns.ro", "si.is", "creationsitewebinternet.fr", "infrico.es", "baar.com", "utazz.com", "depozit-outlet.ro", "autoimport.nl", "yug-med.ru", "alfabat.net", "borsaritradershop.it", "cheremushki.novene.ru", "beaubebe.mu", "leodesign.nl", "iniamode.com", "amsister.ru", "hsvbg.org", "betonazmayesh.ir", "domus-materiaux.fr", "ro04.octosquid.com", "easytester.nl", "bagnoelena.it", "labaniego.es", "fortknox-safe.ru", "sneglotos.ru", "redcart.net", "domolandes.fr", "ferom.ro", "bazar-vyshyvanky.com", "scheffergroep.nl", "dealbroker.nl", "zinpoo.it", "youwe.nl", "essiepolska.pl", "sibfishprom.ru", "stijnmenkehorst.nl", "kghdouaneopleidingen.nl", "starhotel.hu", "berta.sk", "megashoes.mx", "blog.katichka.ru", "attune.nl", "mobiliecucine.it", "sartakovo.ru", "pharmcraft.ru", "nashemolochnoe.ru", "abatezanettimurano.it", "tvoya1kniga.ru", "danica-vogrinec.si", "glacier.nocdirect.com", "mmaster-bio.ru", "swiss-finance.gr", "galtex.pl", "ostltd.ru", "schumja-design.de", "1981shop.es", "24-12.ru", "chocoanelu.ru", "advertmoll.ru", "xn----ntbducwwg9f.xn--p1ai", "alamriforthemiddleast.com", "alknorrbooks.com", "jobax.ru", "koshim.ru", "space2u.com", "tecol.gr", "store4toys.nl", "ladymam.ru", "rankudarbokosmetika.lt", "fr.nu-3.net", "luminaires-enfant.fr", "aipcommodities.com", "saffito.com", "qnation.nl", "polarpumpen.se", "gotovkabistro.ru", "biznes24online.ru", "atac.no", "fisioterapiaborghesiana.it", "vad-vilag.hu", "piano-forte.pl", "pinord.com", "cabinetoftalmologic.ro", "rr.ru", "dolak.hu", "serv61.hostland.ru", "sergeybezrukov.ru", "japcosm.ru", "entreprise-crouzet-travaux-publics-dordogne.fr", "neiron.ru", "greencloud.pk", "molotarms.ru", "wondersfashion.com", "rhpreventie.nl", "nageldecoratie.nl", "ledlab.tv", "garden.com.tw", "tntgiusky.it", "kmaik.lm.lt", "busserwis.pl", "cabinet-bias.fr", "asknice.ly", "epiceriedublog.com", "edenhotels.it", "labic.es", "swagatgroup.in", "bbridge-office.ru", "kominteka.pl", "web-studio-agency.fr", "absoliuta.lt", "abc06.octosquid.com", "tdscolor.hu", "panrs.lt", "rzii.gov.rs", "vipdohod.ru", "danais.ro", "bestronger.ru", "lista.hcbc.hu", "imgsrl.it", "fruitautomaten.nu", "alfa-krasnodar.ru", "sjaakvdbergh.nl", "ynter.nl", "akarshgems.com", "otentic.mu", "nuogakaina.lt", "zinokprezdravie.sk", "relax-meditation.ru", "muzklondike.ru", "corsoseoonline.it", "changeonelife.ru", "stiefel.hu", "emotion.nl", "armourynutrition.com", "keepintouch.com.my", "subligo.hr", "rig.katowice.pl", "endemunde.it", "xvsy.ru", "rdstudio.hu", "hungaroraklap.hu", "stile.lt", "mode.lu", "osborneplanning.uk", "mfs-motor.com", "crpitalia.it", "morozovka.ru", "onlineidea.pl", "optimallife.jp", "wirt29.biznes-host.pl", "mragoworesort.pl", "bassafedelta.it", "sonodatakayuki.jp", "lesnotesbleues.fr", "sandaletki.ru", "kctoto.ru", "allatorvos-budapesti.hu", "maspkp.sk", "grutnieciba.lv", "mini-anne.fr", "server.contact24.it", "teamartist.com", "atria.rs", "emmanuelle-veillerant.fr", "demural.fr", "gajtan-apartments.com", "blog-ecomostro.it", "replan.nl", "linkbuild.nl", "smilesales.hu", "angento.ru", "proactiva.hr", "motonauticapavia.it", "tea3.ru", "wikimarketing.fr", "deafstudeerconsultant.nl", "omnia-lex.eu", "geps.fr", "aquion.ro", "speedboots.de", "antirisk.ru", "supart.ru", "marketers.lu", "stelladelsud.tv", "solideagroup.eu", "tirol.at", "boomme.ru", "centrumrolnictwa.pl", "helpa.sk", "tehnika1.ru", "marlieu.com", "koimarket.ru", "alcoholserversusa.com", "mylocalstore.com", "alarm58.com", "kubstudio.ru", "pluriverso.com", "kampanje.nl", "provento.ru", "ivbm.ru", "dpbr.pl", "oliva.md", "akovi.ru", "devis-gratuit-en-ligne.fr", "azbyka-sv.ru", "nemira.ro", "vkvwebshop.nl", "hertog-hengelsport.nl", "america-today.com", "dinaitas.lt", "cderooij.nl", "maplace.fr", "brainworks.ro", "bancorp.com.mx", "th-resorts.com", "spark-promotions.pl", "jovadaszat.hu", "nabytokmirek.sk", "inuprav.ru", "destinationbeauty.com", "crownpieces.nl", "ecoarchitektura.pl", "thegoldenlily.ru", "carpenter-europe.com", "frigodeko.hu", "imprimatureditore.it", "albawariq.com", "casahome.fi", "socialwifi.pl", "laguilhon.fr", "nekojiro-tv.jp", "cjsoft.org", "himenergomash.ru", "mailgw-1.gdn-superhost.pl", "lnow.ru", "antelnn.ru", "stopandgoproject.eu", "hopscotch.tv", "fl-studiopro.ru", "millenium-travel.ru", "alpprofi.by", "project-software.it", "rentaholiday.eu", "fotiabbigliamento.it", "sitedev.ru", "invinofredo.fr", "synesis.pl", "yogaswing.eu", "prikkeltje.nl", "xn--brllopsofferter-9sb.se", "tayalx.ru", "goodgruz.ru", "vshaposhnikov.ru", "biblioclub.ru", "rahsazan.ir", "udeskulap.pl", "deep-throat.me", "wn19.webd.pl", "bserv.org", "heevis.nl", "ridserv.ro", "nvision.lu", "liu-1.ru", "jollyshop.ru", "ai-total.com", "horizonmarketing.fr", "chertilkin.ru", "imedia360.fr", "ibijuterii.ro", "carniperlaristorazione.it", "mmt24.ru", "mg-agency.ru", "successpoint.pl", "ivmanagement.nl", "vpt.lt", "vereende.nl", "tabulus.eu", "kdk-design.pl", "wavesofchange.nl", "fadeway.fr", "vi2hundcenter.se", "w10m.jp", "brak.no", "brynaskarate.se", "bubalo.pl", "fobr.info", "coolhunters.pl", "beauty-snab.ru", "horrorfilmek.hu", "oclin.no", "game4.ru", "modelsv.ru", "hydro-motor.ru", "legendmajestic.com", "samtalsformedlingen.se", "artis-jubiler.pl", "h-klomp.nl", "avantatech.ru", "lancelot-it.ru", "roobaar.ru", "kalby.net", "invest-in-bavaria.de", "tdcentr.ru", "b-b.ro", "livestudio.hu", "umbriaufficio2000.it", "teatrgrodzki.pl", "tisanoreica.at", "lachers.sk", "funstica.ru", "pizzoccoviaggi.it", "scacciamoli.it", "buroblink.nl", "antibullying.gr", "telia.com", "manfrotto.hk", "spletninakup.si", "pervita.ro", "iberotravel.ro", "ozonfertotlenites.hu", "jcjavault.com", "pensionieconcorsi.it", "vandebeltmodewereld.nl", "cluster020.hosting.ovh.net", "aa.pl", "nagruberyby.pl", "tarh-psd.ir", "servicios.tecmilenio.mx", "fellowes.pl", "ferramentashop-online.it", "dreadshop.ie", "anoo.se", "peterterlouw.nl", "solheim-it.no", "drevenicapodtlstou.sk", "tuemarkt.de", "cuestadepatas.es", "autotravel.ru", "oaokdk.ru", "promis.nl", "incomeland.ru", "mastersofwebdesign.nl", "palacefest.spb.ru", "digitalesnelweg.com", "muziekhuisdera.nl", "atekselectro.ru", "alphawoolf.de", "svs-design.nl", "novopostavene.sk", "itsklad.ru", "sumkalux.ru", "yoursblog.in", "ame-service.ru", "alpradiator.ir", "podoverie.ru", "sharona.ru", "dekamen.ru", "baletmoskva.ru", "vlcsilvoturism.ro", "blagoslovenia.com", "kosvoyannis.gr", "nowagj.pl", "ladyo.it", "visitflanders.us", "inkcart.ie", "restaurant-lamiral-portleucate.fr", "ixilfrance.fr", "eminut.ro", "hc.sb-consult.ru", "shnederland.nl", "andreas-moritz.eu", "livetombord.se", "tieland-masseur.nl", "elixirzdrowia.pl", "mullerseeds.com", "wkexpress.eu", "xpr.ca", "suitto-life.jp", "123pallets.nl", "szeged.hu", "quattrofitness.it", "server12.shneider-host.ru", "webcentrum2.nameserver.sk", "artistewannabe.com", "galeria.hu", "vittavi.fr", "cpanel17.orion.rs", "nanoprotec.ua", "reinderswielersport.nl", "misterglas.nl", "alexkani.com", "sharp4u.nl", "elkor.lv", "solek.pl", "chiritsumo-bookmaker.jp", "sapienta.pt", "marialuisacalzature.it", "novalmadavelha.pt", "uniguide.hu", "faobaiecumishu.ro", "vanitycase.fr", "satoriagroup.pl", "aboutir-emploi.fr", "biciklista.hu", "michaelinzicht.nl", "bheuroconsult.pl", "sofa-sofa.gr", "dpme.tv", "ulriksdal.se", "turizm2all.ru", "zemamdar.ir", "evamoda.it", "educap.fi", "coppie-felici.it", "accuvoertuig.be", "demural.pl", "mirano.ro", "magicdesign.ru", "ropebv.nl", "ispsystems.eu", "autostudio.fi", "polytrade.ru", "good-mart.ru", "lese.lt", "promlmonline.ru", "vrouw-zoektmannen.nl", "playeronline.ro", "lifeha.ru", "alingasca.com", "ivanpirog.com", "photovekris.gr", "alsoszabolcsi.hu", "debatindeklas.nl", "grupocfi.es", "alapersonne.com", "green-griffin.ru", "mont-remont.ru", "lc24.pl", "m-a-r-k-e-t.ru", "storefile.ir", "u-grupp.ru", "idea-system.it", "aelita42.ru", "du-do.nl", "pieknewlosy.pl", "activemall.ro", "omega.mtw.ru", "rbfps.ru", "detsadik341.ru", "nilt.me", "colchoesecompanhia.pt", "vh44.timeweb.ru", "tarh20.com", "ul-csvmp.ru", "sunt.no", "phonespot.nl", "homeshopping.gr", "wirtualneleszno.pl", "propertyproducts.ie", "ardisprint.ru", "myviewgolf.eu", "kap-kap.kz", "gumfarmacia.it", "graviant.nl", "vaganty.ru", "liydaruss.ru", "anime-eden.pl", "vsedechevle.ru", "jemaradgivning.se", "skateflix.se", "don-bosco.nl", "ladantesca.it", "giannilupo.it", "start4hr.ru", "lemondedanslassiette.fr", "luchtscouts.nl", "anna-and-co.com", "diplompremium.ru", "stilbo.fr", "czelej.com.pl", "mishoe.nl", "buitendouche.nl", "ewaija.pl", "bandaculed.ro", "pezofit.hu", "mobila-ecologica.ro", "pgarchitects.in", "hpguiden.se", "otticofirenze.gr", "complectmarine.ru", "mvei-communication.com", "windowsfan.ru", "investment-mastery.nl", "vodovod-labin.hr", "gazeta-sedno.pl", "spbmoneta.ru", "arianerata.ir", "1.ru", "parksons.in", "scp58.hosting.reg.ru", "beate-schlee.de", "criminalskate.hu", "piosanspzoo.atthouse.pl", "dep.tver.ru", "romsym.ro", "usadventures.se", "serv68.hostland.ru", "earthyourbody.nl", "willigsecker-associes.com", "internetweek.si", "tradecorp.com.mx", "bibidreams.pl", "workhacks.nl", "sailingcruises.it", "ishopperu.com.pe", "galactica.ru", "mediasurfer.it", "encheresbibliophiles.fr", "ciaravola.it", "akticom.ru", "buyan.sg", "gazaryan.com", "standartaudit.ru", "eas-onderdelen.nl", "crusar.eu", "poufbay.com", "tikka.pro", "ogloszeniawholandii.nl", "shiyanbin.ru", "satsecure.uk", "poly-ink.fr", "tift.si", "lowcarbclub.nl", "vicariatusurbis.org", "open-evidence.com", "petrol24.pl", "biznesalert.pl", "chiptuning-softech.pl", "medach.pro", "wymyslimy.pl", "bythozteh.ru", "n-choice.ru", "aquasportshop.nl", "muromarmsnab.ru", "nailartmagazine.pl", "amazingedible.com", "odderroklub.dk", "lecceofficialstore.it", "daad-klubas.lt", "cartetiq.fr", "mokilizingas.lt", "vh251.sweb.ru", "ivsportsch.nichost.ru", "medlow.pl", "podisticacastanese.it", "trans-europe.hu", "domainmarket.sk", "szokart.pl", "hotel-madison.it", "alessiodurazzi.it", "lovethehair.it", "sbarro.ie", "synermedia.pl", "technonet.hu", "wgstudio.pl", "getalamp.pt", "schackslottet.se", "advandal.nl", "ipirio.nl", "knsblog.ru", "apolonia.pe", "3design.es", "femlog.ru", "skateboarddeal.nl", "relay01.otys.nl", "podlaskieit.nazwa.pl", "cesariopicca.it", "railassociation.ir", "garagevdzon.nl", "bodyengymshop.nl", "thaiweddings.ru", "leofit.ru", "allaboutcontentwriting.com", "obeczalesie.sk", "twoj-tydzien.xip.pl", "leacul.ro", "forfattarkurs.se", "paus.se", "akilteknoloji.com", "esmokestore.ie", "info.carteland.com", "antex-perm.ru", "hulpvanuitblinkers.nl", "servira.lt", "needart.pl", "packing.ru", "flowershopoudeman.nl", "gunnemansports.nl", "goldberry.kz", "aliscom.ru", "cpanel4.ihc.ru", "1doroga.ru", "slijterijberendsen.nl", "ahmedabadpropertytimes.com", "usinveruno.it", "pro-edu.ro", "twardogora.net", "cx-rus.nichost.ru", "jbtbio.fr", "sophievanmackelenbergh.nl", "lions.no", "samantrader.ir", "gastrovino.nl", "carm.pt", "calzatureginevra.it", "joblocator.ru", "ideagatto.it", "cpanel.itc.ro", "ai-revos.com", "maartendobbelaar.nl", "cerretosrl.com", "playroom360.es", "fiiangajat.ro", "zebra53.ru", "uw-fotopartner.de", "jimny98.ru", "vizenjarok.hu", "berrylussenburg.nl", "mjukhud.se", "samaras-co.gr", "taktfuld.ru", "caravantrips.it", "agrotec.pl", "galaxypc.fr", "kixik.ee", "server96.bertina.us", "tapisdentree.fr", "vseznaem.ru", "hobbykern.nl", "rofsod.ru", "balashihageniy.ru", "koupons.co", "prand.fr", "marocpechealacanne.ma", "dellbox.ru", "seguridadon.es", "learnkey.lt", "werkeninoostenrijk.nl", "visionlab.me", "alaisham.com", "bludirussia-bluewind.it", "gabor-paulgreen.ru", "pismishko.ru", "sopot-marina.pl", "hqmobile.pl", "meditotaal.nl", "konteksthr.pl", "picard-sa.fr", "magazin-vyshivki.ru", "fietenenroos.nl", "minterier.sk", "saunabodycare.nl", "ibs-studio.hr", "lare.pl", "uznajka.ru", "itcgenesis.ru", "re-diz.ru", "alger-mexico-tunis.fr", "mersin-nn.ru", "phoenixtrading.no", "aimnclick.com", "pokermannen.se", "ustec.pl", "webserver205.portali.it", "trenergy.nl", "asslastazione.it", "alba-kozha.ru", "amintoys.com", "konzeptual.ru", "tiszato.eu", "mmformazione.it", "masek.eu", "nouveau-cap.fr", "cza.lv", "venceva.ru", "szakrendelo16.hu", "hochy-dom.ru", "livetstopptur.no", "psykosyntesforbundet.se", "bytesoft.ru", "revprojekt.hu", "iubimsigatim.ro", "kabco.sa", "dudi-bait.ro", "hunar.pk", "gtogroup.pl", "blogf1.eu", "zahir.in", "autostradaperpollini.it", "mesajescurtededragoste.ro", "su25mas.ru", "heksagon.com.pl", "americableedsblue.com", "empathybox.me", "lichidari-echipamente.ro", "cuoriecuoricini.it", "hipcar.ru", "kryon.pl", "tea-ivan.ru", "darpol.pl", "tiltmusic.nl", "yemek.ru", "flowerfactory.ro", "momsport.hu", "indexbet.ru", "de-bellefleur.nl", "bdvcom.com", "static.252.86.47.78.clients.your-server.de", "artunica.nl", "niti-shop.ru", "danielascarel.it", "shax.ru", "best99.ru", "votre-devis-demenagement.fr", "anteytour.ru", "ambedkarintellectuals.in", "cookeomania.fr", "gg-bb.ru", "hol.gr", "pilotfish.eu", "sheco.ir", "aquapolis.ua", "colectaredeseuri.ro", "syphax.nl", "sanofia.it", "drewnianymarket.pl", "husapiele.ro", "analytics-easy.com", "timechoice.ru", "tally-ho.nl", "wearenature.ru", "speldosan.se", "sizeer.sk", "tastando.it", "ga-danklof.nl", "unifigroup.it", "casalecolledellacorte.it", "donnata.ru", "kikonline.ru", "speakerstime.ru", "egcomm.fr", "brasseriedenettancourt.fr", "win5.ru", "34regiongaz.ru", "nurbabay.ru", "rybak-rybaka.ru", "aegeonhotels.gr", "lohmatikoff.ru", "tehnosait.ru", "chetv.ru", "kuipersnautic.nl", "zero-taxkft.hu", "proskit-tools.ru", "elektriciteitswinkel.nl", "sigma-hellas.gr", "businessclubradio.nl", "film.jo", "wehustle.co.uk", "buroantenn-vrn.ru", "deltainteractive.pl", "lasertaggame.ru", "globalinvestorclub.pl", "lardieri.it", "kooklux.nl", "inghiramicompany.com", "webzenz.nl", "bitrix274.timeweb.ru", "l-amer.fr", "giuseppelumia.it", "europa92.hr", "arte-unico.com", "jujitsuacademy.it", "volzicht.nl", "artpidor.com", "zahaq.tv", "boshmedia.com", "jvic.hu", "canoekayaksaintbrieuc.fr", "mrdoyle.it", "webcomme.ru", "motorcollege.nl", "westcoastelite.se", "lexforum.pl", "entrezenmatieres.fr", "altcam.ru", "klepacheva.ru", "infodesign.pro", "reinderinknatuuradvies.nl", "loghika-zdorovie.ru", "snabexpress.ru", "forgacom.fr", "fridaysoff.nl", "theloantallaktika.gr", "bluerayws.com", "zampettepulite.it", "neurofibromatose.fr", "modurast.is", "cosmeticsafetyfacts.pl", "pro-vence.eu", "aesct.pt", "pooya.it", "homedesignshops.nl", "centrocongressisgr.it", "centerbrezzicnosti.si", "hdrphoto.ru", "debuitenvest.nl", "okatron.fr", "khafsport.ir", "estatepieces.sg", "bjornfotograf.se", "topfitness.ru", "br-omega.pl", "cando.ir", "ibuyers.ru", "ikbenniettekoop.nl", "imomania.ro", "technoteam.nl", "argoadvokat.ru", "uitkijk.nl", "azimitrade.com", "sasn.ru", "somervillema.gov", "falgasfrance.fr", "aonasi.ru", "btndehaas.nl", "airflyingnews.com", "isaac-nf.nl", "flamula.si", "turizamusrbiji.rs", "start-vandaag.nl", "point-web.fr", "lift.ru", "poldoc.pl", "inkopers-cafe.nl", "kubiweb.fr", "lunetics.nl", "foscam.nl", "livinge.se", "kicksstore.eu", "quieuropa.it", "smithsonianonline.org", "tour-bezzabot.ru", "mindtrek.org", "hollandtrade.nl", "webdesigned.pl", "pissias.gr", "sefas.com", "iakim.ru", "schipper.fr", "blueowl.pl", "funny-mobile.pl", "turistevropa.ru", "posadadelarte.es", "drageedamour.fr", "xiaomi4you.pl", "gisi.ru", "astronomska-revija-spika.si", "bitrix.larec74.ru", "spacegreen.sg", "translatenow.gr", "qsprestige.fr", "vadaszvizsla.nl", "buffalo.nl", "admiralcoon.ru", "pro-m3.ru", "kibicowanie.eu", "loopwijzer.net", "penko.ru", "hazas-team.hu", "odin.nl", "astranet.ru", "tytango.fr", "mosolyiroda.hu", "alexeysitnikov-jr.ru", "sextoyland.nl", "officinemicro.it", "vrn-toys.ru", "masterfisher.ru", "proagerola.it", "avmsoft.ru", "sverlenie-rezka.ru", "inremco.ru", "rdent.ru", "scrappehjertet.no", "rcwageningen.nl", "toursfera.ru", "pdorleans.fr", "hydro-car.pl", "soyuztek.ru", "ludivinepoli.fr", "infoerdve.lt", "kursrik.ru", "margot.it", "tech-marketing.ru", "helladvertising.com", "claudiaconti.eu", "avenis.sk", "fese.hu", "svanilla.it", "padycare.dk", "tanbaguro.jp", "indiangold.nl", "bocadosdemalaga.es", "kosmoenergetika.lt", "pravovestaudit.ru", "kanschool5.ru", "fitoitalia.it", "padekimeaugti.lt", "sanugol.ru", "lely-tarm.dk", "magnoliabeauty.gr", "designmania.hu", "s2-se.blacknight.ie", "usu-design.pt", "red-point.fr", "sholove.pl", "abilityart.it", "zegarki.it", "myintex.ru", "oict-solutions.nl", "dafi.fr", "rigenertek.it", "archetic.fr", "esenca-zivljenja.si", "ville-oissel.fr", "aktimed-shop.com", "moccis.co.uk", "stud.btk.ppke.hu", "transilvan.ro", "bzoek.com", "odchudzanienawezwanie.pl", "allaroundus.ru", "migrenicy.pl", "sibyug.nichost.ru", "netmon.in", "sporthotelplaza.it", "mencourse.ru", "tubbychill.com", "steelarm.ua", "kreko43.ru", "bestguitar.pro", "sindrup.dk", "angelika-philipp.com", "cpaladares-norte.com", "aetrex.com", "agriturismoanticomulino.it", "ecostudio.hu", "alessandrocollections.com", "goldimag.ru", "ecomuseolisaganis.it", "bysara.se", "sieraadvormgeving.nl", "vxodmir.ru", "egettryck.se", "flyingsteps.ro", "arltlime.ru", "technogym.com", "audinova.pt", "tjda.tw", "eurz.ru", "infocom.lt", "liberatelearagoste.it", "aikerimtrue.com", "custombuiltcampers.ie", "crocusgroup.ru", "welcometothefuture.nl", "sosautomotive.it", "francoribaudo.it", "intimrummet.se", "actegy.com", "boxspring.fr", "cronosoft.com", "aveclunettesoleil.fr", "dainai.lt", "pneumaster.rs", "programuotojas.eu", "corsetdeal.com", "glamira.no", "actnet.se", "akilliborsa.com", "kickstarter.ru", "grillguiden.se", "aviationservicesmongolia.com", "ah-astahova.ru", "hyle.it", "autosong.ru", "gipsymoth.ru", "wellashop.hu", "algamastravel.com", "websystem.it", "bikershouse.gr", "2fly.lv", "zifroprint.ru", "lafabricanaranja.es", "panoramaplawniowice.pl", "ville-fayence.fr", "lumiere-imaging.fr", "viewplanning.jp", "alanbrooksbooks.com", "drlifestyle.pl", "mintentoegangscontrole.nl", "di24.pl", "ghizbi.ro", "pleschkov.ru", "rauwershof.nl", "ewstudio.ro", "admin.gr", "grafiekkunst.nl", "hatsandcaps.ru", "newsletter.glossybox.no", "vernepleierportalen.no", "hot-egypt.ru", "bankiuslugi.ru", "gaccostadeitrabocchi.it", "grusonmateriaux.com", "serremaggio.it", "szpmieszkow.pl", "7-15.ru", "carvision.ro", "takprostoshop.ru", "tssbadminton.dk", "lokeloke.se", "webdevelopmentcompany.in", "virtualhollywood.tv", "modawpolsce.pl", "actprosport.nl", "union-tk.ru", "liljedals.com", "annettestjohn.com", "mariageetrobe.fr", "scrittorevincente.com", "delphimindconnection.nl", "ipermag.eu", "planetazdrowia.com", "energymfitness.in", "niyodogawa.tv", "girlgamer.ru", "gotint.ru", "laxmi.ru", "alhadeen.com", "scuoladibetting.eu", "shopion.ru", "liveparfum.hu", "hi.t-com.hr", "alexisbourgade.com", "mikomed.pl", "orchideahotelcesenatico.com", "lindaslilleverden.no", "hegresupport.com", "valeda.nl", "headz.fm", "iverpan.hr", "host-12mb.nichost.ru", "autosisi.hu", "socialwebcafe.tv", "demarche-t.fr", "baiyunstudio.com", "websitefactory.co", "ssd01.octosquid.com", "dain.io", "hairaction.nl", "h2.d2.pl", "fregat-vl.ru", "szentmihalyfozde.hu", "bureau-vallee.com", "sora-skupina.si", "jkhglllfghgh.ua", "rmstroi.ru", "productionhouse.com", "infotop-a.jp", "estfee.jp", "kamzolfrak.ru", "pagina-copiilor.ro", "monolitdesign.no", "skmer.hr", "carbonord.fr", "presepitaliani.it", "aliauthman.nl", "mairiepleyben.fr", "royalpharma.nl", "radiokids.fm", "crmmannenkoor.nl", "bestisrael.ru", "softswitch.ir", "novorakovo.ru", "pakuten.pl", "sunguru.ru", "gbsystem.ro", "andreynabatov.ru", "lovefashion.gr", "manufacturedelatable.fr", "vakhitova.ru", "www3.cooplapieve.it", "la-seve-de-bouleau.com", "deco4you.fr", "evolutiondigital.ie", "visioni.info", "szonjagyongy.hu", "bioverzum.hu", "globedesign.org", "moiskakuny.ru", "rabatrolniczy.pl", "license-reporter.nl", "info.comptoirnumismatique.fr", "puplodz.pl", "dresscrea.jp", "nakuxne.ru", "cours-marcel.fr", "renowa24.pl", "corvaris-online.ro", "gamma.2sz.ru", "megamoto.ru", "sketchuper.ir", "kelepur.mk", "funshopjollyjoker.nl", "borsanews.it", "kookatelierjoopzwiep.nl", "heleenvink.nl", "servethecity.nl", "televizory3d.ru.ru", "webcreatives.nl", "trainingfilm.ru", "dailymom.ro", "piter-kabel.ru", "uraltranscom.ru", "alexcelaia.it", "zizl.ru", "coders.pro", "revista-abaco.es", "knight.dns-panel.ru", "nikello.ru", "sportowyzywiec.pl", "saladfruits.fr", "hclokomotiv.ru", "mecherospersonalizados.es", "bouwmarktdirect.nl", "ovonok.hu", "sisuwear.se", "facelift.md", "devosneek.nl", "ortobusiness.ru", "megaurwis.pl", "2ryby.pl", "put-nik.ru", "blueskystudio.it", "ipg.com.ua", "artime.gr", "apador.org", "cp136.webempresa.eu", "ditishetechtewerk.nl", "fones.pl", "zentitude.com", "stranocristiano.it", "meshari.se", "bestmassage.pt", "isangling.is", "quizone.ir", "ufe-electricite.fr", "suomenturvalaitepalvelu.fi", "bwcw.kr", "lombardmoto.ru", "oksema.ru", "quadra.fr", "airsentshop.com", "ellelromania.ro", "outilac.be", "copygo.ru", "evristic.ru", "cyberbezpieczenstwo.pl", "nashagotovka.ru", "coinsclub.gr", "purob.com", "hobbygeluk.nl", "prommicroc.ru", "vinesse-junior.nl", "kadaretail.com", "rusbord.ru", "mideals.eu", "atkcg.ru", "ieskaunt.lt", "vickyleandros.eu", "anama.ru", "velareg.nichost.ru", "photoshark.eu", "neft-gaz-novacii.ru", "ornitologonlain.ru", "buyshop.it", "programuotojai.lt", "abtimber.lv", "son.gg", "originals.fr", "aaa.aa", "luxmagazine.hr", "kissass.no", "nacfin.ru", "fitlife.ro", "ashevillelocalbusiness.com", "locuscom.ru", "cctvphilippines.com", "itorion.ru", "rodzinnyzakatek.pl", "msk.cz", "piperi.sk", "7x24onlineservice.com", "hashtag-int.pl", "web07.chweb.nl", "merchantaviation.com", "bioplast.it", "vslighting.hu", "stroi-kontinent.ru", "tatneko.ru", "rodoscars.gr", "photonengine.jp", "stencom.ru", "longoabbigliamento.it", "prianto.com", "wildtour.it", "lovea.fr", "customerdomain.com", "lokrang.in", "smdekor.ru", "cpaking.ru", "ppan.pl", "csource.ru", "podarimzhizn.ru", "vgiuliano.name", "ihre-domain.tld", "ffr5.nichost.ru", "bike-centre.ru", "detkizdes.ru", "dagrabota.ru", "funtrader.nl", "clarus.timeweb.ru", "mooiesneakers.nl", "vms38.com", "halohalo.rs", "gold-case.ru", "policyagenda.hu", "globallift.hu", "nltr4.cocktailholidays.ro", "ivtoy.ru", "goudsekaasshop.nl", "aziendepadova.it", "luckylight.nl", "cqsrl.it", "reit.up.pt", "madrasfuntools.in", "kotsoft.pl", "podpalcom.sk", "cocoproduct.ru", "ultracenter.nl", "babypakker.no", "murfacade.ru", "gruppogaribaldi.it", "laser-merchandise.nl", "academiedesminiatures.fr", "mobil63.ru", "weide-artikelen.nl", "sajedinneyriz.ir", "greenmed.gr", "inbound.vice-versa.info", "test.test", "comlinq.nl", "antenapi.com", "alfva.se", "lohndruckerei.eu", "werkzeugeonline.eu", "zaslugi.ru", "stavnhk.ru", "e-media2012.e-studio.ro", "iglookoelboxen.nl", "ngomedia.nl", "boznar.si", "bemama.nl", "cerclebdd-brest.fr", "yarmz.ru", "rustyr.ru", "ritmo.it", "zhelezkin.ru", "gastart.it", "hotl.ir", "forlagshusetivestfold.no", "point-art.ru", "world-of-warcraft.se", "hotec.nl", "wishmaker.es", "roztoczanskipn.pl", "urzadzamydom.pl", "belfortglass.it", "centromedicobussero.it", "rayasana.ir", "alawar-top.ru", "aylogames.com", "valentinaviaggiautonoleggi.it", "sianie24.ru", "dekoria.co.uk", "swimmerezwemsport.nl", "marskineliucentras.lt", "points-of-you.ro", "bamartech.pl", "tcolodro.es", "myester.ru", "omafietsonline.nl", "gloriagrup.ro", "vgcargo.ru", "smakoterapia.pl", "lachainenormande.tv", "retrographics.dev", "taktik-eco.fr", "lieubray.fr", "aixenfolie.fr", "kalyan-kupit.ru", "ptbs.pl", "l-intermediaire.fr", "dubaideluxe.pl", "vseprorab.ru", "sagefemme.co", "onparts.gr", "hardhout.nu", "grandmasterreikiacademy.com", "vandereng.nl", "wild-iris.ru", "affecte.ru", "mediascan.ru", "psychobrotherhood.gr", "kds.lv", "scoyco.ru", "otanice.com", "sns.gov.pt", "qmodo.no", "avtomagnit18.ru", "cabinetoracle.fr", "siligom.fr", "riuniteciv.it", "chado.ru", "timecenter.gr", "folgan.ru", "gierreservizi.it", "biznes-obuchenie.ru", "ro09.octosquid.com", "fertil.it", "legaitalianasportequestri.it", "pro.hu", "a-exchange.com", "medistok.ru", "lightcurb.nl", "appvishwa.com", "karolinaorrhede.se", "regint.it", "expon.no", "pa3efr.nl", "frantoiopraiano.it", "alenamoroz.ru", "galaxygreen.ru", "sellesanmarco.it", "starmusik.eu", "mcdart.de", "zukei.es", "alvraddarna.se", "harneyshop.fr", "ms-ster.pl", "akvarelsweet.ru", "tantebetsy.com", "mailing.plodnost.ru", "sch414.ru", "em-stede.eu", "art-m.ro", "colaris.nl", "rsp-recreatiebouw.nl", "arifmetika-dobra.ru", "drvranjes.it", "egosport.pt", "lockmaster-benelux.nl", "sillasiisti.fi", "tutzapchasti.ru", "aviraguzlet.hu", "topelectric.gr", "famaideal.com", "jenifer.sk", "salestrain.se", "noisebud.se", "pivoforum.ru", "chermetimpeks.ru", "artistebrushes.com", "smoothjazz.it", "sveisvasta.hr", "smd-moda.ru", "medaddesigners.ir", "trohovilla.gr", "h1275545.stratoserver.net", "arthurdaye.com", "arbayten5.ru", "radiotecuci.ro", "elitereplicawatch.nl", "nakavkaze.ru", "tc-sfera.ru", "sonic-equipment.com", "udaw.com.ru", "parisax.fr", "obsg.fr", "vaggan.se", "tyr52.ru", "almasoleil.com", "victor-orlov.ru", "business.test", "egbs.se", "telenet.ru", "outofoffice.hu", "president-electronics.ro", "diateam.pl", "wmsubscribe.ru", "gogic.com", "lebedevandrey.ru", "ftk.ru", "budlepsi.sk", "riotrip.ru", "narcop.hu", "maelglass.ru", "midimedia.nl", "mbfinance.ru", "brandnewdays.com", "fraclemente.it", "beyondvape.se", "paysdelivarot.fr", "windowsillpies.sg", "websitebeheermodule.nl", "arch-ac.ir", "norma4.net.ua", "polaroideyewear.ro", "lafitte.fr", "electrolux-servis.rs", "tantrareiki.ru", "kreutzers.eu", "outdoorxl.it", "szm.sk", "keep-smiling.ru", "centrumzamenhofa.pl", "matrixproduction.ru", "blesk-vrn.ru", "worldwar1.ru", "kashanesazan.com", "spionshop.ro", "topodb.ro", "vindstyrkan.se", "enterprise-concept.com", "lasten.fi", "kavcosmo.ru", "stichting-yaya.nl", "rs8.meebox.net", "lavieclaire.ma", "papadopoulos-autoparts.gr", "minigroup.fr", "ad-link.sk", "internetuniversitet.ru", "pistacchiodelletna.it", "indiagrain.in", "veloo.eu", "optin.bullsender.com", "hagbergcreutzer.se", "bernhardschlegl.com", "kraszelposad.ru", "lebonifieur.fr", "spibelt.nl", "rutadelvinocondadodehuelva.es", "tommymartin.me", "wspinaniesklep.pl", "marbella.travel", "maszatok.hu", "alibhaigroup.com", "eksperymentypsychologiczne.pl", "pilypas.lt", "graceim.pl", "amalelingue.it", "jumellesmarine.fr", "ville-saint-andre.fr", "agdars.no", "druk-serwis.eu", "thesolutionshop.nl", "mytreasurehunts.nl", "topecole.fr", "idrettsreiser.no", "pljevlja.in", "sushirullen.se", "butlerwi.gov", "e-visibilite.fr", "mostopromstroy.ru", "char-ma.gr", "minekpuska.hu", "visitsalangen.no", "ilcorrieredelpallone.it", "unasnovosti.ru", "avtotv.tv", "wiccamsk.ru", "hazmedia.ro", "quadro-design.ru", "gruca.pl", "vilyansky.ru", "kulikov-sergey.ru", "gourmetgifts.nl", "yobboo.pl", "ahdewafa.com", "wltoys.eu", "pryzmatoptyk.pl", "wekeke.com", "azureshop.ru", "barrett.it", "stephenking.ru", "peachbaby.jp", "durance.fr", "durasan.pl", "nurkacz.pl", "bulgaria-bansko.ru", "pegasuszentrum.de", "mibuwijnen.nl", "gurmansha.ru", "manfrotto.it", "barriopopulo.fr", "smartkitchen.eu", "gossipshops.mx", "firstmaastricht.nl", "pantanet.it", "animalblog.me", "asecon.it", "jade-bv.nl", "analys-sante.fr", "wellness-design.ru", "medialed.fr", "invmedia.pl", "inspire-magazine.ro", "asold.ru", "kleurjuwelen.nl", "smartkit.gr", "nyomtavszelesites.hu", "denisterentyev.ru", "zenyoukyou.jp", "motocentergroup.pl", "oksd.nichost.ru", "eura.lt", "ricettoso.it", "profkom-vspu.ru", "paroissedesmureax.fr", "weesoo.com", "casascueva.es", "manteaux-cachemire.fr", "fun-up.jp", "modelspain.com", "antonio-demartino.it", "safetycams.ru", "visage.ru", "soceni.ro", "eskuvopartydj.hu", "taguspark.pt", "blogotshelnika.ru", "camping-pineta-urbino.it", "medicland.ro", "anonamos.uk", "redpen.uz", "outwellshop.ru", "qlee.ru", "vx.nl", "kikai.pt", "perfectvision.ie", "plakbandknaller.nl", "nanoecoforum.ir", "mundodehoy.com", "dolyadela.ru", "bergo.nl", "dostigatorwoman.ru", "aaba.pt", "assellemobili.com", "tamper.sk", "pizzagyar.hu", "vps296226.ovh.net", "animazionegonfiabili.it", "allezsalut.com", "prahova-colmed.ro", "subud.nl", "bedtime.no", "stowarzyszenie-aspi.pl", "b2bonlinem.com", "clasi.jp", "eport2000.pl", "primariastefancelmare.ro", "bi-academy.eu", "archicapella.nl", "robot-parts.eu", "sladkomir.ru", "4x4mania.hu", "ibcon.gr", "akabaltic.lt", "multi-vitamin.hu", "optitrader.ru", "trudexpert.pro", "toosolar.it", "agrotheka.com", "dijkersdiervoeders.nl", "war-museum.gr", "land.ru", "aquasostranien.fr", "futsalpniewy.pl", "icar-web.it", "metodmorry.ru", "apple.uz", "chunkurchak.kg", "natalia-cherdak.ru", "bit.ro", "entropiaradio.gr", "reaspekt.ru", "globalsun.hu", "liveorange.ru", "ns1.systegra.ru", "associazionepmi.it", "drogeriaklaudia.pl", "carlyft.se", "evolveskateboardsspain.es", "astuces-minceur.fr", "vixma.ru", "rightwaysolution.com", "zonnemunten.nl", "cazmo.ir", "love-care.ru", "coteauxmacariens.fr", "leliencreatif.fr", "vivipowerholding.com", "unisongroup.ru", "advocat-one.ru", "donpac.ru", "be-fitshop.nl", "hamkarit.ir", "excelsystems.in", "juwelierkanselaar.nl", "masterheater.pl", "advicegroup.ro", "cheange.me", "lacasadelcarnaval.es", "ildentistadeibambini.it", "polarchem.ru", "vebinar15.nichost.ru", "mosoptovik.ru", "quizona.it", "smesnemajice.si", "sviv54.ru", "okurikana.jp", "sibklad.ru", "ramandkhabar.ir", "krav-maga.lv", "aliceonboard.com", "racede.me", "tripta.in", "ecomild.nl", "valux.ru", "gc-ets.ru", "katja.nl", "karafarinan.ir", "andrekersten.nl", "hillaryforpresident.com", "skandiform.se", "37textilopt.ru", "puhto.ru", "gurulev.ru", "mddstudio.ru", "rwr.ru", "bougie-deco.fr", "bonnewits.nl", "be3.netangels.ru", "reptiles-online.fr", "luckytime.it", "psihologie-consultanta.ro", "nailisa.com", "dekowizja.pl", "nacore.it", "escoffier.fr", "hrnytt.se", "nakoutsis.gr", "startprogram.com", "val-doise-informatique.fr", "ingolden.gr", "rechizitelemele.ro", "latabledesroy.fr", "pokerpost.fr", "dhf.dk", "akashabe.com", "fleurtiek.nl", "lesgourmandes.fr", "kadoauomo.it", "terredelegende.fr", "rockyboots.com", "progaplus.ru", "grab.li", "sibmetcentr.ru", "zeolith-bentonit-versand.de", "biniclima.eu", "juras.sk", "stilnaya-odejda.ru", "robertocuki.hu", "kontakt.sniezka.pl", "delangevonder.nl", "crocsitalia.it", "centrum-renesans.pl", "computermania.hu", "aifa.fr", "kupiotpusk.ru", "morphsuits.es", "alainbeaudrytherapeute.com", "alis-show.ru", "babyplaze.com", "grawernia.pl", "sardinietrips.nl", "ilawa.info", "guiva.co.uk", "wolmarkt.nl", "pellionline.it", "familyph.ir", "defodio.in", "hbc-fransebulldog.nl", "draut.no", "specia.si", "strahovkayuzao.ru", "skogsskafferiet.se", "arteltour.ru", "glasstijl.nl", "beyond-x.hu", "info-ssm.ro", "food-diet.pl", "glossybox.no", "mountclimb.pro", "startov.ru", "webconectada.es", "cyberlaw.pl", "chainethermale.fr", "visa-vietnam.vn", "detgodeolsklubb.no", "aladdinblue.com", "karate-tyumen.ru", "mercedeskeys.ie", "eooplus.com", "fitoaroma.hr", "casanovadreams.es", "traducembine.ro", "ultimadesign.pl", "samogon.tv", "etten-leurbusinessplaza.nl", "clarisonic.ru", "bulkpowders.in", "goodkat.nl", "opusdei.org", "portobello-road.it", "metal.com", "wisdomwithin.ie", "funky-junk.com", "yellowmood.fi", "armandrafting.com", "dhzbeveiliging.nl", "artkraski.ru", "zvezda.rs", "moto.gda.pl", "mailsender.vn", "apartmanija.rs", "s6.nska.net", "lotovending.ru", "tech-in.gr", "magico.ro", "art-colour.gr", "aggiedz.home.pl", "rmf-friendship.nl", "portal63.ru", "stopini.lv", "dizainoarkliukas.lt", "zalinda.ru", "mavip.ru", "editions-bien-etre.com", "proverstka.com", "yungash-school.ru", "aidcredit.ru", "tropicalmarinezoo.it", "zavolokin.ru", "petcare.se", "sovetywebmastera.ru", "wideshot.fr", "dieta-na-zamowienie.pl", "www.bmtv.tv", "vector.travel", "jamas.no", "mordelles-altitude.fr", "michelin35.ru", "dejure.md", "tpeshop.in", "bonista.ru", "hotell223.bysant.no", "autodeviz.info", "imagolux.it", "servettocose.com", "playkeys.io", "stimata.it", "analitycydlabiznesu.pl", "ccfdm.ru", "sandaasesores.com", "mirzaei.ir", "eurohightech.eu", "aplix.ru", "news.dceurope.com", "radiocourtoisie.fr", "webandhardware.it", "altamira.nl", "suomenkultakello.fi", "dhatec.nl", "mieleshopping.it", "efarmasia.it", "nicolatenerelli.it", "lenardi-m.ru", "nowit.it", "easycomputing.nl", "yakcool.com", "teatrpanao.pl", "movement.my", "unigraf.bydgoszcz.pl", "casioteka.ru", "news.7forallmankind.com", "ajtsllc.com", "book.com.pl", "arbomag.nl", "mihaforbes.ru", "myslimpozitivne.sk", "barrywalsh.ie", "empowernetwork.es", "world-finance.ru", "typo3camp.pl", "magazinvision.ru", "yaischastye.ru", "osuszacze-przemyslowe.pl", "theatercultura.nl", "makarochkina.ru", "compleetgetikt.nl", "grupcertificare.ro", "cubic.lv", "100procentleuk.nl", "mmo-storage.ru", "greenmiteclean.gr", "digibook.pt", "cosmeticawinkel.nl", "angkoramazing.com", "jiggit.pl", "reconcep.nl", "machmit.nl", "chair-man.nl", "drogeriemarysienka.pl", "poecipolscy.pl", "km-tune.eu", "recordautoonderdelen.nl", "satelit.rs", "autospot.com.gr", "synfie.fr", "internomarket.ru", "convoytruckshop.hu", "orentelecom.ru", "rankingjudo.pl", "grizzlyshop.ro", "bgo.nl", "teatrodelcanguro.it", "ikkmeubels.nl", "assoraider.it", "emma-b.nl", "erdiallatkorhaz.hu", "denser.ru", "topinterim.nl", "sapal.it", "technologia-isud.ru", "myflame.ro", "wakacjeww.pl", "tvoiotzovy.ru", "4upc.ru", "kkdk.se", "rammultimedia.it", "promiteus.pl", "cookingshop.fr", "lesaucier.it", "roosinterior.nl", "ewalco.se", "bestmachinery.nl", "interart.hu", "remedium.ru", "montottonecalcio.it", "kinup.ru", "dvn.gr", "krasota-ot-prirodi.ru", "be2win.ru", "ahmedabadtonight.com", "appalachiancreativitycenter.com", "domeondv.ru", "nowesti.ru", "novoname.ru", "masseusmode.nl", "evergreen.nl", "gino-rossi.com", "vloerenverwarming.nl", "vaimaperles.com", "calabriareporter.it", "goodhumans.kz", "eriksendigital.no", "energisparhus.no", "assoradiomarinai.it", "mollekrukmakeri.se", "evaninerola.es", "zb-international.com", "stregrast.ru", "retispro.ru", "cbssemey.kz", "nexgengroup.in", "tackshop.ie", "asztroporta.hu", "seaflower.nl", "aireserv.com", "godiva.com.hk", "macrobioticamediterranea.es", "druf.ru", "hoka-en.nl", "joofogado.hu", "centromedicoriabilitativo.it", "sndr.babadu.ru", "altmedpribor.ru", "pufy.pl", "caramel-shop.ru", "albumdesign.no", "palazzosrl.it", "grandprixthiais.fr", "pienenevelien.nl", "atout-referencement.fr", "vitabox.sk", "survie.fr", "3art.si", "debeers.com", "lula-family.pl", "filarmonia.gr", "w-autosport.com", "krepchai.ru", "murripatrizia.it", "greenplants.ru", "missi.ro", "4activekidz.nl", "novhosp.ru", "serenamissori.it", "expresscards.pl", "hostplus.pl", "mi-invitacion.es", "transfers.pro", "hotels.td", "f-sign.com", "fashostyle.uk", "scotsudgironde.fr", "dinardityre.it", "buysellrepeat.tv", "tatry4u.pl", "rigertape.it", "lexpro.hu", "kasteeldehaar.nl", "mailfemale.com", "coloray.se", "melenann.ru", "pro-acti8.ru", "espacioinfantil.es", "coventis.be", "jachthond-training.nl", "antoniocaruzo.se", "startabutik.se", "maddock.ie", "oskara.ru", "quirio.be", "avsweb.ru", "9ine.ru", "plystre.no", "modul-data-center.com", "vsezaimi.ru", "kirriill.ru", "livekamin.su", "ahusbeach.com", "razoom18.ru", "warrelwater.nl", "nomadics.tk", "divertistore.fr", "compositechnologies.ru", "vesida.lt", "shopguru.uk", "archi-esthetic.ru", "lists.welaika.com", "development-solutions.eu", "ledpaneelnl.nl", "ro.mailstudiomoderna.com", "macterweb.ru", "dafy-moto.com", "astrang.nl", "modellismostatico.it", "kerstinflorian.se", "sprachenlernen24-download.de", "ru.loreal.com", "mvoconsultants.nl", "antoinette4fashion.com", "drivetutor.in", "lafloricouture.jp", "soundsetragusa.hr", "yuccacreatives.nl", "e-klimat.com", "atletaviajero.info", "frkl.pl", "galeriaagyak.hu", "bussemakerhuis.nl", "taifbloggen.se", "www.linserv.se", "quickdeck.ru", "langstraatadvocaten.nl", "nexus-shoes.ro", "canalboom.fr", "corprf.ru", "massport.it", "pollyfarma.ru", "bvcholyoke.nl", "borz.it", "lichajoelle.fr", "resurs-service.ru", "voltsea.ru", "palmtherapy.eu", "motorcircuittraining.nl", "rolserwis.pl", "la2vampire.ru", "zostonpirea.gr", "fklplay.tv", "ajtynet.sk", "www.faqss.eu", "myrjo.nl", "kinderwagen.nl", "banarasizari.com", "gisela.com", "monsantoblog.eu", "carpelancosmetics.fi", "enlace.pe", "treecharter.uk", "studiobarindelliriva.it", "tvoy-doctor-kovrov.ru", "eintproject.kz", "tiktarpmusu.lt", "evaswede.se", "decoma.nl", "arranpullen.com", "santorinitravelservices.gr", "spagolod.ru", "formaybaby.ru", "mas-scv.sk", "bablosstudio.ru", "zoo-zoo.gr", "studio-tulipan.sk", "mixsale.ru", "omring.nl", "spbgau.ru", "happymind.gr", "solyanoy-kurort.ru", "newweb.no", "mijnletsel.nl", "users567.phy.lolipop.jp", "pensionfouquet.fr", "raambekledingnederland.nl", "croquefeuille.fr", "ahtraffic.com", "smolpodarki.ru", "loft-art.ru", "theneeds.nl", "webprilika.com", "wildwildweb.es", "alaloth.com", "piastun.ru", "woonservice.nl", "mickson.com", "gemeente.groningen.nl", "meetpartners.ru", "bioelemente.ro", "xn--55-1lcdoabe2a.xn--p1ai", "pc-koning.nl", "integramilano.it", "kooyenga.nl", "ioze.pl", "husse.pl", "klinkerprom.ru", "proven.ru", "safetyproducts.nl", "gioacchinoallasia.it", "pescuitsinatura.ro", "binaryone.eu", "ru-sayt.ru", "sendtex-newsletter.com", "adcgroup.it", "trygghetscentrum.se", "pavel-kolesov.ru", "jemico.nl", "startmlm.ru", "war-toys.ru", "dorothee-schumacher.com", "smtp-s001a.hostnordic.com", "viponly06.fr", "editions-buissonnieres.fr", "nissantlalnepantla.com.mx", "7shops.ru", "kcsgy.hu", "editing.tw", "hondenschoolrotterdam.nl", "o1.sk", "sullerivedeltango.it", "mazna.ir", "dresajcanin.ro", "studiolegaletagini.eu", "kelsalle.re", "olsana.com", "pira.si", "mamille.no", "agscustomkitchens.com", "valerisalon.ru", "love-me-green.com", "termedicaramanico.it", "tabarestan.ir", "impulstraining.ro", "oradopo.it", "amrf.fr", "artcollectioninternational.nl", "akacharm.com", "laslowlife.fr", "marijke-ikt.nl", "webevrika.ru", "docshop.pt", "sterngroup.ru", "aishwaryacateringservices.com", "griekspoortc.com", "vision2music.nl", "studiointerpreti.it", "smedia.ru", "divort-rapid-si-ieftin.ro", "mailer.pracownia.org.pl", "beleefbrielle.nl", "lasergames.it", "aikawaii.com", "vdlouw.nl", "portugalbrands.pt", "aplinegps.ru", "tecomtrade.hr", "kiwiclub.se", "ctt-sib.ru", "funkmed.no", "orgonit.sk", "physiosupplies.eu", "kasteelhoeve.nl", "hoenjetpartytime.nl", "pokojzzabawkami.pl", "partly.nl", "emploi-chauffeur.fr", "alessandrapirotelli.com", "ozabore.ru", "pilsnab.ru", "nurun.com", "groupanalysis.kz", "lentepaard.nl", "orion-polovnictvo.sk", "gitinet.ir", "narrowcasting.tv", "td-hansgrohe.ru", "reply.eurotops.fr", "koakoa.fr", "topazelectro.ru", "alissagolob.com", "konstruktor-realnosti.ru", "gki.pl", "tatpirog.ru", "i20.biz", "dmconception.com", "utbildningsledare.se", "futurotech.it", "feest-gedenkbos.nl", "ahtubinskpilot.ru", "grafikalmente.it", "marcoandreoli.it", "ekobebe.it", "usashop.hu", "przewodnikurody.pl", "peternek.rs", "dartclubentree.nl", "5901.partner.net-tech.hu", "hirthbonsai.hu", "nrgm.nl", "hoppakay.com", "andcorpghana.com", "advocat-on-line.ru", "iccpmm.nl", "bigiotteriavintage.it", "alfasoft.se", "zdrowymarket24.pl", "toradojo.hu", "nagelproducten.nl", "bewustafslanken.nl", "verspanersforum.nl", "abilympics-france.fr", "veromoda.in", "moringasfinest.nl", "controledem.fr", "friv.pro", "gladiator.nl", "epik.lt", "jaszkowagorna.pl", "nctour.ro", "smsetka.ru", "boxfit.pl", "digital-devices.eu", "euroricambibus.it", "kurts.dk", "cave-et-vous.fr", "betsovet.ru", "akbulkwater.com", "riscaldamentoalegna.it", "remont23r.ru", "santy.ru", "caraudioempire.it", "armaturaspb.ru", "drhadian.ir", "glamira.hu", "trippingonfood.in", "czpz.pl", "jablonica.sk", "sklepburleska.pl", "ilimcity.ru", "nlab.com.pl", "obuv-detska.sk", "calista.ru", "sterpol.pl", "alarabiyahbainayadaik.com", "monimar.pl", "grafits.lv", "ochkipankova.ru", "florinmatei.ro", "konik.com.pl", "vadesto.nl", "amanetwork.it", "rainofstars.ru", "hmilano.it", "singlereizentips.nl", "onduly.com", "massimobonfatti.it", "jtanz.tmweb.ru", "sports-valley.nl", "alexiadistheodoros.gr", "velnet.hu", "vanavidhi.in", "screenreview.fr", "interdeko.pl", "businesssecret.ru", "1-6.jp", "static.145.55.4.46.clients.your-server.de", "excesscapacitysolution.org", "autovikupru.ru", "villalina.de", "poetensalvador.se", "seminar-pro.ru", "eyoba.nl", "newsletters.auterive31.fr", "host18.sherlockhost.co.uk", "mbut.pl", "ciessedistribuzione.it", "body.sk", "artline.nl", "svjatyni.ru", "eccellentedonna.it", "ecole-art-belfort.fr", "milosevents.fr", "grafichepioppi.it", "enternet.hu", "wehoudenvan.nl", "alefki-apartments.gr", "azionesolidale.com", "intercanada.ru", "poppers-shop.si", "avantuurlijk.nl", "ichien.ru", "promociel.fr", "consulsoft.it", "sexyexperience.fr", "colorstar.sk", "motoreplicals.ru", "petrilla.eu", "aliceingrownupland.com", "hetpaardenwinkeltje.nl", "buttsecret.nl", "repair-ipad.ru", "espritterroirs.fr", "arredamentirustici.it", "lexgrupsrl.ro", "autoflan.gr", "anjoman-zn.ir", "focusonnature.is", "gothaprive.it", "secustore.nl", "beleidsexpert.nl", "grupaoscar.pl", "aircommunication.it", "intop-media.ru", "ke6a.ru", "finance-experts.pl", "nmkliniken.se", "infogeo.ru", "marcocciaprofumi.it", "kontaktiniailesiai24.lt", "grandiorizzonti.com", "labacustic.es", "dqm.ie", "hlewnoe.ru", "yarhoney.ru", "xn--bstamatkassen-bfb.se", "tabu.tarnow.pl", "bitgdynia.pl", "8ky.ru", "copycomp.it", "duininstallatie.nl", "aprimcom.fr", "eraservices.fr", "soberway.ru", "laciudateca.es", "lk-stroy.ru", "myvinilo.com", "frasound.nl", "hotelreginacattolica.it", "hotelkaralis.gr", "acsys-tm.fr", "plantsklep.pl", "esap2000.com", "szemraj.pl", "rustreetretail.ru", "schrijfjerijk.nl", "rockymountainminerals.eu", "apasdeloulous.fr", "honk.nu", "ojardindessens.fr", "ukstroymontag.ru", "catalyseurs.fr", "roll.ie", "spcr.jp", "cosimomariamasini.it", "acheter-likes-followers.fr", "anikboutique.com", "mykristall.ru", "schutzfashion.nl", "dznet.nl", "teamleiderin100dagen.nl", "demarketingassistent.nl", "kopelia.com", "bourrelier-education.fr", "ertekeink.hu", "v-play.ru", "leronitrailers.ie", "endannogwat.nl", "megakom.info", "selene.lt", "itpath.ru", "oveeya.fr", "maryanmehlhorn.com", "fibrexhellas.gr", "profcorp.ru", "pbz.se", "arte-dell-espresso.nl", "rcc.ru", "mys.ru", "carroll.jp", "professionnels.eu", "dermanova.se", "welearning.es", "motus-v.ru", "mobilsklad.ru", "lesablier.fr", "masterclass2.ru", "karabag.com", "michielhaas.nl", "pkrtekniikka.fi", "politech.ru", "freerajdy.pl", "artxtra.nl", "fotopadova.it", "czyndobro.pl", "momentidiroma.it", "tuseitu.it", "artepresente.nl", "slo-alarmi.si", "pestiacelfutar.hu", "tribouillet.fr", "podguzniki2.ru", "outlook.pt", "volino.hr", "jokekamers.nl", "fermeduvinage.fr", "azstore.eu", "gladderr.com", "mobelcenter.es", "claudealexis-voyance.com", "dzieckosklep.pl", "pizzabox-parla.ir", "seedu.ru", "sport-team.it", "azionenonviolenta.it", "gullmester.no", "dentalcadcam.de", "brickwall.pl", "happywoodtoys.pl", "zakupydladziecka.pl", "topnakupi.si", "jogos-mario.pt", "tvoypcikolog.ru", "kalawest.ir", "kofeina-sklep.pl", "hajokotel.hu", "cinema-lumiere.pl", "yahta-vega.ru", "apolloniadentale.it", "padlik.ru", "adam-wegrzynowski.pl", "brainfit.pl", "bouncia.com", "pplc32080.ciberserver.com", "kleinmetall.de", "dermaclub.it", "hitkabina.ru", "shoes.ru", "nzozmorena.pl", "inesdelafressange.fr", "hdimr.hr", "bb-sweden.se", "dara.com.pl", "transporthistorie.nl", "traveldu.in", "ahousefullresale.com", "restaurantlatmosphere.fr", "igloo-montblanc.fr", "klub-avktriglav.si", "astro-line.hu", "promspec.nichost.ru", "tktur.ru", "mazdanews.ru", "fita.co.kr", "la-boite-a-pain.fr", "planetmesagne.it", "piomontedellamisericordia.it", "zoektuwat.nl", "hengelsportplaats.nl", "smtp.mimer.no", "bureauoptimaalpresteren.nl", "quantumworks.eu", "styleliving.it", "traderrussia.ru", "angestudio.com", "anemzetikonyvekboltja.hu", "orzsk.ru", "hotelimperium.pl", "albomkids.ru", "boardwars.eu", "comfystyle.club", "clubfonar.ru", "geo-sphere.com", "babynet.gr", "deska.lt", "center-comptech.ru", "prosto-vkysno.ru", "parafia-nepomucena.pl", "emprendedor.peruempresario.com", "minisite.ro", "pringroup.ru", "beteiligungsagentur.de", "cartelectronic.fr", "yehyeh.se", "suresnes-escalade.fr", "eurosped.hu", "lvi.ru", "elektroenergetyka.pl", "zrun.es", "entro.ru", "googlerzy.pl", "deloreanitalia.it", "avon23rus.ru", "simteq.pl", "wortalfryzjerski.pl", "dolinalesnicy.pl", "mountmedia.ru", "goldenbooks.nu", "maxita-labs.ru", "aquilav.it", "porteserramentiblog.it", "profitraf-invite.ru", "olympushealth.com", "withcar.hr", "braunbueffelshop.com", "pureandsure.in", "mamamozet.ru", "raduga-turs.ru", "vast.gr", "tradetector.it", "ayurveda.no", "wistrand.se", "liefenklein.nl", "ujfuggetlenpart.hu", "alpaka24.ru", "romix.pl", "post.tele.dk", "arte-gusto.it", "shukowwt.ru", "all-abc.ru", "tcc.co.nz", "rpaf.ru", "echoviny.sk", "levitas.ru", "sarman-armavir.ru", "abrakazabra.hu", "nikcnc.ir", "kreativehouse.it", "solnyshko86.ru", "centrocinofilosanmichele.it", "iridaboutiquehotel.gr", "iol.it", "raduga-taksimo.ru", "fietstassenwinkel.com", "safebabysystem.com", "fuentes.fr", "flinthappy.ru", "alminia.se", "macron-store.nl", "migrants.gr", "love4pearls.se", "babychick.ru", "robertrodrigo.es", "muziekwinkelmusicas.nl", "harfema.ir", "nail-artists.it", "lopekalam.ir", "szavazzra.hu", "soznanie-kkr.ru", "womenplus.ru", "admicove.com", "ooo-planning.nichost.ru", "ffhg.ie", "steamvalet.ie", "simstel.ru", "novonovosti.ru", "cvents.de", "pelouse-et-gazon.fr", "sanihellas.gr", "samentussenamstelenij.nl", "fulyu.jp", "12tune.com", "concurs-inspired.ro", "formuladostatka.ru", "pro-x.ru", "chru-strasbourg.fr", "optimizare-promovare.ro", "yourbabycan.ir", "rc-point.nl", "tectonaforestry.nl", "maxgear.pl", "somann2.fr", "cuisinecroqmimi.fr", "studentport.ru", "npovoc.ru", "oliwier.com", "wonderful-world.ru", "sieradenhoekje.nl", "rfranch.ru", "parrocchiazafferia.it", "rivistagirotondo.it", "lebomlocsomagolas.hu", "bureaupreventicas.fr", "retrobabyshop.nl", "gs-consulting.ru", "zsuzsa-dula.hu", "oireachtas.ie", "specmaster.ru", "machdichbunt.de", "autoexpres.ru", "akvamirspb.ru", "wowbaby.si", "rfinform.ru", "oupscollection.fr", "s.com", "wichelroede.nl", "heradom.fr", "aiyayurveda.com", "rdtex.ru", "wedkarstwomojapasja.pl", "emploi-logement.fr", "eduleon.pl", "futurasport.it", "mxride.pl", "myempire.ir", "farulsperantei.ro", "camperclubantichicasali.it", "janssen-beauty.ru", "websenses.hu", "of-creations.fr", "ledstation.nl", "framo.nl", "archivesoffabella.com", "espressokft.hu", "bestmassage.it", "izyshoes.gr", "dohliadac.sk", "gobelinskysport.nl", "laglund.se", "vamas.in", "harmankardon.com", "rackm.it", "matchpointsportswear.nl", "jmequipment.com", "oportunitati-afaceri.ro", "igromost.ru", "liavagateste.ro", "specialkoi.nl", "gluten-free.ro", "beetraydinfo.ru", "amcham.gr", "manfrotto.com", "dalloz.fr", "modest-trgovina.si", "belwest.ru", "choosit.com", "harvest-automotive.nl", "miacasamarche.com", "wijnhuisdetros.nl", "cchobby.es", "vivalatour.lv", "shoarmastar.nl", "style-de-vie.fr", "maul.ru", "ikon.nichost.ru", "kapsalonprophitius.nl", "jaepelt.dk", "vorotni4ok.ru", "congeladospaviarse.es", "zorgg-vadaszpuskamuves.hu", "insat-aero.ru", "alchemyres.com", "rustenrein.nl", "volnodumetc.ru", "balkezesek.hu", "readberry.fi", "nashzverolash.ru", "louandfriendshome.se", "germogen.ru", "landsbergis.lt", "umbriaecultura.it", "hotelnapoleonpesaro.it", "rsmfasade.no", "jegpalya-szeged.hu", "wijengoudsmeden.nl", "atleticariccardi.it", "ireps-corse.fr", "mteatr.ru", "omaille.ie", "kccj.jp", "kilkis-delivery.gr", "nametag.nl", "z-radio.ru", "ifoodbag.se", "wineffectfirenze.it", "mail2.ru", "incognito.nu", "cookinglife.nl", "sorvemsia.ru", "coffee365.gr", "predanie.ru", "sportgallery.gr", "morezliav.sk", "photoksu.ru", "koleckove-brusle.cz", "misoginul.ro", "emza.pl", "termodibi.it", "lifefood.nl", "sharik.ru", "rosport.nl", "pohranice.sk", "box1185.bluehost.com", "budoshop.nl", "egoweb.ru", "granlenceria.es", "fourpointstv.com", "dolce.pl", "sam58.ru", "puskikiado.hu", "levalloisiens.fr", "gemadom.fr", "aleback.se", "korolimira.ru", "bddbasesdedatos.com", "apf-handas53.fr", "remparts-aiguesmortes.fr", "actiontv.fr", "adgroma.eu", "vtvorchestve.ru", "nishicon.nl", "salonmuar.ru", "reu32.ru", "gainz.nl", "dedikkenberg.nl", "galerie-du-cheval.fr", "hypostore.nl", "poliklinika-sebetic.hr", "wholesaleonline.ru", "juweliervanpampus.nl", "pravo-med.ru", "patissime.fr", "e-dog.lv", "webdesignslanka.com", "lordan-consulting.ru", "hepajon.hu", "sweeds.com", "certificare-iso-sibiu.ro", "lagamelle35.fr", "mx4all.se", "mariner.it", "slippely.nl", "motorkledingstore.nl", "vvcm.nl", "bespicy.it", "lecoudefou.fr", "pavie.it", "reflexbrasov.ro", "zoomarino.ru", "pearanalytics.com", "fivrn.ru", "fantastycznezabawki.pl", "decomatine.com", "gioielliequitazione.it", "cnnice.fr", "top-karta.ru", "arsphoebea.ru", "epigard.it", "excello.ro", "runlp.com", "itexpert.ge", "primex.hu", "zelenihit.rs", "superpiesa.ro", "mappacastelli.it", "chefgezond.nl", "cavanlawntennisclub.ie", "shappa.si", "tornareavedere.it", "cuerpoysalud.es", "darmowe-doladowanie.pl", "isp.bsod.gr", "icetheme.com", "sortir32.fr", "travelinform.ru", "securitateonline.ro", "atolyearti.com.tr", "rufas.ru", "lowcostparkingmadrid.es", "ikorganiseer.nl", "universite-populaire-tours.fr", "creativehandmade.ru", "alcafashion.fr", "compact-code.pl", "meblekarliczek.pl", "avonsmile.ru", "puresaltluxuryhotels.com", "enableireland.ie", "alejandrocareaga.com", "desmotsdecitoyen.fr", "nitrotek.ie", "jusdolive.fr", "moka.nichost.ru", "lavizm.ru", "pronto-services.fr", "kyrenia.ru", "universalmattress.in", "networkedassets.com", "odezhda-okon.ru", "b2bfin.ru", "huislijnkantoormeubelen.nl", "lasalle-mounier.fr", "travos.ro", "banya-vrn.ru", "fortsp.ru", "zalux.com", "secretu.ru", "despri.de", "kare.pl", "pickup.ru", "meloncmd.gr", "impala-nagrobki.pl", "kiffer.tv", "modirezehn.com", "believe-e.fr", "laquilando.it", "kreativkiado.ro", "fadaifard.ir", "leesle02.cafe24.com", "arhipovaolga.ru", "internetburo.ru", "choushal.ir", "lasmascotasdeimanol.es", "construccionesortiz.es", "oneminutecoaching.nl", "nachnitebusiness.ru", "rocketa.ru", "teutschhaus.it", "acislovensko.sk", "vladmedia.ru", "percorsi-seregno.it", "td-teplosvet.ru", "panospanagiotopoulos.gr", "lesdegesz.hu", "off-grid.se", "lehesi.lk", "mypaillette.fr", "neobuild.lu", "trino.nl", "optica-alfa.gr", "adeptusakademia.pl", "immturisticamagnagrecia.it", "awesomecbd.com", "housetoys.ru", "appcent.ru", "keviks.se", "wyposazenie-sklepowe.pl", "dryckogott.se", "metall52.ru", "elius.uz", "brawwwo.pl", "stkfactory", "zcts.ru", "vikingmalt.fi", "drivingdutchmen.nl", "sukhirugs.com", "bjac.net", "unit-ict.nl", "investtalk.ru", "kz.mailstudiomoderna.com", "gironina.com", "poczpinceszet.hu", "dgk.it", "tanet.hu", "alvicalzature.it", "lovifogadas.hu", "plant-shop.ro", "mowi-kids.com", "schengen.pro", "herz.hu", "admin-vestnik.ru", "pechati-shtampi.ru", "gradinitedinromania.ro", "chilitours.hr", "captaintitemoku.fr", "fitnesslandia.pl", "w100.ru", "donland.ru", "jagrat.ru", "harmadikpart.hu", "fumbashop.nl", "hydro73.ru", "hostai.lt", "wkformaty.pl", "fnc-rostov.ru", "joelrettew.com", "top-7.ru", "szybkaprzemiana.pl", "adeptsite.info", "vegajardin.com", "ooatari.jp", "ebellezza.it", "savanya.hu", "sieradenboulevard.nl", "stockship.fr", "ofertyregionalne.pl", "robinsoncruises.nl", "graffiko.eu", "openroadfest.hu", "alfa-markt.ru", "mstsk.nichost.ru", "hobrand-algebra.nl", "masumifood.jp", "dawnywloclawek.pl", "sprdlx.nl", "alattecoffeewine.com", "ainovikov.com", "othermale.fr", "a-shop.ua", "joculvietii.ro", "otulacz.pl", "natour-lab.gr", "foto-kor.ru", "pravoslavnoe-znamenie.ru", "rugby-club-nieuil-lespoir.fr", "handdrogers.eu", "elastikagr.gr", "quattrocchi-srl.it", "alesenok.ru", "karavan.sk", "lecoshop.nl", "flyfishingmasters.se", "altrovolo.it", "cinogaz.pt", "superfoodme.nl", "actumetaltoulouse.fr", "dentdeal.com", "presidentterme.it", "amiatanews.it", "omeopaticopensiero.it", "visitystadosterlen.se", "reclamatii.md", "post-pc.fr", "bierbrouwervrij.nl", "sivkov.biz", "bouduprod.fr", "astro-psy.ru", "neverforgotten.name", "mhw-bike.fr", "monoglobe.jp", "sassz.hu", "blindtex.mx", "moreadd.my", "lidlab.biz", "hayleycarr.tv", "kulinariaotmaria.ru", "wijnlokaalbreda.nl", "pajoohesh-sara.ir", "musik-reisen.jp", "sozhegov.nichost.ru", "allbutlove.com", "lizengo.fr", "karieramamy.pl", "holisun.com", "bloominglife.jp", "royalpalace.gr", "eikerdyreklinikk.no", "it4u.com.pl", "rebnis.se", "linkedu.hk", "sinpar.tn", "agorod.pro", "javapower.ru", "courspasteur.fr", "uraniacremene.ro", "lacasasullaroccia.it", "equation-evenement.fr", "erkelferencvegyeskar.hu", "sunnext.it", "agrivet.pl", "megui.ru", "astrangerabroad.com", "teampizza.fr", "cehatex.sk", "megadacha.ru", "navigatoriskola.hu", "imunitateforte.ro", "wasstraatdewalvis.nl", "invictustravel.com", "fiorimatrimonioverona.it", "learn.com", "ifco-methode.nl", "emoda.kz", "ipirio.nl", "musingsinart.in", "36rosfirm.ru", "marvelshopping.in", "natuurlijkekrullen.nl", "hunaf.hu", "info.cc", "good-sign.ru", "mega-electromenager.fr", "badmintomania.pl", "lafuma.fr", "paperpoms.ru", "het-kompjoetertje.nl", "covar14.it", "site-krasnogorsk.ru", "cloone.com.my", "alcozer.it", "pszichonline.hu", "aerocenter.pl", "new-retail.ru", "relay03.otys.nl", "aufkleberbeschichtung.eu", "olfa.pl", "edizionialtravista.com", "petermacco.nl", "fullycommerce.com", "allrentalargentina.com", "facilities.eu", "raptakis.gr", "espinacz.pl", "grupolena.pt", "raexpert.ru", "pedrojara.es", "sokolovce.sk", "nozwidelec.pl", "studiasb.ru", "okxo.fr", "zybra.ru", "teepolku.fi", "metaks-v.nichost.ru", "czaniec-szkola.pl", "sonjawalrecht.nl", "agriturismoilmonte.it", "metalicshop.ro", "databasehuset.no", "librariaciresarii.ro", "joesbbqsmoker.nl", "stampasututto.it", "erotica.ro", "teabar.nl", "diplom54.ru", "ammanmusic.com", "zamarlik-jubiler.pl", "justcollectionman.it", "domenia.no", "e-aligator.pl", "englishbooks.pl", "fitpro.nl", "epitomos.gr", "maat-keuken.nl", "omsk-job.ru", "me-maatinterieur.nl", "t-bc.jp", "ontdekbio.nl", "oonea.com", "onetouch-boutique.fr", "localiaversa.it", "gesa79.fr", "pskite.pl", "superfoodshuis.be", "venanet.pl", "isoftware.ro", "verts-loisirs.fr", "betonverfstore.nl", "la-gatine.fr", "obernai-lasoupe.fr", "lider-design.ro", "casinotop.se", "easlanidis.gr", "bobetflanaghan.fr", "goodluckshop.ru", "kvant-ohrana.ru", "zlatkoimpex.pl", "vitaminpharmacy.kayako.com", "artlime.ru", "miscappalapipi.it", "greatbreaks.ie", "sunservice.biz", "le-ptit-caboulot.fr", "malmoairsoft.se", "wiss-ki.eu", "przepisnaszycie.pl", "gigliopizza.it", "quintoego.com", "terra-pl.eu", "verganiegasco.it", "jamiat.ir", "hotelpiccadilly.it", "dolnanitra.sk", "kole.se", "teleson.nl", "autobedrijfsmitsgrave.nl", "ksoft.ru", "rcperfection.com", "vandenbroekbv.nl", "deezcard.com", "boxpress.nl", "givingtuesday.es", "mikos.ru", "mobistoxx.com", "numismaticaleiloes.pt", "arifor.fr", "vmrobox.ru", "renoraam.nl", "chelsea1998.ru", "susport.it", "alda-creatief.nl", "floral-equilibrium.ro", "borsino.net", "satusatu.id", "istokblag.ru", "ipcatalog.ru", "pufadlaleniucha.eu", "dissenywebandorra.eu", "farachart.com", "apexstore.lu", "reagjir-ra.fr", "gabrielpanzio.hu", "edirtual.com", "crossplatform.it", "dewensboom.nl", "piate.jp", "batprodajnicentar.hr", "atp-nsk.ru", "atrisagallery.com", "grafiskahuset.com", "kalyanam.my", "nr-citynews.ru", "kataleya-nsk.ru", "planeta-tours.ru", "archicom.pl", "tarakdesign.com", "sito-mas.hr", "brocanciel.fr", "opsychiatrii.pl", "uca-74.ru", "bedhelm.nl", "only3d.ru", "svgor.ru", "kralenwinkelalbertien.nl", "rqz-paris.com", "trimmic.nl", "aquademywellness.it", "topseal.es", "mariencahuzak.com", "sernoordnederland.nl", "kirgu.ru", "ilipo.fr", "bhvstore.nl", "guide-assurance.ma", "bartelsman.net", "profysport.rs", "italian-cooking-school.it", "repopa.eu", "vzee.ru", "loeilde.fr", "2find.com.pl", "alternativ-medizin.li", "huubwijfjes.nl.v2", "collagestudio.pl", "techsol.ie", "saunahurt.pl", "bootstrappers.io", "depo-autolampa.hu", "bodyunlimited.nl", "artbookstore.pl", "altusgroup.in", "goodsport.pl", "shareloc.nl", "goedmobiel.nl", "37b.176.myftpupload.com", "e-sano.pl", "simnet.is", "eastbrothersmachinery.ie", "drupalomania.pl", "casalivini.it", "cgps.ir", "krale-schietsport.nl", "jogastudio.hu", "animaecorpocentroestetico.it", "sexyshoplapassioneverona.it", "aalbersbadkamers.nl", "sela.si", "server98.hosting.reg.ru", "witlab.es", "selectline.nl", "bitstream.com.pl", "paradentum.es", "bujet.ru", "piquadro.ru", "barkov.biz", "ikbenstil.nl", "corellian.nl", "baldur.wm.pl", "klimatos.si", "viesta.nl", "vlakci.si", "akustikisitme.com", "tris.pro", "iphone-7abonnement.nl", "eprvak.si", "24meter.se", "musicalisme.fr", "mangal-class.ru", "securepreview.com", "lagertechniek.nl", "keresztenytv.hu", "storel.ro", "levl.nl", "emporioworld.eu", "turboprezent.pl", "g3meleuz.ru", "hacofthedeaf.org", "r52.ru", "awaken.fr", "vserozetki.ru", "b-linked.nl", "cssalba.ro", "cyclosteo.fr", "newthingsdesign.it", "wyspakibica.pl", "silviyalaif.ru", "ilovemarykay.ru", "latitudweb.com", "brdleasing.ro", "electronikauto.fr", "teagreat.ru", "info31.ru", "skocciati.it", "heidisperre.no", "santhit.ru", "webded.dedwebdesign.it", "tab2.nl", "davebella.ru", "zmnowak.pl", "ufateztour.ru", "digitennewinkel.nl", "qprom.ru", "loopgroepgieten.nl", "hosting-magento.net", "getalamp.fr", "nekluet.ru", "blog.istorrent.is", "julienrobert.tv", "admindoc.com", "grammateia.gr", "sykcentr-okrug.ru", "portadizajn.hr", "print-art-read.nl", "deagostini.ua", "aevrika.ru", "ajumukhopadhyay.com", "chilla.nl", "terra-plus.ru", "wwzconsultancy.nl", "petrol.pl", "aquaverloop.nl", "florence-art.it", "angelsparrucchieri.it", "lnx.raffaellapiccolo.it", "heingericke.com", "lorapet.rs", "ebuynow.com", "resorti.fr", "oseven-fotografie.nl", "digla.ru", "baldur-nederland.nl", "aaa.pl", "torx.pl", "axxiscertification.com", "easymum.fr", "camperassandri.it", "mrinvestments.pl", "astrasol.hr", "ooboi.ru", "surprisemenow.pt", "legendary.pt", "exam.sk", "biuroweinspiracje.pl", "mrsworld.ru", "mrs-noa.nl", "corriererifiuti.it", "kagas.nl", "savethegreen.fr", "suomentehoporaus.fi", "institutfrancais.pl", "dianpu.ws", "meghanelizabethphotography.me", "wwfus.org", "host33.registrar-servers.com", "alhamracellar.com", "aitorurrutia.eu", "mazet-des-papes.fr", "m.ru", "billetesave.eu", "mafianumerique.com", "goedkoop.nl", "d-ideas.kz", "emroquantum.ro", "unm.ua", "sevensites.es", "shaya.sa", "sbx17.hosting.reg.ru", "nptec.ru", "arz5.ru", "vipadvert.ru", "nyescort.me", "koszulka.pl", "softorbits.com", "varriot-jf.fr", "agkyriaki.gr", "ahalac.fr", "cheesecake.ro", "sklepratownik24.pl", "profimag.de", "devoltage.nl", "nperfect.pl", "cuorenero.it", "jahiziekala.ir", "eureko.sk", "prace.edu.pl", "bastien-lucas.fr", "venauto.nl", "cccommunication.biz", "kupilook.ru", "zakamarki.pl", "vfczeilcharters.nl", "razdwa.pl", "nomadi.hr", "pocenikartuse.si", "ilovebest.ru", "riverina.ph", "lilouparis.com", "timbrespascher.fr", "gmx.de", "glamira.hk", "london-excursion-tours.ru", "tur-karelia.ru", "wakkakite.es", "kostevc.hr", "gastransport.nl", "cadeau-cadeau.nl", "tagan.ru", "marketypik.pl", "exclusieve-pennen.nl", "vie-associative.fr", "deadwork.ru", "savonia.ro", "mikripoli.gr", "flyconqueror.com", "istructe.ie", "woninginrichting-aanhuis.nl", "patriziadolfin.it", "metal-nef.ro", "tikribaldai.lt", "redbrickonline.co.uk", "film-blef.ru", "metalarmatura.ru", "hangszerflotta.hu", "deniskuzmin.ru", "connectmarket.ru", "lumivalko.fi", "imamrezapedia.ir", "angeltimes.ie", "arredomobilionline.it", "warsco.be", "booktogo.ro", "rent-cars.sk", "interact.it", "motochemia.pl", "banknotes.by", "stred.tv", "auditstandart.ru", "albercasaqualim.com", "komornik.pl", "observatoirecuisinespopulaires.fr", "berraboy.se", "sieraden-horloges.nl", "ambientecultura.eu", "sadidei.ru", "anubiskozmetika.com", "afoigeorgiou.gr", "dveridom.ru", "kabelsenco.nl", "qcf-credits.fr", "dialoglaw.ru", "gts6.roserve.net", "jetaim.ru", "kupit-kamaz.ru", "arahis.net", "lheurecreative.fr", "susemk.fi", "taniklucz.pl", "kraksport.com.pl", "frankfurta.ru", "klimat-str.ru", "cafemashhadyha.ir", "rafael.pl", "nathalie-events.nl", "stalprodukter.se", "koss.com", "umiserdce.ru", "web1.siteocity.com", "hadzanamartin.sk", "lenoma.ru", "spelkult.se", "dvhomecollection.it", "nindzja.ru", "verdienwatjewaardbent.nl", "broektiek.nl", "e-kereskedelem.hu", "wild-msk.ru", "planipret.com", "ekojarmark.pl", "hobbyhara.nl", "iceei.id", "spottrade.eu", "hobbyportall.ru", "toscanafc.it", "sportloisirpassion.fr", "cyberservices.nl", "monturicrap.ro", "ligakobietpolskich.pl", "caraghyoga.ie", "opencomp.nichost.ru", "white-cat.ru", "kingled.pl", "sukebe.ru", "iq-man.pl", "inkspired.ro", "goedert.lu", "calciepugni.it", "hazepitesfotok.hu", "artofdiving.hu", "keser.nl", "jitcs.ru", "hl-cruises.com", "gcn.ua", "travelmax.in", "tnnceilidh.nichost.ru", "vps5470.xlshosting.net", "fromm.nl", "kvadrat.ua", "ilcastellodicarte.it", "eco-medico.co.uk", "ogrodnictwolawenda.pl", "nykhas.ru", "realamericanheroes.tv", "autobaby.ru", "nakleiki-na-stenu.ru", "parlgrossisten.se", "usapboutique.fr", "u0241005.isp.regruhosting.ru", "mozaica.ru", "akashamultidimensionnel.com", "southernfrance.com", "kantoorprojecten.nl", "itmex.ru", "guiralsa.com", "bredabusinessplaza.nl", "stainlesswings.fr", "alladyqueen.com", "slumbersac.ie", "bymarie.fr", "splitsk.sk", "my-auto.ru", "nicecar.hk", "isolatieheld.nl", "smarknews.it", "aksenova49.ru", "talos.multiserver.gr", "universenciclopedic.ro", "cchobby.com", "ostadsho.ir", "alwaysriding.co.uk", "aventurierotice.ro", "vandegoorspeelgoed.nl", "ebiznesfest.pl", "exabytes.my", "myagenda.ru", "tencateondergoed-vetex.nl", "doogee.hu", "composite-yug.ru", "motoclubciampino.it", "sugarfree.pl", "dyszkiewicz.org", "restimax.com", "zimber.bg", "vladpokupki.ru", "myespresso.co", "xn--espaasabor-w9a.es", "apoel-molaoi.gr", "sieradenmagazine.nl", "pocket.pl", "elferinkschoenen.nl", "ceiling-decor.ru", "diacron.it", "dtg.lv", "motolife-nn.ru", "kluizenplaza.nl", "paravoz-nn.ru", "veulenveilingborculo.nl", "leovit.rs", "computerhungary.hu", "jobgigant.eu", "superwave.ru", "granvacanze.com", "comunaberceni.ro", "bazar5000.fr", "jeroenklompen.nl", "qw.ww", "partnersconsulting.es", "uthebacher.it", "avtoremkar.ru", "openarena.ro", "stroilsam.ru", "hyper-streetwear.de", "e-kalejdoskop.pl", "spete-webshops.nl", "carrozzeriemulticar.it", "ville-lespinasse.fr", "skalbimo-priemones-pigiau.lt", "artdosug.ru", "futofolia.hu", "groupcard.nl", "ten-chi.ru", "gaiamultitool.pl", "kartvrn.ru", "gureeva.tv", "notturnoconcertante.it", "socialflirt.fr", "ofertadezmembrari.ro", "muszakishop.hu", "smarttex.ru", "intensys.pl", "varianthus.se", "kpd-gs.ru", "zwerfkei.nl", "fotoclubferrara.it", "broidery.ru", "avhdistributors.com", "sahayataglobal.in", "cashconverters.pt", "gardaculinara.ro", "onetofour.pt", "piratto.pl", "bombaforgirls.nl", "2print2cut.ro", "wd-performance.de", "virtualads.com", "riscsecuritate.ro", "dealersolutions.ru", "4luck.pl", "electraboatservices.fr", "josephmercier.es", "michael-jackson.ru", "barbecuemania.it", "mfanni.ir", "logosklad.ru", "luxus-shop.sk", "technicalexpress.gr", "cowork.ph", "zmo.sk", "mswebdiensten.nl", "kredit-bezspravok-odohodah-surgut.ru", "netsmart.me", "itacacomunicazione.it", "anthologyfive.com", "hotell3.bysant.com", "comfort07.ru", "koffiemaestro.nl", "dailybyte.in", "ambm.pl", "veebi.pl", "shampury.ru", "kabelbutiken.com", "sklepbia.pl", "manfrinato.se", "webstyleservice.ru", "organicland.gr", "ice", "pichipichi-japon.fr", "dataquarterly.eu", "floordirekt.de", "parigiani.com", "importcranes.ru", "lin30.itlinks.com", "novoch-football.ru", "francescogaglianone.it", "promenadacountry.pl", "sg2plcpnl0105.prod.sin2.secureserver.net", "ent-ra.ru", "bportal.ru", "cpan2.relevate.ru", "gameplanets.ru", "casinostrategie.nl", "debosschegroenen.nl", "luban.pl", "italuvaloda.lv", "comat.ro", "poksht.lt", "polly-service.ru", "borosvill.hu", "ergotempus.pt", "sisys.jp", "e-styleisp.ru", "kupit-prodat-cheb.ru", "acp-it.pl", "natazykina.ru", "anonthemag.com", "mescalmusic.com", "solerjoyeros.es", "implementatieacademy.nl", "asdcar.it", "brahamamarket.sk", "ville-betheny.fr", "aonoco.com", "timmerbedrijfpbakker.nl", "olholm.dk", "danilodimella.it", "pannonled.hu", "buonsenso.eu", "my-mandolin.it", "adsvietnam.vn", "arrowdesign.nl", "scaryfilms.ru", "server27ssd.hostx.ro", "koziazagroda.pl", "kitchencook.fr", "infogram.pl", "regioboeket.nl", "justbelle.ru", "putevkatut.ru", "carnet-montilien.fr", "alfrescacollective.com", "kliwer.com.pl", "jacquelinevandervenne.nl", "atlaskidtech.nl", "wayouen.jp", "civileng.ru", "airtumbletrack.com", "sugroep.nl", "parrocchiabonagia.it", "voshealthshop.nl", "allvidia.ma", "naturalfreshhair.nl", "continentalfoods.be", "aerialtronics.com", "fuikaomar.es", "webshoptuinverlichting.nl", "p-avenue.ru", "itl-libri.com", "e-ditional.nl", "habitas.lt", "pravda-o-kreditah.ru", "ladabalt.ru", "vdfliert.nl", "pornbay.re", "galarti.pl", "pamono.com", "bagliosantacroce.it", "beharmony.pl", "ekl.lu", "softinfor.ru", "motoloco.gr", "anafashion.ro", "strananapeev.ru", "paulsus.ru", "all4fitness.pl", "alabamawoodlife.com", "astuce-galaxy-s3.fr", "katechein.ru", "rexbo.it", "vinaphone3g.vn", "neringa.lt", "gplus.ir", "step2future.ru", "musikkinstrumenter.no", "clearhungary.hu", "newsletter.iceipice.hr", "tryffelsvinetsvinklubb.se", "houtenhorloge.nl", "athlete-nutrition.eu", "passarellistore.it", "fitrecepty.sk", "saelectronics.gr", "lieven.nl", "beidea.it", "microtalpastudio.it", "saskatoonrealestate.in", "mathijssentech.nl", "madamemademoiselle.fr", "filieradeipiccoli.it", "exerion.pl", "shishahut.nl", "veldhovenculinair.nl", "wsus.poznan.pl", "wakacjezjoga.eu", "ledsrock.nl", "automagnate.ru", "web-biz.fr", "popast.nu", "muziekpraktijk-weerklank.nl", "ulsait.ru", "prima888.com", "malenkiy-prints.ru", "storedinformatica.it", "farmaciadelverde.it", "potencianovelo-szerek.hu", "brottosoft.it", "digitalwill.ru", "geechoo.com", "realestatelipari.it", "alainafarley.com", "dr-bruy-nicolas-chirurgiens-dentistes.fr", "artfloraplus.ru", "morwa.eu", "sanleoneformazione.it", "98hosting.com", "layka.ru", "legambientecapri.it", "alldo.se", "racunokomerc.rs", "misjonarznapost.pl", "agrafr.fr", "bikestacja.pl", "minimalia.eu", "cassoulet.fr", "akerra.me", "nummersysteem.nl", "promosalutesrls.it", "iva.se", "cegetel.net", "tok-220v.ru", "lyftare.se", "ninainvalentin.si", "3ggorla.it", "adgensite.com", "hremotion.ro", "belknaller.nl", "glossybox.com", "kidcentr.ru", "torturi-pitesti.ro", "ajkerfood.com", "lekladan.se", "rindt.interac.it", "uniquelyyou.co", "r43ds.ru", "bonduelle.ru", "eatart.fr", "pensiunea-cardinal.ro", "jacekjagusiak.pl", "decoclay.ru", "panorama44.ru", "laquotavincente.it", "simmarket.com", "metallvsem.ru", "sexcamchat.hu", "ksiegarnia.sztuka-architektury.pl", "plkcargo.ru", "nikkel.no", "elintosms.lt", "games-onlinefree.ru", "alzbetkalive.sk", "hikjesinhuis.nl", "umnikshop.ru", "demo.fr", "velonet.eu", "exiruni.ir", "inspiredby.pl", "netnarkotiki.ru", "gyermekabc.hu", "gribtsova.ru", "esagerati.it", "trendywonen.com", "teluniv.ro", "tecnoline.net", "websitegroup.pl", "behraya.ir", "tastybasics.nl", "szkolanr1.pl", "section.sk", "digitampon.fr", "news.lee.com", "outlet-italy.it", "gopsmszanowo.pl", "olv-verlag.de", "redslash.ru", "g3informatica.it", "efacile.it", "ijeee.in", "targeteasy.fr", "beerlive.ru", "tele1.lv", "coffee-bike.ru", "oko-park.hu", "natureoccitane.fr", "la-vie-sans-sucre.fr", "scmshop.eu", "itbox.pt", "eikbarn.no", "bavarbaran.ir", "biovi-baby.ru", "euximpro.fr", "weidswonenenslapen.nl", "byskin.ru", "roomroom.tv", "1stepsuccess.com", "vahdohodvrunete.ru", "lattinepersonalizzate.it", "vitaminaura.com", "newpublishers.nl", "narniatrails.fi", "cistorsps.pl", "babilon-shop.pl", "rolupro.ru", "scholtmeijertuning.nl", "axa.ua", "ec-pc.ru", "rollerhockeyfeminin.fr", "almaz-cinema.ru", "sportsmed.fr", "terepjarofelszereles.hu", "modern-woman.ru", "trolls-msk.ru", "artacrea.fr", "findernet.pl", "nanox-nutriceuticals.pl", "rwhk.hk", "slowmed.eu", "reprint.nl", "tjornarpsbuss.se", "chasovskih.ru", "nina-yspex.ru", "kickekleertjes.nl", "spravedlivo.ru", "kordonworld.hu", "quali.pl", "jorisuurwerkreparatie.nl", "systemas.ru", "oaomzk.ru", "bioiorganic.pl", "horizonfinance.fr", "vitec.ru", "vakantiehuizenhongarije.nl", "tdmagnus.ru", "news.sexualmastery.ru", "famille-sac-a-dos.fr", "stroylavkatut.ru", "regelradet.se", "vashvictor.ru", "brianzastore.it", "hi-chai.ru", "jangaavaran.ir", "import-tegels.nl", "melle.com", "ourcraft.ru", "errecigioielli.it", "maatstudio.nl", "hajdutibor.hu", "reco.nl", "vici.eu", "mihov.si", "loopbaanvitaliteit.nl", "allesvoorhoogbegaafdheid.nl", "e-diete.ro", "akmo.ru", "solunox.it", "dmhoteles.pe", "goldcours.ru", "tsktomsk.ru", "stone.ru", "greenempire.tv", "muzikas-video.lv", "atlantresor.se", "btaqa.me", "netkosice.sk", "starclass.it", "bdelliumtools.pl", "adamas-master.jp", "speculantu.ru", "magnit.ru", "arborgold.com", "gamipack.pl", "admin.it", "pricewood.ru", "sellholm.se", "thbinternational.nl", "fabelgrade.io", "casio-ufa.ru", "bsdom.ru", "izeselet.hu", "jarousek.sk", "ujarculat.hu", "westernunit.ru", "ll2.ru", "irisinfo.fr", "hortiservice.hu", "roypocock.com", "1virgola618.it", "samurai-katana-shop.nl", "shop-application.com", "carltonpescara.it", "amil24.pl", "mailer.infocom-kras.ru", "apnoist.ru", "radolit.ru", "minilabservice.pl", "viuu.fr", "asesoriapenal.es", "it-hantverkarna.se", "fotograf-glazkov.ru", "seodivision.org", "eklimatistiko.gr", "sportseason.ru", "acomps.ru", "rafys.nl", "mojomedia.ie", "fiscfidusen.sn", "amteg.ru", "4-foto-1-slovo-otvety.ru", "blog-klubok.ru", "sirplus.co.uk", "steven.co.uk", "touristikpr.eu", "zoomvino.com", "tasteslikehome.ie", "observatoiredelapublicite.fr", "annecarriere.fr", "labfortraining.it", "airlineshoesusa.com", "piskorski.fr", "nois3.it", "yenkee.cz", "na-telo.ru", "frantoiopalmadori.it", "vouwfietsonline.nl", "dekomania.fr", "beerbutler.eu", "mehanikaserp.ru", "rtoszkola.eu", "marlex.hu", "kosicak.sk", "itweekend.ua", "bahmuatelier.ro", "vitallife-stoelmassage.nl", "realitateavalceana.ro", "scipionieditore.it", "piccolaape.it", "infos.autostyle-occasion.fr", "aistprines.ru", "future4you.ru", "e-iron.gr", "siberwood.ru", "lekue.com", "niewidominatandemach.pl", "evolbike.it", "vsignale.ru", "refugees-welcome.fi", "letsideate.com", "euromoselleloisirs.fr", "mooditaly.it", "babbelijntje-blog.nl", "klubsamotnych.pl", "apotekslinsen.se", "bouwmanbuitenleveninspiratie.nl", "interfree.it", "fr-victor.ru", "najlepszeobrazy.pl", "smitseonline.nl", "nevskoersu.ru", "biokokusz.hu", "bsltruck.pl", "prevenzioneprimaria.it", "menopauza-objawy.pl", "artto.ua", "kierkegaard.no", "ecovillage.lk", "faitparmaminou.fr", "lilouplaisir.com", "igelz.ru", "park-shop.ru", "esprit-urbain.fr", "interflex-sierhekwerk.nl", "v-mire-skidok.ru", "kunsthuizen.nl", "georobotics.ge", "werkenbijbeterbed.nl", "bmipk.ru", "atletico.hu", "monevita.com", "klocketorp.se", "studiosnowpuppe.nl", "yogaprenatale.it", "miai.pl", "actions-boursieres.fr", "immobilieranice.fr", "zooparkvrn.ru", "dtmhorses.com", "parcocollibriantei.it", "rubicom.hu", "kyrort.ru", "bestiaclothes.nl", "albatrosplus.ru", "puppo-plomberie-31.fr", "okiservice.pt", "melodirama.fr", "sprint.my", "cocowell.ru", "fotoshopaalten.com", "elektroniksigaralikit.tv", "optymax.pl", "segelyadomany.hu", "hotelducommerce.lu", "promolab716.it", "madseller.ru", "grupaamax.pl", "it-energo.pl", "smyslovy.ru", "artificialgrassmen.com", "69slam-shop.si", "popuplocation.it", "akademiyagru.ru", "divainbocanci.ro", "promogliano.it", "linestore.ir", "infocontrol.pt", "gib4.ru", "streetjam.hu", "979.it", "nyomtatlak.hu", "f-skater.ru", "meblestolica.pl", "kakmnevybrat.ru", "boutiquemania.ru", "bni-india.in", "pro-stranstvo.rs", "obecbatizovce.sk", "serjtankian.ru", "nuwegexclusief.nl", "navonka.sk", "uddannelse-midtvest.dk", "profi-house.ru", "ostrokostova.ru", "tenkateshop.com", "baggybash.nl", "agrotek.gr", "alexanderexpress.com", "passionintoaction.tv", "hajoegylet.hu", "day-to-day.ru", "albalocomputer.com", "rehabilitacja-paul.pl", "raddaregnskog.se", "best-id.pt", "u-r-e.ru", "zharovs.ru", "unsportsnutrition.ie", "ammachi.hu", "lavrilleetlepapillon.fr", "zmenka-vzor.sk", "embryolisse.pl", "8-915-166-63-67.ru", "wanstone.shop-pro.jp", "thelittlepeople.ro", "gloschoroszczy.pl", "server.calliduspro.com", "homesake.in", "pokochajfotografie.pl", "123zdravi.si", "hypnotrip.fr", "gastromania.hu", "joseduckers.nl", "nijgh.nl", "cc.cc", "masterprognoz.ru", "david-borck.de", "magazinbirotica.ro", "schrikhekken.nl", "asws.nl", "parf.info", "magicnet.it", "akitashunkikou.com", "canenero.com", "xn--smslnonline-08a.se", "tronix.nl", "tertia-conseil.fr", "elmo-dd.nl", "zniczepatriotyczne.pl", "antioligarch.ru", "camagris.com", "bouwmaterialenxl.nl", "mycallcenter.gr", "oogstkaart.nl", "kobietawbiegu.pl", "dl-equipement.fr", "klapjes.nl", "rahbordnet.ir", "psp.co.rs", "collegiumartis.pl", "24print.ru", "iterra.ru", "alggardsberget.se", "heliosragazzi.it", "newoptions.nl", "albatro.ru", "baterii-lux.ro", "kyb73.ru", "pulsar.pl", "espariga.com", "luxbaby.pl", "malina-fashion.ru", "showbook.pro", "akpr.ru", "bloomberg.net", "lsv.lv", "wierzbiccy.pl", "bajc.sk", "yerf.pl", "babylandbababolt.hu", "adminim.ru", "uglory.ru", "d.ru", "rostinfor.ru", "rotomrent.co.uk", "ssoap.nl", "terraapis.ro", "lasnipodaljski123.si", "paperland.it", "kokorina-art.ru", "internetvdohod.ru", "glamira.de", "ispace.pl", "numismatist.in", "gayfactory.nl", "solaqua.hu", "kosmosufo.ru", "zisch.tg", "ilovedecor.ro", "biurofestiwalowe.com.pl", "ambientimobiliare.ro", "hobbyaruhaz.hu", "startuplaunchpad.in", "alanchiapetta.com", "avtojuvelir.ru", "biotika.pe", "asiaitech.ir", "seatycampus.fr", "cachemiremusic.fr", "grossarea.ru", "stalmen.pl", "detstvo-himki.ru", "marmirega.it", "arranyo.com", "beeldarchiefvalkenburg.nl", "mawaju.de", "obsfr.ru", "wishingonastar.ru", "retrovtap.ru", "jblasco.es", "stenior.fr", "world-of-diablo.ru", "veselie-kotyata.ru", "message.berg-air.ru", "electomania.es", "l-ke.ru", "basic-help925.ru", "anaayacareers.com", "teatrmer.pl", "vasedeny.hu", "partycentral.nl", "specialthings.it", "content-manager.it", "leanvector.ru", "vitality4life.es", "viakaukaz.pl", "lemonroom.pl", "evolshop.it", "haugesund-og-omegn-hundeklubb.no", "budopunkt.lv", "u-oas.nu", "voicemaster.ru", "actualitatistomatologice.ro", "tiklik.tn", "creativity-store.in", "sjiekeboel.nl", "microfongsm.ro", "burkeputter.cn", "italiansecurity.it", "rescuegr.gr", "secureidentification.lv", "video-prokis.ru", "usdeuro.ru", "wandw.com.pl", "infinityathens.gr", "nassjodansforening.se", "digidez.in", "sprosyvracha.ru", "smartoner.gr", "costumilingerie.it", "mlmvoin.ru", "alarabjewellers.com", "multisportshop.ir", "maxvet.hu", "fsmineralen.nl", "hotelasiago.it", "ialomitaonline.ro", "onaimeoupas.fr", "renetworkservices.in", "liveyourtalents.nl", "mai.ru", "directprivelease.nl", "fishspot.no", "avato.gr", "al-byan.com", "laclas.jp", "altikost.no", "quantumawakening.in", "kohlsmann.de", "olimpiadarussia.ru", "adulting.tv", "rowerowe.pl", "paradiz2000.ru", "drugkomi.ru", "prevue.me", "foxwar.ru", "kzgro.ru", "icon-international.tv", "ahmmotor.com", "pinokio.rs", "quop.eu", "apktopia.com", "sto-kareta.ru", "lampadaeluce.it", "fototeunissen.nl", "covert.pl", "bioeffect.fr", "tap-france.com", "droombaancoaching.nl", "aiojobs.com", "pool4you.pl", "zaryadie.nichost.ru", "lady.ru", "stanjackowskiministries.org", "vkmajsa.hu", "accuservicetiel.nl", "aotrek.com", "deco-house.pl", "atlas.dns22.com", "svegienovosti.ru", "aichach.tv", "hetfriesehart.nl", "alkeo.fr", "fornitureestampe.it", "kampeerclub.nl", "sedf.sk", "makan.gr", "intotheblue.tv", "marceletmaurice.fr", "nilus.ru", "pobox.sk", "tropicaltravelassociation.com", "keratokonus.rs", "alamarquise.fr", "slovakiatravels.com", "sgrus.ru", "bimbumbuy.it", "lucia-canovi.com", "e.stuckonyou.com", "asahigame.com", "goodwill-pr.hu", "pilgrim-invest.ru", "cautus.fi", "blagfin.ru", "it-td.ru", "caroperator.ru", "raduga-tour33.ru", "repairphone.ru", "mapp.nl", "havanaparty.lt", "eushoppingnetwork.com", "decouvrirmiami.fr", "gameinferno.fr", "bandi.pl", "salinasdosamouco.pt", "gaytoys.nl", "whywebitco.in", "thesaltedfish.com.kh", "houtgadgets.nl", "coins-ru.ru", "pcrise.jp", "kholina.ru", "kadrew.eu", "vp-c.ru", "doors51.ru", "agilstore.pt", "teledump.nl", "didlik.ru", "zooimperia.ru", "pro2b.ru", "maisonpop.fr", "furnituremind.co.uk", "miapia.it", "rena-computer.spb.su", "s-light.it", "fever.hr", "irina-starkova.ru", "ourtaberna.com", "blicomm.net", "orange-marketing.ru", "eandg.it", "giek.no", "cannonball.ie", "rusbereza.ru", "petsupplies.pl", "mondorap.it", "lastforest.in", "engeltjesendraken.nl", "mordovas.com", "estudiodelier.es", "airinasset.com", "fkm.is", "fmproductionstv.fr", "allergyfreefarm.com", "zoomemory.ru", "trendenco.nl", "jemo.ru", "aqq-academy.ru", "oikjg.pl", "rc-hobby.fr", "beehappy.kz", "fireflyaudio.it", "direct-vet.fr", "hccnet.nl", "azetprint.lt", "yritysweb.fi", "diplom-perm.ru", "miastotoplansza.pl", "22.ru", "soinsdesupport-oncolor.fr", "justpc.ru", "ul-complex.ru", "lampandlight.ie", "pied-dans-eau.fr", "astrolog.pl", "xn--80aaogchjjfod4dd7ieo1dc.xn--p1ai", "serv123-26.hostland.ru", "lansigt.nl", "aqua2music.se", "lists.techtarget.com", "ed.hu", "ooovis.ru", "appstorereviewguidelineshistory.com", "lagazzettamarittima.it", "scuolascivaldidentro.it", "lycee-abbaye.fr", "witzawitz.com", "stylistika.ru", "atscom.kz", "ksmodel.pl", "doorsprofile.ru", "bbcshop.ru", "technogamma.ru", "aguayoenterprises.com", "hobbyhall.fi", "aziende-roma.it", "copygeneral.ru", "raveh.ir", "robu.in", "rozamimoza2.ru", "moneyuniversity.ph", "unitags.in", "lacucinadinonnapapera.it", "agdoc.fr", "allerror.ru", "fonctioncommerciale.fr", "eminemitalianblog.it", "12ink.ie", "zening.it", "cameresirolo.it", "thieskookt.nl", "gatsas.gr", "ezdejo.hu", "realestaterich.ru", "amtstitchingstore.com", "xit-games.ru", "goecker.se", "kalidil.com", "motorstoreaalsmeer.nl", "fortunet.eu", "linzaza.ru", "advokatmtv.ru", "topstavebne.sk", "stroybat-nn.ru", "tambovkurort.ru", "m24agro.ru", "vinssurcaramy.fr", "ark-ecoc.ru", "elo24.eu", "edizionilucisano.it", "toonika.fi", "absoluteboardco.com", "happyrainydays.nl", "bomont.nl", "etceinfo.ma", "nailsbodybeauty.se", "jakspac.pl", "davidliss.fr", "vital-innovations.de", "osmagyaregyhaz.hu", "giuseppezanottidesign.com", "pablodj.pl", "atoll-it.ru", "sunseasons24.pl", "ayndtx.ru", "abagenzie.it", "bellapuoti.com", "lucadoniniquartet.it", "mz-system.com.pl", "anagrei.pt", "ooosn.ru", "hybridmediasolutions.nl", "nobilistore.it", "screenlink.nl", "d2media.pl", "alpha-natura.de", "aptekafarm.ru", "ascher-racing.com", "sosconversioni.it", "americanlife.fr", "jewi-shop.ru", "metacortex.hu", "alfitrade.com", "kirabarysheva.ru", "imagewear.fi", "grsites.gr", "krimoil.ru", "turboswing.com", "greencitymilano.it", "nettbutikkrating.no", "7bags.ru", "profoffice.ru", "matrixmethodeinstituut.nl", "arqcastillomerlin.com", "stockoutlet.it", "news.sin-say.com", "demidovich.ru", "mondorico.fr", "julierochereau.fr", "gmail1.com", "specelectron.ru", "club-dauphine.nl", "pergamanoshop.nl", "hackosx.ru", "sypro.nl", "ckik.hu", "gatheringstring.me", "tilt-russia.ru", "jeugdkracht.nl", "chelku.ru", "raccontafondi.it", "universdutennis.com", "fe16.hc.ru", "sorgente.com", "ippiprs.ru"}

    return Table.FindByValue(black_list, string.lower(from_domain)) ~= nil

end
---------------- Templates ---------------------
--! @brief Checks whether the headers sequence in message is equal to @pattern
--! @param pattern Pattern string which is a concatenation of headers' names: ('Received:', 'From:') -> 'Received:From:'
--! @return boolean
function CheckHeaderSeq(pattern)
    if eml.headers_sequence == '' then
        return false
    end

    return string.find(eml.headers_sequence, pattern, nil, true) ~= nil
end

--! @brief Check whether message satisfies the given template
--! @param self.family 
--! @param self.template
--! @return boolean            
function TemplateCheck(self)

    local mime_part = 0
    local headers = Context:GetHeaders(mime_part)
    if not headers then return false end

    local template = bot_templates[self.family][self.template]
    
    -- Headers: Sequence
    if template.Sequence and not CheckHeaderSeq(template.Sequence) then return false end
    
    -- Slots: Fill
    local slots = {}
    for _, trio in pairs(template.SlotsFill) do
        slots[trio.number] = {}             --! let's store a table with values from all matched headers here (usually only one value)
        headers:SetIteratorStart()
        
        local whole_header = headers:GetHeaderValue(trio.header)
        local saved_captures = 1
        
        while whole_header ~= nil do
            local match_res = string.match(whole_header, trio.captcha)
            if match_res ~= nil then 
                slots[trio.number][saved_captures] = match_res
                saved_captures = saved_captures + 1
            end
            whole_header = headers:GetHeaderValue(trio.header)
        end
    end
    
    -- Slots: Check
    for _, trio in pairs(template.SlotsCheck) do
        headers:SetIteratorStart()
        
        local whole_header = headers:GetHeaderValue(trio.header)
        local check_res = false
        
        while whole_header ~= nil do
            for _, check_value in ipairs(slots[trio.number]) do
                if type(check_value) == "string" and string.match(whole_header, trio.captcha) == check_value then
                    check_res = true 
                    break
                end
            end
            whole_header = headers:GetHeaderValue(trio.header)
        end
        if check_res == false then return false end
    end
    
    -- Headers: Regexpes
    if template.Headers then 
        for _, pair in pairs(template.Headers) do
            if not HeaderMatch{header=pair.header, regexp=pair.regex} then return false end
        end
    end

    -- Attachment Headers: Regexpes
    if template.AttachmentHeaders then 
        for _, trio in pairs(template.AttachmentHeaders) do
            if not AttachmentHeaderMatch{header=trio.header, regexp=trio.regex, mime_part=trio.part} then return false end
        end
    end
    
    -- Additional
    if template.Additional then
        local result
        for _, condition in pairs(template.Additional) do
            if condition.negative then result = not condition[1](condition) else result = condition[1](condition) end
            if not result then return false end   
        end
    end
  
    return true
end

--! @brief Check whether message satisfies the given templates group
--! @param self.template_group Templates group with all necessary information that have to be checked
--! @return boolean 
function TemplateGroupCheck(self)

    for template_name in pairs(bot_templates[self.family]) do
        if TemplateCheck{family = self.family, template = template_name} then return true end
    end
    return false
end

--! @brief Checks whether the headers sequence in message is equal to sequence (analog CheckHeaderSeq for using in rules)
--! @param self.sequence Pattern string which is a concatenation of headers' names: ('Received:', 'From:') -> 'Received:From:'
--! @return boolean
function SequenceCheck(self)
    if not self.sequence then error ("Bad argument to SequenceCheck") end
    return  CheckHeaderSeq(self.sequence) 
end

---------------- Category ---------------------

--! @brief Check some categories
--! @return boolean 
function Kadr25Category()
  if not CallCF() then return false end
  if CategoryMatch{category="Content/Stufflikefishes/Best"} and
    (CategoryMatch{category="Content/DiplomasEducation/British/Learn"} or CategoryMatch{category="Content/DiplomasEducation/British/Language"} or
    CategoryMatch{category="Content/DiplomasEducation/British/Salary"} or CategoryMatch{category="Content/DiplomasEducation/British/Foreigner"} or
    CategoryMatch{category="Content/DiplomasEducation/British/BetterThan"})
  then return true
  end
  if CategoryMatch{category="Content/DiplomasEducation/British/Language"} and
    (CategoryMatch{category="Content/DiplomasEducation/British/Salary"} or CategoryMatch{category="Content/DiplomasEducation/British/Learn"})
  then return true
  end
  if CategoryMatch{category="Content/DiplomasEducation/British/Possibility"} and
    (CategoryMatch{category="Content/DiplomasEducation/British/Salary"} or CategoryMatch{category="Content/DiplomasEducation/British/Foreigner"})
  then return true
  end
  if CategoryMatch{category="Content/DiplomasEducation/British/Learn"} and
    CategoryMatch{category="Content/DiplomasEducation/British/BetterThan"}
  then return true
  end
  return false
end

--! @brief Check some categories
--! @return boolean 
function VisionCategory()
  if not CallCF() then return false end
  if CategoryMatch{category="Content/Stufflikefishes/Best"} and
    ((CategoryMatch{category="Content/Stufflikefishes/Vision/See"} and (CategoryMatch{category="Content/Stufflikefishes/Vision/World"} or CategoryMatch{category="Content/Stufflikefishes/Vision/Possibility"})) or
    (CategoryMatch{category="Content/Stufflikefishes/Vision/Sight"} and CategoryMatch{category="Content/Stufflikefishes/Vision/Have"}))
  then return true
  end
  if CategoryMatch{category="Content/Stufflikefishes/Vision/Protect"} and
    CategoryMatch{category="Content/Stufflikefishes/Vision/Sight"} and CategoryMatch{category="Content/Stufflikefishes/Vision/Bad"}
  then return true
  end
  if CategoryMatch{category="Content/Stufflikefishes/Vision/Protect"} and
    CategoryMatch{category="Content/Stufflikefishes/Vision/Glasses"}
  then return true
  end
  if CategoryMatch{category="Content/Stufflikefishes/Vision/Return"} and
    CategoryMatch{category="Content/Stufflikefishes/Vision/Sight"}
  then return true
  end
  return false
end

--! @brief Check some categories
--! @return boolean 
function CigarettesCategory()
  if not CallCF() then return false end
  if CategoryMatch{category="Content/Stufflikefishes/Cigarettes/BadStuff"} and
    (CategoryMatch{category="Content/Stufflikefishes/Cigarettes/Stop"} or CategoryMatch{category="Content/Stufflikefishes/Cigarettes/NotCool"} or CategoryMatch{category="Content/Stufflikefishes/Lovers/Method"})
  then return true
  end
  return false
end

--! @brief Check some categories
--! @return boolean 
function ManipulationCategory()
  if not CallCF() then return false end
  if CategoryMatch{category="Content/Stufflikefishes/Possibility"} and
    ((CategoryMatch{category="Content/Stufflikefishes/Manipulation/Rule"}and CategoryMatch{category="Content/Stufflikefishes/Manipulation/Easy"}) or 
    (CategoryMatch{category="Content/Stufflikefishes/Lovers/Queen"} and CategoryMatch{category="Content/Stufflikefishes/Manipulation/Stunning"}) or
    (CategoryMatch{category="Content/Stufflikefishes/Lovers/Queen"} and CategoryMatch{category="Content/Stufflikefishes/Lovers/Every"}))
  then return true
  end
  if CategoryMatch{category="Content/Stufflikefishes/Manipulation/Rule"} and
    ((CategoryMatch{category="Content/Stufflikefishes/Manipulation/Man"}and CategoryMatch{category="Content/Stufflikefishes/Want"}) or 
    CategoryMatch{category="Content/Stufflikefishes/British/Learn"})
  then return true
  end
  return false
end

--! @brief Message Has Image
--! @return boolean
function HasImage()
    if tonumber(eml.corrupted_image_count) > 0 or tonumber(eml.frame_count) > 0 then
        return true
    end
    return false
end

--! @brief Wrong time in msgid Airmail mailer
--! @return boolean
function AirmailWrongTime() -- Use only with AirMail!!
    MessageHeaders:SetIteratorStart()
    local message_id = MessageHeaders:GetHeaderValue("Message-Id")
    if message_id == nil then return false end
 
    MessageHeaders:SetIteratorStart()
    local date_header = MessageHeaders:GetHeaderValue("Date")
    if date_header == nil then return false end

    --etPan.f08b2101.06f7a199.f015@server.local>
    local _,_,msgid_date = string.find(message_id, "<etPan%.([a-z0-9]+)%.[a-z0-9]+%.[a-z0-9]+@")
    if msgid_date == nil then return false end
    
    local _,_,yeardate = string.find(date_header, "%s+(%d%d%d%d)%s+%d%d:%d")
    if yeardate == nil then return false end 
    
    local stamp = tonumber("0x"..msgid_date)
    msgid_year = os.date("%Y", stamp)
    if msgid_year == yeardate  then return false end         -- less than year difference
    
    return true 
    
end 

--! @brief Wrong time in msgid Sparrow mailer
--! @return boolean
function SparrowWrongTime() -- Use only with Sparrow!!
    MessageHeaders:SetIteratorStart()
    local cont_type = MessageHeaders:GetHeaderValue("Content-Type")
    if cont_type == nil then return false end
    
    MessageHeaders:SetIteratorStart()
    local date_header = MessageHeaders:GetHeaderValue("Date")
    if date_header == nil then return false end

    --Content-Type: multipart/alternative; boundary="52d7f0cc_19495cff_8a2d"
    local _,_,boundary_date = string.find(cont_type, "boundary=\"([a-z0-9]+)_")
    if boundary_date == nil then return false end
    
    local _,_,yeardate = string.find(date_header, "%s+(%d%d%d%d)%s+%d%d:%d")
    if yeardate == nil then return false end 
    
    local stamp = tonumber("0x"..boundary_date)
    msgid_year = os.date("%Y", stamp)
    if msgid_year == yeardate  then return false end  
    
    return true 
    
end  

function MsgidCreatedByRecipient()
    if not eml.first_received or eml.first_received == '' then return false end
    
    local _,_,received_by = string.find(eml.first_received, "by ([%w-]+%.[%w.-]+) ")
    if not received_by then return false end
    
    local _,_,received_from = string.find(eml.first_received, "from ([%w.-]+) ")
    if not received_from then return false end
    
    MessageHeaders:SetIteratorStart()
    local msgid = MessageHeaders:GetHeaderValue("Message-ID")
    if not msgid then return false end
    local _,_,msgid_domain = string.find(msgid, "@([%w-]+%.[%w.-]+)>")
    if not msgid_domain then return false end
    
    if msgid_domain==received_by and msgid_domain~=received_from then 
        return true 
    end
    
    return false
end


function PostfixTime()
    MessageHeaders:SetIteratorStart()
    local received = MessageHeaders:GetHeaderValue("Received")
    if not received then return false end
    
    MessageHeaders:SetIteratorStart()   
    local msgid = MessageHeaders:GetHeaderValue("Message-Id")
    if not msgid then return false end
    
    
    local postfix = RegexMatch(received, "[Pp]ostfix")  
    local long = RegexMatch(msgid, "<20\\d+\\.[A-F\\d]{11}@")
    
    if postfix and long then
	local month_number={Jan="01", Feb="02", Mar="03", Apr="04", May="05", Jun="06", Jul="07", Aug="08", Sep="09", Oct="10", Nov="11", Dec="12"}
	local rd = {}, sign, offset
	rd.day, rd.month, rd.year, rd.hour, rd.min, rd.sec, sign, offset = string.match(received, "%s+(%d+)%s+(%a+)%s+(%d+)%s+(%d+):(%d+):(%d+)%s+([%+%-])(%d%d)%d%d")
        rd.month=month_number[rd.month]
	if not rd.day or not rd.month then return false end
	
	if sign=='+' then
	    rd.hour = rd.hour - offset
	        if rd.hour < 0 then 
		    rd.hour = 24 + rd.hour
		    rd.day = rd.day - 1 
		end
	else  
	    rd.hour = rd.hour + offset
	      if rd.hour > 24 then
		  rd.hour = rd.hour - 24
		  rd.day = rd.day + 1
	      end
	end
	
	r_date = ("%s%s%02d%02d"):format(rd.year, rd.month, rd.day, rd.hour)   -- Всегда будет минутная погрешность, не стоит даже заморачиваться
	local _,_,ms_date = string.find(msgid, "<(20%d%d%d%d%d%d%d%d)%d%d%d%d%.")
	if not ms_date then return false end
	
	if tonumber(ms_date) == tonumber(r_date) then 
	    return true
	else 
	    return false
	end 
    else 
        return false
    end
end


function UUID() -- Использовать с Iphone/Ipad Mail!
    MessageHeaders:SetIteratorStart()   
    local msgid = MessageHeaders:GetHeaderValue("Message-Id")
    if not msgid then return false end
    
    local uuidmsgid = RegexMatch(msgid, "<[A-F\\d]{8}-[A-F\\d]{4}-[A-F\\d]{4}-[A-F\\d]{4}-[A-F\\d]{12}@")
    if not uuidmsgid then return false end
    
    local idver, idbyte = string.match(uuidmsgid, "<[A-F%d]+-[A-F%d]+-([A-F%d])[A-F%d]+-([A-F%d])[A-F%d]+-[A-F%d]+@")
    idver = RegexMatch(idver, "[12345]")
    idbyte = RegexMatch(idbyte, "[89AB]")
    if not idver or not idbyte then return true end
    
    return false
    
end


function MissedOrPostfix()
    if (not HasHeader{header="Message-Id"} and not HasHeader{header="Resent-Message-Id"} and not HasHeader{header="X-MsgID"}) or PostfixTime() then return true end
    return false
end


function DatePostfix()
   MessageHeaders:SetIteratorStart()
   local received = MessageHeaders:GetHeaderValue("Received")
   if not received then return false end
   
   MessageHeaders:SetIteratorStart()
   local Date = MessageHeaders:GetHeaderValue("Date")
   if not Date then return false end
   
   local time = RegexMatch(Date, "[A-Z][a-z][a-z], \\s?[0-9]+ [A-Z][a-z][a-z] [0-9]{4} [0-9]{2}:[0-9]{2}:[0-9]{2} [+-][0-9]+ \\([A-Z]+\\)")
   if not time then return false end
   
   local postfix_date = false
   
   while received do
     next_received = received
     local received_date = RegexMatch(next_received, "[A-Z][a-z][a-z], \\s?[0-9]+ [A-Z][a-z][a-z] [0-9]{4} [0-9]{2}:[0-9]{2}:[0-9]{2} [+-][0-9]+ \\([A-Z]+\\)")
     local received_postfix = RegexMatch(next_received, "Postfix")
     if received_date == time and received_postfix then postfix_date = true break end
     received = MessageHeaders:GetHeaderValue("Received")
   end
   
    if postfix_date == true then return true else return false end
    
end

function UseMassMail()
    return use_mass_mail 
end

function UseUtf8()
    return use_utf8_cf
end

function DateMissedOrPostfix()
    if (not HasHeader{header="Date"}) or DatePostfix() then return true end
    return false
end

function FromRealNameInBody()
    if not CallCF() then return false end

    local data
    local data_size = 0 
    
    Context:MsgPartsIteratorStart(MSG_PARTS_ITERATOR_TYPE_TEXT_CF_UTF8)
    data, data_size = Context:GetMsgPartData(data_size)
    if not data then return false end 

    MessageHeaders:SetIteratorStart()
    local from = MessageHeaders:GetHeaderValue("From")
    if not from then return false end
    
    local _,_,real_from = string.find(from, "\"([a-z%d._-]+)\" <")
    if not real_from then return false end
    
    local thatword = data:match("\n\r?\n([a-z%d._-]+)\r?\n")
    if not thatword then return false end
    
    if thatword == real_from then return true end
    
    return false
end


--! @brief disable TRUST_EXCHANGE for kis
--! @return boolean
function KisApplicationId()
    local application_id = Context:GetAttribute(attrs.MAIL_ATTR_APPLICATION_ID)
    if application_id and (application_id == application_id_code['kis'] or application_id == application_id_code['old_kis']) then
        return true
    end
    return false
end

--! @brief check BADUTF in body and text
--! @return boolean
function BadUtf()
    local build = Context:GetAttribute(attrs.MAIL_ATTR_KAS_VERSION) or 'error'
    if string.find(build, '^5%.[01234]%.') ~= nil then return false end
    --if not string.find(build, '^5%.5%.') then return false end -- no bad utf feature

    local data
    local data_size=0
    local RegexMatch=RegexMatchCached_raw
--body
    Context:MsgPartsIteratorStart(MSG_PARTS_ITERATOR_TYPE_TEXT_RAW)

    data, data_size = Context:GetMsgPartData(data_size)
    while data do
        if data and data_size then
            local success, result = pcall(RegexMatch, data, [[^]])
            if not success then
                if string.find(result, "PCRE_ERROR_BADUTF8", nil, true)
                    then return true
                end
            end
        end
        data, data_size = Context:GetMsgPartData(data_size)
    end
--text
    data=nil
    data_size=0
    if not CallCF() then return false end

    Context:MsgPartsIteratorStart(MSG_PARTS_ITERATOR_TYPE_TEXT_CF_UTF8)
    data,data_size = Context:GetMsgPartData(data_size)
    while data do
        if data and data_size then
            local success, result = pcall(RegexMatch, data, [[^]]) 
            if not success then 
                if string.find(result, "PCRE_ERROR_BADUTF8", nil, true)
                    then return true
                end
            end
        end
        data,data_size = Context:GetMsgPartData(data_size)
    end

    return false
end

--! @brief check html errors in body
--! @return boolean
function HasHtmlError()
    if type(eml.html_errors) == 'table' then
        if eml.html_errors[1] ~= nil then
            return true
        end
    end
    return false
end 

--! @brief check specific html error
--! @return boolean
function CheckHtmlError(self)
    if not self.err then 
        error("Invalid parameters for CheckHtmlError!")
    end
    if HasHtmlError() then
        for _, err_text in pairs(eml.html_errors) do
            if self.err == err_text then
                return true
            end
        end
    end
    return false
end
    
--! @brief check unique tags count
--! @return boolean
function UniqueTagsCount(self)
    if not eml.unique_tags_count then
        return false
    end

    if tonumber(self.value) then 
        return ((eml.unique_tags_count or 0) == tonumber(self.value))
    elseif tonumber(self.min)  or tonumber(self.max) then
        return CheckRange((eml.unique_tags_count or 0), self.min, self.max)
    else
        error("UniqueTagsCount: Invalid value or min and max!")
    end
    return false
end

--! @brief check all tags count
--! @return boolean
function AllTagsCount(self)
    if not eml.all_tags_count then
        return false
    end

    if tonumber(self.value) then 
        return ((eml.all_tags_count or 0) == tonumber(self.value))
    elseif tonumber(self.min)  or tonumber(self.max) then
        return CheckRange((eml.all_tags_count or 0), self.min, self.max)
    else
        error("AllCount: Invalid value or min and max!")
    end
    return false
end

--! @brief check tags count by name
--! @return boolean
function TagsCountByName(self)
    if type(eml.tags_count) ~= 'table' then
        return false
    end

    if type(self.name) ~= 'string' then
        error("TagCountByName: Bad tag name!")
    end
    if tonumber(self.value) then 
        return ((eml.tags_count[self.name] or 0) == tonumber(self.value))
    elseif tonumber(self.min)  or tonumber(self.max) then
        return CheckRange((eml.tags_count[self.name] or 0), self.min, self.max)
    else
        error("TagCountByName: Invalid value or min and max!")
    end
    return false
end

--! @brief
--! @return boolean
function HasUnknownTagAttribute()

    local next = next

    if type(eml.tags_count) ~= 'table' or next(eml.tags_count) == nil
    then
        return false
    end

    local local_attr = {
        body = {align=true, alink=true, background=true, bgcolor=true, link=true, offset=true, text=true, vlink=true, width=true, yahoo=true, yahoofix=true},
	a = {alias=true, align=true, border=true, charset=true, coords=true, download=true, href=true, hreflang=true, media=true, name=true, ref=true, rel=true, rev=true, shape=true, target=true, type=true},
	td = {abbr=true, align=true, axis=true, background=true, bgcolor=true, style=true, char=true, charoff=true, colspan=true, headers=true, height=true, nowrap=true, rowspan=true, scope=true, valign=true, width=true},
	tr = {align=true, bgcolor=true, char=true, charoff=true, height=true, itemscope=true, itemtype=true, valign=true, style=true}
    }

    local check_tag_exist = false
    for k, _ in pairs(local_attr) do
        if eml.tags_count[k] then
            check_tag_exist = true
            break
        end
    end
    if not check_tag_exist then return false end

    local global_attr = {accesskey=true, class=true, contenteditable=true, contextmenu=true, dir=true, draggable=true, dropzone=true, hidden=true, id=true, lang=true, spellcheck=true, style=true, tabindex=true, title=true, translate=true}

    local global_event_attr = {onafterprint=true, onbeforeprint=true, onbeforeunload=true, onerror=true, onhashchange=true, onload=true, onmessage=true, onoffline=true, ononline=true, onpagehide=true, onpageshow=true, onpopstate=true, onresize=true, onstorage=true, onunload=true, onblur=true, onchange=true, oncontextmenu=true, onfocus=true, oninput=true, oninvalid=true, onreset=true, onsearch=true, onselect=true, onsubmit=true, onkeydown=true, onkeypress=true, onkeyup=true, onclick=true, ondblclick=true, onmousedown=true, onmousemove=true, onmouseout=true, onmouseover=true, onmouseup=true, onmousewheel=true, onwheel=true, ondrag=true, ondragend=true, ondragenter=true, ondragleave=true, ondragover=true, ondragstart=true, ondrop=true, onscroll=true, oncopy=true, oncut=true, onpaste=true, onabort=true, oncanplay=true, oncanplaythrough=true, oncuechange=true, ondurationchange=true, onemptied=true, onended=true, onerror=true, onloadeddata=true, onloadedmetadata=true, onloadstart=true, onpause=true, onplay=true, onplaying=true, onprogress=true, onratechange=true, onseeked=true, onseeking=true, onstalled=true, onsuspend=true, ontimeupdate=true, onvolumechange=true, onwaiting=true, onshow=true, ontoggle=true}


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
    local attribute_name, attribute_name_lower, attributeIterator, attribute
    local tag_name, tag_name_lower

    local tagIterator = html:GetTagIterator()
    local tag = tagIterator:GetNext()

    while tag do
        if not tag:IsClosing() then
            tag_name = tostring(tag:GetName())
            tag_name_lower = tag_name:lower()

            if local_attr[tag_name_lower] then
                attributeIterator = tag:GetAttributesIterator()
                attribute = attributeIterator:GetNext()
                while attribute do
                    attribute_name = attribute:GetName()
                    attribute_name_lower = attribute_name:lower()
                    if
                        not local_attr[tag_name_lower][attribute_name_lower]
                        and not global_attr[attribute_name_lower]
                        and not global_event_attr[attribute_name_lower]
                        and string.find(attribute_name_lower, "^data%-") == nil 
                        and string.find(attribute_name_lower, "margin") == nil
                        and string.find(attribute_name_lower, "^xmlns") == nil
                        and string.find(attribute_name_lower, "^_") == nil
                    then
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

--! @brief
--! @return boolean
function UrlsSameDomain()
    if eml.urls == 1 then return false end
    
    if type(eml.second_level_domains) ~= 'table' then 
        return false
    end
    if #eml.second_level_domains == 1 then
        return true
    elseif #eml.second_level_domains == 0 or #eml.second_level_domains == nil then
        return false
    else
        local domains = { }
        local count_del = 0
        for i, d in ipairs(eml.second_level_domains) do
            if RegexMatch(d, [[(?i)(?:avast|zillya|nospammer|kaspersky)]]) then
                count_del = count_del + 1
            else table.insert(domains, d)
            end
        end
        if #domains == 1 and ((eml.urls - count_del) > 1) then
            return true
        end
    end
    
    return false
end 

--! @brief
--! @return boolean
function UrlsSameTLD()
    if type(eml.first_level_domains) == 'table' 
        and #eml.first_level_domains == 1 then
        return true
    end
    return false
end 

--! @brief
--! @return boolean
function UrlAndFromSameDomain()
    if 
        not eml.from_second_level_domain
        or eml.from_second_level_domain == ''
        or type(eml.second_level_domains) ~= 'table'
        then
        return false 
    end

    for i, d in ipairs(eml.second_level_domains) do
        if eml.from_second_level_domain == d then
            return true
        end
    end
    return false

end 

function IsSpoofedCompanyUrl(url, companies)
    local org_domain = ParseSecondLevelDomain(ParseUrl(url).host)
    return org_domain and not ListMatch(org_domain, companies) and ListMatch(url, companies)
end

function HasSpoofedCompanyUrl(self)
    return not not Table.FindByValue(eml.urls_uniq, self.list or {}, IsSpoofedCompanyUrl)
end

function HasShortUrlHosts()
    return type(eml.short_url_hosts) == "table" and #eml.short_url_hosts > 0
end

function HasInvalidTags()
    if type(eml.invalid_tags_count) ~= "table" then return false end
    if type(eml.invalid_tags_count[1]) ~= "number" then return false end 
    return eml.invalid_tags_count[1] > 0
end

function InvalidTagsCountMoreThen50()
    if type(eml.invalid_tags_count) ~= "table" then return false end
    if type(eml.invalid_tags_count[1]) ~= "number" then return false end 
    return eml.invalid_tags_count[1] > 50
end

function InvalidTagsCountMoreThen100()
    if type(eml.invalid_tags_count) ~= "table" then return false end
    if type(eml.invalid_tags_count[1]) ~= "number" then return false end 
    return eml.invalid_tags_count[1] > 100
end

function HasEmptyTags()
    if type(eml.invalid_tags_count) ~= "table" then return false end
    if type(eml.invalid_tags_count[2]) ~= "number" then return false end 
    return eml.invalid_tags_count[2] > 0
end

function HasSpecificNamespaceTags()
    if type(eml.invalid_tags_count) ~= "table" then return false end
    if type(eml.invalid_tags_count[3]) ~= "number" then return false end 
    return eml.invalid_tags_count[3] > 0
end

function HasHtml5Tags()
    if type(eml.invalid_tags_count) ~= "table" then return false end
    if type(eml.invalid_tags_count[4]) ~= "number" then return false end 
    return eml.invalid_tags_count[4] > 0
end

function HasDomainLaterYear(self)
    if type(eml.first_level_domains) ~= "table" or not tonumber(self.year) then return false end
    for _, d in pairs(eml.first_level_domains) do
        if gTLD.domainTable[d] and (tonumber(self.year) <= gTLD.domainTable[d]) then
            return true
        end
    end
    return false
end

function HasGenericTLD()
    if type(eml.TLD_type) == "table" and eml.TLD_type['generic'] == true then
        return true
    end
    return false
end

function Has2015GenericTLD()
    if type(eml.TLD_type) == "table" and eml.TLD_type['2015'] == true and eml.TLD_type['generic'] == true then
        return true
    end
    return false
end

function Has2013LaterGenericTLD()
    if type(eml.TLD_type) == "table" and (eml.TLD_type['2013'] == true or eml.TLD_type['2014'] == true or eml.TLD_type['2015'] == true) and eml.TLD_type['generic'] == true then
        return true
    end
    return false
end

function HasUnknownTLD()
    if type(eml.TLD_type) == "table" and eml.TLD_type['unknown'] == true then
        return true
    end
    return false
end

function Has2015GenericOrUnknownTLD()
    return (Has2015GenericTLD() or HasUnknownTLD())
end

function NewDomainEK()

    if type(eml.first_level_domains) ~= 'table' or #eml.first_level_domains == 0 then
        return false
    end

    for _, d in pairs(eml.first_level_domains) do
        if
            d == 'рф'
            or d == 'eu'
            or d == 'info'
            or d == 'mail'
            or d == 'орг'
            or d == 'рус'
            or d == 'moscow'
            or d == 'москва'
            or d == 'me'
        then
            return false
        elseif
            d == 'uy'
        then
            return true
        end
    end
    if type(eml.TLD_type) == "table" and
        (eml.TLD_type['2009'] == true or
        eml.TLD_type['2010'] == true or
        eml.TLD_type['2011'] == true or
        eml.TLD_type['2012'] == true or
        eml.TLD_type['2013'] == true or
        eml.TLD_type['2014'] == true or
        eml.TLD_type['2015'] == true)
    then
        return true
    end
    return false
end

function MsgIdDomainNotInRecevied()
    local second_domain = eml.msgid_second_level_domain
    if type(second_domain) ~= "string" then return false end
    
    MessageHeaders:SetIteratorStart()
    local received = MessageHeaders:GetHeaderValue("Received") 
    while received do
        if string.find(received, second_domain, nil, true) then
            return false
        end
        received = MessageHeaders:GetHeaderValue("Received")
    end
    return true
end

local function IsIpv4Address(domain)
    return RegexMatch(domain, [[\.\d++$]])
end

function IsKnownDomain(domain)
    return IsIpv4Address(domain) or pcall(ParseOrganizationDomain, domain)
end

-- TLD
EmlFeatures.TLD_type = function()
    if type(eml.second_level_domains) ~= 'table' or #eml.second_level_domains == 0 then
        return false 
    end
    
local y2015 = {pictet = true, ["澳門"] = true, tickets = true, goo = true, jewelry = true, ["工行"] = true, hangout = true, sex = true, redstone = true, thd = true, movie = true, forex = true, bingo = true, epson = true, hockey = true, chat = true, gold = true, football = true, leclerc = true, bbva = true, tennis = true, lotte = true, komatsu = true, men = true, accountant = true, aig = true, dclk = true, mma = true, goldpoint = true, film = true, guge = true, accenture = true, loan = true, cafe = true, ntt = true, dabur = true, mba = true, cyou = true, ["政府"] = true, sony = true, canon = true, java = true, bible = true, yodobashi = true, casino = true, tech = true, honda = true, hitachi = true, afl = true, ifm = true, cars = true, cfd = true, spreadbetting = true, icu = true, study = true, liaison = true, earth = true, soccer = true, ski = true, love = true, goog = true, sap = true, corsica = true, philips = true, download = true, jll = true, xerox = true, sucks = true, bauhaus = true, weir = true, swiss = true, abb = true, maif = true, auto = true, jcb = true, show = true, dog = true, broker = true, ["餐厅"] = true, golf = true, ["信息"] = true, mtpc = true, express = true, ["健康"] = true, courses = true, date = true, mtn = true, ["飞利浦"] = true, sener = true, chloe = true, ["慈善"] = true, xin = true, win = true, icbc = true, walter = true, online = true, sandvikcoromant = true, toray = true, apartments = true, lol = true, theater = true, markets = true, sandvik = true, fans = true, team = true, cisco = true, site = true, taxi = true, saxo = true, school = true, style = true, barclaycard = true, boats = true, rent = true, tours = true, sncf = true, ["时尚"] = true, bbc = true, doha = true, faith = true, coupons = true, brother = true, barclays = true, run = true, review = true, racing = true, ads = true, plus = true, fyi = true, fan = true, kyoto = true, piaget = true, panerai = true, seat = true, page = true, erni = true, trading = true, nec = true, news = true, nico = true, bridgestone = true, cfa = true, nadex = true, ["ελ"] = true, lupin = true, 
promo = true, living = true, clinique = true, lamer = true, safety = true, origins = true, fox = true, schaeffler = true, statefarm = true, dealer = true, bosch = true, rexroth = true, mobily = true, ["موبايلي"] = true, star = true, pid = true, contact = true, weber = true, analytics = true, jmp = true, ["诺基亚"] = true, sas = true, ford = true, storage = true, lincoln = true, kfh = true, wanggou = true, shell = true, ["珠宝"] = true, ["手表"] = true, kpn = true, ["بيتك"] = true, travelersinsurance = true, watches = true, ["ポイント"] = true, tushu = true, trv = true, redumbrella = true, ["همراه"] = true, pars = true, zero = true, smile = true, bot = true, joy = true, buy = true, got = true, fast = true, jot = true, pin = true, read = true, circle = true, book = true, safe = true, call = true, room = true, like = true, author = true, travelers = true, nowruz = true, firestone = true, tci = true, sharp = true, salon = true, shia = true, insurance = true, norton = true, med = true, symantec = true, sfr = true, boehringer = true, bostik = true, lamborghini = true, bugatti = true, audi = true, vip = true, verisign = true, broadway = true, comsec = true, grainger = true, tab = true, fairwinds = true, cityeats = true, lifestyle = true, creditunion = true, vana = true, playstation = true, ferrero = true, rocher = true, apple = true, aarp = true, beats = true, ping = true, meo = true, sapo = true, sbs = true, gucci = true, landrover = true, jaguar = true, rwe = true, zara = true, mutuelle = true, arte = true, aramco = true, ["ارامكو"] = true, dell = true, cipriani = true, kinder = true, yamaxun = true, moi = true, virgin = true, mtr = true, clubmed = true, bom = true, stockholm = true, kia = true, final = true, seven = true, hyundai = true, obi = true, ltd = true, bms = true, security = true, linde = true, stada = true, theatre = true, protection = true, car = true, csc = true, amica = true, stc = true, viva = true, stcgroup = true, aaa = true, gea = true, aco = true, ["新闻"] = true, mom = true, family = true, seek = true, fage = true, ceb = true, group = true, giving = true, xperia = true, boots = true, chanel = true, wine = true, vin = true, lixil = true, ["コム"] = true, ["كوم"] = true, ["नेट"] = true, ["קום"] = true, ["कॉम"] = true, ["点看"] = true, ["닷넷"] = true, ["ком"] = true, ["大拿"] = true, ["คอม"] = true, ["닷컴"] = true, ipiranga = true, lexus = true, pet = true, man = true, toyota = true, sanofi = true, tatamotors = true, srl = true, bet = true, ice = true, itau = true, nokia = true, lancaster = true, ubs = true, istanbul = true, delta = true, ist = true, hsbc = true, iinet = true, orange = true, bentley = true, game = true, jprs = true, bcn = true, studio = true, barcelona = true, airtel = true, live = true, app = true, sakura = true, realty = true, forum = true, hoteles = true, telefonica = true, bnl = true, cloud = true, bradesco = true, movistar = true, omega = true, swatch = true, law = true, skype = true, scor = true, office = true, starhub = true, vista = true, commbank = true, vistaprint = true, ricoh = true, netbank = true, cba = true, genting = true, drive = true, play = true, aeg = true, crown = true, statoil = true, bharti = true, lasalle = true, jlc = true, microsoft = true, hotmail = true, windows = true, bing = true, azure = true, homedepot = true, xbox = true, oracle = true, }

local y2014 = {voto = true, ["موقع"] = true, ooo = true, ["中信"] = true, clinic = true, prod = true, agency = true, foo = true, cern = true, tatar = true, university = true, dvag = true, gbiz = true, schule = true, soy = true, bond = true, desi = true, media = true, tirol = true, condos = true, toys = true, kddi = true, maison = true, casa = true, guitars = true, town = true, beer = true, boo = true, paris = true, democrat = true, digital = true, nrw = true, events = true, direct = true, horse = true, memorial = true, gmx = true, credit = true, deals = true, gmo = true, versicherung = true, nhk = true, discount = true, investments = true, koeln = true, eus = true, android = true, ["москва"] = true, docs = true, toshiba = true, community = true, vacations = true, suzuki = true, google = true, mormon = true, rocks = true, garden = true, frl = true, pizza = true, juegos = true, ["グーグル"] = true, krd = true, vote = true, channel = true, engineering = true, durban = true, cool = true, ["淡马锡"] = true, financial = true, nagoya = true, college = true, gop = true, pohl = true, wales = true, rip = true, how = true, flsmidth = true, aquarelle = true, feedback = true, design = true, rehab = true, luxe = true, cash = true, cards = true, infiniti = true, temasek = true, porn = true, marketing = true, gent = true, ink = true, emerck = true, website = true, homes = true, ["vermögensberatung"] = true, gmail = true, link = true, care = true, lidl = true, alsace = true, meet = true, scb = true, gratis = true, 
["组织机构"] = true, blackfriday = true, reviews = true, dad = true, everbank = true, taipei = true, career = true, press = true, eat = true, degree = true, gal = true, fitness = true, zuerich = true, zone = true, expert = true, latrobe = true, zip = true, youtube = true, cbn = true, otsuka = true, yokohama = true, catering = true, melbourne = true, yandex = true, wtc = true, mov = true, ["世界"] = true, ["հայ"] = true, autos = true, ["广东"] = true, uol = true, ["vermögensberater"] = true, ["网址"] = true, flights = true, republican = true, dance = true, xyz = true, exposed = true, watch = true, ["网店"] = true, new = true, ["рус"] = true, ["网络"] = true, blue = true, host = true, ibm = true, exchange = true, webcam = true, ["عراق"] = true, ["بازار"] = true, ["手机"] = true, ["संगठन"] = true, motorcycles = true, allfinanz = true, ["娱乐"] = true, software = true, cal = true, science = true, ["дети"] = true, ["商城"] = true, boutique = true, ["商店"] = true, iwc = true, limited = true, ["商标"] = true, ggee = true, brussels = true, wtf = true, datsun = true, here = true, trust = true, cheap = true, ["бел"] = true, cleaning = true, reise = true, ["移动"] = true, engineer = true, ["八卦"] = true, london = true, band = true, ["орг"] = true, yachts = true, world = true, works = true, work = true, bargains = true, gives = true, scot = true, bar = true, wme = true, williamhill = true, cologne = true, market = true, wiki = true, properties = true, gift = true, whoswho = true, wedding = true, hiv = true, voting = true, shriram = true, ngo = true, 
vlaanderen = true, vision = true, click = true, schmidt = true, villas = true, network = true, citic = true, bzh = true, marriott = true, army = true, fail = true, video = true, pics = true, ren = true, vet = true, prof = true, vegas = true, ryukyu = true, capetown = true, cricket = true, bloomberg = true, photo = true, top = true, samsung = true, flowers = true, church = true, budapest = true, moda = true, claims = true, tires = true, tienda = true, poker = true, sydney = true, adult = true, parts = true, amsterdam = true, actor = true, monash = true, surf = true, coach = true, airforce = true, supply = true, supplies = true, gripe = true, life = true, lacaixa = true, pub = true, sohu = true, immo = true, tokyo = true, sky = true, ["谷歌"] = true, furniture = true, sew = true, consulting = true, lgbt = true, services = true, bnpparibas = true, schwarz = true, yoga = true, sca = true, associates = true, sarl = true, tools = true, mango = true, attorney = true, build = true, hiphop = true, saarland = true, tui = true, rsvp = true, chrome = true, guide = true, rodeo = true, rio = true, healthcare = true, auction = true, rich = true, irish = true, lat = true, rest = true, report = true, spiegel = true, reit = true, axa = true, reisen = true, frogans = true, red = true, realtor = true, quebec = true, caravan = true, fish = true, fashion = true, city = true, qpon = true, space = true, nra = true, best = true, forsale = true, vodka = true, praxi = true, cartier = true, tax = true, lotto = true, abogado = true, lease = true, place = true, pictures = true, lawyer = true, black = true, trade = true, pharmacy = true, party = true, energy = true, partners = true, neustar = true, eurovision = true, osaka = true, organic = true, ong = true, one = true, accountants = true, esq = true, okinawa = true, gdn = true, foundation = true, moscow = true, haus = true, property = true, nissan = true, meme = true, productions = true, business = true, surgery = true, country = true, fishing = true, kred = true, crs = true, cymru = true, gle = true, dating = true, luxury = true, green = true, ovh = true, club = true, hosting = true, cuisinella = true, navy = true, nyc = true, diet = true, shiksha = true, mortgage = true, mini = true, bio = true, loans = true, dentist = true, money = true, day = true, scholarships = true, 
bid = true, ["机构"] = true, moe = true, bank = true, fly = true, finance = true, global = true, bayern = true, miami = true, legal = true, nexus = true, delivery = true, sale = true, fit = true, madrid = true, dental = true, cancerresearch = true, fund = true, joburg = true, archi = true, ltda = true, ["佛山"] = true, lds = true, active = true, ing = true, abbott = true, physio = true, restaurant = true, dev = true, bmw = true, help = true, industries = true, jetzt = true, insure = true, capital = true, audio = true, doosan = true, ["公司"] = true, hermes = true, hamburg = true, dnp = true, cruises = true, rentals = true, globo = true, cooking = true, futbol = true, firmdale = true, ["мкд"] = true, gifts = true, social = true, christmas = true, creditcard = true, }

local y2013 = {repair = true, glass = true, wang = true, lighting = true, systems = true, support = true, onl = true, shoes = true, institute = true, ["сайт"] = true, technology = true, contractors = true, plumbing = true, ["游戏"] = true, builders = true, ventures = true, kiwi = true, camp = true, enterprises = true, wed = true, academy = true, ninja = true, construction = true, email = true, house = true, ["中文网"] = true, computer = true, coffee = true, kitchen = true, ["政务"] = true, clothing = true, ["在线"] = true, management = true, singles = true, land = true, codes = true, ceo = true, ["企业"] = true, holiday = true, estate = true, sexy = true, voyage = true, ["みんな"] = true, ["شبكة"] = true, ["삼성"] = true, limo = true, ["онлайн"] = true, bike = true, photography = true, diamonds = true, today = true, farm = true, ["集团"] = true, kim = true, wien = true, guru = true, company = true, training = true, uno = true, florist = true, ["公益"] = true, recipes = true, tips = true, holdings = true, tattoo = true, buzz = true, solutions = true, kaufen = true, center = true, ["我爱你"] = true, gallery = true, solar = true, berlin = true, directory = true, cab = true, immobilien = true, ruhr = true, pink = true, photos = true, viajes = true, careers = true, camera = true, menu = true, graphics = true, equipment = true, education = true, domains = true, international = true, }

local y2012 = {["мон"] = true, ["سودان"] = true, post = true, }
local y2011 = {["한국"] = true, ["新加坡"] = true, ["ایران"] = true, ["укр"] = true, ss = true, xxx = true, ["پاکستان"] = true, 
["سورية"] = true, ["بھارت"] = true, ["გე"] = true, ["срб"] = true,  ["қаз"] = true, }
local y2010 = {["فلسطين"] = true, cw = true, ["ไทย"] = true, ["台灣"] = true, ["中國"] = true, ["قطر"] = true, ["الاردن"] = true, ["السعودية"] = true, ["香港"] = true, ["中国"] = true, ["مصر"] = true, sx = true, ["台湾"] = true, bq = true, ["تونس"] = true, ["рф"] = true, }

local y2009 = { um = true, ["טעסט"] = true, ["испытание"] = true, ["测试"] = true, 
asia = true, ["δοκιμή"] = true, ["測試"] = true, rs = true, mf = true, tel = true, ["テスト"] = true, 
["테스트"] = true, me = true, bl = true, kp = true, ax = true, tl = true, cat = true, mobi = true, eu = true, travel = true, jobs = true, pro = true, 
coop = true, aero = true, info = true, biz = true, name = true, museum = true, ps = true, }

local y1999 = {es = true, gs = true, is = true, dk = true, ac = true, ls = true, cc = true, ec = true, tr = true, it = true, zm = true, pk = true, mc = true, lc = true, uk = true, nc = true, za = true, fk = true, sc = true, hk = true, as = true, tc = true, mk = true, bs = true, yt = true, er = true, fr = true, gr = true, bj = true, ir = true, dj = true, kr = true, bz = true, cz = true, dz = true, ye = true, pr = true, su = true, se = true, gb = true, vu = true, vn = true, nz = true, vg = true, lb = true, sj = true, tj = true, az = true, fj = true, com = true, vc = true, sb = true, va = true, ar = true, br = true, cr = true, gq = true, ly = true, ky = true, uz = true, uy = true, py = true, ci = true, bi = true, ca = true, ba = true, cy = true, by = true, ga = true, us = true, gy = true, ug = true, ua = true, tz = true, tp = true, ni = true, net = true, na = true, ma = true, la = true, sa = true, tw = true, gi = true, fi = true, tv = true, li = true, aq = true, tt = true, to = true, gp = true, tn = true, tm = true, jp = true, tk = true, bh = true, ch = true, np = true, sr = true, tg = true, cx = true, mw = true, ai = true, 
sz = true, sy = true, ph = true, sv = true, ws = true, mil = true, th = true, so = true, mn = true, sh = true, mm = true, sl = true, sk = true, gh = true, si = true, mh = true, sg = true, kh = true, bo = true, gw = true, ["do"] = true, co = true, wf = true, sd = true, qa = true, mq = true, pw = true, cg = true, rw = true, eg = true, re = true, kw = true, bg = true, ag = true, ro = true, kg = true, ng = true, mg = true, no = true, gg = true, arpa = true, mx = true, jo = true, io = true, bw = true, aw = true, fo = true, pm = true, int = true, pg = true, an = true, bn = true, cn = true, mu = true, cv = true, pe = true, pa = true, edu = true, cf = true, org = true, om = true, vi = true, nu = true, lv = true, af = true, bf = true, nr = true, gu = true, sn = true, nf = true, gf = true, mz = true, my = true, pn = true, ["in"] = true, tf = true, kn = true, bv = true, mv = true, pf = true, gn = true, hn = true, dm = true, cm = true, hu = true, am = true, mt = true, ms = true, mr = true, cu = true, ru = true, ee = true, de = true, mp = true, be = true, ae = true, lu = true, mo = true, ne = true, sm = true, ml = true, ke = true, 
je = true, ie = true, st = true, ge = true, ve = true, au = true, jm = true, im = true, hm = true, gm = true, fm = true, ki = true, cl = true, lr = true, al = true, ht = true, et = true, lk = true, ao = true, ck = true, kz = true, il = true, cd = true, pt = true, ad = true, bd = true, km = true, lt = true, md = true, bb = true, zw = true, iq = true, id = true, pl = true, gd = true, nl = true, at = true, bt = true, gov = true, td = true, gl = true, bm = true, hr = true, gt = true, }

local generic = {["موقع"] = true, systems = true, clinic = true, prod = true, boats = true, cab = true, cern = true, ["сайт"] = true, gbiz = true, hangout = true, sex = true, soy = true, amsterdam = true, desi = true, ventures = true, tirol = true, chat = true, kddi = true, gold = true, ["网址"] = true, town = true, beer = true, academy = true, ninja = true, solar = true, komatsu = true, video = true, direct = true, horse = true, wme = true, credit = true, codes = true, team = true, versicherung = true, nhk = true, eurovision = true, koeln = true, cafe = true, ntt = true, docs = true, mba = true, toshiba = true, insure = true, vacations = true, holdings = true, mortgage = true, gallery = true, bible = true, directory = true, pizza = true, hitachi = true, careers = true, online = true, graphics = true, engineering = true, durban = true, wang = true, lighting = true, ["淡马锡"] = true, pictures = true, nagoya = true, college = true, ski = true, flsmidth = true, feedback = true, design = true, rehab = true, gdn = true, rent = true, download = true, gent = true, emerck = true, abb = true, homes = true, ["vermögensberatung"] = true, gmail = true, wed = true, archi = true, jcb = true, email = true, alsace = true, fan = true, international = true, ["组织机构"] = true, blackfriday = true, ["삼성"] = true, dad = true, management = true, singles = true, cal = true, press = true, icbc = true, degree = true, gal = true, lat = true, latrobe = true, mango = true, otsuka = true, miami = true, barclaycard = true, guru = true, florist = true, 
bbc = true, tires = true, saarland = true, exposed = true, ["网店"] = true, berlin = true, kyoto = true, audio = true, ibm = true, exchange = true, menu = true, allfinanz = true, science = true, glass = true, pictet = true, boutique = true, today = true, reit = true, tickets = true, ggee = true, datsun = true, fly = true, trust = true, jewelry = true, shoes = true, cleaning = true, technology = true, contractors = true, ["游戏"] = true, gives = true, bar = true, forex = true, dating = true, epson = true, gift = true, club = true, football = true, click = true, schmidt = true, network = true, citic = true, bzh = true, marriott = true, army = true, fail = true, prof = true, ["集团"] = true, racing = true, host = true, film = true, estate = true, sexy = true, actor = true, taxi = true, airforce = true, loan = true, tienda = true, immo = true, ["谷歌"] = true, consulting = true, lgbt = true, tattoo = true, bnpparibas = true, yoga = true, sony = true, ryukyu = true, lupin = true, hiphop = true, tui = true, chrome = true, guide = true, nec = true, auction = true, cars = true, irish = true, cfd = true, spreadbetting = true, praxi = true, frogans = true, apartments = true, liaison = true, earth = true, ["商标"] = true, city = true, sydney = true, photos = true, cartier = true, lotto = true, abogado = true, ["八卦"] = true, plumbing = true, black = true, trade = true, lawyer = true, company = true, doha = true, ["дети"] = true, camp = true, bauhaus = true, weir = true, swiss = true, mtpc = true, 
country = true, fishing = true, kred = true, lds = true, equipment = true, broker = true, ovh = true, golf = true, cuisinella = true, express = true, mini = true, dentist = true, center = true, scholarships = true, futbol = true, ["机构"] = true, bank = true, ["みんな"] = true, finance = true, global = true, legal = true, nexus = true, sale = true, ["商店"] = true, cancerresearch = true, vegas = true, tours = true, sncf = true, active = true, bmw = true, help = true, capital = true, saxo = true, ["公司"] = true, rich = true, seat = true, cruises = true, page = true, trading = true, firmdale = true, social = true, creditcard = true, repair = true, voto = true, zone = true, place = true, ["中信"] = true, goo = true, foo = true, immobilien = true, tatar = true, university = true, dvag = true, schule = true, redstone = true, photo = true, bingo = true, media = true, toys = true, hosting = true, casa = true, guitars = true, leclerc = true, org = true, diet = true, boo = true, paris = true, digital = true, nrw = true, events = true, uno = true, coffee = true, memorial = true, clothing = true, ["在线"] = true, gmx = true, land = true, mma = true, bayern = true, gmo = true, report = true, discount = true, nra = true, android = true, dabur = true, gripe = true, suzuki = true, google = true, mormon = true, java = true, rocks = true, garden = true, frl = true, casino = true, juegos = true, viajes = true, krd = true, abbott = true, cool = true, icu = true, study = true, gop = true, 
onl = true, pohl = true, kaufen = true, rip = true, how = true, goog = true, schwarz = true, info = true, quebec = true, navy = true, infiniti = true, temasek = true, philips = true, marketing = true, xerox = true, dnp = true, ink = true, vet = true, website = true, auto = true, link = true, construction = true, care = true, pink = true, house = true, dog = true, meet = true, kitchen = true, courses = true, mtn = true, everbank = true, chloe = true, samsung = true, panerai = true, zuerich = true, zip = true, dev = true, youtube = true, lol = true, yokohama = true, yodobashi = true, expert = true, yandex = true, wedding = true, ["شبكة"] = true, qpon = true, rsvp = true, ["政务"] = true, catering = true, ["广东"] = true, ["信息"] = true, ["企业"] = true, mov = true, ["vermögensberater"] = true, work = true, ["グーグル"] = true, ["公益"] = true, uol = true, ["рус"] = true, ["健康"] = true, flights = true, barclays = true, dance = true, xyz = true, ["政府"] = true, watch = true, ["بازار"] = true, new = true, ["手机"] = true, ["飞利浦"] = true, ["网络"] = true, cbn = true, ["संगठन"] = true, pub = true, erni = true, ["娱乐"] = true, taipei = true, wien = true, ["商城"] = true, ["орг"] = true, school = true, ["时尚"] = true, software = true, ["онлайн"] = true, ["москва"] = true, ["我爱你"] = true, ["移动"] = true, ["慈善"] = true, ["佛山"] = true, iwc = true, limited = true, news = true, wtf = true, brussels = true, support = true, sew = true, here = true, world = true, cheap = true, works = true, ["世界"] = true, reise = true, 
markets = true, williamhill = true, wiki = true, london = true, ["工行"] = true, whoswho = true, yachts = true, webcam = true, walter = true, wales = true, bargains = true, osaka = true, movie = true, cymru = true, voyage = true, voting = true, education = true, market = true, vote = true, canon = true, hockey = true, vlaanderen = true, sandvikcoromant = true, hiv = true, villas = true, shriram = true, training = true, lidl = true, coupons = true, top = true, site = true, tennis = true, vision = true, lotte = true, tips = true, ngo = true, theater = true, thd = true, tech = true, pics = true, ren = true, rodeo = true, ["中文网"] = true, ruhr = true, domains = true, capetown = true, cricket = true, bloomberg = true, green = true, accountant = true, community = true, flowers = true, aig = true, budapest = true, moda = true, ooo = true, nico = true, supply = true, goldpoint = true, brother = true, adult = true, parts = true, sucks = true, style = true, monash = true, fans = true, coach = true, joburg = true, accenture = true, supplies = true, investments = true, life = true, lacaixa = true, farm = true, sohu = true, solutions = true, tokyo = true, bond = true, ong = true, furniture = true, cyou = true, cfa = true, com = true, recipes = true, soccer = true, foundation = true, sky = true, condos = true, associates = true, republican = true, tools = true, bbva = true, attorney = true, build = true, porn = true, democrat = true, show = true, ltda = true, wtc = true, services = true, sener = true, enterprises = true, 
healthcare = true, ifm = true, scot = true, madrid = true, dclk = true, okinawa = true, christmas = true, spiegel = true, delivery = true, axa = true, scb = true, sca = true, buzz = true, eus = true, sarl = true, caravan = true, sap = true, fashion = true, surf = true, sandvik = true, space = true, run = true, best = true, forsale = true, vodka = true, band = true, honda = true, tax = true, channel = true, hermes = true, lease = true, reviews = true, financial = true, review = true, fitness = true, builders = true, rest = true, cisco = true, energy = true, institute = true, rentals = true, aquarelle = true, win = true, reisen = true, luxe = true, xin = true, accountants = true, esq = true, cash = true, cards = true, red = true, corsica = true, haus = true, property = true, toray = true, plus = true, maif = true, fish = true, surgery = true, properties = true, computer = true, gratis = true, crs = true, productions = true, poker = true, career = true, eat = true, realtor = true, ["餐厅"] = true, pharmacy = true, engineer = true, net = true, autos = true, nyc = true, party = true, shiksha = true, date = true, blue = true, bio = true, partners = true, doosan = true, business = true, day = true, organic = true, bid = true, one = true, holiday = true, men = true, neustar = true, nissan = true, piaget = true, nadex = true, guge = true, motorcycles = true, moscow = true, cologne = true, photography = true, fit = true, money = true, dental = true, love = true, fund = true, 
faith = true, moe = true, meme = true, maison = true, church = true, luxury = true, ing = true, ceo = true, physio = true, restaurant = true, diamonds = true, loans = true, limo = true, industries = true, ads = true, kiwi = true, afl = true, fyi = true, camera = true, kim = true, jll = true, hamburg = true, jetzt = true, melbourne = true, rio = true, agency = true, gle = true, globo = true, cooking = true, bridgestone = true, gifts = true, bike = true, deals = true, claims = true, }

local country_code = {es = true, gs = true, ["澳門"] = true, is = true, ["新加坡"] = true, ms = true, ls = true, cc = true, ec = true, ps = true, ss = true, rs = true, tr = true, mc = true, lc = true, nc = true, sc = true, as = true, tc = true, vc = true, er = true, fr = true, gr = true, hr = true, ir = true, kr = true, lr = true, mr = true, bb = true, pr = true, sr = true, lb = true, sb = true, ar = true, br = true, cr = true, gq = true, iq = true, ca = true, ba = true, mq = true, ga = true, tp = true, na = true, ma = true, la = true, sa = true, qa = true, pa = true, bq = true, aq = true, ["عراق"] = true, gp = true, jp = true, kp = true, np = true, ["عمان"] = true, mp = true, us = true, ws = true, ["مصر"] = true, bo = true, ao = true, ["do"] = true, co = true, ["بھارت"] = true, vn = true, ["ro"] = true, to = true, so = true, no = true, mo = true, jo = true, io = true, fo = true, an = true, bn = true, cn = true, ["срб"] = true, ["ไทย"] = true, vi = true, sn = true, tn = true, mn = true, pn = true, ["in"] = true, kn = true, ["рф"] = true, gn = true, hn = true, dm = true, cm = true, bm = true, am = true, ["հայ"] = true, tm = true, sm = true, pm = true, om = true, mm = true, km = true, 
jm = true, im = true, hm = true, gm = true, fm = true, cl = true, al = true, bl = true, ["укр"] = true, sl = true, tl = true, pl = true, ml = true, nl = true, il = true, gl = true, ["سودان"] = true, ["భారత్"] = true, ck = true, dk = true, pk = true, sk = true, uk = true, tk = true, sz = true, tz = true, uz = true, mk = true, lk = true, kz = true, ["한국"] = true, mz = true, nz = true, ye = true, dj = true, bz = true, cz = true, dz = true, ["امارات"] = true, vu = true, sj = true, tj = true, az = true, fj = true, ai = true, ly = true, ky = true, ["py"] = true, ci = true, bi = true, cy = true, by = true, gy = true, ni = true, si = true, gi = true, sx = true, ["台湾"] = true, li = true, ki = true, mx = true, bh = true, ch = true, cx = true, ["تونس"] = true, ph = true, th = true, ax = true, sh = true, gh = true, mh = true, kh = true, gw = true, wf = true, cw = true, sy = true, pw = true, cg = true, rw = true, eg = true, zm = true, kw = true, bg = true, mw = true, ["سورية"] = true, kg = true, ng = true, mg = true, sv = true, gg = true, yt = true, ["فلسطين"] = true, tg = true, sg = true, bw = true, aw = true, pg = true, hk = true, ["قطر"] = true, mu = true, za = true, 
["გე"] = true, cv = true, ["السعودية"] = true, ["الاردن"] = true, ["پاکستان"] = true, cf = true, ["ایران"] = true, ["中國"] = true, ["الجزائر"] = true, ["мон"] = true, lv = true, af = true, bf = true, ["台灣"] = true, ["香港"] = true, mf = true, nf = true, gf = true, su = true, ["中国"] = true, tf = true, ["мкд"] = true, bv = true, pf = true, ["бел"] = true, ["қаз"] = true, ac = true, gb = true, hu = true, gu = true, eu = true, fk = true, cu = true, ru = true, ee = true, de = true, be = true, ae = true, lu = true, bs = true, ne = true, me = true, bj = true, ke = true, je = true, ie = true, st = true, ge = true, ve = true, au = true, se = true, re = true, vg = true, pe = true, va = true, it = true, uy = true, gt = true, ht = true, et = true, um = true, ug = true, ua = true, tw = true, tv = true, cd = true, pt = true, ad = true, bd = true, tt = true, lt = true, md = true, fi = true, zw = true, mv = true, id = true, ag = true, gd = true, my = true, at = true, bt = true, sd = true, td = true, nu = true, nr = true, ["ελ"] = true, mt = true, ["ﺎﻣﺍﺭﺎﺗ"] = true, }

local generic_restricted = {biz = true, name = true, pro = true, }

local sponsored = {coop = true, museum = true, travel = true, post = true, asia = true, tel = true, edu = true, xxx = true, aero = true, gov = true, mobi = true, mil = true, cat = true, jobs = true, int = true, }

local infrastructure = {arpa = true, }
local test = {["טעסט"] = true, ["испытание"] = true, ["测试"] = true, ["테스트"] = true, ["δοκιμή"] = true, ["測試"] = true, ["テスト"] = true, }

local res = {}
    for i, domain in pairs(eml.second_level_domains) do
        local d = string.gsub(domain, "([^%.]+%.)", '', 1)
        if y2015[d] then
            res['2015'] = true
        end
        if y2014[d] then
            res['2014'] = true
        end
        if y2013[d] then
            res['2013'] = true
        end
        if y2012[d] then
            res['2012'] = true
        end
        if y2011[d] then
            res['2011'] = true
        end
        if y2010[d] then
            res['2010'] = true
        end
        if y2009[d] then
            res['2009'] = true
        end
        if y1999[d] then
            res['1999'] = true
        end
        if (not IsKnownDomain(domain)) then
            res['unknown'] = true
        end
        if generic[d] then
            res['generic'] = true
        end
    end
    return res
end

ShortUrlTable={
    ["0.gy"] = true, ["0.mk"] = true, ["00.uz"] = true, ["03e.de"] = true, ["0815.me"] = true, ["0845.com"] = true, ["0ba.ru"] = true, ["0ch.de"] = true, ["0l.ro"] = true, ["0l1.eu"] = true, ["0ll0.ru"] = true, ["0lv.ru"] = true, ["0mac.com"] = true, ["0oi.net"] = true, ["0pi.ru"] = true, ["0rbit.us"] = true, ["0rz.com"] = true, ["0rz.tw"] = true, ["0share.com"] = true, ["0t.se"] = true, ["0tw.it"] = true, ["0ur.us"] = true, ["0w0.tv"] = true, ["0x3.us"] = true, ["0x43.org"] = true, ["0xz.ru"] = true,
    ["1.tl"] = true, ["10a.us"] = true, ["10r.us"] = true, ["11su.com"] = true, ["11x.ir"] = true, ["121w.at"] = true, ["1231i.com"] = true, ["1234.tw"] = true, ["123chs.com"] = true, ["123off.com"] = true, ["123s.co"] = true, ["123web.si"] = true, ["126.am"] = true, ["126.cn"] = true, ["126.pm)"] = true, ["12by.com"] = true, ["1344.info"] = true, ["140.uz"] = true, ["163.fm"] = true, ["17q.com"] = true, ["188.fm"] = true, ["189.io"] = true, ["191.im"] = true, ["192.la"] = true, ["1b.yt"] = true, ["1be.info"] = true, ["1c.in"] = true, ["1cc.cc"] = true, ["1cl.in"] = true, ["1f1.de"] = true, ["1i.fi"] = true, ["1in1.co"] = true, ["1ink.in"] = true, ["1ink.ir"] = true, ["1k.lt"] = true, ["1l.to"] = true, ["1lk1.com"] = true, ["1nk.co"] = true, ["1np.co"] = true, ["1su.net"] = true, ["1su.nl"] = true, ["1tja.com"] = true, ["1ty.me"] = true, ["1u.pw"] = true, ["1un.fr"] = true, ["1url.com"] = true, ["1ux.cn"] = true, ["1w.tf"] = true, ["1wb1.net"] = true, ["1wrd.org"] = true, ["1x.eu"] = true,
    ["2-ip.com"] = true, ["2.gp"] = true, ["2.gy"] = true, ["2.ht"] = true, ["2.ly"] = true, ["200.se"] = true, ["234v.cn"] = true, ["2476.ru"] = true, ["24h.to"] = true, ["24n.co"] = true, ["25dl.com"] = true, ["286.la"] = true, ["2ad.co"] = true, ["2c.is"] = true, ["2cu.in"] = true, ["2cut.me"] = true, ["2dl.us"] = true, ["2doc.net"] = true, ["2it.info"] = true, ["2jt.ru"] = true, ["2link.me"] = true, ["2ll.me"] = true, ["2lo.in"] = true, ["2lt.ru"] = true, ["2m3.it"] = true, ["2mb.eu"] = true, ["2me2u.me"] = true, ["2mx.cn"] = true, ["2my.link"] = true, ["2ny.de"] = true, ["2qu.ru"] = true, ["2sms.de"] = true, ["2sms.fr"] = true, ["2sms.ru"] = true, ["2so.be"] = true, ["2so2.com"] = true, ["2tag.nl"] = true, ["2ti.me"] = true, ["2tx.me"] = true, ["2ty.cc"] = true, ["2ty.in"] = true, ["2u.lc"] = true, ["2ul.in"] = true, ["2wb.ro"] = true,
    ["3.ly"] = true, ["301.tl"] = true, ["3113.cc"] = true, ["33o.de"] = true, ["34.gs"] = true, ["345.tw"] = true, ["365takeaway.net"] = true, ["369.it"] = true, ["3cm.kz"] = true, ["3fw.ru"] = true, ["3le.ru"] = true, ["3lr.us"] = true, ["3ql.org"] = true, ["3rs.me"] = true, ["3url.ru"] = true, ["3w.md"] = true, ["3x.si"] = true, ["3yu.net"] = true,
    ["4.gp"] = true, ["419.at"] = true, ["4ae.us"] = true, ["4cut.tk"] = true, ["4d2.me"] = true, ["4h.biz"] = true, ["4ll.co"] = true, ["4nu.net"] = true, ["4o4o.ru"] = true, ["4osi.com"] = true, ["4ou.ir"] = true, ["4p5.com"] = true, ["4pp.us"] = true, ["4ri.org"] = true, ["4stars.de"] = true, ["4surls.com"] = true, ["4tin.ml"] = true, ["4ul.ir"] = true, ["4wrd.us"] = true, ["4x1.net"] = true,
    ["51.fi"] = true, ["520.lu"] = true, ["5299.tw"] = true, ["52u.ru"] = true, ["5337.pw"] = true, ["56.lt"] = true, ["56k.us"] = true, ["575.co"] = true, ["5az.de"] = true, ["5h0w.me"] = true, ["5i5.co"] = true, ["5ly.me"] = true, ["5pl.us"] = true, ["5u2.ru"] = true, ["5z8.info"] = true,
    ["6.gp"] = true, ["6.md"] = true, ["6b.cz"] = true, ["6ble.com"] = true, ["6hu.de"] = true, ["6pn.com"] = true, ["6rb.eu"] = true, ["6url.info"] = true, ["6url.ru"] = true, ["6url.us"] = true,
    ["7.ly"] = true, ["77.ai"] = true, ["775.es"] = true, ["777url.com"] = true, ["786.pw"] = true, ["798.pl"] = true, ["7a.kz"] = true, ["7h.hk"] = true, ["7les.com"] = true, ["7li.in"] = true, ["7ltd.biz"] = true, ["7net.fr"] = true, ["7ry.us"] = true, ["7vd.cn"] = true, ["7zb.ru"] = true,
    ["80.cm"] = true, ["80p.eu"] = true, ["82au.com"] = true, ["888.hn"] = true, ["888.pm"] = true, ["88c.de"] = true, ["8b.kz"] = true, ["8dk.ru"] = true, ["8pq.ru"] = true, ["8q.ro"] = true, ["8si.ru"] = true, ["8sl.ru"] = true, ["8u.com"] = true, ["8x.ro"] = true,
    ["9520.me"] = true, ["955.cc"] = true, ["978.pl"] = true, ["980.so"] = true, ["983.pl"] = true, ["985.so"] = true, ["99c.org"] = true, ["9m.no"] = true, ["9mb.no"] = true, ["9n3.us"] = true, ["9oo.jp"] = true, ["9ox.net"] = true, ["9tl.ru"] = true, ["9url.in"] = true, ["9xi.ru"] = true,
    ["a.md"] = true, ["a.to"] = true, ["a1.to"] = true, ["a111s.com"] = true, ["a1m.at"] = true, ["a2k.in"] = true, ["a8r.ir"] = true, ["aab.tw"] = true, ["ab.cd"] = true, ["aba.su"] = true, ["abaol.com"] = true, ["abc.yt"] = true, ["abre.ai"] = true, ["achou.com"] = true, ["ad4.us"] = true, ["ad7.me"] = true, ["addmsnbuddy.com"] = true, ["addr.pk"] = true, ["adfla.ir"] = true, ["adfoc.us"] = true, ["adfx.tk"] = true, ["adg.io"] = true, ["adjix.com"] = true, ["adres.club"] = true, ["adshorturl.com"] = true, ["ae.am"] = true, ["affil.link"] = true, ["afly.co"] = true, ["afx.cc"] = true, ["agam.es"] = true, ["agaolgu.com"] = true, ["agl.su"] = true, ["ah.pe"] = true, ["ahq.nl"] = true, ["aini.ws"] = true, ["ajur.us"] = true, ["aka.gr"] = true, ["akb.cx"] = true, ["akd.onl"] = true, ["akok.tk"] = true, ["al.ly"] = true, ["alibc.ru"] = true, ["alic.at"] = true, ["alil.in"] = true, ["alireview.ru"] = true, ["all.bm"] = true, ["allporn.in"] = true, ["allsh.net"] = true, ["amtxt.co"] = true, ["anel.tk"] = true, ["animehane.com"] = true, ["anmeld.biz"] = true, ["anon.click"] = true, ["anon.to"] = true, ["anon.ws"] = true, ["aol.it"] = true, ["aoret.cf"] = true, ["api9.com"] = true, ["apo.af"] = true, ["aprendiendodemimascota.co"] = true, ["apsense.cc"] = true, ["apu.sh"] = true, ["apurl.ru"] = true, ["aq.be"] = true, ["aq5.ru"] = true, ["ar.by"] = true, ["ares.tl"] = true, ["arky.in"] = true, ["arm.in"] = true, ["arseh.at"] = true, ["arto.co"] = true, ["asdfz.pw"] = true, ["ase.re"] = true, ["asfn.my"] = true, ["ashort.link"] = true, ["asoz.nl"] = true, ["asso.in"] = true, ["atar.im"] = true, ["atho.me"] = true, ["atiny.me"] = true, ["atta.in"] = true, ["atu.ca"] = true, ["au81.com"] = true, ["au82.com"] = true, ["audiof.com"] = true, ["av8theweb.com"] = true, ["avm33.com"] = true, ["avoo.net"] = true, ["awem.co"] = true, ["awp.li"] = true, ["axesum.com"] = true, ["axy.su"] = true,
    ["b.ai"] = true, ["b.bw"] = true, ["b1t.it"] = true, ["b23.ru"] = true, ["b2l.me"] = true, ["b4.my"] = true, ["b54.in"] = true, ["backupurl.com"] = true, ["bacn.me"] = true, ["baid.us"] = true, ["baid.ws"] = true, ["bam.bz"] = true, ["barbieri.tk"] = true, ["bath.ly"] = true, ["bax.li"] = true, ["baxlink.ru"] = true, ["bb-h.me"] = true, ["bbee.su"] = true, ["bbo.jp"] = true, ["bbqr.me"] = true, ["bbu.so"] = true, ["bc.vc"] = true, ["bee.gy"] = true, ["beekl.es"] = true, ["beergeek.me"] = true, ["begete.tk"] = true, ["bemo.bi"] = true, ["bfs.ag"] = true, ["big.gg"] = true, ["biglnk.com"] = true, ["bii.im"] = true, ["bim.im"] = true, ["bin.wf"] = true, ["bit.uz"] = true, ["bit.yt"] = true, ["bitd.tk"] = true, ["bitl.in"] = true, ["bitlid.com"] = true, ["bitly.kr"] = true, ["bitly.pk"] = true, ["bitmyurl.com"] = true, ["bitof.us"] = true, ["bitsy.eu"] = true, ["bitsy.in"] = true, ["biturl.net"] = true, ["biturls.com"] = true, ["bitv.in"] = true, ["bity.click"] = true, ["biz.tk"] = true, ["bizy.be"] = true, ["bizz.cc"] = true, ["bl.gd"] = true, ["blinq.org"] = true, ["bloat.me"] = true, ["blrb.it"] = true, ["blu.cc"] = true, ["bmnfgshort.com"] = true, ["bmp.io"] = true, ["bn.gy"] = true, ["bnr.me"] = true, ["bofh.us"] = true, ["boi.re"] = true, ["boo.vg"] = true, ["boobs4.us"] = true, ["boog.io"] = true, ["book-gratuit.info"] = true, ["bosh.me"] = true, ["bot.fi"] = true, ["bounc.es"] = true, ["boxs.kr"] = true, ["bp7.org"] = true, ["bpl.kr"] = true, ["bplink.it"] = true, ["bq.ro"] = true, ["br.st"] = true, ["breckdesign.it"] = true, ["brico.la"] = true, ["brief.cf"] = true, ["brief.ly"] = true, ["brk.to"] = true, ["brpes.info"] = true, ["brrr.at"] = true, ["brt.st"] = true, ["brueghel.tk"] = true, ["bruzgi.ru"] = true, ["bsb.to"] = true, ["bsmmgmt.com"] = true, ["bst.bz"] = true, ["bst.tc"] = true, ["btsr.vc"] = true, ["bu.lk"] = true, ["bu.tt"] = true, ["buceta.im"] = true, ["buf.bz"] = true, ["buy-it-now.co"] = true, ["buynow.gift"] = true, ["buzurl.com"] = true, ["byab.us"] = true, ["bz9.com"] = true, ["bzn.us"] = true, ["bzwjj.cn"] = true,
    ["c0r.eu"] = true, ["c1.to"] = true, ["c1f.fr"] = true, ["c1r.ru"] = true, ["c2g.it"] = true, ["c2l.at"] = true, ["c6w.ru"] = true, ["c7r.de"] = true, ["c80.us"] = true, ["call.do"] = true, ["calloon.com"] = true, ["canaltecmania.com"] = true, ["captur.in"] = true, ["capz.us"] = true, ["care2share.tk"] = true, ["cat.al"] = true, ["catcut.net"] = true, ["cbi.as"] = true, ["cbs.so"] = true, ["cbuz.com"] = true, ["cc.pn"] = true, ["cc4.co"] = true, ["ccn.tw"] = true, ["cctv.ws"] = true, ["cdd.me"] = true, ["cektkp.com"] = true, ["cf24.cz"] = true, ["cfultz.com"] = true, ["cha.la"] = true, ["charly.in"] = true, ["chatjatek.hu"] = true, ["chieps.de"] = true, ["chilp.it"] = true, ["chop.ws"] = true, ["chopd.it"] = true, ["chotalink.com"] = true, ["chply.co"] = true, ["chr.ms"] = true, ["chronicfiles.com"] = true, ["chrs.co"] = true, ["chtrlm.us"] = true, ["ci8.de"] = true, ["cie1.com"] = true, ["cirno.us"] = true, ["cix.me"] = true, ["cl.lk"] = true, ["cl.ly"] = true, ["cl1.xyz"] = true, ["cl7.ru"] = true, ["clc.to"] = true, ["clck.one"] = true, ["clck.pw"] = true, ["cle.pe"] = true, ["clic.gs"] = true, ["clic84.com"] = true, ["clica.es"] = true, ["click2c.ca"] = true, ["clickici.fr"] = true, ["clickme.biz"] = true, ["clickmeterlink.com"] = true, ["clicks4.us"] = true, ["clickthru.ca"] = true, ["cligs.in"] = true, ["cliks.fr"] = true, ["cliqu3.me"] = true, ["clk.su"] = true, ["clkit.co"] = true, ["cloakedlink.com"] = true, ["cloakreferer.com"] = true, ["cloaky.de"] = true, ["clop.in"] = true, ["cmd1.com"] = true, ["cmprs.me"] = true, ["cms.im"] = true, ["cmxhost.com"] = true, ["cmyad.co"] = true, ["cn5.us"] = true, ["cnect.us"] = true, ["cnrdn.com"] = true, ["cobatra.info"] = true, ["codbloc.com"] = true, ["coge.la"] = true, ["cohat.ch"] = true, ["comes.ee"] = true, ["compress.es"] = true, ["comu.ir"] = true, ["comyo.net"] = true, ["comyonet.com"] = true, ["contato.ms"] = true, ["coo.gl"] = true, ["coolurl.ru"] = true, ["cor.to"] = true, ["cort.as"] = true, ["cort.as"] = true, ["corta.co"] = true, ["cortalo.com"] = true, ["cos30.ru"] = true, ["cotw.me"] = true, ["couic.fr"] = true, ["coupemoi.la"] = true, ["cpv.li"] = true, ["cr.ma"] = true, ["cr.tl"] = true, ["crck.tk"] = true, ["creeu.com"] = true, ["crg.ng"] = true, ["crmp.me"] = true, ["crop.im"] = true, ["crum.pl"] = true, ["cry8.com"] = true, ["csd.nl"] = true, ["csurl.it"] = true, ["cu.ly"] = true, ["cu.tl"] = true, ["cu.tn"] = true, ["cur.lv"] = true, ["cut-it.net"] = true, ["cut.by"] = true, ["cut.cc"] = true, ["cut.cx"] = true, ["cut.do"] = true, ["cut.im"] = true, ["cut.pe"] = true, ["cut.st"] = true, ["cut.sx"] = true, ["cut4.me"] = true, ["cuthut.com"] = true, ["cutrl.com"] = true, ["cuts.name"] = true, ["cutshorturl.info"] = true, ["cutt.us"] = true, ["cutted.tk"] = true, ["cuttin.us"] = true, ["cuty.us"] = true, ["cuu.su"] = true, ["cwe.co"] = true, ["cxp.me"] = true, ["cxx.be"] = true, ["cy8.co"] = true, ["cz.cx"] = true,
    ["d-de.de"] = true, ["d2.ae"] = true, ["d2l.ir"] = true, ["d2l.ru"] = true, ["d2share.com"] = true, ["d2u.us"] = true, ["d3c.co"] = true, ["d3guide.info"] = true, ["d8p.us"] = true, ["da.gd"] = true, ["daa.pl"] = true, ["dab.so"] = true, ["dalt.in"] = true, ["dcmnt.me"] = true, ["dcom.me"] = true, ["dcrea.se"] = true, ["ddp.net"] = true, ["dduri.info"] = true, ["ddz.kr"] = true, ["de.tk"] = true, ["decd.be"] = true, ["decrease.it"] = true, ["deen.us"] = true, ["delivr.com"] = true, ["delo-by.com"] = true, ["denlinked.com"] = true, ["derpy.me"] = true, ["dewa.link"] = true, ["dfl8.me"] = true, ["dfl8.me"] = true, ["dft.ba"] = true, ["dfzo.com"] = true, ["dickensurl.com"] = true, ["diehr.info"] = true, ["dig.bg"] = true, ["digbic.com"] = true, ["digidns.net"] = true, ["dim.la"] = true, ["dimi.nu"] = true, ["diminishr.com"] = true, ["direct-9.com"] = true, ["diretu.be"] = true, ["disit.us"] = true, ["djaw.ir"] = true, ["dl4.me"] = true, ["dld.bz"] = true, ["dllr.ru"] = true, ["dlvr.it"] = true, ["dlx.su"] = true, ["do2.us"] = true, ["doh.so"] = true, ["doiop.com"] = true, ["dok.do"] = true, ["dolgolet51.ru"] = true, ["dolp.cc"] = true, ["dom.cat"] = true, ["dood.cc"] = true, ["doot.ir"] = true, ["dopice.sk"] = true, ["dot.gs"] = true, ["dot.tk"] = true, ["dp.my"] = true, ["dpc.li"] = true, ["dpi.me"] = true, ["dqp.pl"] = true, ["dr4k3.de"] = true, ["dri.vn"] = true, ["driz.ru"] = true, ["drsr.ch"] = true, ["drubadu.de"] = true, ["drv2.com"] = true, ["drw.sh"] = true, ["drzu.in"] = true, ["dsbit.com"] = true, ["dsn.io"] = true, ["dths.ch"] = true, ["dubit.us"] = true, ["durero.tk"] = true, ["durero.tk"] = true, ["durl.me"] = true, ["dwnload.me"] = true, ["dwr.cz"] = true, ["dwz.cn"] = true, ["dwz.dk"] = true, ["dwz.hk"] = true, ["dwz.im"] = true, ["dyb.im"] = true, ["dyn.fi"] = true, ["dyo.gs"] = true, ["dyy.me"] = true,
    ["e-belleza.es"] = true, ["e-moda.es"] = true, ["e-ocio.es"] = true, ["e.bw"] = true, ["e1.ie"] = true, ["e17.cz"] = true, ["e44.us"] = true, ["e4t.us"] = true, ["earlme.com"] = true, ["easyurl.net"] = true, ["eaurl.cn"] = true, ["eb.by"] = true, ["ebmp.ru"] = true, ["ecd.ru"] = true, ["eco0.com"] = true, ["ecx.cx"] = true, ["editurl.com"] = true, ["eh1.in"] = true, ["eis.cx"] = true, ["ej.uz"] = true, ["ejuz.lv"] = true, ["el2.me"] = true, ["el32.com"] = true, ["eleganthost.in"] = true, ["elfurl.com"] = true, ["elink.pk"] = true, ["elinkfile.com"] = true, ["elo.me"] = true, ["eloc.in"] = true, ["em-ge.tk"] = true, ["emap.ws"] = true, ["enhat.ch"] = true, ["enk.im"] = true, ["enl.ac"] = true, ["ensgn.es"] = true, ["entqo.com"] = true, ["entrid.nl"] = true, ["eopy.com"] = true, ["epce.de"] = true, ["epil.io"] = true, ["epub.net"] = true, ["eric.tj"] = true, ["erq.io"] = true, ["erul.men"] = true, ["erw.cz"] = true, ["esdlink.de"] = true, ["eseive.com"] = true, ["esit.us"] = true, ["etdurl.com"] = true, ["eth0.se"] = true, ["etooxuenno.ru"] = true, ["euk.cc"] = true, ["euser.info"] = true, ["euserv.org"] = true, ["eutu.me"] = true, ["eviaja.com"] = true, ["eweri.com"] = true, ["ews.tc"] = true, ["exci.se"] = true, ["extrea.me"] = true, ["ez.vg"] = true, ["ezgourl.com"] = true, ["ezme.ir"] = true,
    ["f1ru.net"] = true, ["fa.by"] = true, ["fa.do"] = true, ["facb.me"] = true, ["faja.me"] = true, ["fall4.me"] = true, ["famille.site"] = true, ["familytee.co"] = true, ["fan.lu"] = true, ["fas.st"] = true, ["fc.cx"] = true, ["fcar.es"] = true, ["fe0.in"] = true, ["fea.lk"] = true, ["fenixa.com"] = true, ["fev.cc"] = true, ["ff.ly"] = true, ["fff.to"] = true, ["fil.es"] = true, ["filedown.com"] = true, ["filoops.info"] = true, ["filz.fr"] = true, ["firehaus.de"] = true, ["firstserver.ru"] = true, ["firsturl.de"] = true, ["firsturl.net"] = true, ["fishurl.ru"] = true, ["fizl.us"] = true, ["fkdup.com"] = true, ["fl-y.com"] = true, ["flavr.be"] = true, ["flavr.fi"] = true, ["flib.in"] = true, ["fllf.ru"] = true, ["flq.us"] = true, ["flx.im"] = true, ["fly2.ws"] = true, ["flyfrm.com"] = true, ["flyt.it"] = true, ["fn.lc"] = true, ["fo.my"] = true, ["folo.me"] = true, ["folowly.com"] = true, ["folu.me"] = true, ["fon.gs"] = true, ["fon.nu"] = true, ["forq.us"] = true, ["fowl.es"] = true, ["fox.ci"] = true, ["fq1.us"] = true, ["frama.link"] = true, ["freepl.us"] = true, ["fril.it"] = true, ["fru.me"] = true, ["fsil.ru"] = true, ["ft1.info"] = true, ["ftagn.fr"] = true, ["ftc.li"] = true, ["ftk5.in"] = true, ["fuckw.it"] = true, ["fuerberl.in"] = true, ["fun.ly"] = true, ["fur.ly"] = true, ["fvshort.com"] = true, ["fw.to"] = true, ["fw4.nl"] = true, ["fwd.as"] = true, ["fwd.tc"] = true, ["fwd4.me"] = true, ["fwds.me"] = true, ["fwdurl.net"] = true, ["fwnm.de"] = true, ["fy7.de"] = true, ["fzy.co"] = true,
    ["g0-2.de"] = true, ["g0.to"] = true, ["g00.me"] = true, ["g0t.me"] = true, ["g2n.in"] = true, ["g3t.nl"] = true, ["g74.me"] = true, ["gadaf.fi"] = true, ["galo.click"] = true, ["ganglink.com"] = true, ["gauguin.tk"] = true, ["gb.la"] = true, ["gcx.cx"] = true, ["gd.is"] = true, ["gear.gp"] = true, ["gee.su"] = true, ["geenza.com"] = true, ["gehzu.eu"] = true, ["gemerit.com"] = true, ["geni.us"] = true, ["gentleurl.net"] = true, ["genz.ee"] = true, ["get.sh"] = true, ["get.tf"] = true, ["getu.in"] = true, ["geturl.us"] = true, ["gf.to"] = true, ["gg.gg"] = true, ["gi.vc"] = true, ["gig140.com"] = true, ["gk5.be"] = true, ["gl.to"] = true, ["glgl.cf"] = true, ["gli.im"] = true, ["glink.co"] = true, ["glnk.ru"] = true, ["glo.li"] = true, ["gmy.su"] = true, ["gn.cx"] = true, ["gn8.in"] = true, ["gnar.biz"] = true, ["gnr.bz"] = true, ["gnu.su"] = true, ["go-net.us"] = true, ["go.af"] = true, ["go1.in"] = true, ["go2.gs"] = true, ["go2.lc"] = true, ["go2.ma"] = true, ["go4.es"] = true, ["go9.co"] = true, ["goandgrab.info"] = true, ["goe.me"] = true, ["gog.li"] = true, ["gog.tc"] = true, ["gogl.co"] = true, ["goid.ru"] = true, ["goldx.me"] = true, ["golfsp.in"] = true, ["golftwitt.com"] = true, ["golm.ch"] = true, ["gomnu.com"] = true, ["gomo.bi"] = true, ["gomorovia.com"] = true, ["good.ly"] = true, ["googlemsn.com"] = true, ["gool.ink"] = true, ["goooo.tk"] = true, ["gopoco.us"] = true, ["goshrink.com"] = true, ["gosite.in"] = true, ["got.by"] = true, ["gothiswebsite.com"] = true, ["gotl.ru"] = true, ["goto.ir"] = true, ["goto44.com"] = true, ["gots.ms"] = true, ["gourl.bz"] = true, ["govape.at"] = true, ["gowm.co"] = true, ["gplus-page.com"] = true, ["gplus.re"] = true, ["gr5r.com"] = true, ["gr8s.us"] = true, ["grabify.link"] = true, ["grin.to"] = true, ["grnlt.us"] = true, ["gruenlink.de"] = true, ["gsfn.info"] = true, ["gsfn.net"] = true, ["gtg.lu"] = true, ["gtiny.me"] = true, ["guardlink.org"] = true, ["guj.me"] = true, ["gurls.tk"] = true,
    ["h.bw"] = true, ["h1.lv"] = true, ["h1t.co"] = true, ["h21.fr"] = true, ["h28.ro"] = true, ["ha.do"] = true, ["haa.su"] = true, ["han.gl"] = true, ["hck.re"] = true, ["hcpt.fr"] = true, ["hd.vg"] = true, ["hec.su"] = true, ["hei.lu"] = true, ["hepp.ly"] = true, ["her.is"] = true, ["hex.io"] = true, ["hex.su"] = true, ["hey.us"] = true, ["hhvx.com"] = true, ["hi.kg"] = true, ["hi2.com"] = true, ["hi4.us"] = true, ["hib.to"] = true, ["hide.my"] = true, ["hide.su"] = true, ["hide8.cc"] = true, ["hierklicken.info"] = true, ["high.cc"] = true, ["highway.to"] = true, ["hijw.com"] = true, ["hit.kg"] = true, ["hitbum.ru"] = true, ["hitlink.me"] = true, ["hitsee.com"] = true, ["hive.gl"] = true, ["hmp.me"] = true, ["ho.io"] = true, ["ho.pe"] = true, ["hogarth.tk"] = true, ["holdgrab.com"] = true, ["holland.pk"] = true, ["honbattle.com"] = true, ["hop.kz"] = true, ["hop.me"] = true, ["hopclicks.com"] = true, ["hopnet.in"] = true, ["hops.me"] = true, ["horro.me"] = true, ["houweng.com"] = true, ["href.gq"] = true, ["href.tc"] = true, ["ht.ly"] = true, ["ht.tp"] = true, ["htagr.com"] = true, ["hts.io"] = true, ["hubb.me"] = true, ["huit.re"] = true, ["humdy.com"] = true, ["hur.lu"] = true, ["hurl.cf"] = true, ["hut.bz"] = true, ["hvkt.in"] = true, ["hxe.me"] = true, ["hyperurl.co"] = true, ["hypeur.com"] = true, ["hyv.es"] = true,
    ["i.af"] = true, ["i.cl"] = true, ["i.cx"] = true, ["i2h.de"] = true, ["i2m.su"] = true, ["i5.cc"] = true, ["i77.biz"] = true, ["i99.so"] = true, ["iandf.in"] = true, ["ibty.co"] = true, ["icb.me"] = true, ["icut.ca"] = true, ["idavi.ws"] = true, ["idek.net"] = true, ["idelink.com"] = true, ["idi.li"] = true, ["idina3.ru"] = true, ["ieurl.eu"] = true, ["ifawn.com"] = true, ["ifree.kz"] = true, ["igm.kr"] = true, ["igo.ms"] = true, ["iidc.ru"] = true, ["iitd.info"] = true, ["ik3.ru"] = true, ["ikr.me"] = true, ["ilfsn.com"] = true, ["ilix.in"] = true, ["ilk.ir"] = true, ["ilnk.me"] = true, ["ilnk.xyz"] = true, ["im.st"] = true, ["im2.us"] = true, ["imagelinks.ninja"] = true, ["imfy.us"] = true, ["immo.tw"] = true, ["impe.ru"] = true, ["in.io"] = true, ["in2s.us"] = true, ["incu.ca"] = true, ["index.st"] = true, ["inds.bz"] = true, ["inewsjournal.website"] = true, ["infible.com"] = true, ["infom.us"] = true, ["infoseite.biz"] = true, ["ink.ms"] = true, ["inkzip.net"] = true, ["innogam.es"] = true, ["innovad.ws"] = true, ["ino.me"] = true, ["insanegeni.us"] = true, ["inscreva.se"] = true, ["int.kz"] = true, ["invl.us"] = true, ["inx.lv"] = true, ["inx.lv"] = true, ["iol.io"] = true, ["ion.so"] = true, ["iop.li"] = true, ["ip.ru"] = true, ["ip6.si"] = true, ["iplogger.ru"] = true, ["ir.gl"] = true, ["ir.pe"] = true, ["irit.in"] = true, ["irur.ir"] = true, ["irwn.us"] = true, ["is4.download"] = true, ["isa.to"] = true, ["isd.pw"] = true, ["ishortly.com"] = true, ["ispy.it"] = true, ["istry.biz"] = true, ["it07.tk"] = true, ["it2.in"] = true, ["ithil.in"] = true, ["itiny.co"] = true, ["itoo.ws"] = true, ["itp24.com"] = true, ["itsez4.us"] = true, ["itshrunk.com"] = true, ["itsne.ws"] = true, ["itsssl.com"] = true, ["itsy.it"] = true, ["itt.im"] = true, ["itty.ws"] = true, ["ittybittyurl.com"] = true, ["iturl.nl"] = true, ["ity.im"] = true, ["ityb.it"] = true, ["itzto.us"] = true, ["iurl.us"] = true, ["iurlz.com"] = true, ["ix.sk"] = true, ["iyeman.net"] = true, ["iz.sg"] = true, ["izi.co"] = true, ["izm.link"] = true,
    ["j.gs"] = true, ["j2w.nl"] = true, ["j2z.com"] = true, ["j34.co"] = true, ["j3w.it"] = true, ["ja.cx"] = true, ["jajashort.com"] = true, ["jall.al"] = true, ["jar.ma"] = true, ["jassi.info"] = true, ["jbtrds.cm"] = true, ["jdem.cz"] = true, ["jdivert.com"] = true, ["jeh.ru"] = true, ["jewi.sh"] = true, ["jhat.se"] = true, ["jif.me"] = true, ["jijr.com"] = true, ["jilc.net"] = true, ["jjx.us"] = true, ["jlyfsh.co"] = true, ["jmb.tw"] = true, ["jntw.ru"] = true, ["jobb.ma"] = true, ["joi.nu"] = true, ["jom.la"] = true, ["joov.net"] = true, ["jpow.ly"] = true, ["jtayl.org"] = true, ["justtag.it"] = true, ["juu.cc"] = true,
    ["k6.re"] = true, ["ka.do"] = true, ["kagegame.com"] = true, ["kaktusit.com"] = true, ["karung.in"] = true, ["katt.it"] = true, ["kazu.no"] = true, ["kburls.com"] = true, ["kdv.me"] = true, ["ke-we.net"] = true, ["kephy.info"] = true, ["ker.pw"] = true, ["keti.ws"] = true, ["keu.se"] = true, ["khc.es"] = true, ["kickurl.com"] = true, ["kidswebsites.net"] = true, ["kil.me"] = true, ["kily.co"] = true, ["kingos.tk"] = true, ["kingstate.com"] = true, ["kipq.com"] = true, ["kiq.li"] = true, ["kisa.link"] = true, ["kisalt.io"] = true, ["kisaurl.com"] = true, ["kisu.me"] = true, ["kkd.co"] = true, ["klansimaner.ru"] = true, ["klick.onl"] = true, ["klick.ws"] = true, ["klik.us"] = true, ["klikae.com"] = true, ["klikdisini.com"] = true, ["kliknya.com"] = true, ["klip.im"] = true, ["klip.to"] = true, ["klnx.info"] = true, ["klo.bz"] = true, ["klx.co"] = true, ["kmm.yt"] = true, ["ko.tc"] = true, ["kocha.co"] = true, ["kod.si"] = true, ["koinko.in"] = true, ["kontot.net"] = true, ["koota.ir"] = true, ["kore.us"] = true, ["kort.cc"] = true, ["kort.tv"] = true, ["korta.nu"] = true, ["kost.party"] = true, ["kotfx.com"] = true, ["kout.eu"] = true, ["kr8.in"] = true, ["krabit.com"] = true, ["kriz.in"] = true, ["krt.be"] = true, ["krz.ch"] = true, ["ks.gs"] = true, ["ks.vg"] = true, ["ktzr.us"] = true, ["kuerzer.de"] = true, ["kuket.com"] = true, ["kuly.me"] = true, ["kuq.me"] = true, ["kurza.link"] = true, ["kurzelinks.de"] = true, ["kurzlink.eu"] = true, ["kut.as"] = true, ["kutt.it"] = true, ["kwel.me"] = true, ["kwl.me"] = true, ["kwn.me"] = true,
    ["l-i.co"] = true, ["l-k.be"] = true, ["l.bw"] = true, ["l.ly"] = true, ["l.pl"] = true, ["l.pr"] = true, ["l00k.in"] = true, ["l2s.cc"] = true, ["l2u.in"] = true, ["l4u.in"] = true, ["l8b.de"] = true, ["l9.fr"] = true, ["la7.org"] = true, ["lad.im"] = true, ["lagitop.com"] = true, ["lajunta.es"] = true, ["landgruss.de"] = true, ["landingcourse.ru"] = true, ["lat.mx"] = true, ["latwy.pl"] = true, ["lavvs.com"] = true, ["lawurl.com"] = true, ["lazy.ly"] = true, ["lb.cm"] = true, ["lb.vg"] = true, ["lc-s.co"] = true, ["lc.cx"] = true, ["lc.gs"] = true, ["lcut.us"] = true, ["ldw.me"] = true, ["leetgeek.com"] = true, ["legitti.link"] = true, ["lexky.me"] = true, ["lexl.at"] = true, ["lfc.bz"] = true, ["li-nk.in"] = true, ["li.ro"] = true, ["libn.us"] = true, ["libr.ae"] = true, ["lic.bz"] = true, ["lien2.com"] = true, ["liencs.fr"] = true, ["liensuivi.net"] = true, ["lil.ink"] = true, ["lil.si"] = true, ["lill.ws"] = true, ["limz.ru"] = true, ["lin.io"] = true, ["lin.kim"] = true, ["lin4.ws"] = true, ["linck.co"] = true, ["link.ac"] = true, ["link.la"] = true, ["link.limo"] = true, ["link.su"] = true, ["link2my.biz"] = true, ["link4download.com"] = true, ["link5s.com"] = true, ["linkasa.com"] = true, ["linkcarrot.com"] = true, ["linkche.ir"] = true, ["linkcorto.com"] = true, ["linkcrypter.com"] = true, ["linkedez.com"] = true, ["linkedmonster.com"] = true, ["linkee.com"] = true, ["linkempfehlen.com"] = true, ["linkerr.pw"] = true, ["linkfie.com"] = true, ["linkhappy.net"] = true, ["linkill.com"] = true, ["linkk.in"] = true, ["linkl.ru"] = true, ["linkli.biz"] = true, ["linkloaded.com"] = true, ["linkmenow.org"] = true, ["linkmeu.com"] = true, ["linkmonster.ru"] = true, ["linkof.in"] = true, ["linkpa.net"] = true, ["linkpop.pro"] = true, ["linkprivado.com"] = true, ["linkr.fr"] = true, ["links.net"] = true, ["linksae.com"] = true, ["linksaya.biz"] = true, ["linksearch.it"] = true, ["linkshortener.info"] = true, ["linkshortner.com"] = true, ["linksito.com"] = true, ["linkslash.ca"] = true, ["linkthe.net"] = true, ["linktohere.com"] = true, ["linkurl.xyz"] = true, ["linkyy.com"] = true, ["linkz4.com"] = true, ["linkzip.com"] = true, ["linq.lk"] = true, ["lis.ovh"] = true, ["lit.ac"] = true, ["lit.vn"] = true, ["liurl.ru"] = true, ["livehoster.org"] = true, ["lj.by"] = true, ["ljv2.com"] = true, ["lkdy.org"] = true, ["ll.my"] = true, ["ll11.org"] = true, ["llinks.net"] = true, ["llk.dk"] = true, ["lllll.im"] = true, ["llms.in"] = true, ["lloo.co"] = true, ["lmbyt.com"] = true, ["ln4.me"] = true, ["lng.me"] = true, ["lnk.by"] = true, ["lnk.bz"] = true, ["lnk.cm"] = true, ["lnk.co"] = true, ["lnk.direct"] = true, ["lnk.direct"] = true, ["lnk.in"] = true, ["lnk.ly"] = true, ["lnk.nu"] = true, ["lnk.sk"] = true, ["lnk1.ru"] = true, ["lnka.tk"] = true, ["lnkd.in"] = true, ["lnked.me"] = true, ["lnks.it"] = true, ["lnkstts.com"] = true, ["lnq.me"] = true, ["lnx.lu"] = true, ["loadurl.de"] = true, ["logi.pk"] = true, ["loh.ru"] = true, ["lombardo.tk"] = true, ["longr.us"] = true, ["loo.gl"] = true, ["lookatlink.com"] = true, ["lool.cf"] = true, ["looplink.net"] = true, ["lopped.link"] = true, ["lordk.at"] = true, ["lorenz.tk"] = true, ["lost.in"] = true, ["lov.am"] = true, ["lovebyt.es"] = true, ["low.cc"] = true, ["loyhos.com"] = true, ["lrn2.us"] = true, ["lsto.net"] = true, ["ltq.ch"] = true, ["lu2su.net"] = true, ["luckurl.com"] = true, ["luct.me"] = true, ["lui.li"] = true, ["lul.es"] = true, ["luls.tk"] = true, ["lump.tk"] = true, ["lv2.at"] = true, ["lwa3.com"] = true, ["lx.pe"] = true, ["lx2.net"] = true, ["lxev.com"] = true, ["ly.ma"] = true, ["ly.my"] = true, ["ly1.ru"] = true, ["ly2.ru"] = true, ["lyhyt.eu"] = true, ["lynk.tk"] = true, ["lyr.is"] = true, ["lyt.sr"] = true,
    ["m00.ch"] = true, ["m00.me"] = true, ["m17.ca"] = true, ["m1n.in"] = true, ["m2.tc"] = true, ["m44.tv"] = true, ["m4u.in"] = true, ["m5.hk"] = true, ["ma.ly"] = true, ["macte.ch"] = true, ["magn.tk"] = true, ["majo.club"] = true, ["make.my"] = true, ["malevich.tk"] = true, ["mamap.io"] = true, ["mancini.tk"] = true, ["many.at"] = true, ["maomade.com"] = true, ["mapx.us"] = true, ["maqaz.in"] = true, ["marco.co"] = true, ["marketclan.com"] = true, ["martinelli.tk"] = true, ["masskrug.org"] = true, ["mave.co"] = true, ["mbynd.co"] = true, ["mca-biz.com"] = true, ["mcoup.co"] = true, ["mcweb.co"] = true, ["mdk.to"] = true, ["mdkw.eu"] = true, ["me2.kr"] = true, ["mee.la"] = true, ["mee.onl"] = true, ["meetlove37.life"] = true, ["melink.ru"] = true, ["menu1.ru"] = true, ["merge-la.tk"] = true, ["merky.de"] = true, ["mes1.de"] = true, ["met.al"] = true, ["metamark.net"] = true, ["mgnie.rs"] = true, ["mi13.tk"] = true, ["mic.fr"] = true, ["midi.as"] = true, ["mif.lu"] = true, ["migre.me"] = true, ["mihal.us"] = true, ["mii.mx"] = true, ["min.ms"] = true, ["minifi.de"] = true, ["minify.me"] = true, ["minihttp.com"] = true, ["minilien.com"] = true, ["minilien.fr"] = true, ["minilink.cz"] = true, ["minilink.nl"] = true, ["minione.fr"] = true, ["miniurl.in"] = true, ["minlnk.at"] = true, ["minorlink.com"] = true, ["minrlz.com"] = true, ["minu.me"] = true, ["miny.cf"] = true, ["mirbest.ru"] = true, ["miskly.com"] = true, ["mislead.in"] = true, ["mitey.me"] = true, ["mixe.me"] = true, ["miz.im"] = true, ["mkig.eu"] = true, ["mlr.me"] = true, ["mm2.me"] = true, ["mmo.tc"] = true, ["mms.so"] = true, ["mmt.su"] = true, ["mni.me"] = true, ["mo.by"] = true, ["moa.so"] = true, ["mockurl.com"] = true, ["mon-url.com"] = true, ["moo.by"] = true, ["moourl.com"] = true, ["moreinfo.cc"] = true, ["mow.so"] = true, ["mp77.com"] = true, ["mrch.me"] = true, ["mrte.ch"] = true, ["mrw.so"] = true, ["mtmovie.stream"] = true, ["mtny.mobi"] = true, ["muffa.to"] = true, ["mug.cc"] = true, ["mums.ws"] = true, ["munj.pw"] = true, ["murl.kz"] = true, ["mwap.co"] = true, ["mx.vc"] = true, ["myadfly.tk"] = true, ["mybm.com"] = true, ["myegy.info"] = true, ["myez.link"] = true, ["myfurl.com"] = true, ["mygplus.info"] = true, ["mykak.us"] = true, ["mylink.by"] = true, ["mylink4u.info"] = true, ["mylinklet.com"] = true, ["myooo.info"] = true, ["mypaqe.com"] = true, ["mypl.us"] = true, ["mys.la"] = true, ["myshortlinks.com"] = true, ["mysp.ac"] = true, ["mysu.co"] = true, ["myurlshortener.com"] = true, ["myxx.me"] = true, ["myyo.net"] = true, ["mzan.si"] = true, ["mze.me"] = true, ["mzz.co"] = true,
    ["n-url.xyz"] = true, ["n.bw"] = true, ["n0t.in"] = true, ["n3n.in"] = true, ["namz.be"] = true, ["nano.re"] = true, ["napdde.info"] = true, ["nazr.in"] = true, ["nbold.com"] = true, ["nclweb.info"] = true, ["nd.gd"] = true, ["ndreport.com"] = true, ["ne8.eu"] = true, ["ne8.org"] = true, ["net-to.be"] = true, ["netgod.tk"] = true, ["netxcentury.com"] = true, ["neviem.eu"] = true, ["newhotlink.com"] = true, ["ngg.la"] = true, ["ni2.in"] = true, ["ni2.org"] = true, ["nias.fr"] = true, ["nicesharing.com"] = true, ["nie.im"] = true, ["nig.gr"] = true, ["niha.eu"] = true, ["nik.im"] = true, ["ninjalink.com"] = true, ["nip.im"] = true, ["nirl.eu"] = true, ["nix.pw"] = true, ["niy.me"] = true, ["nka.nu"] = true, ["nn.bb"] = true, ["nn.nf"] = true, ["nn.sg"] = true, ["nnls.ca"] = true, ["no.gl"] = true, ["no.nl"] = true, ["no1.in"] = true, ["noad.us"] = true, ["nonl.es"] = true, ["nonu.tk"] = true, ["noooo.info"] = true, ["norw.in"] = true, ["nos.pe"] = true, ["notlong.in"] = true, ["nov.io"] = true, ["novzhilkom.ru"] = true, ["now.to"] = true, ["np.gs"] = true, ["nr-1.dk"] = true, ["nsfw.in"] = true, ["nsu.pe"] = true, ["ntica.com"] = true, ["ntt.li"] = true, ["nu-nu.ru"] = true, ["nuck.it"] = true, ["num.to"] = true, ["nup.me"] = true, ["nurl.ng"] = true, ["nurlz.com"] = true, ["nusk.in"] = true, ["nutshellurl.com"] = true, ["nuvek.us"] = true, ["nvox.me"] = true, ["nxt.is"] = true, ["nxy.in"] = true, ["nyo.pl"] = true, ["nyt.cc"] = true, ["nyumem.es"] = true, ["nz.to"] = true, ["nznet.info"] = true,
    ["o-x.fr"] = true, ["o-zip.ws"] = true, ["o.ly"] = true, ["o5.kz"] = true, ["o9.ro"] = true, ["oan.co"] = true, ["obb.im"] = true, ["obizmail.com"] = true, ["ocrc.info"] = true, ["od6.net"] = true, ["odi.so"] = true, ["odize.us"] = true, ["oeeq.com"] = true, ["ofert.me"] = true, ["ofu.pl"] = true, ["ogs.kr"] = true, ["ogu18.com"] = true, ["ohi.im"] = true, ["oi.ma"] = true, ["ojek.tk"] = true, ["ok.mba"] = true, ["okbik.es"] = true, ["olha.ai"] = true, ["olhar.me"] = true, ["omf.gd"] = true, ["once.ly"] = true, ["onl.li"] = true, ["onuma.com"] = true, ["oo-oo.ru"] = true, ["oo.ki"] = true, ["opo.co"] = true, ["oqp.me"] = true, ["or-ya.com"] = true, ["oraiz.eu"] = true, ["ormaw.com"] = true, ["orz.bz"] = true, ["orz.se"] = true, ["ota4.me"] = true, ["otw.la"] = true, ["oua.be"] = true, ["ourgplus.at"] = true, ["ouv3.com"] = true, ["ovy.in"] = true, ["ow.nl"] = true, ["ow.vc"] = true, ["ow2.ru"] = true, ["owl.li"] = true, ["owned.name"] = true, ["oy.gd"] = true, ["oze.io"] = true,
    ["p.bw"] = true, ["p.gs"] = true, ["p.ly"] = true, ["p.tl"] = true, ["p0i.de"] = true, ["p1nk.me"] = true, ["p6l.org"] = true, ["p77.pl"] = true, ["pandy.nl"] = true, ["pay-by.cc"] = true, ["payp.al"] = true, ["payurl.cc"] = true, ["pb8.ru"] = true, ["pbl.sh"] = true, ["pcw.ro"] = true, ["pd1.ir"] = true, ["pdjo.us"] = true, ["pduda.mobi"] = true, ["pdx.be"] = true, ["pdx.me"] = true, ["pedobears.org"] = true, ["peek.la"] = true, ["pegueoseu.in"] = true, ["pendek.in"] = true, ["pepij.nl"] = true, ["percu.org"] = true, ["perec.tk"] = true, ["petitsliens.com"] = true, ["pfat.de"] = true, ["ph0.to"] = true, ["phlpn.es"] = true, ["pho.se"] = true, ["phore.st"] = true, ["phore.st"] = true, ["phurl.tk"] = true, ["pi.to"] = true, ["pi.vu"] = true, ["piar.life"] = true, ["pich.in"] = true, ["piecr.us"] = true, ["pissarro.tk"] = true, ["pit.re"] = true, ["pixltr.im"] = true, ["pixlz.it"] = true, ["plat.in"] = true, ["please-rt.me"] = true, ["plink.es"] = true, ["plu.sh"] = true, ["plu.so"] = true, ["plugin.name"] = true, ["pnt.me"] = true, ["pnut.co"] = true, ["po.do"] = true, ["po0.info"] = true, ["poo.pr"] = true, ["poot.in"] = true, ["ppbw.de"] = true, ["ppfr.it"] = true, ["ppir.at"] = true, ["ppt.cc"] = true, ["pptwt.com"] = true, ["pqr.in"] = true, ["pra.im"] = true, ["pre.su"] = true, ["pro-cheykenadobo.com"] = true, ["pro.ps"] = true, ["promocion.me"] = true, ["protect-ddl.com"] = true, ["prrp.us"] = true, ["prsk.it"] = true, ["ptiturl.com"] = true, ["ptl.me"] = true, ["pud.im"] = true, ["pun.im"] = true, ["punua.net"] = true, ["pvh.me"] = true, ["pvz.su"] = true, ["pw.ly"] = true, ["pwit.com"] = true, ["pwn.cc"] = true, ["pwr.com"] = true, ["pxurl.de"] = true, ["py.md"] = true, ["py6.ru"] = true, ["pygmyurl.com"] = true, ["pym.se"] = true, ["pysper.com"] = true,
    ["q.gs"] = true, ["q3w.us"] = true, ["q9.sk"] = true, ["qbn.ru"] = true, ["qbp.ch"] = true, ["qcorg.info"] = true, ["qery.us"] = true, ["qfwr.com"] = true, ["qik.li"] = true, ["qik2.it"] = true, ["qikr.co"] = true, ["qlql.ru"] = true, ["qnu.se"] = true, ["qooi.ru"] = true, ["qoqo.org"] = true, ["qps.ru"] = true, ["qpx.me"] = true, ["qq4q.biz"] = true, ["qr.cc"] = true, ["qr.cx"] = true, ["qr.de"] = true, ["qr.ly"] = true, ["qr.net"] = true, ["qrf.in"] = true, ["qru.ru"] = true, ["qt.vc"] = true, ["qu.pe"] = true, ["quicklink.to"] = true, ["quik.link"] = true, ["quik.se"] = true, ["qurl.co"] = true, ["qurl.com"] = true, ["qwe.tw"] = true, ["qwiklink.me"] = true, ["qwt.co"] = true, ["qyber.tk"] = true,
    ["r0x.me"] = true, ["r1.by"] = true, ["ra.vg"] = true, ["rarme.com"] = true, ["rasafa.org"] = true, ["rb2.in"] = true, ["rbs.im"] = true, ["rcmbnt.com"] = true, ["rcti.us"] = true, ["rdr.to"] = true, ["rdrct.us"] = true, ["re-pin.me"] = true, ["readthis.ca"] = true, ["reall.ink"] = true, ["rebrand.ly"] = true, ["recorta.com"] = true, ["redcliffelikes.com"] = true, ["redi.se"] = true, ["redir.ec"] = true, ["redire.ru"] = true, ["redirectr.tk"] = true, ["redirects.ca"] = true, ["redirme.com"] = true, ["redirz.com"] = true, ["reduc.in"] = true, ["reduz.me"] = true, ["referer.us"] = true, ["rel.lv"] = true, ["relink.xyz"] = true, ["renoir.tk"] = true, ["renzy.me"] = true, ["retwt.me"] = true, ["revmkt.in"] = true, ["rewr.it"] = true, ["rex.pt"] = true, ["rga.la"] = true, ["ri.ms"] = true, ["riks.ir"] = true, ["riz.cz"] = true, ["rizlink.com"] = true, ["rks.gs"] = true, ["rks.ms"] = true, ["rks.su"] = true, ["rlink.eu"] = true, ["rlu.ru"] = true, ["rndz.tk"] = true, ["rnm.me"] = true, ["rod.gs"] = true, ["romano.tk"] = true, ["romb.su"] = true, ["rossy.me"] = true, ["rpdshr.com"] = true, ["rrd.me"] = true, ["rrea.us"] = true, ["rso.lv"] = true, ["rt.se"] = true, ["rtsl.us"] = true, ["rumb.us"] = true, ["run2.me"] = true, ["runthis.in"] = true, ["runu.ga"] = true, ["rupom.net"] = true, ["rurls.ru"] = true, ["rustech.org"] = true, ["rx.hu"] = true, ["rz.tl"] = true, ["rz9.de"] = true,
    ["s-c.cc"] = true, ["s-m.co"] = true, ["s-ml.info"] = true, ["s-u.ir"] = true, ["s.bw"] = true, ["s.coop"] = true, ["s.id"] = true, ["s0e.ru"] = true, ["s2p.at"] = true, ["s3url.in"] = true, ["s4c.in"] = true, ["s8.hk"] = true, ["sa2.me"] = true, ["sact.us"] = true, ["saf.li"] = true, ["safe.mn"] = true, ["safel.ink"] = true, ["safelinkinq.net"] = true, ["safepix.net"] = true, ["salmn.me"] = true, ["sanimedical.info"] = true, ["savedat.es"] = true, ["savedhold.com"] = true, ["sayabit.com"] = true, ["schmevlg.de"] = true, ["scit.ec"] = true, ["sck.to"] = true, ["scrn.biz"] = true, ["scryba.tk"] = true, ["scurt.ml"] = true, ["scurteaza.link"] = true, ["sdu.sk"] = true, ["see.ms"] = true, ["seeor.com"] = true, ["seg.me"] = true, ["segue.se"] = true, ["sej.io"] = true, ["selectnow.tk"] = true, ["sem.chat"] = true, ["sendit.in"] = true, ["sendtourl.com"] = true, ["sep9.cn"] = true, ["ser.vn"] = true, ["sereduc.com"] = true, ["sf.lc"] = true, ["sfurl.biz"] = true, ["sgin.it"] = true, ["shadr.me"] = true, ["shar.as"] = true, ["shar.es"] = true, ["shbox.xyz"] = true, ["shfly.tk"] = true, ["shkn.ws"] = true, ["shl.su"] = true, ["shmkane.com"] = true, ["shmyl.com"] = true, ["sho2.de"] = true, ["shoook.com"] = true, ["shoor.tk"] = true, ["shoorts.ga"] = true, ["shopsy12.ru"] = true, ["shopz247.com"] = true, ["shor.pe"] = true, ["shor.tl"] = true, ["shore10.me"] = true, ["shorl.com"] = true, ["short-l.com"] = true, ["short-u.com"] = true, ["short-urls.net"] = true, ["short.as"] = true, ["short.cc"] = true, ["short.guru"] = true, ["short.ie"] = true, ["short.im"] = true, ["short.is"] = true, ["short.nr"] = true, ["short.pub"] = true, ["short.sx"] = true, ["short1.de"] = true, ["short1.org"] = true, ["short4.info"] = true, ["shortaz.com"] = true, ["shortb.net"] = true, ["shortclick.com"] = true, ["shortcut.lv"] = true, ["shorted.me"] = true, ["shortem.com"] = true, ["shorten-me.com"] = true, ["shorten.im"] = true, ["shorten.ws"] = true, ["shortenme.net"] = true, ["shorthttp.com"] = true, ["shortlink.ca"] = true, ["shortlink.it"] = true, ["shortlinki.com"] = true, ["shortly.be"] = true, ["shortly.club"] = true, ["shortme.info"] = true, ["shortme.me"] = true, ["shortn.me"] = true, ["shortner.com"] = true, ["shortr.me"] = true, ["shortr.tk"] = true, ["shorturl.at"] = true, ["shorturl0.com"] = true, ["shorturls.us"] = true, ["shortyy.link"] = true, ["shortz.me"] = true, ["shortz.tk"] = true, ["shorx.com"] = true, ["shot.la"] = true, ["shr.tn"] = true, ["shrimpurl.com"] = true, ["shrink.im"] = true, ["shrinkee.com"] = true, ["shrinkfor.me"] = true, ["shrinkify.info"] = true, ["shrinkurl.kr"] = true, ["shrinkurl.ru"] = true, ["shrinkurls.com"] = true, ["shrnk.us"] = true, ["shrt.es"] = true, ["shrt.fr"] = true, ["shrt.st"] = true, ["shrt.su"] = true, ["shrten.com"] = true, ["shrtn.co"] = true, ["shrtnurl.com"] = true, ["shrvl.com"] = true, ["shs.bz"] = true, ["shtf.pro"] = true, ["shtnr.us"] = true, ["shuu.de"] = true, ["shy.li"] = true, ["simurl.com"] = true, ["sin.nu"] = true, ["sina.lt"] = true, ["sincere.ly"] = true, ["sindo.me"] = true, ["sinfectio.us"] = true, ["singgah.in"] = true, ["sino.me"] = true, ["sispc.in"] = true, ["sitehop.us"] = true, ["siteo.us"] = true, ["siteurl.info"] = true, ["sk9.pl"] = true, ["skls.us"] = true, ["skr.rs"] = true, ["skrci.me"] = true, ["skroc.pl"] = true, ["skroc.se"] = true, ["skroc.to"] = true, ["sl-m.ga"] = true, ["sl.to"] = true, ["sl.vc"] = true, ["sl1i.info"] = true, ["sl9.ru"] = true, ["slamurl.com"] = true, ["sledui.net"] = true, ["slim.bz"] = true, ["slink.co"] = true, ["slki.ru"] = true, ["slnk.me"] = true, ["sloorp.me"] = true, ["slurl4.com"] = true, ["smal.in"] = true, ["small-urls.com"] = true, ["smalllinks.com"] = true, ["smallurl.co"] = true, ["smalur.com"] = true, ["smartdomo.tk"] = true, ["smartmobi.info"] = true, ["smarturl.it"] = true, ["smashingurl.com"] = true, ["smfu.in"] = true, ["smgs.us"] = true, ["sml.ink"] = true, ["smlbit.com"] = true, ["smll.co"] = true, ["smll.es"] = true, ["smll.me"] = true, ["smlurl.info"] = true, ["smrl.tk"] = true, ["smsc.ru."] = true, ["smsh.me"] = true, ["smurl.io"] = true, ["sn.im"] = true, ["sn7.org"] = true, ["sni.pr"] = true, ["sni.pw"] = true, ["snip.li"] = true, ["snipr.com"] = true, ["sno.ms"] = true, ["snw.im"] = true, ["sokrati.ru"] = true, ["soo.gd"] = true, ["sorturl.net"] = true, ["sorvin.ru"] = true, ["sosho.me"] = true, ["sotiny.net"] = true, ["sound4.me"] = true, ["sova.in"] = true, ["spedr.com"] = true, ["spen.se"] = true, ["spgu.net"] = true, ["spli.fr"] = true, ["spok.com"] = true, ["sq6.ru"] = true, ["squeerl.net"] = true, ["sr23.ru"] = true, ["sra.li"] = true, ["srat.im"] = true, ["srnb.me"] = true, ["sro.tc"] = true, ["srs.li"] = true, ["srt.bz"] = true, ["srt.lt"] = true, ["srtn.me"] = true, ["srv.to"] = true, ["ss.st"] = true, ["ssaj.eu"] = true, ["ssw.ag"] = true, ["stackstr.io"] = true, ["star-cyber.com"] = true, ["stclick.ru"] = true, ["steo.us"] = true, ["stg2bio.co"] = true, ["stito.net"] = true, ["stnx.at"] = true, ["stos.me"] = true, ["stpicks.com"] = true, ["strizza.me"] = true, ["sttl.in"] = true, ["stu.by"] = true, ["stubby.link"] = true, ["stump.ws"] = true, ["sturl.tk"] = true, ["su.pr"] = true, ["su0.ru"] = true, ["sucesosdevalencia.es"] = true, ["suchl.ink"] = true, ["sum.do"] = true, ["sum.mx"] = true, ["suo.im"] = true, ["sup.im"] = true, ["surfe.be"] = true, ["surl.hu"] = true, ["surl.ws"] = true, ["svel.to"] = true, ["svijay.in"] = true, ["svs.me"] = true, ["swac.in"] = true, ["syim.com"] = true, ["sza.bi"] = true,
    ["t-ny.xyz"] = true, ["t-p.bz"] = true, ["t.cn"] = true, ["t.im"] = true, ["t0.tv"] = true, ["t0link.in"] = true, ["t1ny.net"] = true, ["t1ny.us"] = true, ["t1p.de"] = true, ["t2m.io"] = true, ["t8ke.me"] = true, ["ta.gd"] = true, ["ta.gg"] = true, ["tac.ac"] = true, ["taek.me"] = true, ["takeme.to"] = true, ["tantau.co"] = true, ["tao.bb"] = true, ["tavux.im"] = true, ["tccp.co"] = true, ["tckr.us"] = true, ["tdjt.cz"] = true, ["tdl.by"] = true, ["te.gs"] = true, ["techlinks.com"] = true, ["techto.us"] = true, ["techwy.se"] = true, ["teeurl.com"] = true, ["teik.me"] = true, ["tele4.me"] = true, ["telf.ie"] = true, ["tempshortcut.com"] = true, ["terrorize.it"] = true, ["tez.co"] = true, ["tgfa.net"] = true, ["tgi.link"] = true, ["tgl.net"] = true, ["tgo.co"] = true, ["th.ly"] = true, ["thatis.me"] = true, ["thbdcg.com"] = true, ["thecow.me"] = true, ["therua.net"] = true, ["theshorter.com"] = true, ["theunlocator.com"] = true, ["thexyz.org"] = true, ["thfox.com"] = true, ["thifli.com"] = true, ["thinfi.com"] = true, ["thrixxx.me"] = true, ["thurl.in"] = true, ["thurly.net"] = true, ["ti9.in"] = true, ["tick.ml"] = true, ["tiddlyurl.com"] = true, ["tidi.us"] = true, ["tidy.ws"] = true, ["tidylink.net"] = true, ["tie.ly"] = true, ["tighturl.com"] = true, ["tik.lol"] = true, ["tim.pe"] = true, ["tin.li"] = true, ["tinee.me"] = true, ["ting.it"] = true, ["tini.cc"] = true, ["tini.me"] = true, ["tinimini.link"] = true, ["tintoretto.tk"] = true, ["tiny.al"] = true, ["tiny.by"] = true, ["tiny.cm"] = true, ["tiny.ly"] = true, ["tiny.ph"] = true, ["tiny.pk"] = true, ["tiny.pl"] = true, ["tiny.ps"] = true, ["tiny.sg"] = true, ["tiny.tw"] = true, ["tiny1.ca"] = true, ["tiny1.se"] = true, ["tiny6.com"] = true, ["tinybp.com"] = true, ["tinyden.com"] = true, ["tinyfav.com"] = true, ["tinyfi.com"] = true, ["tinyftw.com"] = true, ["tinyit.cc"] = true, ["tinylink.in"] = true, ["tinylinks.org"] = true, ["tinylinks.xyz"] = true, ["tinyshorturl.com"] = true, ["tinystat.us"] = true, ["tinyur.com"] = true, ["tinyurl.ie"] = true, ["tinyurlalternative.com"] = true, ["tinyw.in"] = true, ["tinyz.org"] = true, ["titi.la"] = true, ["tiwi.io"] = true, ["tiz.cc"] = true, ["tiz.st"] = true, ["tk.to"] = true, ["tki.la"] = true, ["tknk.io"] = true, ["tld30.com"] = true, ["tldr.cc"] = true, ["tldr.in"] = true, ["tli.tl"] = true, ["tlim.ru"] = true, ["tllg.net"] = true, ["tm3k.us"] = true, ["tmkc.pw"] = true, ["tmxc.ru"] = true, ["tnij.at"] = true, ["tnij.com"] = true, ["tnij.info"] = true, ["tnij.org"] = true, ["tny.de"] = true, ["tny.im"] = true, ["tny.link"] = true, ["tny.pw"] = true, ["tny.so"] = true, ["tny.xyz"] = true, ["tnyurl.us"] = true, ["to.je"] = true, ["to.ly"] = true, ["to.tv"] = true, ["to.vg"] = true, ["to3.me"] = true, ["to4.cn"] = true, ["tobee.cf"] = true, ["tobiz.me"] = true, ["todaygoal.info"] = true, ["togoto.us"] = true, ["toma.ai"] = true, ["too.co"] = true, ["top-team-fenster.de"] = true, ["top70.ro"] = true, ["topbullshit.com"] = true, ["topshortlink.com"] = true, ["tos.pw"] = true, ["tov.im"] = true, ["tph.li"] = true, ["tpv.sr"] = true, ["tr02.com"] = true, ["tradelinkad.com"] = true, ["traff.in"] = true, ["trashurl.com"] = true, ["trck.cc"] = true, ["trck.xyz"] = true, ["trdd.us"] = true, ["trg.li"] = true, ["tri-communications.com"] = true, ["tri.rs"] = true, ["trim.pk"] = true, ["trim4.me"] = true, ["trimfizz.com"] = true, ["trims.us"] = true, ["trk.cloud"] = true, ["trk.im"] = true, ["trkify.com"] = true, ["trololo.se"] = true, ["truerl.com"] = true, ["truf.us"] = true, ["trunc.it"] = true, ["trus.in"] = true, ["trzyw.pl"] = true, ["ts7.cn"] = true, ["tsatb.net"] = true, ["tsd.to"] = true, ["tsgo.in"] = true, ["tsri.de"] = true, ["tt5.me"] = true, ["ttwb.ru"] = true, ["tu4.me"] = true, ["tuckinfo.com"] = true, ["tucuriosidades.com"] = true, ["tuit.in"] = true, ["turl.ca"] = true, ["turl.no"] = true, ["tusdescuentos.es"] = true, ["tvc.in"] = true, ["tvin.me"] = true, ["tvsl.eu"] = true, ["tvta.gs"] = true, ["tw.gs"] = true, ["tw1t.net"] = true, ["tw4.us"] = true, ["twask4.info"] = true, ["twau.eu"] = true, ["twe.lv"] = true, ["tweetby.me"] = true, ["tweez.me"] = true, ["twig.mx"] = true, ["twirific.com"] = true, ["twirl.at"] = true, ["twitkins.com"] = true, ["twitloops.com"] = true, ["twitterviet.com"] = true, ["twiu.ru"] = true, ["twixar.com"] = true, ["twoak.com"] = true, ["twr.kr"] = true, ["twt.fi"] = true, ["twtee.me"] = true, ["twtrst.in"] = true, ["txzz.com"] = true, ["tylk.me"] = true, ["tyn.ee"] = true, ["tyny.me"] = true, ["tyoob.com"] = true,
    ["u-2u.net"] = true, ["u-like.us"] = true, ["u.bw"] = true, ["u0u1.net"] = true, ["u22.cc"] = true, ["u2link.tk"] = true, ["u2m.me"] = true, ["u2m.nu"] = true, ["u2r.in"] = true, ["u2s.in"] = true, ["u2s.su"] = true, ["u4s.us"] = true, ["u6.ro"] = true, ["u77.us"] = true, ["u7s.ru"] = true, ["uang.in"] = true, ["uax.co"] = true, ["uber.im"] = true, ["uco.me"] = true, ["ucut.us"] = true, ["udanax.org"] = true, ["udu.cz"] = true, ["ueay.com"] = true, ["ufakurl.com"] = true, ["ug4.me"] = true, ["ui8.ru"] = true, ["ujebto.pl"] = true, ["ul3.com"] = true, ["ulinkd.me"] = true, ["ulinks.fr"] = true, ["ulinks.ir"] = true, ["ulinks.net"] = true, ["ulol.in"] = true, ["ulozeno.cz"] = true, ["uminify.com"] = true, ["umrh.co"] = true, ["unb.gr"] = true, ["underswo.de"] = true, ["uni-plovdiv.net"] = true, ["unly.it"] = true, ["unrelo.com"] = true, ["unreo.com"] = true, ["uoid.me"] = true, ["up.cm"] = true, ["up.vc"] = true, ["up22.biz"] = true, ["uproch.ru"] = true, ["upsu.tk"] = true, ["upthear.se"] = true, ["uqrl.net"] = true, ["ur.ly"] = true, ["ur0.link"] = true, ["ur0.work"] = true, ["ur1.at"] = true, ["ur1.ca"] = true, ["ur1.im"] = true, ["ur3.us"] = true, ["ure8.com"] = true, ["uris.us"] = true, ["urklub.net"] = true, ["url-perso.com"] = true, ["url-rovidites.hu"] = true, ["url.ac"] = true, ["url.az"] = true, ["url.ba"] = true, ["url.cn"] = true, ["url.ie"] = true, ["url.mn"] = true, ["url.plus"] = true, ["url.uz"] = true, ["url2it.com"] = true, ["url4.uk"] = true, ["url5.tk"] = true, ["urla.fr"] = true, ["urla.ru"] = true, ["urla.tk"] = true, ["urlator.co"] = true, ["urlc.at"] = true, ["urlcut.com"] = true, ["urldt.com"] = true, ["urlen.se"] = true, ["urlenco.de"] = true, ["urlg.info"] = true, ["urlgator.com"] = true, ["urlgit.tk"] = true, ["urli.nl"] = true, ["urlid.ru"] = true, ["urlite.de"] = true, ["urlkisaltma.com"] = true, ["urlmouse.com"] = true, ["urlnews.net"] = true, ["urloid.com"] = true, ["urlrunt.me"] = true, ["urls.st"] = true, ["urls.to"] = true, ["urls247.com"] = true, ["urlshort.ml"] = true, ["urltea.me"] = true, ["urlthing.net"] = true, ["urlwow.com"] = true, ["urlz.fr"] = true, ["urlzip.fr"] = true, ["urmaster.net"] = true, ["urnic.com"] = true, ["urwij.pl"] = true, ["urx.blue"] = true, ["urx.cloud"] = true, ["urx.mobi"] = true, ["urx.nu"] = true, ["urx.ru"] = true, ["us.af"] = true, ["us7.kr"] = true, ["us9.co"] = true, ["utf.su"] = true, ["utfg.sk"] = true, ["utka.su"] = true, ["utm.io"] = true, ["uul.me"] = true, ["uuz.cc"] = true, ["uvu.cc"] = true, ["uww.me"] = true, ["ux.nu"] = true, ["uyjr.com"] = true, ["uzip.ir"] = true,
    ["v.af"] = true, ["v.bw"] = true, ["v.gd"] = true, ["v.ht"] = true, ["v.to"] = true, ["v1.se"] = true, ["va.mu"] = true, ["vaapor.com"] = true, ["vado.bz"] = true, ["vai.la"] = true, ["vaiqui.com"] = true, ["valv.im"] = true, ["vatr.im"] = true, ["vbly.us"] = true, ["vcld.cc"] = true, ["vd.vc"] = true, ["vdos.me"] = true, ["ver.kr"] = true, ["vib.tw"] = true, ["view-free.info"] = true, ["view.my"] = true, ["vii.so"] = true, ["viid.me"] = true, ["viio.net"] = true, ["vira.ly"] = true, ["virg10.com"] = true, ["visam.ru"] = true, ["visit.at"] = true, ["vkk.me"] = true, ["vl.am"] = true, ["vl25.com"] = true, ["vlez.me"] = true, ["vll.me"] = true, ["vlter.com"] = true, ["vog.me"] = true, ["votv.us"] = true, ["vov.li"] = true, ["vplan.com"] = true, ["vs0.net"] = true, ["vtc.es"] = true, ["vtovarah.ru"] = true, ["vu.fr"] = true, ["vu4net.com"] = true, ["vurl.com"] = true, ["vv.vg"] = true, ["vv2.com"] = true, ["vzturl.com"] = true,
    ["w-w-w.ms"] = true, ["w00t.in"] = true, ["w0p.de"] = true, ["w10.ms"] = true, ["w3b.me"] = true, ["w3n.us"] = true, ["w3t.org"] = true, ["w3url.com"] = true, ["w4tch.us"] = true, ["w9w.pw"] = true, ["waa.ai"] = true, ["waka.us"] = true, ["walk.nu"] = true, ["warp.pw"] = true, ["wasa.me"] = true, ["wb2.biz"] = true, ["wbmaistr.ws"] = true, ["wbrs.ir"] = true, ["wbt.link"] = true, ["wck.me"] = true, ["wdf.co"] = true, ["wdp.bz"] = true, ["we.pe"] = true, ["we.tl"] = true, ["weba.im"] = true, ["webhop.se"] = true, ["webrapid.net"] = true, ["webside.co"] = true, ["weeclix.com"] = true, ["weshouldsearch.com"] = true, ["westernlink.co"] = true, ["wew.biz"] = true, ["whak.it"] = true, ["whatel.se"] = true, ["whereel.se"] = true, ["whir.li"] = true, ["whiv.eu"] = true, ["whoel.se"] = true, ["whspr.it"] = true, ["widg.me"] = true, ["wik.vc"] = true, ["wikilinks.co"] = true, ["winurl.com"] = true, ["wiz.gd"] = true, ["wjzddq.cn"] = true, ["wk.tk"] = true, ["wlink.ws"] = true, ["wo0.ru"] = true, ["wom.im"] = true, ["wooshorturl.com"] = true, ["wowurl.com"] = true, ["woww.it"] = true, ["wp.nu"] = true, ["wp4r.ch"] = true, ["wpu.ir"] = true, ["wq.lt"] = true, ["wqd.nl"] = true, ["wrapr.co"] = true, ["wrd.in"] = true, ["wsi.is"] = true, ["wsrm.stream"] = true, ["wsul.tk"] = true, ["wtc.la"] = true, ["wtsapp.net"] = true, ["wupx.ch"] = true, ["wurl.ru"] = true, ["wuw.su"] = true, ["ww.vg"] = true, ["wxc.co"] = true, ["wyon.de"] = true, ["wz.ae"] = true,
    ["x-ls.ml"] = true, ["x.co"] = true, ["x.nu"] = true, ["x.vu"] = true, ["x0d.org"] = true, ["x11.pw"] = true, ["x2b.net"] = true, ["x2t.com"] = true, ["x3b.us"] = true, ["x5.pl"] = true, ["x61.ch"] = true, ["x8.lv"] = true, ["x90.es"] = true, ["xa.ly"] = true, ["xaa.su"] = true, ["xav.cc"] = true, ["xc.io"] = true, ["xcs.me"] = true, ["xdvn.net"] = true, ["xdxd.fr"] = true, ["xgg.in"] = true, ["xgo.cc"] = true, ["xhref.com"] = true, ["xib.me"] = true, ["xiv.me"] = true, ["xix.sx"] = true, ["xl1.biz"] = true, ["xl8.in"] = true, ["xla.pl"] = true, ["xlnk.ca"] = true, ["xnt.in"] = true, ["xops.fr"] = true, ["xoq.ca"] = true, ["xor.tw"] = true, ["xow.me"] = true, ["xoxi.net"] = true, ["xp.gd"] = true, ["xqnoo.com"] = true, ["xqpx.net"] = true, ["xrl.us"] = true, ["xs.my"] = true, ["xserp.com"] = true, ["xsl.cz"] = true, ["xslink.org"] = true, ["xua.me"] = true, ["xurl.ch"] = true, ["xurl.es"] = true, ["xurls.info"] = true, ["xuta.me"] = true, ["xvx.su"] = true, ["xx6.eu"] = true, ["xx9.eu"] = true, ["xxsurl.com"] = true, ["xxsurl.de"] = true, ["xxtradexx.top"] = true,
    ["y-q.info"] = true, ["y2x.in"] = true, ["y2y2.net"] = true, ["y6p.ru"] = true, ["yahs.ru"] = true, ["yatuc.com"] = true, ["yau.sh"] = true, ["ycd.info"] = true, ["yeo.dk"] = true, ["yep.it"] = true, ["yep.pm"] = true, ["yesqr.org"] = true, ["yet.tf"] = true, ["ygn.me"] = true, ["ygr.me"] = true, ["yi.pe"] = true, ["yi.tl"] = true, ["yimai.cc"] = true, ["yipe.eu"] = true, ["ymlp.com"] = true, ["yo.io"] = true, ["yoe.me"] = true, ["yon.ir"] = true, ["yoolink.to"] = true, ["you5.net"] = true, ["youcantsee.me"] = true, ["youcleek.com"] = true, ["youdownapp.com"] = true, ["yourls.click"] = true, ["ype.cc"] = true, ["yrn.me"] = true, ["ysu.me"] = true, ["ysurl.xyz"] = true, ["yta.me"] = true, ["ytt.me"] = true, ["yucut.com"] = true, ["yumurl.com"] = true, ["yus.at"] = true, ["yut.ir"] = true, ["yvy.me"] = true, ["yx.si"] = true, ["yy7.com"] = true,
    ["z2z.ca"] = true, ["z4g.uk"] = true, ["z8.ro"] = true, ["zaba.la"] = true, ["zap.sx"] = true, ["zaplink.me"] = true, ["zbij.net"] = true, ["zcom.us"] = true, ["zee.ph"] = true, ["zeek.us"] = true, ["zeo.pw"] = true, ["zepto.in"] = true, ["zer.life"] = true, ["zi.mu"] = true, ["zio.in"] = true, ["zip.ms"] = true, ["zip.net"] = true, ["zipansion.com"] = true, ["zipet.net"] = true, ["ziplink.at"] = true, ["zipme.nl"] = true, ["zipuc.com"] = true, ["zipurl.fr"] = true, ["ziq.in"] = true, ["ziz.im"] = true, ["zkraceno.cz"] = true, ["zkratit.eu"] = true, ["zljo.com"] = true, ["zlp.co"] = true, ["zlv.cc"] = true, ["zmapz.com"] = true, ["znv.cc"] = true, ["zo.ee"] = true, ["zodi.me"] = true, ["zolp.net"] = true, ["zooz.org"] = true, ["zud.me"] = true, ["zumlink.de"] = true, ["zurf.co"] = true, ["zurl.ir"] = true, ["zuz.mx"] = true, ["zxc9.com"] = true, ["zye1.com"] = true, ["zyva.org"] = true, ["zyy.be"] = true, ["zyyz.ru"] = true, ["zz.gd"] = true, ["zzb.bz"] = true, ["zzxx.eu"] = true,
}