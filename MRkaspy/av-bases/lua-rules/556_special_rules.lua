local function IsIpRepAvailable()
    return Database and Database.CheckReputation
end

local function IsReputationWhite(address)
    return address and IsIpRepAvailable() and Database:CheckReputation(address, Database.REPUTATION_WHITE)
end

local function IsReputationBlack(address)
    return address and IsIpRepAvailable() and Database:CheckReputation(address, Database.REPUTATION_BLACK)
end

function IsClientAddrReputationWhite()
    return IsReputationWhite(GetClientAddress())
end

function IsClientAddrReputationBlack()
    return IsReputationBlack(GetClientAddress())
end

local function GetSmtpFromDomain()
    return select(3, GetSmtpFromEmail())
end

function IsSmtpFromReputationWhite()
    return IsReputationWhite(GetSmtpFromDomain())
end

function IsSmtpFromReputationBlack()
    return IsReputationBlack(GetSmtpFromDomain())
end

function IsFirstReceivedFromReputationBlack()
    local ips = GetIpsFromReceivedFields() or {}
    local ip = ips[#ips] -- "first received" means last received header in email
    return ip and IsReputationBlack(ip.str) and true or false
end

function FindBlackReceivedFromAddress()
    local found = Table.FindByValue(GetIpsFromReceivedFields(), nil, function(value) return IsReputationBlack(value.str) end)
    return found and found.str
end

function FindBlackUrlHost()
    return Table.FindByValue(Table.Slice(eml.urls_uniq_hosts or {}, 1, MAX_OFFLINE_REPUTATION_URL_HOSTS), nil, IsReputationBlack)
end

local function IsApplicationKSE365()
    return Context:GetAttribute(attrs.MAIL_ATTR_APPLICATION_ID) == application_id_code['kse365']
end

function GetOffice365ClientAddress()
    return select(2, ParseOffice365Spf(GetOffice365AuthHeader()))
end

function IsOffice365ClientAddressReputationBlack()
    return IsReputationBlack(GetOffice365ClientAddress())
end

local function HasMessageId(self)
  return self.msgid == GetMessageID()
end

local function SetBlackClientAddrHeader()
    DoSetDynamicInfo{info = "{black address: " .. tostring(GetClientAddress()) .. "}"}
end

local function SetBlackReceivedFromAddressHeader()
    DoSetDynamicInfo{info = "{black received address: " .. tostring(eml.black_received_from) .. "}"}
end

local function SetBlackUrlHostHeader()
    DoSetDynamicInfo{info = "{black url host: " .. tostring(eml.black_url_host) .. "}"}
end

local function SetBlackSmtpFromHeader()
    DoSetDynamicInfo{info = "{black domain: " .. tostring(GetSmtpFromDomain()) .. "}"}
end

local function SetBlackOffice365ClientAddrHeader()
    DoSetDynamicInfo{info = "{black office365 address: " .. tostring(GetOffice365ClientAddress()) .. "}"}
end

local IpBlackListRelaysLetters = {
"4",
"5",
}


Reputation_rules={
    {
        Id="rep_avail",
        Conditions=
        {
            {IsIpRepAvailable},
            {IsExternalIpInEnvelope},
        },
        Actions=
        {
            {DoSetInfo, info="{rep_avail}"},
        },
    },
    {
        Id="reputation_ip_black_list_eternal",
        Conditions=
        {
            {HasMessageId, msgid=" <F74B050823EEB99AC113F64E47604D10@kaspersky.com>"},
            {Bind1(IsReputationBlack, "114.234.30.164")},
        },
        Actions=
        {
            {DoSetSpamRate, info="{reputation_ip_black_list_eternal}"},
        },
    },
    {
        Id="reputation_dn_black_list_eternal",
        Conditions=
        {
            {HasMessageId, msgid=" <17BA60069ABADA194C4ED950B3C0A405@kaspersky.com>"},
        },
        Actions=
        {
            {DoSetSpamRate, info="{reputation_dn_black_list_eternal}"},
        },
    },
    {
        Id="ip_rep_eternal_test",
        Conditions=
        {
            {HeaderMatch, header="Subject", regexp=[[49be9d76904146efb18e7c0648a6d601]]},
            {check.received_from_black},
        },
        Actions=
        {
            {DoSetInfo, info="{ip_rep_eternal_test}"},
            {DoOptionalRateAdd, option="IP_REPUTATION_VERDICT", value=100},
        },
    },
    {
        Id="reputation_dn_black_list",
        Conditions=
        {
            {IsSmtpFromReputationBlack},
        },
        Actions=
        {
            {DoSetInfo, info="{reputation dn: black}"},
            {SetBlackSmtpFromHeader},
        },
    },
    {
        Id="clients_reputation_ip_black_list_test",
        Conditions=
        {
            {CheckOption, option="SEND_EXTENDED_STATISTICS", negative=true},
            {BindOr(IsCloudNotificationOn, Bind1(IsRelayFirstLetterInList, {letters=IpBlackListRelaysLetters}))},
            {IsClientAddrReputationBlack},
        },
        Actions=
        {
          {DoSetInfo, info="{cl reputation ip: black}"},
          {SetBlackClientAddrHeader},
          {DoOptionalRateAdd, option="IP_REPUTATION_VERDICT", value=100},
        },
    },

    {
        Id="clients_reputation_dn_black_list",
        Conditions=
        {
            {CheckOption, option="SEND_EXTENDED_STATISTICS", negative=true},
            {IsCloudNotificationOn},
            {IsSmtpFromReputationBlack},
            {HasHeader, negative=true, header="List-Unsubscribe"},
        },
        Actions=
        {
          {DoSetInfo, info="{cl reputation dn: black}"},
          {SetBlackSmtpFromHeader},
          {DoOptionalRateAdd, option="IP_REPUTATION_VERDICT", value=100},
        },
    },

    {
        Id="reputation_ip_white_list",
        Conditions=
        {
            {IsClientAddrReputationWhite},
        },
        Actions=
        {
            {DoSetInfo, info="{reputation ip: white}"},
        },
    },
    {
        Id="reputation_ip_black_list",
        Conditions=
        {
            {IsClientAddrReputationBlack},
        },
        Actions=
        {
            {DoSetInfo, info="{reputation ip: black}"},
            {SetBlackClientAddrHeader},
        },
    },
    {
        Id="reputation_dn_white_list",
        Conditions=
        {
            {IsSmtpFromReputationWhite},
        },
        Actions=
        {
            {DoSetInfo, info="{reputation dn: white}"},
        },
    },
    {
        Id="reputation_received_from_black_list",
        Conditions=
        {
            {check.received_from_black},
        },
        Actions=
        {
            {DoSetInfo, info="{reputation received: black}"},
            {SetBlackReceivedFromAddressHeader},
        },
    },
    {
        Id="reputation_url_host_black_list",
        Conditions=
        {
            {check.url_host_is_black},
        },
        Actions=
        {
            {DoSetInfo, info="{reputation url: black}"},
            {SetBlackUrlHostHeader},
        },
    },
    {
        Id="reputation_office365_ip_black_list",
        Conditions=
        {
            {IsApplicationKSE365},
            {IsOffice365ClientAddressReputationBlack},
        },
        Actions=
        {
            {DoSetInfo, info="{reputation office365 ip: black}"},
            {SetBlackOffice365ClientAddrHeader},
            {DoOptionalRateAdd, option="IP_REPUTATION_VERDICT", value=100},
        },
    },
}

SMTP_rules={
    --{
    --    Id="good_ip_silent",
    --    Conditions=
    --    {
    --        {IsEngine554Plus},
    --        {IsUnknownApplicationId},
    --        {CheckAllIpsIsGood},
    --    },
    --    Actions=
    --    {
    --        {DoSetInfo, info="{Good ip in smtp}"},
    --    },
    --},
    {
        Id="smtp_3",
        Conditions=
        {
            {AttributeMatch, attribute="SMTP_ANALIZER_FLAG_3", regexp=[[^1$]]},
        },
        Actions=
        {
            {DoSetStatus, status="spam", method="smtp"},
            {DoSetInfo, info="{SMTP 3}"},
            {DoRateAdd, value=100},
        },
    },
    {
        Id="smtp_7",
        Conditions=
        {
            {AttributeMatch, attribute="SMTP_ANALIZER_FLAG_7", regexp=[[^1$]]},
        },
        Actions=
        {
            {DoSetStatus, status="spam", method="smtp"},
            {DoSetInfo, info="{SMTP 7}"},
            {DoRateAdd, value=100},
        },
    },
    {
        Id="smtp_13",
        Conditions=
        {
            {AttributeMatch, attribute="SMTP_ANALIZER_FLAG_13", regexp=[[^1$]]},
        },
        Actions=
        {
            {DoSetStatus, status="spam", method="smtp"},
            {DoSetInfo, info="{SMTP 13}"},
            {DoRateAdd, value=100},
        },
    },
        {
        Id="smtp_16",
        Conditions=
        {
            {AttributeMatch, attribute="SMTP_ANALIZER_FLAG_16", regexp=[[^1$]]},
        },
        Actions=
        {
            {DoSetStatus, status="spam", method="smtp"},
            {DoSetInfo, info="{SMTP 16}"},
            {DoRateAdd, value=100},
        },
    },
    {
        Id="smtp_19",
        Conditions=
        {
            {AttributeMatch, attribute="SMTP_ANALIZER_FLAG_19", regexp=[[^1$]]},
        },
        Actions=
        {
            {DoSetStatus, status="spam", method="smtp"},
            {DoSetInfo, info="{SMTP 19}"},
            {DoRateAdd, value=100},
        },
    },
    {
        Id="smtp_22",
        Conditions=
        {
            {AttributeMatch, attribute="SMTP_ANALIZER_FLAG_22", regexp=[[^1$]]},
        },
        Actions=
        {
            {DoSetStatus, status="spam", method="smtp"},
            {DoSetInfo, info="{SMTP 22}"},
            {DoRateAdd, value=100},
        },
    }
}

Content_rules={
    {
        Id="content_terms",
        Conditions=
        {
            {CheckRecentTerms},
        },
        Actions=
        {
            {DoSetInfo, info="{Content: Spam}"},
            {DoRateAdd, value=100},
        },
    },
    {
        Id="content_terms_utf8",
        Conditions=
        {
            {UseUtf8}, --not KIS
            {CategoryMatch, category="Spam/Recent_Terms_UTF8"},
        },
        Actions=
        {
            {DoSetStatus, status="spam", method="content_terms"},
            {DoSetInfo, info="{Content: Spam}"},
            {DoRateAdd, value=100},
        },
    },
    {
        Id="content_samples",
        Conditions=
        {
            {AttributeMatch, attribute="application_id", regexp=[[1560421634]], negative="yes"}, --not KIS
            {AttributeMatch, attribute="application_id", regexp=[[838350640]], negative="yes"}, --not KIS
            {CategoryMatch, category="Spam/Recent_Samples"},
        },
        Actions=
        {
            {DoSetStatus, status="spam", method="content_samples"},
            {DoSetInfo, info="{AutoX: ST_1}"},
            {DoSetInfo, info="{Content: Sample}"},
            {DoRateAdd, value=100},
        },
    },
    {
        Id="content_main",
        Conditions=
        {
            {CategoryMatch, category="Spam/BigBase"},
        },
        Actions=
        {
            {DoSetStatus, status="spam", method='content_main'},
            {DoSetInfo, info="{Content: Spam}"},
            {DoRateAdd, value=100},
        },
    },
    {
        Id="content_main_eastern",
        Conditions=
        {
            {UseUtf8}, --not KIS
            {CategoryMatch, category="Eastern/Spam"},
        },
        Actions=
        {
            {DoSetStatus, status="spam", method='content_main'},
            {DoSetInfo, info="{Content: Spam Eastern}"},
            {DoRateAdd, value=100},
        },
    },
    {
        Id="cf_obscene",
        Conditions=
        {
            {CheckOption, option="CF_OBSCENE"},
            {CategoryMatch, category="Obscene"},
        },
        Actions=
        {
            {DoSetInfo, info="{Obscene: yes}"},
            {OptReport, option="CF_OBSCENE"},
        },
    },
    {
        Id="black_phrases_list",
        Conditions=
        {
            {CheckOption, option="USE_LISTS"},
            {BindLess(Bind1(Return, 99), CheckBlackPhrasesRate)},
        },
        Actions=
        {
            {DoSetStatus, status="blacklisted", method="black_phrases_list"},
            {DoSetInfo, info="{Content: phrases from black list}"},
            {OptReport, option="USE_LISTS"},
        },
    },
    {
        Id="black_phrases_list",
        Conditions=
        {
            {CheckOption, option="USE_LISTS"},
            {BindLess(Bind1(Return, 0), CheckBlackPhrasesRate)},
        },
        Actions=
        {
            {function() return DoRateAdd{value=CheckBlackPhrasesRate()} end},
        },
    },
    {
        Id="local_base",
        Conditions=
        {
           {IsInLocalBase},
        },
        Actions=
        {
            {DoSetInfo, info="{Content: banned by local database}"},
            {DoRateAdd, value=100},
            {DoSetStatus, status="spam", method="local_base"},
        },
    },
    {
        Id="deep_philter_eternal",
        Conditions=
        {
            {HasMessageId, msgid=" <A5359E76E0F349C28E42A76DC18B4426@kaspersky.com>"},
        },
        Actions=
        {
            {DoRateAdd, value=100},
            {DoSetInfo, info="{DeepPhilterID: dp_0000000}"},
            {DoSetDeepPhilter},
        },
    },
    {
        Id="deep_philter_eternal_nospam",
        Conditions=
        {
            {HasMessageId, msgid=" <AC2F31E3ED5948ECB5D690B8E113153A@kaspersky.com>"},
        },
        Actions=
        {
            {DoSetInfo, info="{DeepPhilterID: dp_0000001}"},
        },
    },
}

GSG_rules={
    {
        Id="GSG1",
        Conditions=
        {
            {GSGMatch, number=1},
        },
        Actions=
        {
            {DoSetInfo, info="{GSG-1 detected}"},
            {DoSetGSGSpam, number=1}
        },
    },
    {
        Id="GSG2",
        Conditions=
        {
            {GSGMatch, number=2},
        },
        Actions=
        {
            {DoSetInfo, info="{GSG-2 detected}"},
            {DoSetGSGSpam, number=2}
        },
    },
    {
        Id="GSG3",
        Conditions=
        {
            {GSGMatch, number=3},
        },
        Actions=
        {
            {DoSetInfo, info="{GSG-3 detected}"},
            {DoSetGSGSpam, number=3}
        },
    },
    {
        Id="GSG4",
        Conditions=
        {
            {GSGMatch, number=4},
        },
        Actions=
        {
            {DoSetInfo, info="{GSG-4 detected}"},
            {DoSetGSGSpam, number=4}
        },
    },
    {
        Id="GSG7",
        Conditions=
        {
            {GSGMatch, number=7},
        },
        Actions=
        {
            {DoSetInfo, info="{GSG-7 detected}"},
            {DoSetGSGSpam, number=7}
        },
    },
    {
        Id="GSG8",
        Conditions=
        {
            {GSGMatch, number=8},
        },
        Actions=
        {
            {DoSetInfo, info="{GSG-8 detected}"},
            {DoSetGSGSpam, number=8}
        },
    },
    {
        Id="GSG9",
        Conditions=
        {
            {GSGMatch, number=9},
        },
        Actions=
        {
            {DoSetInfo, info="{GSG-9 detected}"},
            {DoSetGSGSpam, number=9}
        },
    },
    {
        Id="GSG10",
        Conditions=
        {
            {GSGMatch, number=10},
        },
        Actions=
        {
            {DoSetInfo, info="{GSG-10 detected}"},
            {DoSetGSGSpam, number=10}
        },
    },
    {
        Id="GSG11",
        Conditions=
        {
            {GSGMatch, number=11},
        },
        Actions=
        {
            {DoSetInfo, info="{GSG-11 detected}"},
            {DoSetGSGSpam, number=11}
        },
    },
    {
        Id="GSG12",
        Conditions=
        {
            {GSGMatch, number=12},
        },
        Actions=
        {
            {DoSetInfo, info="{GSG-12 detected}"},
        },
    },
    {
        Id="GSG13",
        Conditions=
        {
            {GSGMatch, number=13},
        },
        Actions=
        {
            {DoSetInfo, info="{GSG-13 detected}"},
            {DoSetGSGSpam, number=13}
        },
    }
}

White_builtin_rules={
    {
        Id="Mailman lists",
        Conditions=
        {
            {CheckUDSClean},
            {HasHeader, header="List-Unsubscribe"},
            {HasHeader, header="List-Subscribe"},
            {HasHeader, header="List-Help"},
            {HasHeader, header="List-Post"},
            {HasHeader, header="List-Archive"},
            {HasHeader, header="X-Mailman-Version"},
        },
        Actions=
        {
            {DoSetStatus, status="trusted", method="cleaned_by_uds"},
            {DoSetInfo, info="{Known Mailman lists}"},
        },
    },
    {
        Id="Known maillists",
        Conditions=
        {
            {CheckUDSClean},
            {HeaderMatch, regexp=[[<mailto:(?:CONLANG-request@LISTSERV\.BROWN\.EDU|LANGIT-request@LIST\.CINECA\.IT|opensuse\+owner@opensuse\.org|postmaster@documentfoundation\.org|victoria-request@list\.indiana\.edu)>]], header="List-Owner"}
        },
        Actions=
        {
            {DoSetStatus, status="trusted", method="cleaned_by_uds"},
            {DoSetInfo, info="{Known lists}"},
        },
    }, 
    {
        Id="white_ip_list",
        Conditions=
        {
            {CheckOption, option="USE_LISTS"},
            {CheckWhiteIPList},
        },
        Actions=
        {
            {DoSetStatus, status="trusted", method="white_ip_list"},
            {DoSetInfo, info="{received from trusted relay: white list}"},
            {OptReport, option="USE_LISTS"},
        },
    },
    {
        Id="white_email_list",
        Conditions=
        {

            {CheckOption, option="USE_LISTS"},
            {CheckWhiteEmailList},
        },
        Actions=
        {
            {DoSetStatus, status="trusted", method="white_email_list"},
            {DoMarkWhitelistedMail},
            {OptReport, option="USE_LISTS"},
        },
    },
    {
        Id="white_phrases_list",
        Conditions=
        {

            {CheckOption, option="USE_LISTS"},
            {CheckWhitePhrases},
        },
        Actions=
        {
            {DoSetStatus, status="trusted", method="white_phrases_list"},
            {DoSetInfo, info="{Subject: phrases from white list}"},
            {OptReport, option="USE_LISTS"},
        },
    },
--    {
--        Id="trust_exchange",
--        Conditions=
--        {
--
--            {CheckOption, option="TRUST_EXCHANGE"},
--            {KisApplicationId, negative="yes"},
--            {HasHeader, negative="yes", header="Received"},
--            {HasHeader, header="From"},
--            {HasHeader, header="Date"},
--        },
--        Actions=
--        {
--            {DoSetStatus, status="trusted", method="trust_exchange"},
--            {DoSetInfo, info="{Message from trusted Exchange Server}"},
--            {OptReport, option="TRUST_EXCHANGE"},
--        },
--    },
    {
        Id="trust_exchange",
        Conditions=
        {

            {CheckOption, option="TRUST_EXCHANGE"},
            {KisApplicationId, negative="yes"},
            {HeaderMatch, regexp=[[^\s*from The Microsoft Outlook Team$]], header="Received", full_received = true},
            {BodyMatch, regexp=[[^(.*\r?\n)*Received:(.*\r?\n)*Received:]], negative="yes", where="headers"},
        },
        Actions=
        {
            {DoSetStatus, status="trusted", method="trust_exchange"},
            {DoSetInfo, info="{Message from trusted Exchange Server}"},
            {OptReport, option="TRUST_EXCHANGE"},
        },
    },
}

Lists_rules={
    {
        Id="black_ip_list",
        Conditions=
        {
            {CheckOption, option="USE_LISTS"},
            {CheckBlackIPList},
        },
        Actions=
        {
            {DoSetStatus, status="blacklisted", method="black_ip_list"},
            {DoSetInfo, info="{received from blacklisted relay: black list}"},
            {DoRateAdd, value=100},
            {OptReport, option="USE_LISTS"},
        },
    },
    {
        Id="black_email_list",
        Conditions=
        {
            {CheckOption, option="USE_LISTS"},
            {CheckBlackEmailList},
        },
        Actions=
        {
            {DoSetStatus, status="blacklisted", method="black_email_list"},
            {DoMarkBlacklistedMail},
            {DoRateAdd, value=100},
            {OptReport, option="USE_LISTS"},
        },
    },
}

DNS_based_rules={
    {
        Id="not_in_dns",
        Conditions=
        {
            {CheckOption, option="DNS_HOST_IN_DNS"},
            {IPLocalOrZero, negative="yes"},
            {IPFromNotInDNS},
        },
        Actions=
        {
            {DoSetInfo, info="{relay has no DNS name}"},
            {DoRateAdd, value=penalty_weight.NOT_IN_DNS},
            {OptReport, option="DNS_HOST_IN_DNS"},
        },
    },
    {
        Id="unroutable_from",
        Conditions=
        {
            {IPLocalOrZero, negative="yes"},
            {MailFromRoutable, negative="yes"},
        },
        Actions=
        {
            {DoSetInfo, info="{SMTP from is not routable}"},
            {DoRateAdd, value=penalty_weight.UNROUTABLE_FROM},
        },
    },
    {
        Id="dynamic_resolved_from",
        Conditions=
        {
            {CheckOption, option="DNS_DYNAMIC_RESOLVED_FROM"},
            {IPLocalOrZero, negative="yes"},
            {IPFromNotInDNS, negative="yes"},
            {AttributeMatch, attribute="ip_from_resolved_name", regexp=[[\w+\.\w+\.[A-Za-z]{2}]]},
            {AttributeMatchList, attribute="ip_from_resolved_name", list="dynamic.regexp"},
            {AttributeMatchList, attribute="ip_from_resolved_name", negative="yes", list="dynamic_fp.regexp"},
        },
        Actions=
        {
            {DoSetInfo, info="{DNS resolved name looks suspicious}"},
            {DoRateAdd, value=penalty_weight.DYNAMIC_RESOLVED_FROM},
            {OptReport, option="DNS_DYNAMIC_RESOLVED_FROM"},
        },
    },
    {
        Id="user surbl",
        Conditions=
        {
            {SURBLMatch, list="ke_user_surbl"},
        },
        Actions=
        {
            {DoSetInfo, info="{url is listed in user surbl}"},
            {DoRateAdd, value=penalty_weight.SURBL},
        },
    },
    {
        Id="Default DNSBL",
        Conditions=
        {
            {HeaderMatch, header="Received", regexp=[[\D127\.0\.0\.[23]\D]], negative=true, full_received = true},
            {IPFromDNSBlack, list="kas_dnsbl"},
        },
        Actions=
        {
            {DoSetInfo, info="{Default DNSBL Rate: high}"},
            {DoSetStatus, status="blacklisted", method="dnsbl"},
            {DoRateAdd, value=100},
        },
    },

    {
        Id="User DNSBL",
        Conditions=
        {
            {HeaderMatch, header="Received", regexp=[[\D127\.0\.0\.[23]\D]], negative=true, full_received = true},
            {IPFromDNSBlack, list="ke_user_dnsbl"},
        },
        Actions=
        {
            {DoSetInfo, info="{User DNSBL Rate: high}"},
            {DoSetStatus, status="blacklisted", method="dnsbl"},
            {DoRateAdd, value=100},
        },
    },
    {
        Id="DNSBL high",
        Conditions=
        {
            {CheckRBLResult, min=rbl_threshold.DNSBL_RESULT_HIGH},
        },
        Actions=
        {
            {DoSetInfo, info="{DNSBL Rate: high}"},
            {DoSetStatus, status="blacklisted", method="dnsbl"},
            {DoRateAdd, value=100},
        },
    },
    {
        Id="DNSBL medium",
        Conditions=
        {
            {CheckRBLResult, min=rbl_threshold.DNSBL_RESULT_MEDIUM, max=99}, --DNSBL_RESULT_HIGH = 100 -1 = 99
        },
        Actions=
        {
            {DoSetInfo, info="{DNSBL Rate: medium}"},
            {DoRateAdd, value=penalty_weight.DNSBL_MEDIUM},
        },
    },
    {
        Id="DNSBL low",
        Conditions=
        {
            {CheckRBLResult, min = rbl_threshold.DNSBL_RESULT_LOW, max=69}, --DNSBL_RESULT_MEDIUM = 70 -1 = 69
        },
        Actions=
        {
            {DoSetInfo, info="{DNSBL Rate: low}"},
            {DoRateAdd, value=penalty_weight.DNSBL_LOW},
        },
    },
    {
        Id="Test default dnsbl option",
        Conditions=
        {
            {HeaderMatch, regexp=[[DNSBLDEFAULT f5423c0078de8f281a398b0e14c618e5]], header="X-Test"},
            {IsDnsblEnabled},
        },
        Actions=
        {
            {DoSetSpamRate},
            {DoSetStatus, status="spam", method="dnsbl"}
        },
    },
    {
        Id="Test default surbl option",
        Conditions=
        {
            {HeaderMatch, regexp=[[SURBLDEFAULT f5423c0078de8f281a398b0e14c618e5]], header="X-Test"},
            {IsCloudVerdict},
            {IsSurblEnabled},
        },
        Actions=
        {
            {DoSetSpamRate},
            {DoSetStatus, status="spam", method="surbl"}
        },
    },
}

UDS_rules={
    {
        Id="Cloud",
        Conditions=
        {
            {IsEngine553, negative=true},
            {IsEngine554Plus, negative=true},
            {TextSize, max=UDS_TEXT_SIZE_LIMIT},
            {CloudMatch},
	    {Exception, regexp=[=[[@.]arttable.gr>]=], header="From"},
        },
        Actions=
        {
            {DoSetSpamRate},
            {DoSetStatus, status="spam", method="cloud"}
        },
    },
    {
        Id="CloudSURBL",
        Conditions=
        {
            {IsEngine553, negative=true},
            {IsEngine554Plus, negative=true},
            {CloudSURBL},
        },
        Actions=
        {
            {DoSetSpamRate}
        },
    },
    {
        Id="Test mass mail",
        Conditions=
        {
            {HeaderMatch, regexp=[[Mass mail f5423c0078de8f281a398b0e14c618e5]], header="X-Test"},
            {UseMassMail},
        },
        Actions=
        {
            {DoSetMassMail},
            {DoSetInfo, info="{Mass mail simple test}"},
        },
    },
}
