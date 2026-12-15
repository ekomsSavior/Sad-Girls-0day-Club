Template_rules={
  {
    Id="Templates_Hlux_1",
    Conditions={
      {BodySize, max=2500, min=10},
      {TextSize, max=10000},
      {AttributeRange, max=3, min=0, attribute="msg_urls"},
      "CONTENT_PLAIN",
      "FROM_DOUBLE_ENG_NAME",
      "MAILER_OE",
      "MSGID_SIMPLE",
      "REPLY_TO_MISSED",
      {BigEndianIPInOutlookMsgid},
      {TemplateCheck, family="hlux_templates", template="hlux1"},
    },
    Actions={
      {DoSetInfo, info="{Templates: Hlux 1}"},
      {DoRateAdd, value=80},
    },
  },
  {
    Id="Templates_Hlux_2_1",
    Conditions={
      {BodySize, max=2500, min=25},
      {AttributeRange, max=3, min=0, attribute="msg_urls"},
      "FROM_NO_REAL",
      "TO_NO_REAL",
      {HasHeader, header="Date", negative=true},
      {TemplateCheck, family="hlux_templates", template="hlux2"},
    },
    Actions={
      {DoSetInfo, info="{Templates: Hlux 2-1}"},
      {DoRateAdd, value=20},
      {DoQuarantineRecommend},
    },
  },
  {
    Id="Templates_Hlux_2_2",
    Conditions={
      {BodySize, max=2500, min=25},
      {AttributeRange, max=3, min=0, attribute="msg_urls"},
      "FROM_NO_REAL",
      "TO_NO_REAL",
      {TemplateCheck, family="hlux_templates", template="hlux3"},
    },
    Actions={
      {DoSetInfo, info="{Templates: Hlux 2-2}"},
      {DoRateAdd, value=20},
      {DoQuarantineRecommend},
    },
  },
  {
    Id="Templates_Hlux_2_3",
    Conditions={
      {BodySize, max=2500, min=25},
      {AttributeRange, max=3, min=0, attribute="msg_urls"},
      "FROM_NO_REAL",
      "TO_NO_REAL",
      {HasHeader, header="Date", negative=true},
      {TemplateCheck, family="hlux_templates", template="hlux4"},
    },
    Actions={
      {DoSetInfo, info="{Templates: Hlux 2-3}"},
      {DoRateAdd, value=30},
      {DoQuarantineRecommend},
    },
  },
  {
    Id="Templates_Hlux_2_4",
    Conditions={
      {BodySize, max=2500, min=25},
      {AttributeRange, max=3, min=0, attribute="msg_urls"},
      "FROM_NO_REAL",
      "TO_NO_REAL",
      {TemplateCheck, family="hlux_templates", template="hlux5"},
    },
    Actions={
      {DoSetInfo, info="{Templates: Hlux 2-4}"},
      {DoRateAdd, value=30},
      {DoQuarantineRecommend},
    },
  },
  {
    Id="Templates_Hlux_2_sequence_sent_by_Apple",
    Conditions={
      {BodySize, max=5000, min=25},
      {AttributeRange, max=3, min=0, attribute="msg_urls"},
      "FROM_NO_REAL",
      "TO_NO_REAL",
      {HasHeader, header="Content-Type", negative=true},
      {BodyMatch, where="text", regexp="Sent from my iP(?:hone|pad)"},
      {TemplateGroupCheck, family="hlux_templates"},
    },
    Actions={
      {DoSetSpamRate, info="{Templates: Hlux 2 sequence sent by Apple}"},
    },
  },
  {
    Id="Templates_Hlux_2_sequence_with_urls",
    Conditions={
      {BodySize, max=5000, min=25},
      {AttributeRange, max=3, min=1, attribute="msg_urls"},
      "FROM_NO_REAL",
      "TO_NO_REAL",
      {HasHeader, header="Content-Type", negative=true},
      {TemplateGroupCheck, family="hlux_templates"},
      "URLS_SPAM_LINKS_IN_PHISHING",
    },
    Actions={
      {DoSetSpamRate, info="{Templates: Hlux 2 sequence with urls}"},
    },
  },
  {
    Id="Templates_Hlux_2_sequence_with_urls_2",
    Conditions={
      {BodySize, max=5000, min=25},
      {AttributeRange, max=3, min=1, attribute="msg_urls"},
      "FROM_NO_REAL",
      "TO_NO_REAL",
      {HasHeader, header="Content-Type", negative=true},
      {TemplateGroupCheck, family="hlux_templates"},
      {BodyMatch, where="urls", regexp=[[^http://(?!www)(?:[a-z]++)\.[a-z0-9]++\.[a-z]{2,4}/$]]},
    },
    Actions={
      {DoSetSpamRate, info="{Templates: Hlux 2 sequence with urls 2}"},
    },
  },
  {
    Id="Templates_Hlux_2_sequence_with_urls_3",
    Conditions={
      {BodySize, max=5000, min=25},
      {AttributeRange, max=3, min=1, attribute="msg_urls"},
      "FROM_NO_REAL",
      "TO_NO_REAL",
      {HeaderMatch, header="Received", regexp=[[from unknown \(HELO localhost\) \([\w.-]++@[\w.-]++@\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\)]]},
      {TemplateGroupCheck, family="hlux_templates"},
      {BodyMatch, where="urls", regexp=[[^http://(?!www)(?:[a-z]++)\.[a-z0-9]++\.[a-z]{2,4}/$]]},
    },
    Actions={
      {DoSetSpamRate, info="{Templates: Hlux 2 sequence with urls 3}"},
    },
  },
  {
    Id="Templates_DMSpammer_1",
    Conditions={
      {BodySize, max=10000, min=25},
      {Attribute, value=1, attribute="msg_urls"},
      "CONTENT_ALTERNATIVE",
      "MAILER_OE",
      {TemplateCheck, family="dmspammer_templates", template="dmspammer1"},
    },
    Actions={
      {DoSetInfo, info="{Templates: DMSpammer 1}"},
      {DoRateAdd, value=5},
    },
  },
  {
    Id="Templates_Trojan_Win32_Yakes_dxhf_Zusy",
    Conditions={
      {BodySize, max=2500000},
      "MAILER_OE",
      {HeaderMatch, header="Content-Type", regexp=[[(?i)^\s*multipart/]]},
      {HeaderMatch, header="Message-Id", regexp=[[<[A-F\d]{32}@]]},
      {WrongTimeInBoundary},
      {Base64inTextPart},
      {TemplateCheck, family="china_templates", template="Zusy"},
    },
    Actions={
      {DoSetSpamRate, info="{Templates: Trojan.Win32.Yakes.dxhf/Zusy}"},
    },
  },
  {
    Id="Templates_Hlux_china_bot_1",
    Conditions={
      {BodySize, max=150000},
      "CONTENT_ALTERNATIVE",
      "REPLY_TO_NO_REAL",
      {SequenceCheck, sequence="From:Reply-To:To:Subject:Message-ID:Date:X-Mailer:MIME-Version:Content-Type:X-Priority:"},
      "DATE_CHINA",
      "FROM_NOT_SPACE_LT",
      "HEADERS_FROM_NOT_MATCHES_REPLY_TO",
      "MAILER_FOXMAIL",
      {Chinese_Charcode},
      {HeaderMatch, header="Content-Type", regexp=[[boundary="----=[a-z]++\d{3}_\d{4}_\d++\.\d++"]]},
    },
    Actions={
      {DoSetInfo, info="{Templates: Hlux china bot 1}"},
      {DoRateAdd, value=60},
    },
  },
  {
    Id="Templates_Hlux_china_bot_1_with_short_url",
    Conditions={
      {BodySize, max=150000},
      "CONTENT_ALTERNATIVE",
      "REPLY_TO_NO_REAL",
      {SequenceCheck, sequence="From:Reply-To:To:Subject:Message-ID:Date:X-Mailer:MIME-Version:Content-Type:X-Priority:"},
      "DATE_CHINA",
      "FROM_NOT_SPACE_LT",
      "HEADERS_FROM_NOT_MATCHES_REPLY_TO",
      "MAILER_FOXMAIL",
      {Chinese_Charcode},
      {HeaderMatch, header="Content-Type", regexp=[[boundary="----=[a-z]++\d{3}_\d{4}_\d++\.\d++"]]},
      "URLS_SHORT_URL_SERVICE",
    },
    Actions={
      {DoSetSpamRate, info="{Templates: Hlux china bot 1 with short url}"},
    },
  },
  {
    Id="Templates_Maazben",
    Conditions={
      {BodySize, max=5000},
      {HeaderMatch, header="Content-Type", regexp="iso-8859-1"},
      {HeaderMatch, header="Message-Id", regexp="<201", negative=true},
      {HeaderMatch, header="Message-Id", regexp=[[\.201]], negative=true},
      {TemplateCheck, family="maazben_templates", template="maazben_1"},
    },
    Actions={
      {DoSetInfo, info="{Templates: Maazben}"},
      {DoRateAdd, value=10},
    },
  },
  {
    Id="Templates_Maazben_with_template_in_subject",
    Conditions={
      {BodySize, max=5000},
      {HeaderMatch, header="Content-Type", regexp="iso-8859-1"},
      {HeaderMatch, header="Message-Id", regexp="<201", negative=true},
      {HeaderMatch, header="Message-Id", regexp=[[\.201]], negative=true},
      {HeaderMatch, header="Subject", regexp="%%[A-Za-z]++%%"},
      {TemplateCheck, family="maazben_templates", template="maazben_1"},
    },
    Actions={
      {DoSetSpamRate, info="{Templates: Maazben with template in subject}"},
    },
  },
  {
    Id="Templates_Rodecap",
    Conditions={
      {BodySize, max=3000},
      {AttributeRange, max=3, min=1, attribute="msg_urls"},
      "MAILER_MISSED",
      "REPLY_TO_MISSED",
      {HeaderMatch, header="Content-Type", regexp=[[(?i)^\s*text/html\s*$]]},
      {TemplateCheck, family="rodecap_templates", template="rodecap_1"},
    },
    Actions={
      {DoSetInfo, info="{Templates: Rodecap}"},
      {DoRateAdd, value=5},
    },
  },
  {
    Id="Templates_Cutwail_health",
    Conditions={
      {BodySize, max=50000},
      {TemplateCheck, family="cutwail_templates", template="cutwail1"},
    },
    Actions={
      {DoSetInfo, info="{Templates: Cutwail_health}"},
      {DoRateAdd, value=10},
    },
  },
  {
    Id="Templates_Cutwail_phishing_1",
    Conditions={
      {BodySize, max=500000},
      "CONTENT_MIXED",
      {TemplateCheck, family="cutwail_templates", template="cutwail2"},
    },
    Actions={
      {DoSetInfo, info="{Templates: Cutwail_phishing_1}"},
      {DoRateAdd, value=5},
    },
  },
  {
    Id="Templates_Cutwail_phishing_2",
    Conditions={
      {BodySize, max=500000},
      "CONTENT_MIXED",
      {TemplateCheck, family="cutwail_templates", template="cutwail3"},
    },
    Actions={
      {DoSetInfo, info="{Templates: Cutwail_phishing_2}"},
      {DoRateAdd, value=5},
    },
  },
  {
    Id="Templates_Cutwail_dating_1",
    Conditions={
      {BodySize, max=15000},
      "CONTENT_PLAIN",
      "REPLY_TO_MISSED",
      {TemplateCheck, family="cutwail_templates", template="cutwail4"},
    },
    Actions={
      {DoSetInfo, info="{Templates: Cutwail_dating_1}"},
      {DoRateAdd, value=10},
    },
  },
  {
    Id="Templates_Cutwail_health_2",
    Conditions={
      {BodySize, max=50000},
      {HeaderMatch, header="Message-Id", regexp="<[A-F0-9]{32}@"},
      {TemplateCheck, family="cutwail_templates", template="cutwail5"},
    },
    Actions={
      {DoSetInfo, info="{Templates: Cutwail_health_2}"},
      {DoRateAdd, value=10},
    },
  },
  {
    Id="Templates_Cutwail_phishing_attach_2",
    Conditions={
      {BodySize, max=500000},
      "CONTENT_MIXED",
      {AttachmentHeaderMatch, header="Content-Type", regexp="application/zip;"},
      {AttachmentHeaderMatch, header="Content-Type", regexp="text/plain;"},
      {AttachmentHeaderMatch, header="Content-Type", regexp="text/html;"},
      {AttachmentHeaderMatch, header="Content-Type", regexp=[[boundary="----=_[a-z]+_\d{2}_\d{2}_\d{2}"]]},
      {TemplateCheck, family="cutwail_templates", template="cutwail3"},
    },
    Actions={
      {DoSetSpamRate, info="{Templates: Cutwail_phishing_attach_2}"},
    },
  },
  {
    Id="Templates_Cutwail_phishing_attach_1",
    Conditions={
      {BodySize, max=500000},
      "CONTENT_MIXED",
      {AttachmentHeaderMatch, header="Content-Type", regexp="application/zip;"},
      {AttachmentHeaderMatch, header="Content-Type", regexp="text/plain;"},
      {AttachmentHeaderMatch, header="Content-Type", regexp="text/html;"},
      {AttachmentHeaderMatch, header="Content-Type", regexp=[[boundary="----=_[a-z]+_\d{2}_\d{2}_\d{2}"]]},
      {TemplateCheck, family="cutwail_templates", template="cutwail2"},
    },
    Actions={
      {DoSetSpamRate, info="{Templates: Cutwail_phishing_attach_1}"},
    },
  },
  {
    Id="Templates_Cutwail_phishing_deleted_virus_1",
    Conditions={
      {BodySize, max=500000},
      "CONTENT_MIXED",
      {AttachmentHeaderMatch, header="Content-Type", regexp="text/plain;"},
      {AttachmentHeaderMatch, header="Content-Type", regexp="text/html;"},
      {AttachmentHeaderMatch, header="Content-Type", regexp=[[boundary="----=_[a-z]+_\d{2}_\d{2}_\d{2}"]]},
      {TemplateCheck, family="cutwail_templates", template="cutwail3"},
      "TEXT_DELETED_VIRUS",
    },
    Actions={
      {DoSetSpamRate, info="{Templates: Cutwail_phishing_deleted_virus_1}"},
    },
  },
  {
    Id="Templates_Cutwail_phishing_deleted_virus_2",
    Conditions={
      {BodySize, max=500000},
      "CONTENT_MIXED",
      {AttachmentHeaderMatch, header="Content-Type", regexp="text/plain;"},
      {AttachmentHeaderMatch, header="Content-Type", regexp="text/html;"},
      {AttachmentHeaderMatch, header="Content-Type", regexp=[[boundary="----=_[a-z]+_\d{2}_\d{2}_\d{2}"]]},
      {TemplateCheck, family="cutwail_templates", template="cutwail2"},
      "TEXT_DELETED_VIRUS",
    },
    Actions={
      {DoSetSpamRate, info="{Templates: Cutwail_phishing_deleted_virus_2}"},
    },
  },
  {
    Id="Templates_Cutwail_Win32_Zbot_qsjm_info",
    Conditions={
      {TextSize, max=1500},
      {Attribute, value=0, attribute="msg_urls"},
      "CONTENT_MIXED",
      "MAILER_MISSED",
      {TemplateCheck, family="cutwail_templates", template="cutwail6"},
    },
    Actions={
      {DoSetInfo, info="{Templates: Cutwail_Win32.Zbot.qsjm_info}"},
    },
  },
  {
    Id="Templates_Cutwail_Win32_Zbot_qsjm_attach",
    Conditions={
      {TextSize, max=1500},
      {Attribute, value=0, attribute="msg_urls"},
      "CONTENT_MIXED",
      "MAILER_MISSED",
      {TemplateCheck, family="cutwail_templates", template="cutwail6"},
      {AttachmentHeaderMatch, header="Content-Type", regexp=[[application/octet-stream;\s*+name="HOTFIX-Patch[A-F\d]++\.zip"]]},
    },
    Actions={
      {DoSetSpamRate, info="{Templates: Cutwail_Win32.Zbot.qsjm_attach}"},
    },
  },
  {
    Id="Templates_Cutwail_Win32_Zbot_ver2_a",
    Conditions={
      {BodySize, max=30000},
      {TextSize, max=10000},
      {AttributeRange, max=2, min=0, attribute="msg_urls"},
      "CONTENT_MIXED",
      {TemplateCheck, family="cutwail_templates", template="cutwail8"},
      {HeaderMatch, header="Received", regexp=[[from \[\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\] \(port=\d++ helo=\[\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\]\)]]},
      "ATTACHMENT_CONTENT_TYPE_ZIP",
    },
    Actions={
      {DoSetSpamRate, info="{Templates: Cutwail_Win32.Zbot.ver2_a}"},
    },
  },
  {
    Id="Templates_Cutwail_W32_Trojan_RTVI",
    Conditions={
      {BodySize, max=30000},
      {TextSize, max=10000},
      {AttributeRange, max=2, min=0, attribute="msg_urls"},
      "CONTENT_MIXED",
      {HeaderMatch, header="Received", regexp=[[from \[\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\] \(port=\d++ helo=\[\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\]\)]]},
      {TemplateCheck, family="cutwail_templates", template="cutwail9"},
      "ATTACHMENT_CONTENT_TYPE_ZIP",
    },
    Actions={
      {DoSetSpamRate, info="{Templates: Cutwail_W32/Trojan.RTVI}"},
    },
  },
  {
    Id="Templates_Festi_temlate_rf",
    Conditions={
      {BodySize, max=4000},
      "CONTENT_PLAIN",
      "SUBJECT_RUS_LETTER",
      {HeaderMatch, header="From", regexp=[[<[a-z]++\d++@]]},
      {HeaderMatch, header="X-Mailer", regexp=[[MyBB|vBulletin|\{bukva\}Mail|^\s*[a-z]{1,3}Mail\s*$|Kayako|EDMAIL|^\s*$|PHP|^\s*Yamail\s*$|^\s*[a-z]++[\s_.-]\d{2}\s*$]]},
      {HeaderMatch, header="Content-Type", regexp=[[charset=(?i)"?koi8-r]]},
      {UrlRf},
    },
    Actions={
      {DoSetInfo, info="{Templates: Festi_temlate_rf}"},
      {DoRateAdd, value=5},
    },
  },
  {
    Id="Templates_Festi_short_url",
    Conditions={
      {TextSize, max=3000},
      {Attribute, value=1, attribute="msg_urls"},
      {HeaderMatch, header="X-Mailer", regexp="Microsoft", negative=true},
      {HeaderMatch, header="X-Mailer", regexp="Evolution", negative=true},
      {HasHeader, header="X-Mimeole", negative=true},
      {HasHeader, header="Thread-Index", negative=true},
      {HasHeader, header="Sender", negative=true},
      {TemplateGroupCheck, family="festi_templates"},
      {BodyMatch, where="urls", regexp=[[http://((?:(?:www\.)?[a-z-]++\.[a-z]{2,4}/[a-z]++\.htm\?/[a-z]++)|(?:bit\.ly/[A-Za-z\d]++)|(?:tinyurl\.com/[A-Za-z\d]++)|(?:goo\.gl/[A-Za-z\d]++))$]]},
      {BodyMatch, where="body", regexp=[[\n\s\s\s*+http:]]},
    },
    Actions={
      {DoSetInfo, info="{Templates: Festi_short_url}"},
      {DoRateAdd, value=60},
    },
  },
  {
    Id="Templates_PHP_bot",
    Conditions={
      {BodySize, max=2000},
      {TemplateCheck, family="php_templates", template="php1"},
    },
    Actions={
      {DoSetInfo, info="{Templates: PHP_bot}"},
      {DoRateAdd, value=5},
    },
  },
  {
    Id="Templates_PHP_bot_script",
    Conditions={
      {BodySize, max=2000},
      {HeaderMatch, header="X-PHP-Originating-Script", regexp=[[^\s*+\d{1,2}:[a-z]++\.php\s*+$]]},
      {TemplateCheck, family="php_templates", template="php1"},
    },
    Actions={
      {DoSetInfo, info="{Templates: PHP_bot_script}"},
      {DoRateAdd, value=15},
    },
  },
  {
    Id="Templates_PHP_bot_songsubject",
    Conditions={
      {BodySize, max=2000},
      {HeaderMatch, header="Subject", regexp=[=[[A-Z][a-z]++\s19\d{2}\s*+$]=]},
      {TemplateCheck, family="php_templates", template="php1"},
    },
    Actions={
      {DoSetInfo, info="{Templates: PHP_bot_songsubject}"},
      {DoRateAdd, value=30},
    },
  },
  {
    Id="Templates_Lethic",
    Conditions={
      {BodySize, max=1000},
      {TemplateGroupCheck, family="lethic_templates"},
    },
    Actions={
      {DoSetInfo, info="{Templates: Lethic}"},
    },
  },
  {
    Id="Templates_Lethic_PORNO",
    Conditions={
      {BodySize, max=3000},
      {TextSize, max=500},
      {Attribute, value=2, attribute="msg_urls"},
      "CONTENT_HTML_WITHOUT_SEMICOLON",
      "DATE_BAHAMAS",
      "MSGID_MISSED",
      "TO_MISSED",
      "SUBJECT_DISTORTED_PORN_FS11",
      {TemplateCheck, family="lethic_templates", template="lethic3"},
    },
    Actions={
      {DoSetSpamRate, info="{Templates: Lethic_PORNO}"},
    },
  },
  {
    Id="Templates_gheg_temlate_2_url_rf",
    Conditions={
      {BodySize, max=10000},
      {TemplateCheck, family="gheg_templates", template="gheg2"},
      {BodyMatch, where="urls", regexp=[[^http://(?:[A-Za-z\d]++\.)?xn--[a-z\d]++\.xn--p1ai/]]},
    },
    Actions={
      {DoSetInfo, info="{Templates: gheg_temlate_2_url_rf}"},
      {DoRateAdd, value=10},
    },
  },
  {
    Id="Templates_Feodo_v_B",
    Conditions={
      {BodySize, max=40000},
      {TextSize, max=3000},
      "ATTRIBUTE_WITH_URLS",
      "REPLY_TO_MISSED",
      "DATE_USA_MOUNTAIN",
      "MSGID_MISSED",
      {HasHeader, header="X-Mailer", negative=true},
      {HeaderMatch, header="Subject", regexp=[[vom \d{2}\.\d{2}\.20\d{2}\sNr\.\s\d++\s*+$]]},
      {TemplateCheck, family="feodo_templates", template="feodo1"},
    },
    Actions={
      {DoSetSpamRate, info="{Templates: Feodo_v.B}"},
    },
  },
  {
    Id="Templates_Open_relay_amazonaws_KZ_1",
    Conditions={
      {BodySize, max=5000},
      "ATTRIBUTE_WITH_URLS",
      "CONTENT_HTML",
      {SequenceCheck, sequence="MIME-Version:From:To:Reply-To:Date:Subject:Content-Type:Content-Transfer-Encoding:"},
    },
    Actions={
      {DoSetInfo, info="{Templates: Open_relay_amazonaws_KZ_1}"},
    },
  },
  {
    Id="Templates_Open_relay_amazonaws_KZ_2",
    Conditions={
      {BodySize, max=50000},
      "ATTRIBUTE_WITH_URLS",
      {SequenceCheck, sequence="Message-ID:Date:From:Subject:To:Content-Type:MIME-Version:Reply-To:X-Mailer:"},
    },
    Actions={
      {DoSetInfo, info="{Templates: Open_relay_amazonaws_KZ_2}"},
    },
  },
  {
    Id="Templates_Deutsch_phishing_Win32_Heur",
    Conditions={
      {BodySize, max=80000},
      {TextSize, max=2000},
      "REPLY_TO_MISSED",
      {HeaderMatch, header="X-Mailer", regexp=[[^\s[A-Z][a-z]++ v\d\.\d$]]},
      {HeaderMatch, header="Subject", regexp=[=[[Zz][Aa][Hh][Ll][Uu][Nn][Gg]|[Rr][Ee][Cc][Hh][Nn][Uu][Nn][Gg]|[Gg][Ee][Bb][Üü][Hh][Rr]|[Ee][Rr][Ll][Aa][Gg]|[Ff][Aa][Kk][Tt][Uu][Rr]|[Ee][Ii][Nn][Ll][Oo][Ss][Uu][Nn][Gg]|[Mm][Ee][Ss][Ss][Aa][Gg][Ee] [Ff][Rr][Oo][Mm] \+\d]=]},
      {HeaderMatch, header="Content-type", regexp=[[boundary="----------[A-F\d]{16}"]]},
      {HasHeader, header="DKIM-Signature", negative=true},
      {SequenceCheck, sequence="Received:Message-ID:Date:From:X-Mailer:MIME-Version:To:Subject:Content-Type:"},
      {BodyMatch, where="body", regexp=[=[[\d.]+ [Ee]uro|Datum: \d{4}(?:-|\.|_)]=]},
      "ATTACHMENT_BASE_64",
      "ATTACHMENT_CONTENT_TYPE_ZIP",
    },
    Actions={
      {DoSetSpamRate, info="{Templates: Deutsch_phishing_Win32.Heur}"},
    },
  },
  {
    Id="Cutwail_rus_2015_1",
    Conditions={
      "MAILER_TRASH_MAILERS",
      "CONTENT_TYPE_CHARSET_KOI8_R",
      {BodyMatch, where="headers", regexp=[[Received: from unknown \(HELO \?\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\?\) \(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\)]]},
    },
    Actions={
      {DoSetInfo, info="{Cutwail_rus_2015_1}"},
    },
  },
  {
    Id="Cutwail_rus_2015_2",
    Conditions={
      "MAILER_TRASH_MAILERS",
      "CONTENT_TYPE_CHARSET_KOI8_R",
      {HeadersList, list="dynamic"},
      {HeaderMatch, header="Received", regexp=[[\.\d{4}\.\d{2}\.\d{2}\.\d{2}.\d{2}.\d{2}]], negative=true},
    },
    Actions={
      {DoSetInfo, info="{Cutwail_rus_2015_2}"},
    },
  },
  {
    Id="kongo_67616d7574",
    Conditions={
      {TextSize, max=1500, min=100},
      "CONTENT_MIXED",
      {HeaderMatch, header="X-Mailer", regexp=[[^\s*+Print Manager]]},
      {HeaderMatch, header="Content-Type", regexp="Multipart/Mixed;"},
      {HeaderMatch, header="Content-Type", regexp=[[boundary="Mark=_\d++[A-Za-z\d]{7}"]]},
      {SequenceCheck, sequence="From:To:Subject:Date:MIME-Version:Content-Type:X-Mailer:Accept-Language:Content-Language:Message-ID:"},
    },
    Actions={
      {DoSetInfo, info="{kongo_67616d7574}"},
    },
  },
  {
    Id="kongo_6375747761696c",
    Conditions={
      "CONTENT_ALTERNATIVE",
      "MAILER_MISSED",
      {HeaderMatch, header="Message-Id", regexp=[[<[A-F\d]{12}@]]},
      {HeaderMatch, header="Content-Type", regexp=[[boundary=[A-Z\d]{20}\s*+$]]},
      {SequenceCheck, sequence="From:To:Subject:Message-Id:Date:Mime-Version:Content-Type:"},
    },
    Actions={
      {DoSetInfo, info="{kongo_6375747761696c}"},
    },
  },
  {
    Id="kongo_7a657573",
    Conditions={
      "CONTENT_MIXED",
      {SequenceCheck, sequence="Message-ID:Date:From:User-Agent:MIME-Version:To:Subject:Content-Type:"},
      {HeaderMatch, header="Message-ID", regexp=[[<[A-Za-z\d]{8}\.\d{7}@]]},
      {HeaderMatch, header="User-Agent", regexp=[[Mozilla/5\.0 \(Windows NT 6\.1]]},
      {HeaderMatch, header="Content-Type", regexp=[[boundary="-++\d{24}"]]},
      "ATTACHMENT_MSWORD",
    },
    Actions={
      {DoSetInfo, info="{kongo_7a657573}"},
    },
  },
  {
    Id="kongo_6b656c69686f73",
    Conditions={
      {HeaderMatch, header="X-Mailer", regexp="ColdFusion"},
      {HeaderMatch, header="Content-Type", regexp=[[boundary="----=_Part_\d{3}_\d++\.\d++"]]},
      {HeaderMatch, header="Message-Id", regexp=[[<\d++\.\d++\.JavaMail\.]]},
      {HasHeader, header="X-AuditID"},
      {SequenceCheck, sequence="Date:From:To:Message-ID:Subject:Content-Type:X-AuditID:MIME-Version:X-Mailer:"},
    },
    Actions={
      {DoSetInfo, info="{kongo_6b656c69686f73}"},
    },
  },
  {
    Id="kongo_6b656c69686f73_2",
    Conditions={
      {HeaderMatch, header="X-Mailer", regexp="WorkCentre"},
      {HeaderMatch, header="Content-Type", regexp=[[multipart/mixed;boundary="--==[A-Z\d]{26}=="]]},
      {HeaderMatch, header="Message-Id", regexp=[[<[A-Za-z]{5}\.\d{4}@]]},
      {SequenceCheck, sequence="Message-Id:Subject:Date:From:To:Reply-To:Content-Type:X-Mailer:MIME-Version:"},
    },
    Actions={
      {DoSetInfo, info="{kongo_6b656c69686f73_2}"},
    },
  },
  {
    Id="alzhir_646f636f6d6f",
    Conditions={
      {BodySize, max=600},
      "DATE_JAPAN",
      {SequenceCheck, sequence="From:Subject:MIME-Version:Date:Message-ID:"},
      "URLS_SINGLE_URL",
      {BodyMatch, where="urls", regexp=[[http://[a-z\d-]{8}\.net/[a-z\d]{2,6}/[a-z\d]{2,6}\?=]]},
    },
    Actions={
      {DoSetInfo, info="{alzhir_646f636f6d6f}"},
    },
  },
  {
    Id="tnef_exp",
    Conditions={
      {AttachmentHeaderMatch, header="Content-Type", regexp="application/ms-tnef"},
      {AttachmentHeaderMatch, header="Content-Type", regexp=[[\.dat]]},
    },
    Actions={
      {DoSetInfo, info="{tnef_exp}"},
    },
  },
  {
    Id="Win32_Ouch_Updated",
    Conditions={
      {TextSize, max=2000, min=50},
      "MAILER_MISSED",
      {HeaderMatch, header="X-Originating-IP", regexp=[=[\[\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\]]=]},
      {HeaderMatch, header="Received", regexp="with HTTP;"},
      {HeaderMatch, header="Message-ID", regexp=[[<5[A-F\d]{7}\.[A-F\d]{5,8}@]]},
      {HeaderMatch, header="Content-Type", regexp=[[boundary="((?:[A-Za-z\d]++)|(?:=_-++\d{16,32}))"]]},
      {BodyMatch, where="headers", regexp=[[Received: from \[\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\] \(ident=mail\)]]},
      "ATTACHMENT_CONTENT_TYPE_ZIP",
    },
    Actions={
      {DoSetSpamRate, info="{Win32_Ouch_Updated}"},
    },
  },
  {
    Id="Win32_Ouch_Updated_2_via_ipv6",
    Conditions={
      {TextSize, max=2000, min=50},
      "MAILER_MISSED",
      {HeaderMatch, header="Received", regexp=[[from \[\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\] by [\da-f]{3,4}:[\da-f]{2,4}:[\da-f]{2,4}:[\da-f]{2,4}:[\da-f]{2,4}:[\da-f]{2,4}:[\da-f]{2,4}:[\da-f]{2,4}\s? \(via HTTP\);]]},
      {HeaderMatch, header="Message-ID", regexp=[[<5[A-F\d]{7}\.[A-F\d]{5,8}@]]},
      {HasHeader, header="Importance"},
      {HasHeader, header="Sensitivity"},
      {HasHeader, header="X-Provags-ID"},
      "ATTACHMENT_CONTENT_TYPE_ZIP",
    },
    Actions={
      {DoSetSpamRate, info="{Win32_Ouch_Updated_2_via_ipv6}"},
    },
  },
}

