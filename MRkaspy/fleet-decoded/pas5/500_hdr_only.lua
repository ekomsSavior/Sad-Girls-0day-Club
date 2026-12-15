Hdr_only_rules={
  {
    Id="A3363_vir",
    Conditions={
      {check.boundary_info, regexp=[[\d++,1,4,3,1]]},
      {check.boundary_type, value="unknown"},
      "MSGID_DATE_HEX32",
      "MAILER_MISSED",
      {Any,
      var1={{check.from_domain, regexp="^[^.]++$"}},
      var2={"HEADERS_DOMAIN_FROM_NOT_MATCHES_DOMAIN_REPLY_TO",{check.mime_headers_sequence, value="content-type:subject:from:to:message-id:date:"}},
    },
    },
    Actions={
      {DoSetInfo, info="{Headers: A3363_vir}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="A3362",
    Conditions={
      {HeaderMatch, header="Message-ID", regexp="@edu-phish-"},
    },
    Actions={
      {DoSetInfo, info="{Headers: A3362}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="A3360",
    Conditions={
      {check.body_size, max=50000},
      "CONTENT_TYPE_BOUNDARY_MASH",
      "HEADERS_NOT_IN_REPLY",
      "HEADERS_NOT_LIST",
      "MAILER_MISSED",
      "MAILER_MSMAIL_WITHOUT_MIMEOLE",
      "SUBJECT_DATE",
      "TEMPLATE_SENDGRID_EMAIL_SERVICE_PATTERN",
    },
    Actions={
      {DoSetInfo, info="{Headers: A3360}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="A3359",
    Conditions={
      {check.body_size, max=40000},
      "CONTENT_ALTERNATIVE",
      "FROM_REAL_NAME_MATCHES_EMAIL",
      "HEADERS_FAKE_MS_MAILER",
      "HEADERS_NOT_IN_REPLY",
      "HEADERS_NOT_LIST",
      {check.boundary_info, value="27,0,4,2,1"},
    },
    Actions={
      {DoSetInfo, info="{Headers: A3359}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="A3358_vir",
    Conditions={
      {check.body_size, max=9500000, min=800},
      {check.uniq_non_av_urls, max=9},
      "HEADERS_NOT_IN_REPLY",
      "HEADERS_NOT_LIST",
      "MAILER_MISSED",
      "MSGID_LOWHEX_8_4_4_4_12",
      {check.mime_headers_sequence, value="to:date:content-type:subject:message-id:from:"},
      {check.boundary_info, value="51,0,6,2,3"},
      {check.boundary_type, value="unknown"},
    },
    Actions={
      {DoSetInfo, info="{Headers: A3358_vir}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="A3357",
    Conditions={
      {check.from, regexp=[[\s*+[\w-]++@[\w-]++\.[^.]++\.]]},
      {check.from, regexp=[[\s*+([\w-]++)@\1\.[^.]++\.]], negative=true},
      {check.smtp_from, regexp=[[\s*+([\w-]++)@\1\.[^.]++\.]]},
      {check.smtp_from_second_level_domain, value=emlvalue.from_second_level_domain, caseless=true},
      {HasHeader, header="Sender"},
      {HeaderMatch, header="Sender", regexp=[[\s*+([\w-]++)@\1\.[^.]++\.]]},
      {HasHeader, header="DKIM-Signature"},
      "DATE_JAPAN",
    },
    Actions={
      {DoSetInfo, info="{Headers: A3357}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="A3356",
    Conditions={
      {check.body_size, max=200000, min=1000},
      "CONTENT_TYPE_BOUNDARY_DIG",
      "FROM_DIFFERENT_KNOWN",
      "HEADERS_NOT_IN_REPLY",
      "HEADERS_NOT_LIST",
      "MAILER_MSMAIL_WITHOUT_MIMEOLE",
    },
    Actions={
      {DoSetInfo, info="{Headers: A3356}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="A3355",
    Conditions={
      "CONTENT_MIXED_OR_RELATED",
      "CONTENT_TYPE_BOUNDARY_DIG",
      "HEADERS_DOMAIN_FROM_NOT_MATCHES_DOMAIN_REPLY_TO",
      "HEADERS_NOT_IN_REPLY",
      "HEADERS_NOT_LIST",
      "MSGID_LOWHEX_8_4_4_4_12",
      {check.msgid_domain, regexp=[[^\d{1,3}(?:\.\d{1,3}){3}$]]},
    },
    Actions={
      {DoSetInfo, info="{Headers: A3355}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="A3354",
    Conditions={
      {HeaderMatch, header="X-Mailer", regexp=[[4Mail by WEBMASTERS\.COM\s*+\([^@]++@]]},
    },
    Actions={
      {DoSetInfo, info="{Headers: A3354}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="A3353",
    Conditions={
      {check.body_size, max=500000, min=1000},
      {check.uniq_non_av_urls, max=150, min=10},
      "HEADERS_STRANGE_HEADER",
      "MSGID_SENSI_LETTERS_STRONG",
      {check.boundary_info, value="51,0,6,2,3"},
      {check.boundary_type, value="unknown"},
      {HeaderMatch, header="Message-ID", regexp=[[<[A-Z\d]++\.[a-z\d]++(?:-\d{4}){3}-[a-z\d]{8}@]]},
      {check.mime_headers_sequence, value="from:to:subject:date:message-id:list-unsubscribe:priority:content-type:"},
    },
    Actions={
      {DoSetInfo, info="{Headers: A3353}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="A3352",
    Conditions={
      {check.body_size, max=150000, min=1000},
      "CONTENT_TYPE_BOUNDARY_DIG",
      "FROM_DIFFERENT_KNOWN",
      "HEADERS_DOMAIN_FROM_NOT_MATCHES_DOMAIN_REPLY_TO",
      "HEADERS_NOT_IN_REPLY",
      "HEADERS_NOT_LIST",
      "MAILER_PHP",
      "MSGID_LOWHEX_8_4_4_4_12",
    },
    Actions={
      {DoSetInfo, info="{Headers: A3352}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="A3351",
    Conditions={
      {check.body_size, max=3000, min=100},
      "CONTENT_MULTIPART_WITH_SINGLE_PART",
      "HEADERS_NOT_IN_REPLY",
      "REPLY_TO_MISSED",
      {check.boundary_type, value="b1_boundary"},
      {check.msgid_type, value="msgid_non_hex_low"},
    },
    Actions={
      {DoSetInfo, info="{Headers: A3351}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="A3350",
    Conditions={
      {check.body_size, max=100000},
      "CONTENT_TYPE_BOUNDARY_HEX_32",
      "FROM_NO_AT",
      "HEADERS_NOT_IN_REPLY",
      "HEADERS_NOT_LIST",
      "MSGID_HEXADECIMAL_32_LOWCAPS",
      "NO_DKIM",
      {Any,
      mailer1={"MAILER_OTHER"},
      mailer2={"MAILER_CN_TRASH_MAILERS"},
    },
    },
    Actions={
      {DoSetInfo, info="{Headers: A3350}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="A3349",
    Conditions={
      "CONTENT_TYPE_BOUNDARY_DIG",
      "HEADERS_DOMAIN_FROM_NOT_MATCHES_DOMAIN_REPLY_TO",
      "HEADERS_NOT_IN_REPLY",
      "HEADERS_NOT_LIST",
      {check.useragent_type, value="thunderbird"},
      "MSGID_E1",
      "SUBJECT_RUS_LETTER",
    },
    Actions={
      {DoSetInfo, info="{Headers: A3349}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="A3348_vir",
    Conditions={
      "HEADERS_NOT_IN_REPLY",
      {HeaderMatch, header="Message-ID", regexp=[[<\d++\.\d++\.\d++@]]},
      {HeaderMatch, header="X-Mailer", regexp=[[^\s*+IGNORE\s*+$]]},
    },
    Actions={
      {DoSetInfo, info="{Headers: A3348_vir}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="A3347",
    Conditions={
      {check.body_size, max=100000, min=1000},
      "CONTENT_ALTERNATIVE",
      "CONTENT_TYPE_BOUNDARY_EQ_LOW_LINE",
      "FROM_FORMAL_NAME_IN_EMAIL",
      "HEADERS_NOT_IN_REPLY",
      "HEADERS_NOT_LIST",
      "MAILER_MISSED",
      "REPLY_TO_MISSED",
      "SUBJECT_RUS_LETTER",
      {HeaderMatch, header="Message-Id", regexp=[[<\[time\]@]]},
    },
    Actions={
      {DoSetInfo, info="{Headers: A3347}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="A3346",
    Conditions={
      {check.smtp_from_domain, value="kardesan.com.tr"},
      {check.useragent_type, value="roundcube_webmail"},
      "TO_AND_CC_MISSED_OR_UNDISCLOSED",
    },
    Actions={
      {DoSetInfo, info="{Headers: A3346}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="A3345",
    Conditions={
      "HEADERS_NOT_IN_REPLY",
      {check.from_domain, regexp="tonleda"},
      {Any,
      m1={{HeaderMatch, header="Message-ID", regexp=[[\.[HW]mail\.]]}},
      m2={{HeaderMatch, header="Message-ID", regexp=[[<[^.]{24}\.\d\.\d{13}\.\d++\.[^@]++@]]}},
    },
    },
    Actions={
      {DoSetInfo, info="{Headers: A3345}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="A3344",
    Conditions={
      "CONTENT_TYPE_BOUNDARY_HEX_NOT_32_28",
      "SUBJECT_RUS_LETTER",
      {HeaderMatch, header="X-Mailer", regexp="(?i)GetResponse"},
    },
    Actions={
      {DoSetInfo, info="{Headers: A3344}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="A3343_dosetph",
    Conditions={
      {HeaderMatch, header="X-Mailer", regexp=[[\bqrey-mailer\b]]},
    },
    Actions={
      {DoSetInfo, info="{Headers: A3343_dosetph}"},
      {DoRateAdd, value=100},
      {DoSetPhishing},
    },
  },
  {
    Id="A3342",
    Conditions={
      "DATE_JAPAN",
      {check.html_full_md5, value="30f1fd6e9612e769b2a7034a73b2a4f4"},
      {check.mime_headers_sequence, value="from:to:subject:date:message-id:content-type:"},
    },
    Actions={
      {DoSetInfo, info="{Headers: A3342}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="A3340_dosetph",
    Conditions={
      {check.uniq_non_av_urls, min=1},
      {HeaderMatch, header="X-Mailer", regexp=[[^\s*+[a-z]++\s++Blaster\s*+$]]},
    },
    Actions={
      {DoSetInfo, info="{Headers: A3340_dosetph}"},
      {DoRateAdd, value=100},
      {DoSetPhishing},
    },
  },
  {
    Id="A3339",
    Conditions={
      {check.body_size, max=50000, min=1000},
      "CONTENT_ALTERNATIVE",
      "HEADERS_NOT_IN_REPLY",
      "HEADERS_NOT_LIST",
      "MSGID_SIMPLE",
      "NO_DKIM",
      "TEMPLATE_SMART_SEND_MARKETER",
      {check.msgid_domain, value="justchecking"},
    },
    Actions={
      {DoSetInfo, info="{Headers: A3339}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="A3338",
    Conditions={
      {check.body_size, max=100000},
      {check.uniq_non_av_urls, max=3, min=1},
      {HeaderMatch, header="Message-ID", regexp=[[^\s+<[A-Z\d.]++@amazon-[a-z]{4}-\d\.]]},
      "HEADERS_NOT_LIST",
    },
    Actions={
      {DoSetInfo, info="{Headers: A3338}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="A3337",
    Conditions={
      {check.body_size, max=200000, min=1000},
      {check.uniq_non_av_urls, max=12, min=1},
      "HEADERS_NOT_IN_REPLY",
      "MAILER_MISSED",
      "MSGID_SENSI_LETTERS_ONE_WORD",
      {HeaderMatch, header="Message-ID", regexp=[[<\w{70}]]},
      {check.mime_headers_sequence, value="message-id:date:subject:from:to:content-type:content-transfer-encoding:list-unsubscribe:"},
    },
    Actions={
      {DoSetInfo, info="{Headers: A3337}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="A3336_vir",
    Conditions={
      {check.body_size, max=15000000, min=500},
      "MSGID_HEXADECIMAL_32_LOWCAPS",
      {check.boundary_info, value="27,0,0,1,2"},
      {HeaderMatch, header="Content-Type", regexp=[[boundary="==Mixed_\d{19}"]]},
    },
    Actions={
      {DoSetInfo, info="{Headers: A3336_vir}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="A3335_vir",
    Conditions={
      {check.from_domain, value="atomicmail.io"},
      {HeaderMatch, header="Message-Id", regexp=[[<(?:sig\.[a-f\d]{10}\.)?[a-f\d]{8}(?:-[a-f\d]{4}){3}-[a-f\d]{12}@]], negative=true},
      {check.from_domain, regexp=[[\bmail\d*\.atomicmail\.io\b]], negative=true},
      {Any,
      var1={{HasHeader, header="X-Mailer"}},
      var2={{HasHeader, header="User-Agent"}},
      var3={{HasHeader, header="X-User-Agent"}},
      var4={{HasHeader, header="X-Newsreader"}},
    },
    },
    Actions={
      {DoSetInfo, info="{Headers: A3335_vir}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="A3334",
    Conditions={
      "HEADERS_NOT_IN_REPLY",
      "MSGID_LOWCAPS_HEX_NOT_32_28",
      {Any,
      var1={{check.mime_headers_sequence, value="from:to:subject:date:message-id:content-type:content-transfer-encoding:x-mailer:list-unsubscribe:list-id:feedback-id:"}},
      var2={{check.boundary_info, value="17,1,0,0,0"},{check.boundary_type, value="low_hex_boundary"}},
    },
    },
    Actions={
      {DoSetInfo, info="{Headers: A3334}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="A3333",
    Conditions={
      "HEADERS_DOMAIN_FROM_NOT_MATCHES_DOMAIN_REPLY_TO",
      {check.msgid_domain, value="serversmtproute.com"},
    },
    Actions={
      {DoSetInfo, info="{Headers: A3333}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="A3332_vir",
    Conditions={
      {check.body_size, max=5000000, min=1000},
      "HEADERS_NOT_IN_REPLY",
      "MAILER_MAILRU_WEB",
      {HeaderMatch, header="Received", regexp=[[\b37\.120\.137\.248\b]], full_received=true},
    },
    Actions={
      {DoSetInfo, info="{Headers: A3332_vir}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="A3331",
    Conditions={
      {check.body_size, max=2500, min=500},
      {HeaderMatch, header="From", regexp=[[@[a-z]\d-[a-z]++\.[a-z]++>]]},
      {HeaderMatch, header="Reply-To", regexp=[[<[a-z]{2,4}@[a-z]{4,8}\.[a-z]++>]]},
      "MSGID_HEXADECIMAL_24_10",
      "FROM_NEW_DOMAIN",
    },
    Actions={
      {DoSetInfo, info="{Headers: A3331}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="A3330",
    Conditions={
      {check.from_domain, regexp=[[\.(?:click|sbs)$]]},
      "HEADERS_NOT_IN_REPLY",
      {Any,
      var1={{check.mime_headers_sequence, value="message-id:from:content-type:content-transfer-encoding:subject:to:date:"}},
      var2={{check.mime_headers_sequence, value="message-id:from:content-type:content-transfer-encoding:to:date:subject:"}},
    },
    },
    Actions={
      {DoSetInfo, info="{Headers: A3330}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="A3329_vir",
    Conditions={
      {check.body_size, max=300000, min=1000},
      {check.uniq_non_av_urls, max=8, min=1},
      "HEADERS_NOT_IN_REPLY",
      "HEADERS_NOT_LIST",
      "MAILER_MISSED",
      "MAILER_MSMAIL_WITHOUT_MIMEOLE",
      "MSGID_LOWHEX_8_4_4_4_12",
      {check.boundary_info, value="51,0,2,0,1"},
      {check.boundary_type, value="unknown"},
      {Any,
      var1={"FROM_DIFFERENT_KNOWN"},
      var2={"FROM_LIKELY_RANDOM"},
    },
    },
    Actions={
      {DoSetInfo, info="{Headers: A3329_vir}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="A3328",
    Conditions={
      "CONTENT_TYPE_BOUNDARY_DIG",
      "MAILER_MSMAIL_WITHOUT_MIMEOLE",
      {check.msgid_type, value="non_date_digits_long"},
      {HasHeader, header="X-Mailer"},
      "HEADERS_DOMAIN_FROM_NOT_MATCHES_DOMAIN_REPLY_TO",
    },
    Actions={
      {DoSetInfo, info="{Headers: A3328}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="A3327",
    Conditions={
      {HeaderMatch, header="X-Mailer", regexp=[[\bPython-SMTP-Bulk-Tool\b]]},
    },
    Actions={
      {DoSetInfo, info="{Headers: A3327}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="A3326",
    Conditions={
      "HEADERS_NOT_IN_REPLY",
      "CONTENT_MULTIPART_WITH_SINGLE_PART",
      "MAILER_MICROSOFT",
      {check.msgid_domain, value="localhost"},
      {check.msgid_type, value="non_date_digits_long"},
    },
    Actions={
      {DoSetInfo, info="{Headers: A3326}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="A3325",
    Conditions={
      "HEADERS_NOT_IN_REPLY",
      "HEADERS_NOT_LIST",
      "MAILER_PHP",
      "MSGID_LOWCAPS_HEX_NOT_32_28_WITH_40",
      {HeaderMatch, header="Message-Id", regexp=[[<[a-f\d]{36}@]]},
      {check.boundary_info, regexp=[[^\d++,0,4,4,1$]]},
    },
    Actions={
      {DoSetInfo, info="{Headers: A3325}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="A3324",
    Conditions={
      "HEADERS_NOT_IN_REPLY",
      "MAILER_MISSED",
      {HeaderMatch, header="List-Unsubscribe", regexp=[[\.nexo-global\.net/unsubscribe\?]]},
      {check.msgid_domain, value="mail.gmail.com"},
    },
    Actions={
      {DoSetInfo, info="{Headers: A3324}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="A3323",
    Conditions={
      {HeaderMatch, header="X-Mailer", regexp="DHL Paketbenachrichtigung"},
    },
    Actions={
      {DoSetInfo, info="{Headers: A3323}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="A3322",
    Conditions={
      "CONTENT_TYPE_BOUNDARY_HEX_32",
      "CONTENT_TYPE_WITHOUT_SOME_COMMON_HEADERS",
      "HEADERS_NOT_IN_REPLY",
      "HEADERS_NOT_LIST",
      {HeaderMatch, header="X-Mailer", regexp="Mailchimp Mailer"},
    },
    Actions={
      {DoSetInfo, info="{Headers: A3322}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="A3321",
    Conditions={
      {HeaderMatch, header="X-Mailer", regexp="MailBes Engine v2"},
    },
    Actions={
      {DoSetInfo, info="{Headers: A3321}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="A3320",
    Conditions={
      {HeaderMatch, header="X-Mailer", regexp=[[^\s*proMarkeringBlackinbox\s*$]]},
    },
    Actions={
      {DoSetInfo, info="{Headers: A3320}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="A3319",
    Conditions={
      "CONTENT_TYPE_BOUNDARY_DIG",
      {HasHeader, header="X-Mailer"},
      {HasHeader, header="User-Agent"},
      {HeaderMatch, header="X-Mailer", regexp="Zoho Mail"},
      {HeaderMatch, header="X-Mailer", regexp="MGov Mail"},
      {HeaderMatch, header="X-Mailer", regexp="WebService/"},
      {Exception, header="X-MAILER", regexp="Yahoo Groups Message Poster"},
      {Exception, header="X-MAILER", regexp="CodeIgniter"},
      {Exception, header="X-MAILER", regexp="ACEM"},
      {Exception, header="X-MAILER", regexp=[[Alfa\-inet billing system]]},
      {Exception, header="X-MAILER", regexp="Sylpheed"},
      {Exception, header="X-MAILER", regexp=[[^\s*+vextel\s*+$]]},
      {Exception, header="X-MAILER", regexp=[[^\s*+Mountzee\s*+$]]},
      {Exception, header="X-MAILER", regexp="(?i)Taajama Webmail"},
      {Exception, header="X-MAILER", regexp=[[^\s*+Calculador\s*+$]]},
      {Exception, header="X-MAILER", regexp=[[^\s*+Exim4\s*+$]]},
      {Exception, header="X-MAILER", regexp=[[^\s*+Postfix\s*+$]]},
      {Exception, header="X-MAILER", regexp=[[^\s*+Mobign/\d++\s*+$]]},
      {Exception, header="X-MAILER", regexp=[[^\s*+MessagingEngine.com]]},
      {Exception, header="X-MAILER", regexp=[[^\s*+ PromedWeb\s*+$]]},
    },
    Actions={
      {DoSetInfo, info="{Headers: A3319}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="A3318_vir",
    Conditions={
      {check.body_size, max=50000},
      "HEADERS_NOT_IN_REPLY",
      "HEADERS_NOT_LIST",
      "MAILER_MISSED",
      "MSGID_DATE_HEX32",
      {HeaderMatch, header="Message-ID", regexp=[[<\d{14}\.[A-F\d]{16}@]]},
      {Any,
      seq1={{check.mime_headers_sequence, value="from:to:message-id:content-type:content-transfer-encoding:date:subject:"}},
      seq2={{check.mime_headers_sequence, value="from:to:subject:message-id:content-type:content-transfer-encoding:date:"}},
    },
    },
    Actions={
      {DoSetInfo, info="{Headers: A3318_vir}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="A3317",
    Conditions={
      {check.body_size, max=20000, min=200},
      {check.uniq_non_av_urls, max=3},
      "CONTENT_HTML",
      "HEADERS_DOMAIN_FROM_NOT_MATCHES_DOMAIN_REPLY_TO",
      "HEADERS_NOT_IN_REPLY",
      "HEADERS_NOT_LIST",
      {check.useragent_type, value="thunderbird"},
      {HeaderMatch, header="Message-ID", regexp=[[@cs-\d++-default>]]},
    },
    Actions={
      {DoSetInfo, info="{Headers: A3317}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="A3316",
    Conditions={
      {check.boundary_info, value="26,0,6,2,1"},
      {check.boundary_type, value="unknown"},
    },
    Actions={
      {DoSetInfo, info="{Headers: A3316}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="A3315_dosetph",
    Conditions={
      {check.boundary_info, value="37,0,0,0,17"},
      {check.boundary_type, value="all_digits_boundary"},
    },
    Actions={
      {DoSetInfo, info="{Headers: A3315_dosetph}"},
      {DoRateAdd, value=100},
      {DoSetPhishing},
    },
  },
  {
    Id="A3314",
    Conditions={
      {HeaderMatch, header="X-Mailer", regexp=[[^app-\d++\s*+$]]},
    },
    Actions={
      {DoSetInfo, info="{Headers: A3314}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="A3313",
    Conditions={
      {check.from_domain, value="info.com.bn"},
      "HEADERS_NOT_IN_REPLY",
      "HEADERS_NOT_LIST",
      "MAILER_MISSED",
      "MSGID_JAVAMAIL",
      "MSGID_SIMPLE",
    },
    Actions={
      {DoSetInfo, info="{Headers: A3313}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="A3312",
    Conditions={
      "CONTENT_MULTIPART_WITH_SINGLE_PART",
      "CONTENT_TYPE_BOUNDARY_PART",
      "HEADERS_NOT_IN_REPLY",
      "HEADERS_NOT_LIST",
      "MAILER_MISSED",
      "MSGID_SIMPLE",
      "TO_AND_CC_MISSED_OR_UNDISCLOSED",
      {check.msgid_type, value="non_date_digits_long"},
      {check.msgid_domain, regexp=[[^ecs-\d++$]]},
    },
    Actions={
      {DoSetInfo, info="{Headers: A3312}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="A3311",
    Conditions={
      {check.body_size, max=400000, min=1000},
      "CONTENT_TYPE_BOUNDARY_DIG",
      "HEADERS_NOT_IN_REPLY",
      "HEADERS_NOT_LIST",
      "MAILER_MISSED",
      {HeaderMatch, header="Message-ID", regexp=[[<Noreply-[a-f\d]{8}(?:-[a-f\d]{4}){3}-[a-f\d]{12}@]]},
    },
    Actions={
      {DoSetInfo, info="{Headers: A3311}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="A3310",
    Conditions={
      "HEADERS_NOT_IN_REPLY",
      "HEADERS_NOT_LIST",
      {HeaderMatch, header="X-Mailer", regexp=[[\s++build-0aa[a-f\d]++$]]},
    },
    Actions={
      {DoSetInfo, info="{Headers: A3310}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="A3309",
    Conditions={
      {check.body_size, max=100000, min=100},
      "HEADERS_NOT_IN_REPLY",
      "HEADERS_NOT_LIST",
      {check.useragent_type, value="none"},
      {HeaderMatch, header="X-Mailer", regexp=[[^\s*+Y!mobile Mail \d++(?:\.\d++){1,3}$]]},
    },
    Actions={
      {DoSetInfo, info="{Headers: A3309}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="A3308",
    Conditions={
      {check.body_size, max=100000},
      "HEADERS_DOMAIN_FROM_NOT_MATCHES_SMTP",
      "HEADERS_NOT_IN_REPLY",
      "HEADERS_NOT_LIST",
      "MAILER_MISSED",
      {Any,
      var1={"HEADERS_CHARSET_JP"},
      var2={"HEADERS_CN_CHARSET_OR_SYMBOLS"},
    },
      {check.msgid_domain, value=emlvalue.smtp_from_domain},
      {HeaderMatch, header="Message-Id", regexp="<[A-Za-z]{3,10}@"},
    },
    Actions={
      {DoSetInfo, info="{Headers: A3308}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="A3307",
    Conditions={
      "MSGID_HEXADECIMAL_24_10",
      {HeaderMatch, header="Message-Id", regexp="(?i)@INSTANCE>"},
    },
    Actions={
      {DoSetInfo, info="{Headers: A3307}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="A3306",
    Conditions={
      {check.body_size, max=50000, min=1000},
      "DATE_JAPAN",
      "FROM_DIFFERENT_KNOWN",
      "HEADERS_CHARSET_JP",
      "HEADERS_NOT_IN_REPLY",
      "HEADERS_NOT_LIST",
      "MSGID_HEXADECIMAL_32_LOWCAPS",
    },
    Actions={
      {DoSetInfo, info="{Headers: A3306}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="A3305",
    Conditions={
      "CONTENT_TYPE_BOUNDARY_HEX_32",
      "HEADERS_NOT_IN_REPLY",
      "HEADERS_NOT_LIST",
      {HeaderMatch, header="Message-Id", regexp="<tencent_"},
    },
    Actions={
      {DoSetInfo, info="{Headers: A3305}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="A3304",
    Conditions={
      {check.body_size, max=1000000, min=1000},
      "CONTENT_TYPE_BOUNDARY_DIG",
      "HEADERS_DOMAIN_FROM_NOT_MATCHES_DOMAIN_REPLY_TO",
      "HEADERS_NOT_IN_REPLY",
      {HeaderMatch, header="Message-Id", regexp=[[<17\d++\.]]},
      {check.msgid_type, value="non_date_digits_long"},
      {check.mime_headers_sequence, regexp="^content-type:subject:from:to:date:message-id:(?:user-agent:|x-mailer:)feedback-id:list-id:$"},
    },
    Actions={
      {DoSetInfo, info="{Headers: A3304}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="A3303",
    Conditions={
      {check.body_size, max=50000, min=1000},
      "CONTENT_TYPE_BOUNDARY_DIG",
      "HEADERS_NOT_IN_REPLY",
      "HEADERS_NOT_LIST",
      {check.from_domain, regexp="adamcode"},
    },
    Actions={
      {DoSetInfo, info="{Headers: A3303}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="A3302",
    Conditions={
      {check.body_size, max=700000, min=1000},
      "CONTENT_TYPE_BOUNDARY_DIG",
      "FROM_NO_AT",
      "HEADERS_NOT_IN_REPLY",
      "HEADERS_NOT_LIST",
      "MSGID_LOWHEX_8_4_4_4_12",
      {HeaderMatch, header="X-Mailer", regexp="SMTP Load Balancer"},
    },
    Actions={
      {DoSetInfo, info="{Headers: A3302}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="A3301",
    Conditions={
      {HeaderMatch, header="X-Mailer", regexp=[[^\s*+Foxmail\s*+$]]},
    },
    Actions={
      {DoSetInfo, info="{Headers: A3301}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="A3300",
    Conditions={
      {check.body_size, max=1000000, min=900},
      "CONTENT_TYPE_INCORRECT_BIT_FOR_C_TRANSFER_ENCODING",
      "HEADERS_NOT_IN_REPLY",
      {HeaderMatch, header="Message-ID", regexp=[[<[a-z]{7}\.[a-z]{6}\.[a-z]{4}@]]},
    },
    Actions={
      {DoSetInfo, info="{Headers: A3300}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="A3299",
    Conditions={
      "HEADERS_DOMAIN_FROM_NOT_MATCHES_DOMAIN_REPLY_TO",
      "HEADERS_NOT_IN_REPLY",
      "HEADERS_NOT_LIST",
      {HeaderMatch, header="X-Mailer", regexp=[[\bDM Pro6\b]]},
    },
    Actions={
      {DoSetInfo, info="{Headers: A3299}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="A3298_dosetph",
    Conditions={
      "HEADERS_NOT_IN_REPLY",
      "HEADERS_NOT_LIST",
      "MSGID_HEXADECIMAL_32_LOWCAPS",
      {check.mime_headers_sequence, value="message-id:from:to:subject:date:content-type:content-transfer-encoding:x-mailer:"},
    },
    Actions={
      {DoSetInfo, info="{Headers: A3298_dosetph}"},
      {DoRateAdd, value=100},
      {DoSetPhishing},
    },
  },
  {
    Id="A3297",
    Conditions={
      "HEADERS_NOT_IN_REPLY",
      "HEADERS_NOT_LIST",
      "MAILER_MISSED",
      {check.msgid_type, value="non_date_digits_long"},
      {check.msgid_domain, value="DC1B1R-032"},
    },
    Actions={
      {DoSetInfo, info="{Headers: A3297}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="A3296",
    Conditions={
      {check.body_size, max=500000, min=200},
      {check.uniq_non_av_urls, max=10, min=1},
      "CONTENT_TYPE_INCORRECT_BIT_FOR_C_TRANSFER_ENCODING",
      "CONTENT_TYPE_WITHOUT_C_TRANSFER_ENCODING",
      "HEADERS_NOT_IN_REPLY",
      {HeaderMatch, header="Message-ID", regexp=[[<\d++\.\d++\.\d++@mail\.gmail\.com>]]},
    },
    Actions={
      {DoSetInfo, info="{Headers: A3296}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="A3295",
    Conditions={
      {check.body_size, max=25000000, min=300},
      {check.uniq_non_av_urls, max=5},
      "HEADERS_NOT_IN_REPLY",
      "HEADERS_NOT_LIST",
      "MSGID_LOWHEX_8_4_4_4_12",
      {Any,
      f={{check.from_domain, value="keeta-employee.lol"}},
      m={{HeaderMatch, header="Message-ID", regexp="@keeta-test>"}},
      s={{check.smtp_from_domain, value="keeta-employee.lol"}},
    },
    },
    Actions={
      {DoSetInfo, info="{Headers: A3295}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="A3294",
    Conditions={
      {check.body_size, max=50000, min=100},
      "HEADERS_DOMAIN_FROM_NOT_MATCHES_DOMAIN_REPLY_TO",
      "HEADERS_NOT_IN_REPLY",
      "HEADERS_NOT_LIST",
      "MSGID_DATE_HEX32",
      "MAILER_MISSED",
      {HeaderMatch, header="Message-Id", regexp=[[@sv\d++\.home\.net\.pl>]]},
    },
    Actions={
      {DoSetInfo, info="{Headers: A3294}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="A3292_vir",
    Conditions={
      {check.body_size, max=800000, min=1000},
      "HEADERS_NOT_IN_REPLY",
      "HEADERS_NOT_LIST",
      "MAILER_MISSED",
      "MAILER_MSMAIL_WITHOUT_MIMEOLE",
      {check.boundary_info, value="51,4,4,2,1"},
      {check.boundary_type, value="unknown"},
      {HeaderMatch, header="Message-ID", regexp=[[<[A-Z\d]{16}-[A-Z\d]{14}@outlook\.com>]]},
    },
    Actions={
      {DoSetInfo, info="{Headers: A3292_vir}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="A3291",
    Conditions={
      "CONTENT_TYPE_BOUNDARY_DIG",
      "HEADERS_NOT_IN_REPLY",
      "CONTENT_RELATED",
      {HeaderMatch, header="X-Mailer", regexp="(?i)Mailchimp"},
    },
    Actions={
      {DoSetInfo, info="{Headers: A3291}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="A3290",
    Conditions={
      {check.from_domain, value="gmail.com"},
      {Any,
      s1={{check.subject_md5, value="97cad7232c57b8b01dcee9d96a23cca2"}},
      s2={{HeaderMatch, header="Subject", regexp=[[^\s*+[Аа]ктуализация\s*+обслуживания\s*+$]]}},
    },
    },
    Actions={
      {DoSetInfo, info="{Headers: A3290}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="A3289",
    Conditions={
      {check.body_size, max=800000, min=5000},
      {check.uniq_non_av_urls, max=1},
      "CONTENT_TYPE_BOUNDARY_DRAGON",
      "HEADERS_CN_CHARSET_OR_SYMBOLS",
      "HEADERS_NOT_IN_REPLY",
      "HEADERS_NOT_LIST",
      "MAILER_FOXMAIL",
      "MSGID_DATE_DIGHT_CH",
      {check.from_domain, regexp=[[^m\d{1,2}\.[^.]++\.info$]]},
    },
    Actions={
      {DoSetInfo, info="{Headers: A3289}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="A3288",
    Conditions={
      "CONTENT_TYPE_BOUNDARY_DIG",
      "HEADERS_NOT_IN_REPLY",
      {check.msgid_type, value="non_date_digits_long"},
      {HeaderMatch, header="X-Mailer", regexp=[[\bMicrosoft Outlook 21\.0\b]]},
      {check.mime_headers_sequence, regexp="list-unsubscribe"},
    },
    Actions={
      {DoSetInfo, info="{Headers: A3288}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="A3287",
    Conditions={
      "CONTENT_TYPE_BOUNDARY_HEX_NOT_32_28",
      "MSGID_LOWCAPS_HEX_NOT_32_28_WITH_40",
      "MAILER_MICROSOFT",
    },
    Actions={
      {DoSetInfo, info="{Headers: A3287}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="A3286",
    Conditions={
      {HeaderMatch, header="X-Mailer", regexp=[[iPad Mail \(22E252\)|Apple Mail \(2\.3608\.120\)|BlackInbox Sender 1\.5V|Facebook Zuk Mailer\d]]},
    },
    Actions={
      {DoSetInfo, info="{Headers: A3286}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="A3285",
    Conditions={
      {check.body_size, max=300000, min=1000},
      {check.uniq_non_av_urls, max=17, min=1},
      "CONTENT_HTML",
      "HEADERS_NOT_IN_REPLY",
      "HEADERS_NOT_LIST",
      "MAILER_MISSED",
      "MSGID_LOWHEX_8_4_4_4_12",
      {check.mime_headers_sequence, regexp="^to:date:(?:subject:)?from:content-type:content-transfer-encoding:message-id:(?:subject:)?$"},
      {check.msgid_domain, regexp=[[\.prod\.outlook\.com\b]]},
    },
    Actions={
      {DoSetInfo, info="{Headers: A3285}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="A3284",
    Conditions={
      {check.boundary_info, value="36,0,0,0,17"},
      {check.boundary_type, value="all_digits_boundary"},
      "MSGID_HEXADECIMAL_32_LOWCAPS",
      "HEADERS_FAKE_MS_MAILER",
      {HeaderMatch, header="X-Mailer", regexp=[[^\s*+Microsoft Mail\s*+$]]},
    },
    Actions={
      {DoSetInfo, info="{Headers: A3284}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="A3283",
    Conditions={
      {check.boundary_info, value="38,0,4,2,0"},
      {check.boundary_type, value="high_hex_boundary"},
      {check.mailer_type, value="apple_mail"},
    },
    Actions={
      {DoSetInfo, info="{Headers: A3283}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="A3282",
    Conditions={
      {check.from_domain, value="ronghua-china.com"},
      "HEADERS_NOT_IN_REPLY",
      "HEADERS_NOT_LIST",
      {check.msgid_domain, value="master1"},
    },
    Actions={
      {DoSetInfo, info="{Headers: A3282}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="A3281_vir",
    Conditions={
      {check.body_size, max=1500000, min=1000},
      {check.uniq_non_av_urls, max=7},
      "HEADERS_NOT_IN_REPLY",
      "HEADERS_NOT_LIST",
      "MAILER_APPLE_MAIL",
      "HEADERS_DOMAIN_FROM_NOT_MATCHES_DOMAIN_REPLY_TO",
      {check.boundary_info, value="26,0,1,0,3"},
      {check.boundary_type, value="unknown"},
      {check.msgid_type, value="unknown"},
      {HeaderMatch, header="Message-ID", regexp=[[<[A-Z\d]++\.[A-Z\d]++@]]},
      "MSGID_SIMPLE",
    },
    Actions={
      {DoSetInfo, info="{Headers: A3281_vir}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="A3280",
    Conditions={
      {check.body_size, max=200000, min=700},
      {check.uniq_non_av_urls, max=6},
      "CONTENT_TYPE_BOUNDARY_DIG",
      "MAILER_REAL_FAKE",
      "MSGID_SENSI_LETTERS_ONE_WORD",
      {HeaderMatch, header="X-Mailer", regexp=[[^\s*+Gmail\s*+$]]},
    },
    Actions={
      {DoSetInfo, info="{Headers: A3280}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="A3279",
    Conditions={
      "HEADERS_DOMAIN_FROM_NOT_MATCHES_DOMAIN_REPLY_TO",
      {HeaderMatch, header="Reply-To", regexp=[[(?i)[@.]ruishengic\.com\b]]},
    },
    Actions={
      {DoSetInfo, info="{Headers: A3279}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="A3278",
    Conditions={
      "HEADERS_NOT_IN_REPLY",
      {Any,
      var1={"MAILER_OTHER"},
      var2={{HeaderMatch, header="X-Mailer", regexp=[[\bThunderbird\b]]}},
    },
      {HeaderMatch, header="X-Mailer", regexp=[[^\s*+(?:[A-Z][a-z]++){1,3}/\d++\.\d++\s*+$]]},
      {HeaderMatch, header="X-Mailer", regexp="(?:bird|Postbox|Gmail|Polymail|Sendmail|SendEngine|MailerLite|Mailspring|Spark|Airmail|[a-z]Mail(?:er)?)/"},
    },
    Actions={
      {DoSetInfo, info="{Headers: A3278}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="A3277",
    Conditions={
      {check.from, value="sales@agranitraders.com"},
      {Any,
      var1={"TO_AND_CC_MISSED_OR_UNDISCLOSED"},
      var2={"TO_CONTAINS_15_EMAILS"},
    },
    },
    Actions={
      {DoSetInfo, info="{Headers: A3277}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="A3276",
    Conditions={
      {check.body_size, max=9000000, min=10000},
      {check.uniq_non_av_urls, max=1},
      "CONTENT_TYPE_BOUNDARY_NODEMAILER",
      "CONTENT_MIXED_OR_RELATED",
      "HEADERS_NOT_IN_REPLY",
      "HEADERS_NOT_LIST",
      "MSGID_LOWHEX_8_4_4_4_12",
      {check.from_domain, value="yahoo.com"},
      {HeaderMatch, header="X-Mailer", regexp="WebService/"},
    },
    Actions={
      {DoSetInfo, info="{Headers: A3276}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="A3275",
    Conditions={
      "CONTENT_MULTIPART_WITH_SINGLE_PART",
      "HEADERS_FAKE_MS_MAILER",
      "HEADERS_NOT_IN_REPLY",
      {check.boundary_info, value="29,0,4,4,1"},
      {check.boundary_type, value="high_words_boundary"},
    },
    Actions={
      {DoSetInfo, info="{Headers: A3275}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="A3274",
    Conditions={
      {Any,
      var1={{check.html_full_md5, value="37df97f761c0572da34907ac1a121b7c"}},
      var2={{check.html_full_md5, value="832db3e1ea2db546dfb98488e27a9359"}},
      var3={{check.html_full_md5, value="89c5c6a037df878e41854be0ad902ea3"}},
      var4={{check.html_full_md5, value="487137e27ad8d8efed8429cc3686ce45"}},
      var5={{check.html_full_md5, value="d736fafa62fe1712c050a728852fc035"}},
    },
    },
    Actions={
      {DoSetInfo, info="{Headers: A3274}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="A3273",
    Conditions={
      {check.body_size, max=150000, min=1000},
      {check.uniq_non_av_urls, max=8, min=1},
      {check.boundary_info, value="17,0,0,5,2"},
      "FROM_NEW_DOMAIN_AVERAGE",
      "HEADERS_NOT_IN_REPLY",
      "HEADERS_NOT_LIST",
      {HeaderMatch, header="Message-ID", regexp=[[<[A-Z\d]++@[A-Z\d]++(?:(?i)\.LOC?AL)?>]]},
    },
    Actions={
      {DoSetInfo, info="{Headers: A3273}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="A3272",
    Conditions={
      {check.msgid_domain, regexp=[[(?i)^\s*+WIN-8OA3CCQAE4D\s*+$]]},
    },
    Actions={
      {DoSetInfo, info="{Headers: A3272}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="A3271_vir",
    Conditions={
      {check.body_size, min=10000},
      "HEADERS_NOT_IN_REPLY",
      "HEADERS_NOT_LIST",
      "MSGID_LOWCAPS_HEX_NOT_32_28_WITH_40",
      {HeaderMatch, header="Message-ID", regexp=[[@[^.]++\.local>]]},
      {Any,
      xmlr={{HeaderMatch, header="X-Mailer", regexp="Exchange"}},
      subj1={"SUBJECT_BROKEN_ENCODING"},
      subj2={"HEADERS_SUBJ_NEED_ENCODING"},
    },
    },
    Actions={
      {DoSetInfo, info="{Headers: A3271_vir}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="A3269",
    Conditions={
      {check.body_size, max=1000000},
      "HEADERS_DOMAIN_FROM_NOT_MATCHES_SMTP",
      "CONTENT_MULTIPART_WITH_INCORRECT_CTE",
      "CONTENT_TYPE_BOUNDARY_B1",
      "HEADERS_NOT_IN_REPLY",
      "MAILER_MISSED",
      "MSGID_SENSI_LETTERS",
    },
    Actions={
      {DoSetInfo, info="{Headers: A3269}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="A3268",
    Conditions={
      {check.body_size, max=150000, min=1000},
      {check.uniq_non_av_urls, max=5, min=1},
      "CONTENT_TYPE_INCORRECT_BIT_FOR_C_TRANSFER_ENCODING",
      "CONTENT_TYPE_WITHOUT_C_TRANSFER_ENCODING",
      "MAILER_MISSED",
      {check.msgid_type, value="msgid_non_hex_low"},
      {HeaderMatch, header="Message-ID", regexp=[[<[a-z\d]{22}@(?:[^.]++\.){2}PROD\.OUTLOOK\.COM>]]},
    },
    Actions={
      {DoSetInfo, info="{Headers: A3268}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="A3267_vir",
    Conditions={
      {check.body_size, max=500000, min=1000},
      {check.uniq_non_av_urls, max=2},
      "HEADERS_NOT_IN_REPLY",
      "HEADERS_NOT_LIST",
      "MAILER_MISSED",
      "MSGID_DATE_HEX32",
      {check.boundary_info, value="70,0,0,1,0"},
      {check.boundary_type, value="low_words_boundary"},
    },
    Actions={
      {DoSetInfo, info="{Headers: A3267_vir}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="A3266",
    Conditions={
      "HEADERS_NOT_IN_REPLY",
      "HEADERS_NOT_LIST",
      {HeaderMatch, header="X-Mailer", regexp=[[^\s*+MSTeam$]]},
    },
    Actions={
      {DoSetInfo, info="{Headers: A3266}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="A3265",
    Conditions={
      {check.from_domain, regexp=[[(?i)^SG-Steel-\d++\.]]},
      "CONTENT_TYPE_BOUNDARY_WITHOUT_QUOT",
      "HEADERS_NOT_LIST",
      "MAILER_MISSED",
      "MSGID_HEXADECIMAL_32_LOWCAPS",
    },
    Actions={
      {DoSetInfo, info="{Headers: A3265}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="A3262",
    Conditions={
      {check.body_size, max=80000, min=1000},
      {check.uniq_non_av_urls, max=2},
      "CONTENT_HTML_WITHOUT_SEMICOLON",
      "CONTENT_TYPE_TEXT_WITHOUT_CHARSET",
      "HEADERS_DOMAIN_FROM_NOT_MATCHES_DOMAIN_REPLY_TO",
      "HEADERS_NOT_IN_REPLY",
      "HEADERS_NOT_LIST",
      "MAILER_MISSED",
      {check.msgid_type, value="msgid_three_four"},
      {HeaderMatch, header="Message-ID", regexp=[[@bounce-zem\.]]},
    },
    Actions={
      {DoSetInfo, info="{Headers: A3262}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="A3261_dosetph",
    Conditions={
      {check.body_size, max=200000, min=100000},
      {HeaderMatch, header="From", regexp=[[\smc[a-z]{3,10}\swith\sPayrexx <]]},
      "HEADERS_DOMAIN_FROM_NOT_MATCHES_DOMAIN_REPLY_TO",
      "CONTENT_MIXED",
    },
    Actions={
      {DoSetInfo, info="{Headers: A3261_dosetph}"},
      {DoRateAdd, value=100},
      {DoSetPhishing},
    },
  },
  {
    Id="A3259",
    Conditions={
      {check.boundary_info, value="0,0,0,0,0"},
      {check.boundary_type, value="no_boundary"},
      {check.from_domain, regexp=[[\.(?:ru|click|sbs|info|lat)$]]},
      {Exception, header="From", regexp=[[\binterrao\.ru\b]]},
      {Any,
      var1={{check.mime_headers_sequence, regexp="^subject:content-type:content-transfer-encoding:from:to:date:message-id:"}},
      var2={{check.mime_headers_sequence, regexp="^content-type:content-transfer-encoding:from:to:date:message-id:"}},
    },
      {Any,
      var1={{check.msgid_type, value="unknown"}},
      var2={{check.msgid_type, value="msgid_start_date"},{HeaderMatch, header="Message-Id", regexp=[[<20[012]\d(?:[01]\d[0-3]\d|[0-3]\d[01]\d)[0-2]\d[0-5]\d[0-5]\d\.[A-F\d]++@]], negative=true}},
      var3={{check.msgid_type, value="msgid_two_digit_start"}},
      var4={{HeaderMatch, header="Message-Id", regexp=[[<xserial\.]]}},
      var5={{check.msgid_type, value="msgid_end_date"},{HeaderMatch, header="Message-Id", regexp=[[<redmine\.|<17\d{10}\.]], negative=true}},
      var6={{check.msgid_type, value="msgid_java"}},
      var7={{check.msgid_type, value="msgid_non_hex_low"}},
      var8={{BodyMatch, where="headers", regexp=[[(?mi)^MIME-Version:[^\r\n]++[\r\n]++(?:Subject|Content-Type):]]},{Exception, header="From", regexp=[=[[@.]avito\.ru\b]=]}},
    },
    },
    Actions={
      {DoSetInfo, info="{Headers: A3259}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="A3258",
    Conditions={
      {check.body_size, max=100000, min=500},
      {HeaderMatch, header="X-Mailer", regexp=[[^\s*+MailSender \[version]]},
      "HEADERS_DOMAIN_FROM_NOT_MATCHES_DOMAIN_REPLY_TO",
      "HEADERS_NOT_IN_REPLY",
      "HEADERS_NOT_LIST",
      {check.useragent_type, value="none"},
    },
    Actions={
      {DoSetInfo, info="{Headers: A3258}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="A3257_vir",
    Conditions={
      {check.body_size, max=15000000},
      {check.uniq_non_av_urls, max=25},
      "FROM_MAIL_FREE_HOSTING",
      {HeaderMatch, header="Message-ID", regexp=[[@(?:\d{1,3}\.){3}\d{1,3}>]]},
      {Any,
      msgd={{HeaderMatch, header="Message-ID", regexp=[[\$Blat\.]]}},
      xmlr={{HeaderMatch, header="X-Mailer", regexp="Blat"}},
    },
    },
    Actions={
      {DoSetInfo, info="{Headers: A3257_vir}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="A3256",
    Conditions={
      {check.from_domain, value="gmail.com"},
      "HEADERS_NOT_IN_REPLY",
      "HEADERS_NOT_LIST",
      "MSGID_HEXADECIMAL_32_LOWCAPS",
      {check.useragent_type, value="none"},
      {check.mime_headers_sequence, regexp="^organization:"},
    },
    Actions={
      {DoSetInfo, info="{Headers: A3256}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="A3254",
    Conditions={
      {HeaderMatch, header="X-Mailer", regexp=[[Roundcube Webmail/1\.6]]},
    },
    Actions={
      {DoSetInfo, info="{Headers: A3254}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="A3253",
    Conditions={
      {check.body_size, max=500000},
      "HEADERS_FAKE_REPLY_TO_USERNAME",
      "HEADERS_NOT_IN_REPLY",
      "HEADERS_NOT_LIST",
      "MAILER_MISSED",
      "MSGID_SENSI_LETTERS_ONE_WORD",
      {check.msgid_domain, regexp="hostinger"},
      {check.from_domain, regexp="cnc|precision"},
    },
    Actions={
      {DoSetInfo, info="{Headers: A3253}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="A3252",
    Conditions={
      "HEADERS_DOMAIN_FROM_NOT_MATCHES_DOMAIN_REPLY_TO",
      "HEADERS_NOT_IN_REPLY",
      "HEADERS_NOT_LIST",
      "MSGID_DATE_HEX32",
      {check.msgid_domain, value="localhost"},
      {Any,
      mailer1={{HeaderMatch, header="User-Agent", regexp=[[^\s*+mail\s*+\(GNU Mailutils\b]]}},
      mailer2={"MAILER_UNUSUAL_USER_AGENT"},
    },
    },
    Actions={
      {DoSetInfo, info="{Headers: A3252}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="A3250_vir",
    Conditions={
      {HeaderMatch, header="Message-Id", regexp=[=[<\d{19}\.\d++\.\d++[@>]]=]},
      {check.msgid_domain, regexp="gophish"},
    },
    Actions={
      {DoSetInfo, info="{Headers: A3250_vir}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="A3248",
    Conditions={
      {check.from_domain, regexp="larkagent"},
      {Any,
      var1={"HEADERS_DOMAIN_FROM_NOT_MATCHES_DOMAIN_REPLY_TO"},
      var2={{check.msgid_domain, regexp="^instance-"}},
    },
      "HEADERS_NOT_IN_REPLY",
      "HEADERS_NOT_LIST",
      "MAILER_MISSED",
      "MSGID_SIMPLE",
    },
    Actions={
      {DoSetInfo, info="{Headers: A3248}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="A3247_vir",
    Conditions={
      {check.from_domain, value="fgup-ohrana.spb.ru"},
      {HeaderMatch, header="X-Mailer", regexp=[[\bIlohaMail\b]]},
    },
    Actions={
      {DoSetInfo, info="{Headers: A3247_vir}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="A3246",
    Conditions={
      "HEADERS_DOMAIN_FROM_NOT_MATCHES_SMTP",
      "CONTENT_TYPE_BOUNDARY_B1",
      "HEADERS_DOMAIN_FROM_NOT_MATCHES_DOMAIN_REPLY_TO",
      "HEADERS_NOT_IN_REPLY",
      {HasHeader, header="X-Mailer"},
      {HeaderMatch, header="X-Mailer", regexp="^[^A-Z]+$"},
    },
    Actions={
      {DoSetInfo, info="{Headers: A3246}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="A3245",
    Conditions={
      {Any,
      var1={{HeaderMatch, header="List-Unsubscribe", regexp=[[mailto:moscow-expert@rambler.ru\?subject=]]}},
      var2={{HeaderMatch, header="List-Unsubscribe", regexp=[[mailto:unsubscribe@moscow-expert\.ru\?subject=]]}},
      var3={{HeaderMatch, header="List-Unsubscribe", regexp=[[mailto:unsubscribe@webinar\.ru\.net\?subject=]]}},
    },
    },
    Actions={
      {DoSetInfo, info="{Headers: A3245}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="A3244",
    Conditions={
      "CONTENT_TYPE_BOUNDARY_NODEMAILER",
      "MSGID_LOWHEX_8_4_4_4_12",
      {check.from_domain, regexp=[[\binsight\w*+-\w++\.ru\b]]},
    },
    Actions={
      {DoSetInfo, info="{Headers: A3244}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="A3243",
    Conditions={
      {check.body_size, max=200000},
      "CONTENT_MULTIPART_WITH_SINGLE_PART",
      "CONTENT_TYPE_BOUNDARY_DIG",
      "HEADERS_NOT_IN_REPLY",
      "HEADERS_NOT_LIST",
      "MAILER_MISSED",
      "MSGID_SIMPLE",
      {check.msgid_domain, regexp="^DESKTOP-"},
      {check.mime_headers_sequence, value="content-type:from:to:subject:date:message-id:"},
      {check.boundary_info, value="36,0,0,0,17"},
      {check.boundary_type, value="all_digits_boundary"},
    },
    Actions={
      {DoSetInfo, info="{Headers: A3243}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="A3242",
    Conditions={
      {check.uniq_non_av_urls, max=10},
      "CONTENT_MIXED_OR_RELATED",
      "HEADERS_FROM_MATCHES_TO",
      "HEADERS_NOT_LIST",
      "REPLY_TO_MISSED",
      {Any,
      var1={"MSGID_OE",{HeaderMatch, header="X-Mailer", regexp=[[\bMicrosoft Outlook 1(?:4|6)\.0\b]]}},
      var2={"MSGID_HEXADECIMAL_32_LOWCAPS",{check.boundary_info, regexp=[[^8,\d,\d,\d,\d$]]},{check.boundary_type, value="unknown"}},
    },
      {HasHeader, header="X-Get-Message-Sender-Via"},
      {HasHeader, header="X-Source"},
      {Any,
      var1={{HeaderMatch, header="X-Get-Message-Sender-Via", regexp=[[\bedu-development\.net\b|\bmeirc\.co\b]]}},
      var2={{HeaderMatch, header="X-Get-Message-Sender-Via", regexp=[[^\s*+(?:[a-z]++-)?\d++\.]]}},
    },
    },
    Actions={
      {DoSetInfo, info="{Headers: A3242}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="A3240",
    Conditions={
      {check.body_size, max=3000000},
      "HEADERS_NOT_IN_REPLY",
      "MAILER_MISSED",
      {check.from_domain, value="biobase.cc"},
      {Any,
      var1={{check.boundary_info, value="26,0,1,0,3"},{check.msgid_type, value="unknown"},"FROM_NO_REAL"},
      var2={"MSGID_JAVAMAIL","MSGID_SIMPLE"},
    },
    },
    Actions={
      {DoSetInfo, info="{Headers: A3240}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="A3239_vir",
    Conditions={
      "CONTENT_TYPE_BOUNDARY_WITHOUT_QUOT",
      {check.boundary_info, value="60,0,0,0,0"},
      {check.boundary_type, value="low_hex_boundary"},
      {HeaderMatch, header="X-Mailer", regexp=[[\bmx\.yandex\.ru\b]]},
    },
    Actions={
      {DoSetInfo, info="{Headers: A3239_vir}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="A3237",
    Conditions={
      "MSGID_DATE_HEX32",
      {HeaderMatch, header="Message-ID", regexp=[[@googleusercontent\.com>]]},
    },
    Actions={
      {DoSetInfo, info="{Headers: A3237}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="A3236",
    Conditions={
      "HEADERS_DOMAIN_FROM_NOT_MATCHES_DOMAIN_REPLY_TO",
      "HEADERS_NOT_IN_REPLY",
      "MAILER_PHP",
      {check.boundary_type, value="b1_boundary"},
      {check.msgid_type, value="unknown"},
      {HeaderMatch, header="Content-Type", regexp=[[boundary="?b1_[a-f\d]{32}]], negative=true},
      {HeaderMatch, header="Message-Id", regexp=[[\.cnxmg@]]},
    },
    Actions={
      {DoSetInfo, info="{Headers: A3236}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="A3234",
    Conditions={
      "HEADERS_DOMAIN_FROM_NOT_MATCHES_DOMAIN_REPLY_TO",
      "HEADERS_NOT_IN_REPLY",
      "HEADERS_NOT_LIST",
      "MAILER_MISSED",
      {Any,
      var1={{check.msgid_type, value="unknown"}},
      var2={"MSGID_DATE_HEX32"},
    },
      {Any,
      var1={{check.msgid_domain, regexp=[[^[a-z]++-\d++$]]}},
      var2={{check.msgid_domain, regexp=[[\.memberemail-service\.com\b]]}},
    },
      {check.msgid_domain, regexp="middleware|server|memberemail-service|stormware"},
    },
    Actions={
      {DoSetInfo, info="{Headers: A3234}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="A3233_vir",
    Conditions={
      "CONTENT_TYPE_BOUNDARY_DIG",
      "SUBJECT_ILLEGAL_CYRILLIC",
      {check.boundary_info, value="27,0,0,0,17"},
    },
    Actions={
      {DoSetInfo, info="{Headers: A3233_vir}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="A3230",
    Conditions={
      {check.body_size, max=50000},
      "HEADERS_DOMAIN_FROM_NOT_MATCHES_DOMAIN_REPLY_TO",
      "HEADERS_NOT_IN_REPLY",
      "HEADERS_NOT_LIST",
      "MAILER_MISSED",
      "MSGID_SIMPLE",
      "TO_AND_CC_MISSED_OR_UNDISCLOSED",
      {check.msgid_type, value="msgid_start_date"},
      {HeaderMatch, header="Message-Id", regexp=[[<\d{14}\.[A-Z0-9]{5}\.\d++\.]]},
    },
    Actions={
      {DoSetInfo, info="{Headers: A3230}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="A3229_dosetph",
    Conditions={
      {HeaderMatch, header="DKIM-Signature", regexp=[[^(?:[^\n;]++;)+\sh=(?:[\w-]++:)++\s]]},
      {HeaderMatch, header="DKIM-Signature", regexp=[[^(?:[^\n;]++;)+\ss=([a-z]+); d=[a-z-]*\1[a-z-]*\.]]},
      {HeaderMatch, header="DKIM-Signature", regexp=[[^(?:[^\n;]++;)+\ss=([a-z]+); d=\1\.]], negative=true},
      {HeaderMatch, header="DKIM-Signature", regexp="s=msgf;", negative=true},
      {check.msgid_domain, regexp="msgpanel", negative=true},
      {check.msgid_domain, regexp="timeweb", negative=true},
      {Any,
      var1={{HeaderMatchList, list="tw_ip", header="Received"}},
      var2={{check.sender_ip, list="tw_ip"}},
      var3={{HeaderMatchList, list="gn_ip", header="Received"}},
      var4={{check.sender_ip, list="gn_ip"}},
      var5={{check.sender_ip, regexp=[[^155\.212\.(?:16[0-9]|17[0-5])\.\d++$]]}},
      var6={{HeaderMatch, header="Received", regexp=[[\b155\.212\.(?:16[0-9]|17[0-5])\.\d++\b]]}},
      var7={{HeaderMatchList, list="sel_ip", header="Received"}},
      var8={{check.sender_ip, list="sel_ip"}},
      var9={{check.sender_ip, regexp=[[^91\.107\.12[4567]\.\d++$]]}},
      var10={{HeaderMatch, header="Received", regexp=[[\b91\.107\.12[4567]\.\d++\b]]}},
    },
    },
    Actions={
      {DoSetInfo, info="{Headers: A3229_dosetph}"},
      {DoRateAdd, value=100},
      {DoSetPhishing},
    },
  },
  {
    Id="A3228",
    Conditions={
      {check.boundary_info, value="34,0,0,1,1"},
      {check.boundary_type, value="unknown"},
      {check.msgid_type, value="msgid_start_date"},
      {HeaderMatch, header="Message-Id", regexp=[[<\d{17}\.\d++@]]},
    },
    Actions={
      {DoSetInfo, info="{Headers: A3228}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="A3224",
    Conditions={
      {check.boundary_info, value="26,0,1,0,3"},
      {check.boundary_type, value="unknown"},
      {HeaderMatch, header="Message-ID", regexp=[[@mail\.gmail\.com>]]},
      "TO_AND_CC_MISSED_OR_UNDISCLOSED",
    },
    Actions={
      {DoSetInfo, info="{Headers: A3224}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="A3223",
    Conditions={
      {HeaderMatch, header="Message-ID", regexp=[[<[a-z\d]{10}-([a-z\d]{4})-\1-\1-[a-z\d]{12}@[^.]++\.xt\.local>]]},
    },
    Actions={
      {DoSetInfo, info="{Headers: A3223}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="A3221",
    Conditions={
      {check.from_domain, regexp="vinares"},
      "HEADERS_NOT_IN_REPLY",
      "MAILER_MISSED",
      {Any,
      var1={"HEADERS_NOT_LIST",{check.msgid_type, value="unknown"},{check.mime_headers_sequence, value="from:to:date:subject:content-type:content-transfer-encoding:feedback-id:message-id:"}},
      var2={{check.boundary_info, value="26,0,1,0,3"},"MSGID_SIMPLE",{check.msgid_type, value="unknown"}},
    },
    },
    Actions={
      {DoSetInfo, info="{Headers: A3221}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="A3220",
    Conditions={
      {HeaderMatch, header="X-Original-Message-ID", regexp="@wheat>"},
      {check.boundary_info, regexp=[[\d++,0,0,1,1]]},
      {check.boundary_type, value="b1_boundary"},
      {HeaderMatch, header="Content-Type", regexp=[[boundary="?b1=_]]},
    },
    Actions={
      {DoSetInfo, info="{Headers: A3220}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="A3219",
    Conditions={
      {check.body_size, max=25000},
      {HeaderMatch, header="X-Mailer", regexp=[[^\s*Biglobe Mail \d+\.]]},
    },
    Actions={
      {DoSetInfo, info="{Headers: A3219}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="A3218",
    Conditions={
      {HeaderMatch, header="X-Mailer", regexp=[[\bmlsend\.com\b]]},
    },
    Actions={
      {DoSetInfo, info="{Headers: A3218}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="A3216",
    Conditions={
      {check.from_domain, value="ciremg.com"},
      "CONTENT_MULTIPART_WITH_INCORRECT_CTE",
      "CONTENT_TYPE_BOUNDARY_HEX_32",
      "HEADERS_NOT_IN_REPLY",
      "HEADERS_NOT_LIST",
      "MAILER_MISSED",
      "MSGID_HEXADECIMAL_32_LOWCAPS",
      {check.msgid_domain, value="None"},
    },
    Actions={
      {DoSetInfo, info="{Headers: A3216}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="A3213",
    Conditions={
      {check.useragent_type, value="roundcube_webmail"},
      {check.from_domain, regexp=[[^[^.]*wildberries[^.]*+\.[^.]++\.]]},
      {check.mailer_type, value="none"},
    },
    Actions={
      {DoSetInfo, info="{Headers: A3213}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="A3211_vir",
    Conditions={
      {check.body_size, max=10000000, min=1000},
      {check.uniq_non_av_urls, max=1},
      "CONTENT_TYPE_BOUNDARY_DIG",
      "HEADERS_NOT_IN_REPLY",
      "HEADERS_NOT_LIST",
      "MSGID_OLD_PATTERN_THUNDERBIRD",
      {check.useragent_type, value="thunderbird"},
      {check.boundary_info, value="36,0,0,0,17"},
      {Any,
      var1={{check.mime_headers_sequence, value="content-type:to:from:subject:user-agent:message-id:date:"}},
      var2={{check.mime_headers_sequence, value="date:content-type:to:from:subject:user-agent:message-id:"}},
    },
    },
    Actions={
      {DoSetInfo, info="{Headers: A3211_vir}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="A3210_vir",
    Conditions={
      "CONTENT_TYPE_BOUNDARY_DIG",
      "FROM_MAIL_FREE_HOSTING",
      "TO_EMPTY",
      {HeaderMatch, header="X-Mailer", regexp=[[^\s*+WebService/]]},
      {HeaderMatch, header="Message-ID", regexp=[[<\d++\.\d++\.\d++@]]},
    },
    Actions={
      {DoSetInfo, info="{Headers: A3210_vir}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="A3209_vir",
    Conditions={
      {check.body_size, max=20000, min=400},
      {check.uniq_non_av_urls, max=3},
      "CONTENT_PLAIN",
      "HEADERS_NOT_IN_REPLY",
      "HEADERS_NOT_LIST",
      "MAILER_MSMAIL_WITHOUT_MIMEOLE",
      "MSGID_LOWHEX_8_4_4_4_12",
      {check.mailer_type, value="none"},
      {Any,
      seq1={{check.mime_headers_sequence, value="from:to:subject:message-id:content-transfer-encoding:content-type:date:"}},
      seq2={{check.mime_headers_sequence, value="feedback-id:from:to:subject:message-id:content-transfer-encoding:date:content-type:"}},
      seq3={{check.mime_headers_sequence, value="from:to:subject:message-id:content-transfer-encoding:date:content-type:"}},
      msmail_pr={{HeaderMatch, header="X-MSMail-Priority", regexp="Normal"},{check.mime_headers_sequence, regexp="from:to:subject:message-id:content-transfer-encoding:"}},
    },
    },
    Actions={
      {DoSetInfo, info="{Headers: A3209_vir}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="A3208_vir",
    Conditions={
      "CONTENT_TYPE_BOUNDARY_WRONGTIME",
      "HEADERS_DOMAIN_FROM_NOT_MATCHES_DOMAIN_REPLY_TO",
      "HEADERS_NOT_IN_REPLY",
      "HEADERS_NOT_LIST",
      "MAILER_MISSED",
      "MSGID_HEXADECIMAL_32_LOWCAPS",
      {check.mime_headers_sequence, value="from:to:subject:list-unsubscribe:message-id:date:content-type:"},
      {HeaderMatch, header="Message-ID", regexp=[[@(?:\d{1,3}\.){3}\d{1,3}>]]},
    },
    Actions={
      {DoSetInfo, info="{Headers: A3208_vir}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="A3202_vir",
    Conditions={
      {check.body_size, max=100000, min=1000},
      {check.uniq_non_av_urls, max=7},
      "CONTENT_TEXT_PLAIN_OR_HTML",
      "HEADERS_DOMAIN_FROM_NOT_MATCHES_DOMAIN_REPLY_TO",
      "HEADERS_NOT_IN_REPLY",
      "HEADERS_NOT_LIST",
      "MAILER_OTHER",
      "MSGID_HEXADECIMAL_32_LOWCAPS",
      {check.mime_headers_sequence, value="message-id:from:to:subject:date:x-mailer:content-type:content-transfer-encoding:"},
      {HeaderMatch, header="X-Mailer", regexp=[[^\s*+[A-Za-z]++\s++(?:[A-Za-z]++\s++){0,2}\d{1,2}(?:\.\d{1,2})?\s*+|\s*+[a-z]++\.\d++\.\d++\s*+$]]},
    },
    Actions={
      {DoSetInfo, info="{Headers: A3202_vir}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="A3200",
    Conditions={
      {HeaderMatch, header="Message-Id", regexp=[[<[0-9A-F]{8}\.[0-9A-F]{16}@]]},
      {Any,
      var1={{check.boundary_type, value="high_hex_boundary"},{check.boundary_info, value="38,0,4,2,0"}},
      var2={{check.boundary_info, value="0,0,0,0,0"},"MAILER_MISSED",{HeaderMatch, header="Message-Id", regexp=[[<\d{8}\.\d{16}@]], negative=true}},
    },
    },
    Actions={
      {DoSetInfo, info="{Headers: A3200}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="A3199",
    Conditions={
      "HEADERS_NOT_IN_REPLY",
      "HEADERS_NOT_LIST",
      {check.msgid_type, value="msgid_start_date"},
      {check.msgid_domain, regexp=[[^cs-\d++-default\.(?:europe-west|us\-east)\d]]},
    },
    Actions={
      {DoSetInfo, info="{Headers: A3199}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="A3196",
    Conditions={
      {check.body_size, max=100000},
      "CONTENT_MULTIPART_WITH_SINGLE_PART",
      "CONTENT_TYPE_BOUNDARY_PART",
      "HEADERS_NOT_IN_REPLY",
      "HEADERS_NOT_LIST",
      "MAILER_MISSED",
      {HeaderMatch, header="Message-id", regexp=[[-inbound(?:go)?\d+@|\.sc[\d-]++api\d++@]]},
      {check.msgid_domain, regexp=[[email\d*+\.maibangtech\.cn$]]},
    },
    Actions={
      {DoSetInfo, info="{Headers: A3196}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="A3193",
    Conditions={
      {check.body_size, max=10000, min=500},
      {check.uniq_non_av_urls, value=0},
      "CONTENT_PLAIN",
      "HEADERS_NOT_IN_REPLY",
      "HEADERS_NOT_LIST",
      "MAILER_MISSED",
      "MSGID_LOWCAPS_HEX_NOT_32_28_WITH_40",
      "TO_AND_CC_MISSED_OR_UNDISCLOSED",
      {check.mime_headers_sequence, value="message-id:from:subject:date:content-type:content-transfer-encoding:list-unsubscribe:precedence:"},
      {Any,
      subj={"SUBJECT_HAS_MIXED_LETTERS"},
      reply={"HEADERS_FAKE_REPLY_TO_USERNAME"},
    },
    },
    Actions={
      {DoSetInfo, info="{Headers: A3193}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="A3192",
    Conditions={
      {check.body_size, max=150000, min=1000},
      {check.uniq_non_av_urls, min=2},
      "HEADERS_NOT_IN_REPLY",
      "MAILER_MISSED",
      "MSGID_SENSI_LETTERS_STRONG",
      {HeaderMatch, header="Message-ID", regexp=[[(?i)<[a-z\d]{8,9}-(?:[a-z\d]{4}-){3}[a-z\d]{12,14}@]]},
      {Any,
      bound={"CONTENT_ALTERNATIVE","CONTENT_TYPE_BOUNDARY_HEX_28"},
      msgid={{HeaderMatch, header="Message-ID", regexp=[[\.xt\.local>]]}},
    },
    },
    Actions={
      {DoSetInfo, info="{Headers: A3192}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="A3191",
    Conditions={
      {check.body_size, max=100000},
      "MSGID_LOWHEX_8_4_4_4_12",
      "REPLY_TO_NO_REAL",
      {HeaderMatch, header="X-Mailer", regexp=[[^\s*+Python AI Mailer$]]},
    },
    Actions={
      {DoSetInfo, info="{Headers: A3191}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="A3189",
    Conditions={
      {HeaderMatch, header="Message-Id", regexp=[[<[a-zA-Z0-9]{11}_\d{8}_[a-zA-Z0-9]{15}\d{8}@]]},
    },
    Actions={
      {DoSetInfo, info="{Headers: A3189}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="A3184",
    Conditions={
      "CONTENT_TYPE_BOUNDARY_DIG",
      "HEADERS_DOMAIN_FROM_NOT_MATCHES_DOMAIN_REPLY_TO",
      "HEADERS_NOT_LIST",
      "MAILER_OFFICE_OUTLOOK",
      "MSGID_LOWHEX_8_4_4_4_12",
    },
    Actions={
      {DoSetInfo, info="{Headers: A3184}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="A3183",
    Conditions={
      {check.body_size, max=1000000},
      "FROM_MAIL",
      "HEADERS_DOMAIN_FROM_NOT_MATCHES_SMTP",
      "SMTP_NEW_DOMAIN_AVERAGE",
      "HEADERS_NOT_IN_REPLY",
      "HEADERS_NOT_LIST",
      "MAILER_MISSED",
      {Any,
      var1={{check.mime_headers_sequence, regexp="from:subject:to:content-type:content-transfer-encoding:date:content-disposition:"}},
      var2={{check.mime_headers_sequence, regexp="from:to:content-type:content-transfer-encoding:date:content-disposition:subject:"}},
    },
    },
    Actions={
      {DoSetInfo, info="{Headers: A3183}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="A3182",
    Conditions={
      "HEADERS_DOMAIN_FROM_NOT_MATCHES_DOMAIN_REPLY_TO",
      "HEADERS_NOT_IN_REPLY",
      "HEADERS_NOT_LIST",
      {HeaderMatch, header="Message-Id", regexp=[[-inbound\d++@|\.sc[\d-]++api\d++@]]},
      {Any,
      var1={{HeaderMatch, header="X-Mailer", regexp=[[revision\s++\d]]}},
      var2={{BodyMatch, where="headers", regexp="(?i)WHEATSEARCH"}},
    },
    },
    Actions={
      {DoSetInfo, info="{Headers: A3182}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="A3181",
    Conditions={
      {HeaderMatch, header="Feedback-ID", regexp=[[\bvip\.fipharm\.cn\b]]},
      {check.msgid_domain, value="alibaba.com"},
    },
    Actions={
      {DoSetInfo, info="{Headers: A3181}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="A3179_vir",
    Conditions={
      {check.body_size, max=1000000, min=200},
      "CONTENT_HTML_WITHOUT_SEMICOLON",
      "CONTENT_TYPE_TEXT_WITHOUT_CHARSET",
      "HEADERS_NOT_IN_REPLY",
      "HEADERS_NOT_LIST",
      "MAILER_UNUSUAL_USER_AGENT",
      {check.useragent_type, value="unknown"},
      {check.mime_headers_sequence, regexp="content-disposition"},
    },
    Actions={
      {DoSetInfo, info="{Headers: A3179_vir}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="A3178",
    Conditions={
      "HEADERS_NOT_IN_REPLY",
      "HEADERS_NOT_LIST",
      "MAILER_PHP",
      {check.boundary_type, value="b1_boundary"},
      {HeaderMatch, header="Message-Id", regexp=[[@[^\.]++\.rapidmailserver\.com>]]},
    },
    Actions={
      {DoSetInfo, info="{Headers: A3178}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="A3177",
    Conditions={
      "HEADERS_NOT_IN_REPLY",
      "HEADERS_NOT_LIST",
      "MSGID_SENSI_LETTERS_ONE_WORD",
      {HeaderMatch, header="Message-Id", regexp=[[@[^\.]++\.dreamhostps\.com>]]},
    },
    Actions={
      {DoSetInfo, info="{Headers: A3177}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="A3176",
    Conditions={
      "CONTENT_MULTIPART_WITH_SINGLE_PART",
      "CONTENT_TYPE_BOUNDARY_PART",
      "HEADERS_NOT_IN_REPLY",
      "HEADERS_NOT_LIST",
      "MAILER_MISSED",
      {check.msgid_domain, value="FRUSERVER"},
    },
    Actions={
      {DoSetInfo, info="{Headers: A3176}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="A3174_vir",
    Conditions={
      {check.body_size, max=90000, min=1000},
      {check.uniq_non_av_urls, max=12, min=1},
      "CONTENT_ALTERNATIVE",
      "HEADERS_NOT_IN_REPLY",
      "HEADERS_NOT_LIST",
      {check.boundary_type, value="b1_boundary"},
      {Any,
      seq1={{check.mime_headers_sequence, value="to:subject:date:from:message-id:x-mailer:date:x-mailer:list-unsubscribe:list-unsubscribe:precedence:feedback-id:priority:content-type:"}},
      seq2={{check.mime_headers_sequence, value="to:subject:date:from:message-id:x-mailer:message-id:date:x-mailer:list-unsubscribe:list-unsubscribe:precedence:feedback-id:priority:content-type:"}},
      seq3={{check.mime_headers_sequence, value="to:subject:from:message-id:x-mailer:date:x-mailer:list-unsubscribe:precedence:feedback-id:priority:content-type:"}},
      seq4={{check.mime_headers_sequence, value="to:subject:from:x-mailer:message-id:date:x-mailer:list-unsubscribe:precedence:feedback-id:priority:content-type:"}},
    },
    },
    Actions={
      {DoSetInfo, info="{Headers: A3174_vir}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="A3172",
    Conditions={
      "CONTENT_MULTIPART_WITH_SINGLE_PART",
      "CONTENT_TYPE_BOUNDARY_PART",
      "HEADERS_NOT_IN_REPLY",
      "HEADERS_NOT_LIST",
      "MAILER_MISSED",
      {check.msgid_domain, value="RUSERVER"},
    },
    Actions={
      {DoSetInfo, info="{Headers: A3172}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="A3171",
    Conditions={
      {check.boundary_info, value="34,0,0,1,1"},
      "CONTENT_TYPE_BOUNDARY_EQ_LOW_LINE",
      "HEADERS_NOT_LIST",
      "MAILER_OTHER",
      "MSGID_HEXADECIMAL_32",
      {Any,
      var1={{HeaderMatch, header="X-Mailer", regexp=[[^\s*\QFoxmail 7, 2, 5, 140[cn]\E\s*$]]}},
      var2={{HeaderMatch, header="X-Mailer", regexp=[[^\s*\QxsendEmail-1.55\E\s*$]]}},
      var3={{HeaderMatch, header="X-Mailer", regexp=[[^\s*\QApple Mail (2.733)\E\s*$]]}},
      var4={{HeaderMatch, header="X-Mailer", regexp=[[^\s*\QThunderbird/52.8.3\E\s*$]]}},
      var5={{HeaderMatch, header="X-Mailer", regexp=[[^\s*\QFoxmail 7, 2, 7, 21[cn]\E\s*$]]}},
      var6={{HeaderMatch, header="X-Mailer", regexp=[[^\s*\QCoremail Webmail Server Version SP_ntes V3.5\E\s*$]]}},
      var7={{HeaderMatch, header="X-Mailer", regexp=[[^\s*\QQQMail 2.x\E\s*$]]}},
      var8={{HeaderMatch, header="X-Mailer", regexp=[[^\s*\QMicrosoft Outlook Express 5.60.4801.1700\E\s*$]]}},
    },
    },
    Actions={
      {DoSetInfo, info="{Headers: A3171}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="A3169",
    Conditions={
      {check.body_size, max=30000},
      "CONTENT_TYPE_BOUNDARY_HEX_28",
      {check.from, value="no-reply@classroom.google.com"},
      "HEADERS_NOT_IN_REPLY",
      "HEADERS_NOT_LIST",
      "MAILER_MISSED",
      {Any,
      var1={{HeaderMatch, header="Subject", regexp=[[(?i)Whatsapp:\s*+\+\d]]}},
      var2={{HeaderMatch, header="Subject", regexp=[[(?i): "(?:[a-z]++\d|\d++[a-z])]]}},
    },
    },
    Actions={
      {DoSetInfo, info="{Headers: A3169}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="A3168",
    Conditions={
      "CONTENT_TYPE_BOUNDARY_DIG",
      "HEADERS_NOT_IN_REPLY",
      "HEADERS_NOT_LIST",
      "MSGID_SENSI_LETTERS_STRONG",
      {HeaderMatch, header="Message-ID", regexp=[[@smtpin\.rzone\.de>]]},
      {check.mime_headers_sequence, value="date:message-id:content-type:from:to:subject:"},
    },
    Actions={
      {DoSetInfo, info="{Headers: A3168}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="A3167_dosetph",
    Conditions={
      {HeaderMatch, header="X-Mailer", regexp=[[^\s*+phisher$]]},
    },
    Actions={
      {DoSetInfo, info="{Headers: A3167_dosetph}"},
      {DoRateAdd, value=100},
      {DoSetPhishing},
    },
  },
  {
    Id="A3166_vir",
    Conditions={
      {check.body_size, max=5000000, min=10000},
      {check.uniq_non_av_urls, max=10},
      "CONTENT_TYPE_BOUNDARY_DIG",
      "HEADERS_NOT_IN_REPLY",
      "HEADERS_NOT_LIST",
      "MAILER_OTHER",
      "MAILER_UNUSUAL_USER_AGENT",
      "MSGID_HEXADECIMAL_32_LOWCAPS",
      {check.mime_headers_sequence, value="content-type:subject:from:to:message-id:x-mailer:user-agent:date:"},
    },
    Actions={
      {DoSetInfo, info="{Headers: A3166_vir}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="A3166a_vir",
    Conditions={
      {check.body_size, max=5000000, min=300},
      {check.uniq_non_av_urls, max=10},
      "CONTENT_TYPE_BOUNDARY_DIG",
      "HEADERS_NOT_IN_REPLY",
      "HEADERS_NOT_LIST",
      "MAILER_OTHER",
      "MAILER_UNUSUAL_USER_AGENT",
      "MSGID_LOWHEX_8_4_4_4_12",
      {check.mime_headers_sequence, value="content-type:from:to:subject:date:message-id:x-mailer:user-agent:precedence:"},
    },
    Actions={
      {DoSetInfo, info="{Headers: A3166a_vir}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="A3164_dosetph",
    Conditions={
      {HeaderMatch, header="X-Mailer", regexp=[[^\s*+Coremail Copyright Tebie$]]},
      "HEADERS_NOT_IN_REPLY",
      "HEADERS_NOT_LIST",
      "MSGID_HEXADECIMAL_32_LOWCAPS",
      {check.boundary_type, value="no_boundary"},
    },
    Actions={
      {DoSetInfo, info="{Headers: A3164_dosetph}"},
      {DoRateAdd, value=100},
      {DoSetPhishing},
    },
  },
  {
    Id="A3163",
    Conditions={
      "DATE_LOCAL",
      "MSGID_LOWHEX_8_4_4_4_12",
      {HeaderMatch, header="Content-Type", regexp=[[boundary="[A-Za-z\d]{16}=_\?:"]]},
    },
    Actions={
      {DoSetInfo, info="{Headers: A3163}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="A3159",
    Conditions={
      "HEADERS_DOMAIN_FROM_NOT_MATCHES_SMTP",
      "HEADERS_NOT_IN_REPLY",
      "HEADERS_NOT_LIST",
      "MAILER_MISSED",
      "NO_DKIM",
      {check.from_domain, value="gmail.com"},
      "SMTP_NEW_DOMAIN_AVERAGE",
      {check.smtp_from_domain, regexp=[[^mk\.]]},
    },
    Actions={
      {DoSetInfo, info="{Headers: A3159}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="A3156_vir",
    Conditions={
      "HEADERS_NOT_IN_REPLY",
      "MAILER_MISSED",
      "MSGID_DATE_HEX32",
      {check.boundary_info, value="8,0,0,0,0"},
      {check.boundary_type, value="high_words_boundary"},
      {HeaderMatch, header="Message-ID", regexp=[[@bulkmail\.]]},
    },
    Actions={
      {DoSetInfo, info="{Headers: A3156_vir}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="A3154_vir",
    Conditions={
      "CONTENT_TYPE_BOUNDARY_NODEMAILER",
      "MSGID_LOWHEX_8_4_4_4_12",
      {Any,
      misc={"MISC_X_PRIORITY_HIGH"},
      mailer={"MAILER_MSMAIL_WITHOUT_MIMEOLE"},
    },
      {Any,
      seq1={{check.mime_headers_sequence, value="content-type:list-unsubscribe:from:to:message-id:date:subject:"}},
      seq2={{check.mime_headers_sequence, value="content-type:list-unsubscribe:from:to:subject:message-id:date:"}},
    },
    },
    Actions={
      {DoSetInfo, info="{Headers: A3154_vir}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="A3153_dosetph",
    Conditions={
      {HeaderMatch, header="X-Mailer", regexp=[[^\s*+VORTEX-S3NDER\b]]},
    },
    Actions={
      {DoSetInfo, info="{Headers: A3153_dosetph}"},
      {DoRateAdd, value=100},
      {DoSetPhishing},
    },
  },
  {
    Id="A3152_vir",
    Conditions={
      {HeaderMatch, header="List-Unsubscribe", regexp=[[@uhdengine\.com\?subject=]]},
    },
    Actions={
      {DoSetInfo, info="{Headers: A3152_vir}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="A3151",
    Conditions={
      "HEADERS_NOT_IN_REPLY",
      "HEADERS_NOT_LIST",
      "MAILER_MISSED",
      "MSGID_LOWCAPS_HEX_NOT_32_28_WITH_40",
      "HEADERS_DOMAIN_FROM_NOT_MATCHES_DOMAIN_REPLY_TO",
      "REPLY_TO_FREE_HOSTING",
      {Any,
      var1={{check.mime_headers_sequence, value="message-id:from:to:subject:date:content-type:content-transfer-encoding:"}},
      var2={{check.mime_headers_sequence, value="message-id:from:to:date:content-type:content-transfer-encoding:subject:"}},
    },
      {check.from_domain, regexp=[[\.ru$]]},
    },
    Actions={
      {DoSetInfo, info="{Headers: A3151}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="A3149",
    Conditions={
      {check.body_size, max=20000},
      "CONTENT_TEXT_PLAIN_OR_HTML",
      "FROM_RUS_LETTER",
      "HEADERS_DOMAIN_FROM_NOT_MATCHES_DOMAIN_REPLY_TO",
      "HEADERS_NOT_IN_REPLY",
      "HEADERS_NOT_LIST",
      "MAILER_MISSED",
      "MSGID_MISSED",
      {check.mime_headers_sequence, value="date:to:from:subject:content-type:content-transfer-encoding:"},
    },
    Actions={
      {DoSetInfo, info="{Headers: A3149}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="A3146",
    Conditions={
      "HEADERS_DOMAIN_FROM_NOT_MATCHES_DOMAIN_REPLY_TO",
      "HEADERS_NOT_IN_REPLY",
      "HEADERS_NOT_LIST",
      "TO_AND_CC_MISSED_OR_UNDISCLOSED",
      {check.from_domain, value="vologda.ru"},
    },
    Actions={
      {DoSetInfo, info="{Headers: A3146}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="A3145",
    Conditions={
      {check.body_size, max=7000000},
      "CONTENT_TYPE_BOUNDARY_WITHOUT_QUOT",
      "FROM_NO_REAL",
      "REPLY_TO_NO_REAL",
      "HEADERS_DOMAIN_FROM_NOT_MATCHES_DOMAIN_REPLY_TO",
      "REPLY_TO_FREE_HOSTING",
      "HEADERS_NOT_IN_REPLY",
      "HEADERS_NOT_LIST",
      "MAILER_MISSED",
      "MSGID_PROBABLE_AMSPAM",
      {check.msgid_domain, value="qcloudmail.com"},
    },
    Actions={
      {DoSetInfo, info="{Headers: A3145}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="A3142",
    Conditions={
      "CONTENT_TYPE_BOUNDARY_WRONGTIME",
      "HEADERS_NOT_IN_REPLY",
      "HEADERS_NOT_LIST",
      "MAILER_MISSED",
      {HeaderMatch, header="Message-ID", regexp=[[(?i)[@.]amazonses\.com>]]},
      {check.msgid_type, value="msgid_three_four"},
      {Any,
      seq1={{check.mime_headers_sequence, value="from:to:subject:date:message-id:content-type:feedback-id:"}},
      seq2={{check.mime_headers_sequence, value="from:to:date:message-id:content-type:feedback-id:subject:"}},
    },
    },
    Actions={
      {DoSetInfo, info="{Headers: A3142}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="A3139_vir",
    Conditions={
      {HeaderMatch, header="Content-Type", regexp=[[boundary="XYZ-\d{12}-ZYX"]]},
      "MSGID_DATE_HEX32",
    },
    Actions={
      {DoSetInfo, info="{Headers: A3139_vir}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="A3138",
    Conditions={
      {check.body_size, max=100000},
      "HEADERS_NOT_IN_REPLY",
      "HEADERS_NOT_LIST",
      "MAILER_MISSED",
      "CONTENT_TYPE_BOUNDARY_SWIFT",
      "HEADERS_DOMAIN_FROM_NOT_MATCHES_DOMAIN_REPLY_TO",
      "MSGID_LOWCAPS_HEX_40",
      "HEADERS_FAKE_REPLY_TO_USERNAME",
      "HEADERS_DOMAIN_FROM_NOT_MATCHES_SMTP",
      {check.from_domain, regexp=[[^[a-z]{2,3}\.[^.]++\.]]},
    },
    Actions={
      {DoSetInfo, info="{Headers: A3138}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="A3136",
    Conditions={
      {check.body_size, max=100000, min=700},
      {check.uniq_non_av_urls, min=1},
      "CONTENT_TEXT_PLAIN_OR_HTML",
      "HEADERS_NOT_IN_REPLY",
      {HeaderMatch, header="Message-ID", regexp=[[@(?:box\.com|bm64\.teo2\.com|Boutlook\.com)>|<[a-z]{16}-[a-z]{6}-[a-z]{6}-[a-z]{6}-[a-z]{6}@|<(?:CADWFe=)?\d\.(?:\d++\.){12}|<(?:[A-Za-z\d]{17}|\d{10})\.[a-z]++(?:[_.-][a-z]++)*+@]]},
      {Any,
      subj={"HEADERS_SUBJ_NEED_ENCODING"},
      bound={{check.boundary_info, value="27,0,0,1,4"},{check.boundary_type, value="high_words_boundary"}},
      c_type={"CONTENT_TYPE_INCORRECT_BIT_FOR_C_TRANSFER_ENCODING"},
    },
    },
    Actions={
      {DoSetInfo, info="{Headers: A3136}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="A3134",
    Conditions={
      {HeaderMatch, header="Content-Type", regexp=[[boundary="_=_an_[a-f\d]{8}_=_"]]},
      {HeaderMatch, header="Message-ID", regexp=[=[<(?!(?:[A-Z\d]++|[a-z\d]++)[@>])[A-Za-z\d]++={0,2}(?:\d++)?[@>]]=]},
      {Exception, header="Message-Id", regexp=[[<CA[A-Za-z\d_=+-]{49}@]]},
      {Exception, header="Message-ID", regexp=[[@ismtpd\d{4}[a-z\d]++\.sendgrid\.net>]]},
      {Exception, header="Message-ID", regexp=[[@www\.colorfulcolorful\.com>]]},
    },
    Actions={
      {DoSetInfo, info="{Headers: A3134}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="A3133_vir",
    Conditions={
      "CONTENT_TYPE_BOUNDARY_DIG",
      "MAILER_MSMAIL_WITHOUT_MIMEOLE",
      {HeaderMatch, header="Message-ID", regexp=[[<\d++-[a-f\d]{8}-[a-f\d]{20}-\d++-[a-f\d]++@]]},
    },
    Actions={
      {DoSetInfo, info="{Headers: A3133_vir}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="A3132",
    Conditions={
      {check.body_size, max=500000},
      {HeaderMatch, header="X-Mailer", regexp=[[\bZoho\s++Campaigns\b]]},
      {check.from_domain, regexp="energy"},
      {check.from_domain, regexp="price|tariff|busines|lead"},
    },
    Actions={
      {DoSetInfo, info="{Headers: A3132}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="A3131_vir",
    Conditions={
      {check.boundary_info, value="17,0,3,0,3"},
      {HeaderMatch, header="Message-ID", regexp=[[<\d{2}[A-Z]{2}-\d{7}@]]},
    },
    Actions={
      {DoSetInfo, info="{Headers: A3131_vir}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="A3128_vir",
    Conditions={
      {check.body_size, max=100000},
      {check.uniq_non_av_urls, max=2},
      "HEADERS_NOT_IN_REPLY",
      "HEADERS_NOT_LIST",
      "MAILER_MISSED",
      "MSGID_DATE_HEX32",
      {HeaderMatch, header="Message-ID", regexp=[[<\d{14}\.[A-F\d]{10}@documentos\d{2}[a-z]\.\w++\.[a-z]++>]]},
      {Any,
      b1={"CONTENT_TYPE_WITHOUT_C_TRANSFER_ENCODING"},
      b2={"CONTENT_TYPE_BOUNDARY_EQ_LOW_LINE"},
    },
    },
    Actions={
      {DoSetInfo, info="{Headers: A3128_vir}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="A3128a_vir",
    Conditions={
      {check.body_size, max=500000, min=1000},
      {check.uniq_non_av_urls, max=7, min=1},
      "HEADERS_NOT_IN_REPLY",
      "HEADERS_NOT_LIST",
      "MSGID_DATE_HEX32",
      {check.boundary_info, value="11,0,0,0,0"},
      {check.boundary_type, value="low_words_boundary"},
      {HeaderMatch, header="Message-ID", regexp=[[<\d{14}\.[A-F\d]{10}@]]},
      {check.mime_headers_sequence, value="from:to:subject:content-type:list-unsubscribe:message-id:date:"},
    },
    Actions={
      {DoSetInfo, info="{Headers: A3128a_vir}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="A3124",
    Conditions={
      {check.body_size, max=2000000},
      "CONTENT_MULTIPART_WITH_SINGLE_PART",
      "HEADERS_NOT_IN_REPLY",
      "HEADERS_NOT_LIST",
      "MAILER_MICROSOFT",
      {check.boundary_info, value="26,0,1,0,3"},
      {check.boundary_type, value="unknown"},
      {HeaderMatch, header="Message-Id", regexp=[[<\d{19}@]]},
    },
    Actions={
      {DoSetInfo, info="{Headers: A3124}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="A3123",
    Conditions={
      {check.body_size, max=50000, min=1000},
      "CONTENT_MIXED",
      "CONTENT_MIXED_OR_RELATED",
      "CONTENT_TYPE_BOUNDARY_DIG",
      "FROM_DOUBLE_ENG_NAME",
      {HeaderMatch, header="From", regexp="@smart"},
      {HeaderMatch, header="Message-ID", regexp=[[@smtpgw\.close\.com>]]},
    },
    Actions={
      {DoSetInfo, info="{Headers: A3123}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="A3122",
    Conditions={
      {check.body_size, max=500000},
      "CONTENT_TYPE_BOUNDARY_DIG",
      {check.from_domain, value="inoxmetall.ru"},
      {HeaderMatch, header="X-Mailer", regexp="YandexSender"},
    },
    Actions={
      {DoSetInfo, info="{Headers: A3122}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="A3119",
    Conditions={
      "FROM_MAIL",
      "HEADERS_DOMAIN_FROM_NOT_MATCHES_DOMAIN_REPLY_TO",
      "REPLY_TO_CN_FREE_HOSTING",
      "HEADERS_FAKE_MS_MAILER",
      "HEADERS_NOT_IN_REPLY",
      "HEADERS_NOT_LIST",
      "MAILER_OE",
    },
    Actions={
      {DoSetInfo, info="{Headers: A3119}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="A3118",
    Conditions={
      {check.body_size, max=20000},
      "HEADERS_NOT_IN_REPLY",
      "HEADERS_NOT_LIST",
      "MAILER_MISSED",
      "MSGID_DATE_HEX32",
      {HeaderMatch, header="Message-ID", regexp=[[<\d{14}\.[A-F\d]{16}@]]},
      "HEADERS_DOMAIN_FROM_NOT_MATCHES_DOMAIN_REPLY_TO",
      "FROM_NOT_SPACE_LT",
    },
    Actions={
      {DoSetInfo, info="{Headers: A3118}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="A3117",
    Conditions={
      {check.body_size, max=150000, min=200},
      {check.uniq_non_av_urls, max=15, min=1},
      "CONTENT_TEXT_PLAIN_OR_HTML",
      "CONTENT_TYPE_INCORRECT_BIT_FOR_C_TRANSFER_ENCODING",
      "HEADERS_NOT_IN_REPLY",
      "HEADERS_NOT_LIST",
      {check.mime_headers_sequence, value="from:subject:to:content-transfer-encoding:content-type:date:"},
    },
    Actions={
      {DoSetInfo, info="{Headers: A3117}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="A3113",
    Conditions={
      "CONTENT_TEXT_PLAIN_OR_HTML",
      {check.mime_headers_sequence, value="from:to:subject:message-id:x-mailer:date:content-type:content-transfer-encoding:"},
      {HeaderMatch, header="X-Mailer", regexp=[[QQMail 2\.x]]},
    },
    Actions={
      {DoSetInfo, info="{Headers: A3113}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="A3111",
    Conditions={
      {check.body_size, max=50000},
      "HEADERS_NOT_IN_REPLY",
      "HEADERS_NOT_LIST",
      "MAILER_MISSED",
      {check.msgid_type, value="msgid_three_four"},
      {Any,
      hdr1={{HeaderMatch, header="Content-Disposition", regexp=[[(?i)\.svg\b]]}},
      hdr2={{HeaderMatch, header="Content-Type", regexp=[[(?i)\.svg\b]]}},
    },
    },
    Actions={
      {DoSetInfo, info="{Headers: A3111}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="A3110",
    Conditions={
      {check.body_size, max=500000},
      "HEADERS_NOT_IN_REPLY",
      "HEADERS_NOT_LIST",
      "HEADERS_TO_IN_SUBJ",
      {HeaderMatch, header="X-Mailer", regexp=[[\bEhooPost\b]]},
      {Any,
      var1={{check.from_domain, value="chsi.com"}},
      var2={{HeaderMatch, header="From", regexp=[[\bchsi\.com\b]]}},
    },
    },
    Actions={
      {DoSetInfo, info="{Headers: A3110}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="A3107_vir",
    Conditions={
      {check.body_size, min=5000},
      {check.boundary_info, value="46,0,0,3,0"},
      {check.boundary_type, value="low_words_boundary"},
      "MAILER_MISSED",
      "MSGID_OE",
      {check.mime_headers_sequence, value="content-type:from:to:subject:date:message-id:"},
    },
    Actions={
      {DoSetInfo, info="{Headers: A3107_vir}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="A3103_vir",
    Conditions={
      "MSGID_DATE_HEX32",
      {HeaderMatch, header="Message-ID", regexp=[[@helo\.granlangostino\.net>]]},
    },
    Actions={
      {DoSetInfo, info="{Headers: A3103_vir}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="A3101",
    Conditions={
      {check.body_size, max=5000},
      "CONTENT_TEXT_PLAIN_OR_HTML",
      "HEADERS_DOMAIN_FROM_NOT_MATCHES_DOMAIN_REPLY_TO",
      "HEADERS_FAKE_REPLY_TO_USERNAME",
      "HEADERS_NOT_IN_REPLY",
      "HEADERS_NOT_LIST",
      "MAILER_MISSED",
      "MISC_X_PRIORITY_HIGH",
      "MSGID_LOWCAPS_HEX_NOT_32_28_WITH_40",
      {check.boundary_info, value="0,0,0,0,0"},
      {Any,
      seq1={{check.mime_headers_sequence, value="message-id:from:to:subject:date:content-type:content-transfer-encoding:"}},
      seq2={{check.mime_headers_sequence, value="message-id:from:to:date:content-type:content-transfer-encoding:subject:"}},
    },
    },
    Actions={
      {DoSetInfo, info="{Headers: A3101}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="A3100",
    Conditions={
      {check.body_size, max=2000000, min=600},
      {check.uniq_non_av_urls, min=1},
      "CONTENT_TEXT_PLAIN_OR_HTML",
      "HEADERS_NOT_IN_REPLY",
      "HEADERS_NOT_LIST",
      "MAILER_MISSED",
      "MSGID_LIKE_APPLE",
      "TO_AND_CC_MISSED_OR_UNDISCLOSED",
      {check.mime_headers_sequence, value="message-id:from:to:subject:date:content-type:content-transfer-encoding:"},
    },
    Actions={
      {DoSetInfo, info="{Headers: A3100}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="A3091",
    Conditions={
      "CONTENT_TYPE_BOUNDARY_HEX_NOT_32_28",
      "HEADERS_NOT_IN_REPLY",
      "HEADERS_NOT_LIST",
      "MAILER_OTHER",
      "MAILER_SINGLE_LOWCAPS_WORD",
      "MSGID_LOWCAPS_HEX_NOT_32_28_WITH_40",
    },
    Actions={
      {DoSetInfo, info="{Headers: A3091}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="A3089",
    Conditions={
      {check.body_size, max=700000, min=500},
      "CONTENT_MIXED_OR_RELATED",
      "CONTENT_TYPE_BOUNDARY_DIG",
      "HEADERS_NOT_IN_REPLY",
      "HEADERS_NOT_LIST",
      "MAILER_MISSED",
      "MSGID_LOWHEX_8_4_4_4_12",
      "MSGID_SIMPLE",
      {Any,
      seq1={{check.mime_headers_sequence, value="message-id:feedback-id:date:content-type:from:to:subject:list-unsubscribe:"}},
      seq2={{check.mime_headers_sequence, value="message-id:feedback-id:date:content-type:from:to:list-unsubscribe:subject:"}},
    },
    },
    Actions={
      {DoSetInfo, info="{Headers: A3089}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="A3085",
    Conditions={
      {check.body_size, max=200000},
      "CONTENT_TYPE_BOUNDARY_WRONGTIME",
      "HEADERS_NOT_IN_REPLY",
      "HEADERS_NOT_LIST",
      "MAILER_MISSED",
      "MSGID_HEXADECIMAL_32_LOWCAPS",
      {check.mime_headers_sequence, regexp="precedence:feedback-id:"},
      {check.msgid_domain, regexp=[[^192\.168\.\d++\.\d++$]]},
    },
    Actions={
      {DoSetInfo, info="{Headers: A3085}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="A3080",
    Conditions={
      {check.body_size, max=50000},
      {check.uniq_non_av_urls, max=10},
      "CONTENT_TEXT_PLAIN_OR_HTML",
      "HEADERS_NOT_IN_REPLY",
      "MAILER_MISSED",
      "MSGID_START_DATE",
      {HeaderMatch, header="Message-Id", regexp=[[\.qmail@cloudhost-\d++\.[^.]++\.nxcli\.net>]]},
      {Any,
      from={{check.from_domain, regexp=[[^(?:[a-z\d]++-){1,3}[a-z\d]++\.[a-z]++$]]},"REPLY_TO_NO_REAL"},
      c_type={"CONTENT_TYPE_INCORRECT_BIT_FOR_C_TRANSFER_ENCODING"},
    },
    },
    Actions={
      {DoSetInfo, info="{Headers: A3080}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="A3078",
    Conditions={
      {check.body_size, max=500000},
      "HEADERS_NOT_IN_REPLY",
      "MAILER_MISSED",
      {check.msgid_domain, value="WIN-LIVFRVQFMKO"},
    },
    Actions={
      {DoSetInfo, info="{Headers: A3078}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="A3076",
    Conditions={
      {check.body_size, max=1000000},
      "FROM_MAIL",
      "HEADERS_FAKE_MS_MAILER",
      "HEADERS_NOT_IN_REPLY",
      "HEADERS_NOT_LIST",
      "MAILER_OFFICE_OUTLOOK",
      {HeaderMatch, header="Message-Id", regexp=[[<\d{19}@]]},
    },
    Actions={
      {DoSetInfo, info="{Headers: A3076}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="A3075_vir",
    Conditions={
      "MAILER_MISSED",
      "MSGID_LOWHEX_8_4_4_4_12",
      {HeaderMatch, header="Message-Id", regexp=[[@(?![a-z\d]+mta[a-z\d]++\.)[a-z\d]++\.xt\.local>]]},
    },
    Actions={
      {DoSetInfo, info="{Headers: A3075_vir}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="A3074",
    Conditions={
      {check.body_size, max=2000000},
      "HEADERS_NOT_IN_REPLY",
      "HEADERS_NOT_LIST",
      "MAILER_FOXMAIL",
      "MSGID_SENSI_LETTERS_STRONG",
      "MSGID_WITHOUT_ANGLED_BRACKETS",
      "REPLY_TO_MISSED",
      {HeaderMatch, header="Message-ID", regexp=[[^\s*mis_]]},
    },
    Actions={
      {DoSetInfo, info="{Headers: A3074}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="A3073",
    Conditions={
      "MAILER_APPLE_MAIL",
      "MSGID_SENSI_LETTERS_ONE_WORD",
      {check.msgid_domain, value="localhost"},
    },
    Actions={
      {DoSetInfo, info="{Headers: A3073}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="A3071",
    Conditions={
      "MSGID_DATE_HEX32",
      {HeaderMatch, header="X-Mailer", regexp=[[\bOutlook/91\.8\.0\b]]},
    },
    Actions={
      {DoSetInfo, info="{Headers: A3071}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="A3070",
    Conditions={
      {HeaderMatch, header="Message-ID", regexp=[[<[A-Za-z]{7}\.\d{5}\.\d{3}\.[A-Za-z\d]++-(?:[A-Za-z\d=]++|\[email\_b64\])@]]},
    },
    Actions={
      {DoSetInfo, info="{Headers: A3070}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="A3066_vir",
    Conditions={
      "CONTENT_TYPE_BOUNDARY_EQ_LOW_LINE",
      "HEADERS_FAKE_MS_MAILER",
      "MSGID_HEXADECIMAL_24_10",
      {HeaderMatch, header="X-Mailer", regexp="(?i)Microsoft (?:Office )?Outlook, Build"},
    },
    Actions={
      {DoSetInfo, info="{Headers: A3066_vir}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="A3064",
    Conditions={
      {check.body_size, max=1200},
      "CONTENT_PLAIN",
      "FROM_CONTAINS_URL",
      {Exception, header="From", regexp=[[\btmk-group\.com\b]]},
      {Any,
      php={"MAILER_PHP"},
      from1={{HeaderMatch, header="From", regexp=[[\s[А-Яа-яЁё\s!?,.-]{40}]]}},
    },
    },
    Actions={
      {DoSetInfo, info="{Headers: A3064}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="A3063",
    Conditions={
      {Any,
      c1={{HeaderMatch, header="Subject", regexp=[[(?i)\bYou get a new smtp\b]]},"MAILER_FOXMAIL"},
      c2={{HeaderMatch, header="Subject", regexp=[[(?i)\bnew SMTP from MadCat checker\b]]},{HeaderMatch, header="X-Mailer", regexp=[[\bMicrosoft Office Outlook, Build 10\.0\.5610\b]]}},
      c3={{HeaderMatch, header="Subject", regexp=[[\bid [A-Z0-9]++ test result\b]]},{HeaderMatch, header="X-Mailer", regexp=[[\bMicrosoft Office Outlook, Build 17.551210\b]]}},
      c4={{HeaderMatch, header="Subject", regexp=[[(?i)\bMailRip (?:Test Result|Verification|Inbox Test|Email Test|Auto-Email)]]}},
    },
    },
    Actions={
      {DoSetInfo, info="{Headers: A3063}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="A3061",
    Conditions={
      "CONTENT_PLAIN",
      {Any,
      cd_r={{HeaderMatch, header="Content-Description", regexp=[[\bMail message body\b]]},"HEADERS_DOMAIN_FROM_NOT_MATCHES_DOMAIN_REPLY_TO"},
      seq1={{check.mime_headers_sequence, value="content-type:content-transfer-encoding:content-description:subject:to:from:date:"}},
      seq2={{check.mime_headers_sequence, value="content-type:content-transfer-encoding:content-description:subject:to:from:date:message-id:"}},
      seq3={{check.mime_headers_sequence, value="message-id:content-type:content-transfer-encoding:content-description:subject:to:from:date:"}},
    },
    },
    Actions={
      {DoSetInfo, info="{Headers: A3061}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="A3059",
    Conditions={
      {check.body_size, max=200000},
      "HEADERS_NOT_IN_REPLY",
      "HEADERS_NOT_LIST",
      "MSGID_DATE_HEX32",
      "SUBJECT_EMPTY",
      "SUBJECT_WITH_FWD_OR_RE",
      {Any,
      c1={{check.mime_headers_sequence, value="from:to:subject:content-type:content-transfer-encoding:message-id:date:"}},
      c2={{check.mime_headers_sequence, value="from:to:subject:x-mailer:content-type:content-transfer-encoding:message-id:date:"}},
      c3={{check.mime_headers_sequence, value="from:to:subject:date:message-id:content-type:"}},
    },
    },
    Actions={
      {DoSetInfo, info="{Headers: A3059}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="A3058_vir",
    Conditions={
      "HEADERS_NOT_IN_REPLY",
      "HEADERS_NOT_LIST",
      "MAILER_MISSED",
      "MSGID_SIMPLE",
      "TEMPLATE_SENDGRID_EMAIL_SERVICE_PATTERN",
      {check.from_domain, value="mail.com"},
      {check.mime_headers_sequence, regexp=":list-unsubscribe:"},
    },
    Actions={
      {DoSetInfo, info="{Headers: A3058_vir}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="A3056",
    Conditions={
      {check.body_size, max=800000},
      "MAILER_PHP",
      "MSGID_SENSI_LETTERS_ONE_WORD",
      {HeaderMatch, header="Message-ID", regexp=[[@cs-\d++-default>]]},
    },
    Actions={
      {DoSetInfo, info="{Headers: A3056}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="A3051",
    Conditions={
      "HEADERS_NOT_IN_REPLY",
      "HEADERS_NOT_LIST",
      "MAILER_MISSED",
      {check.boundary_info, value="36,0,12,0,0"},
      {check.boundary_type, value="high_hex_boundary"},
      {HeaderMatch, header="Message-Id", regexp="<[A-Za-z0-9]{6}-[A-Za-z0-9]{6}-[A-Za-z0-9]{2}@"},
    },
    Actions={
      {DoSetInfo, info="{Headers: A3051}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="A3043",
    Conditions={
      {check.body_size, max=200000},
      "HEADERS_DOMAIN_FROM_NOT_MATCHES_DOMAIN_REPLY_TO",
      "HEADERS_NOT_IN_REPLY",
      "HEADERS_NOT_LIST",
      "MAILER_MISSED",
      "REPLY_TO_NO_REAL",
      {check.mime_headers_sequence, regexp="^from:"},
      {HeaderMatch, header="X-Library", regexp=[[\bIndy\s++\d]]},
      {Any,
      h={"CONTENT_HTML_WITHOUT_SEMICOLON"},
      t={"CONTENT_PLAIN_WITHOUT_SEMICOLON"},
    },
    },
    Actions={
      {DoSetInfo, info="{Headers: A3043}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="A3042",
    Conditions={
      {check.body_size, max=300000},
      "HEADERS_NOT_IN_REPLY",
      "HEADERS_NOT_LIST",
      "MAILER_PHP",
      "MSGID_SENSI_LETTERS_ONE_WORD",
      "REPLY_TO_MISSED",
      {check.msgid_domain, value="mail-serve.hagro.cn"},
    },
    Actions={
      {DoSetInfo, info="{Headers: A3042}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="A3040",
    Conditions={
      "CONTENT_MIXED_OR_RELATED",
      "CONTENT_TYPE_BOUNDARY_MS",
      "HEADERS_NOT_LIST",
      "MAILER_OFFICE_OUTLOOK",
      "MSGID_SENSI_LETTERS",
      "REPLY_TO_MISSED",
      {HeaderMatch, header="Message-ID", regexp="<!&!AAAAA"},
      {Any,
      var1={{check.from_domain, value="forums-awards.ru"}},
      var2={{check.from_domain, value="sp-event.ru.ru"}},
    },
    },
    Actions={
      {DoSetInfo, info="{Headers: A3040}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="A3038",
    Conditions={
      "MAILER_SEEMS_FAKE",
      {HeaderMatch, header="X-Mailer", regexp=[[^\s*+notpatv]]},
    },
    Actions={
      {DoSetInfo, info="{Headers: A3038}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="A3037",
    Conditions={
      {check.body_size, max=200000},
      "CONTENT_ALTERNATIVE",
      "CONTENT_TYPE_BOUNDARY_EQ_LOW_LINE",
      "HEADERS_NOT_IN_REPLY",
      "HEADERS_NOT_LIST",
      "MAILER_MISSED",
      {check.from_domain, value="yandex.ru"},
      {check.boundary_info, value="34,0,0,1,1"},
    },
    Actions={
      {DoSetInfo, info="{Headers: A3037}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="A3036_vir",
    Conditions={
      {check.body_size, min=5000},
      "CONTENT_TYPE_BOUNDARY_HEX_32_WITH_EQ",
      "HEADERS_NOT_LIST",
      "MSGID_SENSI_LETTERS_STRONG",
      {HeaderMatch, header="Message-ID", regexp=[[<5bIT3\.[a-f\d]++\.[a-f\d]++@]]},
    },
    Actions={
      {DoSetInfo, info="{Headers: A3036_vir}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="A3033_vir",
    Conditions={
      {check.body_size, max=3000000, min=1000},
      "CONTENT_ALTERNATIVE",
      "HEADERS_NOT_IN_REPLY",
      "HEADERS_NOT_LIST",
      "MAILER_MISSED",
      "MSGID_0_0_0",
      {check.mime_headers_sequence, value="from:to:subject:date:list-unsubscribe:content-type:message-id:"},
      {check.boundary_info, value="32,0,0,0,0"},
      {check.boundary_type, value="high_hex_boundary"},
    },
    Actions={
      {DoSetInfo, info="{Headers: A3033_vir}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="A3030",
    Conditions={
      {check.body_size, max=1000000},
      "CONTENT_ALTERNATIVE",
      "HEADERS_NOT_IN_REPLY",
      "MAILER_MISSED",
      "HEADERS_DOMAIN_FROM_NOT_MATCHES_SMTP",
      {check.boundary_info, value="60,0,0,0,0"},
      {check.boundary_type, value="low_hex_boundary"},
      {check.msgid_type, value="msgid_start_date"},
      {check.msgid_domain, value="mail.zonmfei.com"},
    },
    Actions={
      {DoSetInfo, info="{Headers: A3030}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="A3028_vir",
    Conditions={
      {check.body_size, min=1000},
      {check.uniq_non_av_urls, max=5},
      "HEADERS_NOT_IN_REPLY",
      "HEADERS_NOT_LIST",
      "MAILER_OTHER",
      "SUBJECT_RUS_LETTER",
      {HeaderMatch, header="Message-ID", regexp=[[<\d{19}\.\d++\.\d++@ip(?:-\d{1,3}){4}>]]},
    },
    Actions={
      {DoSetInfo, info="{Headers: A3028_vir}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="A3014",
    Conditions={
      {check.boundary_info, value="41,1,4,4,1"},
      {check.boundary_type, value="outlook_boundary"},
      {check.mime_headers_sequence, value="from:to:subject:message-id:date:content-type:"},
      {check.mailer_type, value="none"},
      {check.msgid_type, value="msgid_all_low_hex"},
      {check.useragent_type, value="none"},
      {HasHeader, header="X-Mailer", negative=true},
      "MSGID_HEXADECIMAL_32_LOWCAPS",
    },
    Actions={
      {DoSetInfo, info="{Headers: A3014}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="A3011",
    Conditions={
      "MSGID_UNUSUAL_7_6_2",
    },
    Actions={
      {DoSetInfo, info="{Headers: A3011}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="A3010",
    Conditions={
      {check.body_size, min=1000},
      "FROM_FORMAL_NAME_IN_EMAIL",
      "FROM_OTHER_MAIL_DOMAIN_USED_AS_NAME",
      "HEADERS_DOMAIN_FROM_NOT_MATCHES_DOMAIN_REPLY_TO",
      "HEADERS_NOT_IN_REPLY",
      "MAILER_MISSED",
      "REPLY_TO_NO_REAL",
      "TO_QUOT_QUOT",
      {check.boundary_info, value="51,0,6,2,3"},
      {check.msgid_type, value="msgid_double_hex_start"},
      {check.msgid_domain, regexp=[[\.sparkpost$]]},
      {check.from_domain, regexp="^mail"},
    },
    Actions={
      {DoSetInfo, info="{Headers: A3010}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="A3009",
    Conditions={
      {check.body_size, max=100000},
      "HEADERS_DOMAIN_FROM_NOT_MATCHES_DOMAIN_REPLY_TO",
      "HEADERS_NOT_IN_REPLY",
      "HEADERS_NOT_LIST",
      "MAILER_MISSED",
      "NO_DKIM",
      "REPLY_TO_CN_FREE_HOSTING",
      "REPLY_TO_NO_REAL",
      {HeaderMatch, header="Message-ID", regexp=[[<(?![A-F\d]++\.[A-F\d]++@)[A-Z\d]{12,13}\.[A-Z\d]{12,13}@]]},
    },
    Actions={
      {DoSetInfo, info="{Headers: A3009}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="A3008",
    Conditions={
      {check.body_size, max=100000},
      "CONTENT_TYPE_BOUNDARY_EQ_LOW_LINE",
      "HEADERS_NOT_IN_REPLY",
      "HEADERS_NOT_LIST",
      "NO_DKIM",
      "SUBJECT_RUS_LETTER",
      {check.boundary_info, value="34,0,0,1,1"},
      {check.msgid_domain, regexp=[[\bicoremail\.net$]]},
    },
    Actions={
      {DoSetInfo, info="{Headers: A3008}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="A3003",
    Conditions={
      "CONTENT_ALTERNATIVE",
      "CONTENT_TYPE_BOUNDARY_WITHOUT_QUOT",
      "HEADERS_NOT_IN_REPLY",
      "MSGID_HEXADECIMAL_32_LOWCAPS",
      {check.boundary_info, value="60,0,0,0,0"},
      {HasHeader, header="X-Mailer"},
      {HasHeader, header="User-Agent"},
    },
    Actions={
      {DoSetInfo, info="{Headers: A3003}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="A3002",
    Conditions={
      {check.body_size, max=100000, min=100},
      {check.uniq_non_av_urls, max=50, min=1},
      "SUBJECT_WITH_URL",
      {Any,
      subj1={"SUBJECT_MONEY_RU"},
      subj2={"SUBJECT_MONEY_ENG"},
    },
      {HeaderMatch, header="subject", regexp=[[\.blogspot\.]]},
    },
    Actions={
      {DoSetInfo, info="{Headers: A3002}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="A3002a",
    Conditions={
      {check.body_size, max=100000, min=100},
      {check.uniq_non_av_urls, max=50, min=1},
      {HeaderMatch, header="To", regexp=[[(?i)(?:https?://w*\.?|www\.|&login=)[a-z]{4,7}\.blogspot\.[a-z!.]+/?(?:$|[\s%])]]},
    },
    Actions={
      {DoSetInfo, info="{Headers: A3002a}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="A3000",
    Conditions={
      {check.body_size, max=50000},
      {check.uniq_non_av_urls, max=10, min=1},
      "CONTENT_TYPE_BOUNDARY_WRONGTIME",
      "FROM_MAIL_FREE_HOSTING",
      "HEADERS_NOT_IN_REPLY",
      "HEADERS_NOT_LIST",
      "MAILER_OTHER",
      {check.boundary_info, value="41,1,4,4,1"},
      {check.boundary_type, value="outlook_boundary"},
      {check.msgid_type, value="msgid_non_hex_high"},
    },
    Actions={
      {DoSetInfo, info="{Headers: A3000}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="A2997",
    Conditions={
      {HeaderMatch, header="List-Unsubscribe", regexp=[[<mailto:amosmol\d*+@(?:gmail\.com|mail\.ru)\b]]},
    },
    Actions={
      {DoSetInfo, info="{Headers: A2997}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="A2996",
    Conditions={
      {check.body_size, max=1500000},
      "FROM_RUS_LETTER",
      "HEADERS_DOMAIN_FROM_NOT_MATCHES_DOMAIN_REPLY_TO",
      "HEADERS_NOT_IN_REPLY",
      "HEADERS_NOT_LIST",
      "MAILER_MISSED",
      "MSGID_LOWCAPS_HEX_NOT_32_28_WITH_40",
      {Any,
      fake={"HEADERS_FAKE_REPLY_TO_USERNAME"},
      mix1={"SUBJECT_HAS_MIXED_LETTERS"},
      mix2={"FROM_HAS_MIXED_LETTERS"},
    },
      {Any,
      hdr1={{check.mime_headers_sequence, regexp="^message-id:from:to:subject:date:content-type:list-unsubscribe:(?:subject:)?$"}},
      hdr2={{check.mime_headers_sequence, value="message-id:from:to:subject:date:content-type:content-transfer-encoding:"}},
      hdr3={{check.mime_headers_sequence, value="message-id:from:to:date:content-type:list-unsubscribe:subject:"}},
      reply={"REPLY_TO_FREE_HOSTING"},
    },
    },
    Actions={
      {DoSetInfo, info="{Headers: A2996}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="A2995",
    Conditions={
      {check.body_size, max=10000},
      {check.uniq_non_av_urls, max=5},
      "CONTENT_TEXT_PLAIN_OR_HTML",
      "HEADERS_DOMAIN_FROM_NOT_MATCHES_DOMAIN_REPLY_TO",
      "HEADERS_NOT_IN_REPLY",
      "HEADERS_NOT_LIST",
      "MAILER_MISSED",
      {check.mime_headers_sequence, value="content-type:content-transfer-encoding:content-description:subject:to:from:date:message-id:"},
      {Any,
      msgid1={"MSGID_DATE_HEX32"},
      msgid2={"MSGID_HEXADECIMAL_32_LOWCAPS"},
    },
    },
    Actions={
      {DoSetInfo, info="{Headers: A2995}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="A2993",
    Conditions={
      {check.body_size, max=10000},
      {HeaderMatch, header="X-Mailer", regexp=[[Foxmail 7, 2, 5, 140\[cn]]},
      {check.mime_headers_sequence, value="message-id:from:to:subject:date:content-type:x-mailer:"},
      {check.msgid_type, value="msgid_start_date"},
    },
    Actions={
      {DoSetInfo, info="{Headers: A2993}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="A2992_vir",
    Conditions={
      {check.body_size, max=100000, min=700},
      "CONTENT_TEXT_PLAIN_OR_HTML",
      "HEADERS_NOT_IN_REPLY",
      "HEADERS_NOT_LIST",
      "MAILER_MISSED",
      "MSGID_DATE_HEX32",
      {check.mime_headers_sequence, value="from:to:subject:date:message-id:list-unsubscribe:organization:content-type:content-transfer-encoding:"},
    },
    Actions={
      {DoSetInfo, info="{Headers: A2992_vir}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="A2988_vir",
    Conditions={
      "CONTENT_TYPE_BOUNDARY_DIG",
      "HEADERS_NOT_IN_REPLY",
      "HEADERS_NOT_LIST",
      "MAILER_MISSED",
      "MSGID_0_0_0",
      {HasHeader, header="List-Unsubscribe", negative=true},
      {HasHeader, header="Feedback-ID", negative=true},
    },
    Actions={
      {DoSetInfo, info="{Headers: A2988_vir}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="A2986",
    Conditions={
      {HeaderMatch, header="X-Mailer", regexp=[[Foxmail 4\.1 \[cn]]},
    },
    Actions={
      {DoSetInfo, info="{Headers: A2986}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="A2985",
    Conditions={
      {HeaderMatch, header="Message-Id", regexp=[[<\d++_\d++_XTransfer@]]},
    },
    Actions={
      {DoSetInfo, info="{Headers: A2985}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="A2984",
    Conditions={
      {check.body_size, max=10000},
      "HEADERS_DOMAIN_FROM_NOT_MATCHES_SMTP",
      "CONTENT_TYPE_BOUNDARY_SWIFT",
      "FROM_MAIL_FREE_HOSTING",
      "HEADERS_NOT_IN_REPLY",
      "MAILER_MISSED",
      "MAILER_PHP_SWIFT",
      "MSGID_HEXADECIMAL_32_LOWCAPS",
    },
    Actions={
      {DoSetInfo, info="{Headers: A2984}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="A2982",
    Conditions={
      "MAILER_OTHER",
      {HeaderMatch, header="X-Mailer", regexp=[[^\s*+[A-Za-z\d]{5}\s*+$]]},
      {HeaderMatch, header="Content-Type", regexp=[[boundary=-_-_\d{6}_-_[a-z\d]{17}__________\d{6}__________[a-z]{10}\s*$]]},
    },
    Actions={
      {DoSetInfo, info="{Headers: A2982}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="A2980_vir",
    Conditions={
      "CONTENT_TYPE_BOUNDARY_10_MASH",
      "HEADERS_NOT_IN_REPLY",
      "HEADERS_NOT_LIST",
      "MAILER_MISSED",
      "MSGID_E1",
    },
    Actions={
      {DoSetInfo, info="{Headers: A2980_vir}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="A2973_vir",
    Conditions={
      "MSGID_SENSI_LETTERS_ONE_WORD",
      {HeaderMatch, header="X-Mailer", regexp=[[^\s*+&#10006;&#65039;1&#2039;1\.3\.3\.7&#2039;&#2039;\s*+$]]},
    },
    Actions={
      {DoSetInfo, info="{Headers: A2973_vir}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="A2972_vir",
    Conditions={
      {check.body_size, max=500000, min=5000},
      "CONTENT_MIXED_OR_RELATED",
      "CONTENT_TYPE_BOUNDARY_HEX_NOT_32_28",
      "HEADERS_NOT_IN_REPLY",
      "HEADERS_NOT_LIST",
      "MAILER_MISSED",
      "MSGID_LOWHEX_8_4_4_4_12",
      "TO_EMPTY",
    },
    Actions={
      {DoSetInfo, info="{Headers: A2972_vir}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="A2970",
    Conditions={
      {check.body_size, max=2000000},
      "CONTENT_TYPE_BOUNDARY_DIG",
      "HEADERS_NOT_IN_REPLY",
      "HEADERS_NOT_LIST",
      {HeaderMatch, header="X-Mailer", regexp=[[\bApple\b]]},
      "MSGID_DATE_HEX32",
    },
    Actions={
      {DoSetInfo, info="{Headers: A2970}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="A2969_vir",
    Conditions={
      {check.body_size, max=10000, min=1000},
      {check.uniq_non_av_urls, max=3, min=1},
      "CONTENT_TEXT_PLAIN_OR_HTML",
      "CONTENT_TYPE_INCORRECT_BIT_FOR_C_TRANSFER_ENCODING",
      "CONTENT_TYPE_WITHOUT_C_TRANSFER_ENCODING",
      "HEADERS_NOT_IN_REPLY",
      "HEADERS_NOT_LIST",
      "MSGID_HEXADECIMAL_32_LOWCAPS",
      {HeaderMatch, header="X-Mailer", regexp=[[PHPMailer 5\.2\.16]]},
      {HeaderMatch, header="Message-ID", regexp=[[@(?:\d{1,3}\.){3}\d{1,3}>]]},
    },
    Actions={
      {DoSetInfo, info="{Headers: A2969_vir}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="A2968",
    Conditions={
      {check.body_size, max=200000},
      "HEADERS_FAKE_MS_MAILER",
      {check.from_domain, value="hotmail.com"},
      {HeaderMatch, header="X-Mailer", regexp=[[Microsoft Outlook IMO, Build 9\.0\.2416 \(9\.0\.2911\.0\)]]},
    },
    Actions={
      {DoSetInfo, info="{Headers: A2968}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="A2967",
    Conditions={
      "HEADERS_DOMAIN_FROM_NOT_MATCHES_SMTP",
      "FROM_MAIL_CHINESE_FREE_HOSTING",
      "FROM_REAL_NAME_MATCHES_EMAIL",
      "HEADERS_NOT_IN_REPLY",
      "HEADERS_NOT_LIST",
      "MAILER_MISSED",
      "REPLY_TO_MISSED",
      {HeaderMatch, header="Message-Id", regexp=[[<\d++(?:\.\d++){2,3}@]]},
      {Any,
      to1={"TO_AUTOGENERATED_REAL_NAME"},
      seq1={{check.mime_headers_sequence, value="date:from:to:message-id:content-type:subject:"}},
      seq2={{check.mime_headers_sequence, value="date:from:to:message-id:subject:content-type:"}},
    },
    },
    Actions={
      {DoSetInfo, info="{Headers: A2967}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="A2960",
    Conditions={
      {check.body_size, max=5000},
      {check.uniq_non_av_urls, value=0},
      "CONTENT_TYPE_BOUNDARY_HEX_NOT_32_28",
      "HEADERS_FAKE_REPLY_TO_USERNAME",
      "HEADERS_NOT_IN_REPLY",
      "HEADERS_NOT_LIST",
      "MAILER_MISSED",
      "MSGID_LOWCAPS_HEX_NOT_32_28_WITH_40",
      "TO_AND_CC_MISSED_OR_UNDISCLOSED",
    },
    Actions={
      {DoSetInfo, info="{Headers: A2960}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="A2955_vir",
    Conditions={
      {check.body_size, max=10000, min=1000},
      "CONTENT_MIXED_OR_RELATED",
      "CONTENT_TYPE_BOUNDARY_HEX_32_WITH_EQ",
      "HEADERS_NOT_IN_REPLY",
      "HEADERS_NOT_LIST",
      "MSGID_HEXADECIMAL_32_LOWCAPS",
      {HeaderMatch, header="User-Agent", regexp="Roundcube Webmail"},
      {HeaderMatch, header="From", regexp=[[\.temporary\.link\b]]},
    },
    Actions={
      {DoSetInfo, info="{Headers: A2955_vir}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="A2954",
    Conditions={
      {check.body_size, max=500000},
      "HEADERS_NOT_IN_REPLY",
      "HEADERS_NOT_LIST",
      "MAILER_MISSED",
      "MSGID_SENSI_LETTERS_ONE_WORD",
      {HeaderMatch, header="Message-Id", regexp=[[@[a-f\d]{20,}>]]},
      {HeaderMatch, header="Content-Type", regexp=[[boundary="?b1_(?![a-f\d]{32})[a-zA-Z\d]{40}]]},
      {check.mime_headers_sequence, value="date:to:from:subject:message-id:content-type:"},
    },
    Actions={
      {DoSetInfo, info="{Headers: A2954}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="A2953",
    Conditions={
      {HeaderMatch, header="X-Mailer", regexp=[[^\s*\QOutlook Express 6.00.2900.2527\E\s*$]]},
    },
    Actions={
      {DoSetInfo, info="{Headers: A2953}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="A2950",
    Conditions={
      {check.body_size, max=100000},
      {check.uniq_non_av_urls, min=1},
      "CONTENT_TYPE_BOUNDARY_DIG",
      "HEADERS_FROM_MATCHES_TO",
      "HEADERS_NOT_IN_REPLY",
      "HEADERS_NOT_LIST",
      "MSGID_DATE_HEX32",
      "NO_DKIM",
      "REPLY_TO_MISSED",
      {HeaderMatch, header="Content-Type", regexp=[[boundary="===============\d{10}=="]]},
      {check.mime_headers_sequence, value="content-type:subject:to:from:date:x-mailer:message-id:"},
    },
    Actions={
      {DoSetInfo, info="{Headers: A2950}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="A2947",
    Conditions={
      {check.body_size, max=10000},
      "CONTENT_TEXT_PLAIN_OR_HTML",
      "CONTENT_TYPE_INCORRECT_BIT_FOR_C_TRANSFER_ENCODING",
      "CONTENT_TYPE_WITHOUT_C_TRANSFER_ENCODING",
      "HEADERS_DOMAIN_FROM_NOT_MATCHES_DOMAIN_REPLY_TO",
      "HEADERS_NOT_IN_REPLY",
      "HEADERS_NOT_LIST",
      "MAILER_PHP",
      "MISC_X_PHP_SCRIPT",
      "MSGID_E1",
      {check.mime_headers_sequence, value="to:subject:content-type:from:x-mailer:message-id:date:"},
    },
    Actions={
      {DoSetInfo, info="{Headers: A2947}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="A2946_vir",
    Conditions={
      {check.body_size, max=7000, min=300},
      "CONTENT_MIXED",
      "CONTENT_MULTIPART_WITH_SINGLE_PART",
      "CONTENT_TYPE_BOUNDARY_DIG",
      "FROM_MAIL_FREE_HOSTING",
      "HEADERS_FAKE_MS_MAILER",
      "HEADERS_NOT_IN_REPLY",
      "HEADERS_NOT_LIST",
      "MAILER_OFFICE_OUTLOOK",
      {check.mime_headers_sequence, value="x-mailer:content-type:to:from:subject:date:message-id:"},
    },
    Actions={
      {DoSetInfo, info="{Headers: A2946_vir}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="A2945",
    Conditions={
      {check.body_size, max=2000000},
      "HEADERS_NOT_IN_REPLY",
      "HEADERS_NOT_LIST",
      "MSGID_SIMPLE",
      "TEMPLATE_SMART_SEND_MARKETER",
      {check.msgid_domain, regexp="fenicemediawin"},
    },
    Actions={
      {DoSetInfo, info="{Headers: A2945}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="A2943",
    Conditions={
      {check.body_size, max=10000},
      {check.uniq_non_av_urls, min=2},
      "CONTENT_HTML",
      "HEADERS_NOT_LIST",
      "MAILER_MISSED",
      {FromList, list="mail_free_hosting", negative=true},
      {HeaderMatch, header="Message-ID", regexp=[[(?i)\.prod\.(?:protection\.)?outlook\.com>]]},
      {Any,
      hdr_sget={{check.mime_headers_sequence, value="subject:from:to:content-type:date:message-id:content-transfer-encoding:"}},
      hdr_client={{check.mime_headers_sequence, value="subject:from:to:content-transfer-encoding:content-type:date:message-id:"}},
    },
    },
    Actions={
      {DoSetInfo, info="{Headers: A2943}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="A2942_vir",
    Conditions={
      "CONTENT_TYPE_BOUNDARY_WITHOUT_QUOT",
      "HEADERS_NOT_IN_REPLY",
      "HEADERS_NOT_LIST",
      "MSGID_HEXADECIMAL_32_LOWCAPS",
      {HeaderMatch, header="X-Mailer", regexp=[[\bRoundcube Webmail]]},
    },
    Actions={
      {DoSetInfo, info="{Headers: A2942_vir}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="A2941",
    Conditions={
      {check.body_size, max=30000},
      "CONTENT_ALTERNATIVE",
      "CONTENT_MULTIPART_WITH_SINGLE_PART",
      "HEADERS_NOT_IN_REPLY",
      "HEADERS_NOT_LIST",
      "REPLY_TO_NO_REAL",
      {HeaderMatch, header="Content-Type", regexp=[[boundary="[A-F0-9]{32}"]]},
      {HeaderMatch, header="Message-Id", regexp=[[@mx\.google\.com>]]},
      {BodyMatch, where="headers", regexp="List-Unsubscribe: <mailto:"},
    },
    Actions={
      {DoSetInfo, info="{Headers: A2941}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="A2935",
    Conditions={
      {check.body_size, max=30000},
      "CONTENT_PLAIN",
      "FROM_DOMAIN_WITH_HYPHEN",
      "HEADERS_NOT_IN_REPLY",
      "HEADERS_NOT_LIST",
      "MAILER_MISSED",
      "MSGID_SIMPLE",
      "REPLY_TO_MISSED",
      {HeaderMatch, header="Message-Id", regexp=[[<[A-F\d]{16}-[A-Z\d]{10,}@]]},
    },
    Actions={
      {DoSetInfo, info="{Headers: A2935}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="A2934",
    Conditions={
      {check.body_size, max=5000},
      "CONTENT_PLAIN",
      "HEADERS_NOT_IN_REPLY",
      "HEADERS_NOT_LIST",
      "MAILER_MISSED",
      "MSGID_DATE_HEX32",
      {check.from_domain, value="gmail.com"},
      {check.mime_headers_sequence, value="from:to:subject:date:message-id:content-type:content-transfer-encoding:"},
    },
    Actions={
      {DoSetInfo, info="{Headers: A2934}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="A2933",
    Conditions={
      {check.body_size, max=100000},
      "CONTENT_TEXT_PLAIN_OR_HTML",
      "HEADERS_FAKE_MS_MAILER",
      "MISC_X_PRIORITY_HIGH",
      "MSGID_SIMPLE",
      "NO_DKIM",
      {HeaderMatch, header="X-Mailer", regexp=[[Microsoft Outlook Express 6\.00\.2800\.1160]]},
      {Any,
      seq1={{check.mime_headers_sequence, value="message-id:from:to:subject:date:content-type:content-transfer-encoding:x-mailer:"}},
      seq2={{check.mime_headers_sequence, value="from:to:subject:date:message-id:x-mailer:content-type:content-transfer-encoding:"}},
    },
    },
    Actions={
      {DoSetInfo, info="{Headers: A2933}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="A2931_vir",
    Conditions={
      "HEADERS_NOT_IN_REPLY",
      "HEADERS_NOT_LIST",
      "MAILER_MISSED",
      {HeaderMatch, header="Content-Type", regexp=[[boundary="[A-F0-9]{32}"]]},
      {HeaderMatch, header="Message-ID", regexp=[[\.amazonses\.com\b]]},
      {HasHeader, header="List-Unsubscribe"},
      {HasHeader, header="Feedback-ID"},
    },
    Actions={
      {DoSetInfo, info="{Headers: A2931_vir}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="A2929_vir",
    Conditions={
      {check.body_size, max=350000, min=1000},
      "HEADERS_DOMAIN_FROM_NOT_MATCHES_SMTP",
      "CONTENT_MIXED_OR_RELATED",
      "HEADERS_NOT_IN_REPLY",
      "HEADERS_NOT_LIST",
      "MSGID_SENSI_LETTERS",
      "MAILER_MISSED",
      {HeaderMatch, header="Message-Id", regexp=[[<[A-Za-z\d]++_[A-Za-z\d]++=[A-Za-z\d]++_[A-Za-z\d]++=[A-Za-z\d]++@]]},
    },
    Actions={
      {DoSetInfo, info="{Headers: A2929_vir}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="A2927_vir",
    Conditions={
      "HEADERS_NOT_IN_REPLY",
      "HEADERS_NOT_LIST",
      "MAILER_MISSED",
      "MSGID_DATE_HEX32",
      {check.mime_headers_sequence, value="content-type:subject:to:from:date:message-id:"},
      {HeaderMatch, header="Content-Type", regexp=[[boundary="===============\d{10}=="]]},
    },
    Actions={
      {DoSetInfo, info="{Headers: A2927_vir}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="A2924",
    Conditions={
      {check.body_size, max=4000000},
      "CONTENT_TYPE_BOUNDARY_HEX_NOT_32_28",
      "HEADERS_NOT_IN_REPLY",
      "HEADERS_NOT_LIST",
      {check.mime_headers_sequence, value="message-id:from:to:subject:date:organization:x-mailer:content-type:"},
    },
    Actions={
      {DoSetInfo, info="{Headers: A2924}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="A2919",
    Conditions={
      {check.body_size, max=50000, min=3000},
      {check.uniq_non_av_urls, min=1},
      "CONTENT_TEXT_PLAIN_OR_HTML",
      "MAILER_MISSED",
      "MISC_X_PRIORITY_HIGH",
      "MSGID_SENSI_LETTERS",
      {HeaderMatch, header="Message-Id", regexp=[[@\.amazonses\.com>]]},
    },
    Actions={
      {DoSetInfo, info="{Headers: A2919}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="A2918",
    Conditions={
      {check.uniq_non_av_urls, max=10},
      "CONTENT_TYPE_BOUNDARY_HEX_LOW",
      "CONTENT_TYPE_BOUNDARY_WITHOUT_QUOT",
      "HEADERS_NOT_IN_REPLY",
      "HEADERS_NOT_LIST",
      "MAILER_MISSED",
      "MSGID_START_DATE",
      {BodyMatch, where="headers", regexp=[[Message-ID:\s*<\d{17}\.([^>]++)>(?:[^\r\n]*+[\r\n]++)*From:[^<]++<\1>]]},
    },
    Actions={
      {DoSetInfo, info="{Headers: A2918}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="A2916",
    Conditions={
      {HeaderMatch, header="X-Mailer", regexp=[[\bMicrosoft Outlook Express 5\.00\.2919\.6700\b]]},
    },
    Actions={
      {DoSetInfo, info="{Headers: A2916}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="A2914",
    Conditions={
      {check.body_size, max=2000000},
      "CONTENT_TYPE_BOUNDARY_HEX_32",
      "HEADERS_NOT_IN_REPLY",
      "HEADERS_NOT_LIST",
      {HeaderMatch, header="X-Mailer", regexp=[[^\s*+Mozilla/5\.0]]},
      "MSGID_HEXADECIMAL_32_LOWCAPS",
    },
    Actions={
      {DoSetInfo, info="{Headers: A2914}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="A2912",
    Conditions={
      {check.body_size, max=250000, min=100},
      {HeaderMatch, header="to", regexp=[[(?i)(?:\bRUB\s*GAZPROM|GAZPROM\s*RUB\b)|\.blogspot\.[a-z.]+ - (?:\d{2,3} ){2}RUB|\s[a-z\d.-]++blogspot\.[a-z.]+\s]]},
    },
    Actions={
      {DoSetInfo, info="{Headers: A2912}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="A2911_vir",
    Conditions={
      {check.body_size, max=4000000, min=1000},
      "CONTENT_MIXED_OR_RELATED",
      "CONTENT_TYPE_BOUNDARY_HEX_32_WITH_EQ",
      "MSGID_HEXADECIMAL_32_LOWCAPS",
      {check.mime_headers_sequence, value="date:to:subject:user-agent:message-id:content-type:from:"},
      {HeaderMatch, header="User-Agent", regexp="Roundcube Webmail"},
      {Exception, header="From", regexp=[[(?i)[.@]claudia-b\.com]]},
    },
    Actions={
      {DoSetInfo, info="{Headers: A2911_vir}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="A2910",
    Conditions={
      {check.body_size, max=500000},
      "CONTENT_OE_EMBEDDED",
      "HEADERS_NOT_IN_REPLY",
      "HEADERS_NOT_LIST",
      "MAILER_MISSED",
      {HeaderMatch, header="Message-Id", regexp=[[<(?:[\w-]{36}|[0-9]{40}|[0-9]{48})@]]},
      {HeaderMatch, header="Content-Type", regexp=[[boundary="----=_NextPart_000_[A-F0-9]{4}_[A-F0-9]{8}\.[A-F0-9]{8}"]]},
      {check.mime_headers_sequence, regexp="^message-id:from:to:subject:date:content-type:(?:errors-to:)?$|^message-id:from:to:date:content-type:subject:$"},
    },
    Actions={
      {DoSetInfo, info="{Headers: A2910}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="A2905_vir",
    Conditions={
      {check.body_size, max=2500000, min=1000},
      "HEADERS_NOT_IN_REPLY",
      "HEADERS_NOT_LIST",
      "MAILER_MISSED",
      "MSGID_HEXADECIMAL_40",
      {HeaderMatch, header="Message-ID", regexp="@COLLABORATION>"},
      {Exception, header="From", regexp=[[\bnorthstarshippingltd\.com\b]]},
      {Exception, header="To", regexp=[[\bargumentshipping\.com\b]]},
    },
    Actions={
      {DoSetInfo, info="{Headers: A2905_vir}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="A2904_vir",
    Conditions={
      {check.body_size, max=2000000},
      "CONTENT_TYPE_BOUNDARY_DRAGON",
      "HEADERS_NOT_IN_REPLY",
      "HEADERS_NOT_LIST",
      "MAILER_MISSED",
      {Any,
      seq1={{check.mime_headers_sequence, value="date:from:to:subject:content-type:message-id:"}},
      seq2={{check.mime_headers_sequence, value="date:from:to:subject:content-type:"}},
      seq3={{check.mime_headers_sequence, value="from:to:subject:content-type:"}},
    },
    },
    Actions={
      {DoSetInfo, info="{Headers: A2904_vir}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="A2903_vir",
    Conditions={
      {check.body_size, max=1300000, min=1000},
      "CONTENT_TYPE_BOUNDARY_EQ_LOW_LINE",
      "HEADERS_NOT_IN_REPLY",
      "HEADERS_NOT_LIST",
      "MSGID_HEXADECIMAL_24_10",
      "MAILER_PHP",
    },
    Actions={
      {DoSetInfo, info="{Headers: A2903_vir}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="A2895_vir",
    Conditions={
      {check.body_size, max=1000000, min=2000},
      {check.uniq_non_av_urls, max=6, min=1},
      "HEADERS_NOT_IN_REPLY",
      "HEADERS_NOT_LIST",
      "MAILER_MISSED",
      "TO_AND_CC_MISSED_OR_UNDISCLOSED",
      {check.from_domain, regexp=[[outlook\.com|hotmail\.com]]},
      {HeaderMatch, header="Subject", regexp=[[^\s*ORDER INQUIRY\s*$]]},
    },
    Actions={
      {DoSetInfo, info="{Headers: A2895_vir}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="A2894",
    Conditions={
      {check.body_size, max=100000},
      {check.uniq_non_av_urls, max=50, min=3},
      "CONTENT_ALTERNATIVE",
      "CONTENT_TYPE_BOUNDARY_B1",
      "HEADERS_NOT_IN_REPLY",
      "HEADERS_NOT_LIST",
      "MAILER_MISSED",
      {HeaderMatch, header="Message-ID", regexp=[[<\d{10}\.[a-f0-9]{32}@]]},
    },
    Actions={
      {DoSetInfo, info="{Headers: A2894}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="A2886",
    Conditions={
      {check.body_size, max=100000},
      "CONTENT_TYPE_BOUNDARY_DRAGON",
      "HEADERS_NOT_IN_REPLY",
      "HEADERS_NOT_LIST",
      "DATE_CHINA",
      "MAILER_FOXMAIL",
      "MSGID_DATE_DIGHT_CH",
      "NO_DKIM",
      {HeaderMatch, header="X-Mailer", regexp=[[Foxmail 7, 0, 1, 91\[cn]]},
    },
    Actions={
      {DoSetInfo, info="{Headers: A2886}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="A2885",
    Conditions={
      {check.from_domain, value="mospart.com"},
      {check.msgid_domain, value="euromsgmail.net"},
    },
    Actions={
      {DoSetInfo, info="{Headers: A2885}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="A2883",
    Conditions={
      {check.from_domain, value="gmail.com"},
      "CONTENT_TYPE_BOUNDARY_HEX_NOT_32_28",
      "HEADERS_NOT_IN_REPLY",
      "HEADERS_NOT_LIST",
      "MAILER_MISSED",
      "MSGID_LOWCAPS_HEX_40",
      "MSGID_LOWCAPS_HEX_NOT_32_28_WITH_40",
      {Any,
      seq1={{check.mime_headers_sequence, value="message-id:from:to:subject:date:organization:content-type:"}},
      seq2={{check.mime_headers_sequence, value="message-id:from:to:date:organization:content-type:subject:"}},
    },
    },
    Actions={
      {DoSetInfo, info="{Headers: A2883}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="A2882",
    Conditions={
      "CONTENT_HTML",
      "HEADERS_NOT_IN_REPLY",
      "HEADERS_NOT_LIST",
      "MAILER_MISSED",
      "MSGID_LOWHEX_8_4_4_4_12",
      {Any,
      seq1={{check.mime_headers_sequence, value="feedback-id:content-type:content-transfer-encoding:from:to:subject:message-id:date:"}},
      seq2={{check.mime_headers_sequence, value="feedback-id:content-type:content-transfer-encoding:from:to:message-id:date:subject:"}},
      seq3={{check.mime_headers_sequence, value="feedback-id:content-transfer-encoding:from:to:subject:message-id:date:content-type:"}},
      seq4={{check.mime_headers_sequence, value="feedback-id:content-transfer-encoding:from:to:message-id:date:content-type:subject:"}},
    },
    },
    Actions={
      {DoSetInfo, info="{Headers: A2882}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="A2881",
    Conditions={
      {check.body_size, max=100000},
      "CONTENT_TYPE_BOUNDARY_EQ_LOW_LINE",
      "HEADERS_FAKE_MS_MAILER",
      "HEADERS_NOT_IN_REPLY",
      "HEADERS_NOT_LIST",
      "MAILER_MICROSOFT",
      "MSGID_START_DATE",
      {HeaderMatch, header="message-id", regexp=[[<20\d{15}\.\d++@]]},
    },
    Actions={
      {DoSetInfo, info="{Headers: A2881}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="A2881a",
    Conditions={
      "CONTENT_TYPE_BOUNDARY_EQ_LOW_LINE",
      "HEADERS_DOMAIN_FROM_NOT_MATCHES_DOMAIN_REPLY_TO",
      "HEADERS_FAKE_REPLY_TO_USERNAME",
      "HEADERS_NOT_IN_REPLY",
      "HEADERS_NOT_LIST",
      "MSGID_START_DATE",
      {HeaderMatch, header="message-id", regexp=[[<20\d{15}\.\d++@]]},
      {check.mime_headers_sequence, regexp="from:subject:to:content-type:date:message-id:"},
    },
    Actions={
      {DoSetInfo, info="{Headers: A2881a}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="A2880_vir",
    Conditions={
      "MAILER_MISSED",
      {HeaderMatch, header="Message-ID", regexp=[[<\d{7}\.\d{5}@]]},
      {Any,
      b1={{HeaderMatch, header="Content-Type", regexp=[[boundary= "[^"]++"]]}},
      b2={{HeaderMatch, header="Content-Type", regexp=[[boundary="[a-z]{3}\d{9}"]]}},
    },
    },
    Actions={
      {DoSetInfo, info="{Headers: A2880_vir}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="A2879_vir",
    Conditions={
      {check.body_size, max=50000},
      "HEADERS_NOT_IN_REPLY",
      "HEADERS_NOT_LIST",
      "MAILER_MISSED",
      "MSGID_DATE_HEX32",
      {HeaderMatch, header="Message-ID", regexp=[[<\d{14}\.[A-F\d]{16}@]]},
      {Any,
      seq1={{check.mime_headers_sequence, value="from:to:subject:date:message-id:content-type:content-transfer-encoding:"}},
      seq2={{check.mime_headers_sequence, value="from:to:date:message-id:content-type:content-transfer-encoding:"}},
      seq3={{check.mime_headers_sequence, value="from:to:date:message-id:content-type:content-transfer-encoding:subject:"}},
      seq4={{check.mime_headers_sequence, value="from:to:subject:date:message-id:list-unsubscribe:content-type:content-transfer-encoding:"}},
      seq5={{check.mime_headers_sequence, value="from:to:subject:date:message-id:content-type:content-transfer-encoding:feedback-id:"}},
    },
      {Any,
      c_type1={"CONTENT_PLAIN"},
      c_type2={"CONTENT_HTML_WITHOUT_SEMICOLON"},
    },
      {Any,
      to={"HEADERS_REAL_FROM_IN_TO_DOMAIN"},
      from1={"FROM_NO_REAL"},
      from2={"FROM_NOT_SPACE_LT"},
      from3={"FROM_SPACE_IN_DOMAIN"},
      from4={{HeaderMatch, header="From", regexp=[[<[А-ЯЁа-яё\w-]*+[^А-ЯЁа-яё\w".@-][^@]++@]]}},
      reply={"REPLY_TO_NO_REAL"},
      c_type={"CONTENT_TYPE_TEXT_WITHOUT_CHARSET"},
      no_match={"HEADERS_DOMAIN_FROM_NOT_MATCHES_DOMAIN_REPLY_TO"},
    },
    },
    Actions={
      {DoSetInfo, info="{Headers: A2879_vir}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="A2877",
    Conditions={
      {check.body_size, max=20000},
      "CONTENT_ALTERNATIVE",
      "FROM_NO_REAL",
      {HeaderMatch, header="From", regexp=[[^[^<>"']++$]]},
      "HEADERS_NOT_IN_REPLY",
      "HEADERS_NOT_LIST",
      "MSGID_DATE_DIGHT_CH",
      "REPLY_TO_MISSED",
      {HeaderMatch, header="X-Mailer", regexp=[[Foxmail 7, 2, 5, 140\[cn]]},
    },
    Actions={
      {DoSetInfo, info="{Headers: A2877}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="A2874a",
    Conditions={
      {check.body_size, max=200000},
      "HEADERS_DOMAIN_FROM_NOT_MATCHES_SMTP",
      "CONTENT_TYPE_BOUNDARY_EQ_LOW_LINE",
      "HEADERS_NOT_LIST",
      "MAILER_MISSED",
      "FROM_MAIL",
      "NO_DKIM",
      {check.smtp_from_domain, regexp=[[^[a-z\d-]++\.com$]]},
      {check.mime_headers_sequence, regexp="^date:content-type:content-transfer-encoding:content-disposition:from:subject:to:"},
    },
    Actions={
      {DoSetInfo, info="{Headers: A2874a}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="A2873",
    Conditions={
      {check.body_size, max=100000},
      "MSGID_SIMPLE",
      {HeaderMatch, header="Message-Id", regexp="@WIN-UHMDNO5O5DL>"},
    },
    Actions={
      {DoSetInfo, info="{Headers: A2873}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="A2871",
    Conditions={
      {check.body_size, max=200000},
      "CONTENT_ALTERNATIVE",
      "CONTENT_TYPE_BOUNDARY_MASH",
      {HeaderMatch, header="Content-Type", regexp=[[boundary="[A-Za-z\d]{24}"]]},
      "HEADERS_NOT_IN_REPLY",
      "MSGID_DATE_HEX32",
    },
    Actions={
      {DoSetInfo, info="{Headers: A2871}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="A2870",
    Conditions={
      {check.body_size, max=500000},
      {check.uniq_non_av_urls, min=2},
      {HeaderMatch, header="Message-Id", regexp=[[<\d{15}\.\d\.[A-Z]{3}[0-9]++@]]},
    },
    Actions={
      {DoSetInfo, info="{Headers: A2870}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="A2869",
    Conditions={
      {check.msgid_domain, value="yirdxewy.com"},
    },
    Actions={
      {DoSetInfo, info="{Headers: A2869}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="A2865_vir",
    Conditions={
      "CONTENT_TYPE_BOUNDARY_DIG",
      "HEADERS_FROM_MATCHES_TO",
      "MSGID_0_0_0",
      "TO_RECIPIENTS",
    },
    Actions={
      {DoSetInfo, info="{Headers: A2865_vir}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="A2864",
    Conditions={
      "MSGID_SIMPLE",
      {HeaderMatch, header="X-Mailer", regexp=[[^\s*Mozilla Thunderbird\s*$]]},
      {HeaderMatch, header="Message-Id", regexp=[[<1\d{11}\.\d++\.\d++@]]},
    },
    Actions={
      {DoSetInfo, info="{Headers: A2864}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="A2862",
    Conditions={
      {HeaderMatch, header="Content-Type", regexp=[[boundary="----=NextPart-[a-f0-9]{32}"]]},
    },
    Actions={
      {DoSetInfo, info="{Headers: A2862}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="A2861",
    Conditions={
      "CONTENT_TYPE_BOUNDARY_HEX_33",
      "MSGID_HEXADECIMAL_32_LOWCAPS",
      "MAILER_MISSED",
    },
    Actions={
      {DoSetInfo, info="{Headers: A2861}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="A2859",
    Conditions={
      "CONTENT_TYPE_BOUNDARY_HEX_NOT_32_28",
      {HeaderMatch, header="Content-Type", regexp=[[boundary="[a-f0-9]{34}"|boundary="[a-f0-9]{36}"|boundary="[a-f0-9]{38}"]]},
      {HeaderMatch, header="Message-ID", regexp="<[A-Z0-9]{38}@"},
    },
    Actions={
      {DoSetInfo, info="{Headers: A2859}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="A2859a",
    Conditions={
      "CONTENT_TYPE_BOUNDARY_HEX_NOT_32_28",
      {HeaderMatch, header="Content-Type", regexp=[[boundary="[a-f0-9]{34}"|boundary="[a-f0-9]{36}"|boundary="[a-f0-9]{38}"]]},
      {Any,
      var1={{check.mime_headers_sequence, regexp="^subject:content-type:from:to:date:"}},
      var2={{check.mime_headers_sequence, regexp="^content-type:from:to:date:message-id:"}},
    },
    },
    Actions={
      {DoSetInfo, info="{Headers: A2859a}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="A2859b",
    Conditions={
      "CONTENT_TYPE_BOUNDARY_HEX_NOT_32_28",
      {HeaderMatch, header="Content-Type", regexp=[[boundary="[a-f0-9]{34}"|boundary="[a-f0-9]{36}"|boundary="[a-f0-9]{38}"]]},
      {HeaderMatch, header="From", regexp=[[@hotmail\.|@outlook\.]]},
    },
    Actions={
      {DoSetInfo, info="{Headers: A2859b}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="A2857",
    Conditions={
      {check.body_size, max=500000},
      "CONTENT_ALTERNATIVE",
      "CONTENT_TYPE_BOUNDARY_DIG",
      {HeaderMatch, header="From", regexp="<info@"},
      "HEADERS_NOT_IN_REPLY",
      "HEADERS_NOT_LIST",
      "MAILER_MISSED",
      {check.mime_headers_sequence, value="content-type:message-id:from:to:subject:date:list-unsubscribe:"},
      {HeaderMatch, header="Message-ID", regexp=[[<1\d{11}\.\d++\.\d++@]]},
    },
    Actions={
      {DoSetInfo, info="{Headers: A2857}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="A2856",
    Conditions={
      {check.body_size, max=5000000},
      "CONTENT_TYPE_BOUNDARY_EQ_LOW_LINE",
      "HEADERS_DOMAIN_FROM_NOT_MATCHES_DOMAIN_REPLY_TO",
      "HEADERS_FAKE_REPLY_TO_USERNAME",
      "HEADERS_NOT_IN_REPLY",
      "HEADERS_NOT_LIST",
      "MAILER_MISSED",
      "MSGID_LOWHEX_8_4_4_4_12",
    },
    Actions={
      {DoSetInfo, info="{Headers: A2856}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="A2855",
    Conditions={
      {check.body_size, min=10000},
      {check.uniq_non_av_urls, value=0},
      "HEADERS_DOMAIN_FROM_NOT_MATCHES_SMTP",
      "CONTENT_TYPE_BOUNDARY_DIG",
      "HEADERS_NOT_IN_REPLY",
      "HEADERS_NOT_LIST",
      "MAILER_MISSED",
      "FROM_NO_REAL",
      "MSGID_MISSED",
      "NO_DKIM",
      {check.from_domain, value="gmail.com"},
    },
    Actions={
      {DoSetInfo, info="{Headers: A2855}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="A2849",
    Conditions={
      "CONTENT_TYPE_BOUNDARY_B1",
      "HEADERS_NOT_IN_REPLY",
      "HEADERS_NOT_LIST",
      "MSGID_HEXADECIMAL_32_LOWCAPS",
      {check.from_domain, value="localhost"},
      {check.msgid_domain, regexp=[[^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$]]},
    },
    Actions={
      {DoSetInfo, info="{Headers: A2849}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="A2847",
    Conditions={
      "MSGID_SIMPLE",
      {check.msgid_domain, value="CH-SC"},
    },
    Actions={
      {DoSetInfo, info="{Headers: A2847}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="A2844",
    Conditions={
      "MAILER_MISSED",
      "MSGID_SENSI_LETTERS",
      {HeaderMatch, header="Message-Id", regexp="<CA"},
      {check.msgid_domain, value="mail.gmail.com"},
      {check.from_domain, value="gmail.com", negative=true},
      {HeaderMatch, header="Message-Id", regexp=[[<CA[A-Za-z\d_=+-]{49}@]], negative=true},
    },
    Actions={
      {DoSetInfo, info="{Headers: A2844}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="A2837",
    Conditions={
      {check.body_size, max=200000},
      "CONTENT_TYPE_INCORRECT_BIT_FOR_C_TRANSFER_ENCODING",
      {HeaderMatch, header="Message-ID", regexp=[[@geopod-ismtpd-[a-z\d-]++>]]},
      {Any,
      id={{HasHeader, header="X-SG-ID", negative=true}},
      eid={{HasHeader, header="X-SG-EID", negative=true}},
    },
    },
    Actions={
      {DoSetInfo, info="{Headers: A2837}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="A2836",
    Conditions={
      "CONTENT_TEXT_PLAIN_OR_HTML",
      "MAILER_THUNDERBIRD",
      "MSGID_OLD_PATTERN_THUNDERBIRD",
      {check.mime_headers_sequence, value="to:from:subject:message-id:date:user-agent:content-transfer-encoding:content-type:"},
    },
    Actions={
      {DoSetInfo, info="{Headers: A2836}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="A2835",
    Conditions={
      "CONTENT_TYPE_BOUNDARY_MS",
      "HEADERS_DOMAIN_FROM_NOT_MATCHES_DOMAIN_REPLY_TO",
      "HEADERS_NOT_IN_REPLY",
      "HEADERS_NOT_LIST",
      "MAILER_MISSED",
      "MSGID_HEXADECIMAL_32",
      {HeaderMatch, header="Message-Id", regexp=[[@\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}>]]},
    },
    Actions={
      {DoSetInfo, info="{Headers: A2835}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="A2833_vir",
    Conditions={
      "CONTENT_TYPE_BOUNDARY_MASH_WITH_DASH",
      "MSGID_LOWHEX_8_4_4_4_12",
      {HeaderMatch, header="Content-Type", regexp=[[boundary="?-{14}[A-Za-z\d]{24}(?:"|\s*+$)]]},
    },
    Actions={
      {DoSetInfo, info="{Headers: A2833_vir}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="A2832",
    Conditions={
      {check.body_size, max=1000000},
      "CONTENT_TYPE_BOUNDARY_DIG",
      "FROM_MAIL_FREE_HOSTING",
      "HEADERS_NOT_IN_REPLY",
      "HEADERS_NOT_LIST",
      "MSGID_MISSED_HEAVY",
      "NO_DKIM",
    },
    Actions={
      {DoSetInfo, info="{Headers: A2832}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="A2825",
    Conditions={
      "MSGID_SENSI_LETTERS_ONE_WORD",
      "MSGID_SIMPLE",
      {HeaderMatch, header="X-Mailer", regexp=[[^\s*Google\s*$]]},
      {Exception, header="To", regexp=[[@kamertonpinsk\.by>]]},
    },
    Actions={
      {DoSetInfo, info="{Headers: A2825}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="A2823",
    Conditions={
      {check.body_size, max=15000},
      "CONTENT_PLAIN",
      "FROM_FORMAL_NAME_IN_EMAIL",
      "HEADERS_NOT_IN_REPLY",
      "HEADERS_NOT_LIST",
      "MAILER_MISSED",
      "NO_DKIM",
      {check.msgid_domain, regexp=[[^[a-z0-9-]++\.[a-z0-9-]++\.[a-z]++$]]},
      {HeaderMatch, header="Message-Id", regexp="<202[0-9][A-Za-z0-9]{25}@"},
    },
    Actions={
      {DoSetInfo, info="{Headers: A2823}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="A2817",
    Conditions={
      {check.body_size, max=4000000, min=40000},
      {HeaderMatch, header="From", regexp=[[(?i)\bFatura Porto Seguro\b]]},
      "FROM_MAIL_FREE_HOSTING",
    },
    Actions={
      {DoSetInfo, info="{Headers: A2817}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="A2815_vir",
    Conditions={
      {HeaderMatch, header="Message-Id", regexp=[[@server\.hyipmonitors24\.net\b]]},
    },
    Actions={
      {DoSetInfo, info="{Headers: A2815_vir}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="A2814",
    Conditions={
      "CONTENT_TYPE_BOUNDARY_MS",
      "MSGID_DATE_DIGHT_CH",
      {HeaderMatch, header="X-Mailer", regexp=[[(?i)\bMicrosoft\b]], negative=true},
      {HeaderMatch, header="X-Mailer", regexp=[[^\s*+Sorena Mailserver\b]], negative=true},
    },
    Actions={
      {DoSetInfo, info="{Headers: A2814}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="A2813",
    Conditions={
      {check.body_size, max=2000000},
      "CONTENT_TYPE_BOUNDARY_WRONGTIME",
      "HEADERS_NOT_IN_REPLY",
      "HEADERS_NOT_LIST",
      "MAILER_MISSED",
      {HeaderMatch, header="Message-ID", regexp=[[<\d++\.\d++\.20\d++@]]},
      {Any,
      org={{HeaderMatch, header="Organisation", regexp=[[\bMerrehill Ltd\b]]}},
      feedback={{HeaderMatch, header="Feedback-ID", regexp=[[\bcampaign:merrehill\b]]}},
    },
    },
    Actions={
      {DoSetInfo, info="{Headers: A2813}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="A2811_vir",
    Conditions={
      {HeaderMatch, header="Message-ID", regexp=[[@[A-Z]++\d++\.agasp\.ad>]]},
    },
    Actions={
      {DoSetInfo, info="{Headers: A2811_vir}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="A2810_vir",
    Conditions={
      {Any,
      smtp1={{check.smtp_from_domain, value="cbr.team"}},
      smtp2={{check.smtp_from_domain, value="cbr.ru.net"}},
      smtp3={{check.smtp_from_domain, value="cbrfincert.ru"}},
      smtp4={{check.smtp_from_domain, value="cbrfincert.tech"}},
      smtp5={{check.smtp_from_domain, value="cbrfincert.team"}},
    },
    },
    Actions={
      {DoSetInfo, info="{Headers: A2810_vir}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="A2807",
    Conditions={
      {HeaderMatch, header="Content-Type", regexp=[[boundary="--====\d{3}_\d{16}===="]]},
      "HEADERS_DOMAIN_FROM_NOT_MATCHES_DOMAIN_REPLY_TO",
      {Exception, header="To", regexp=[[(?i)[.@]monolit\.by\b]]},
    },
    Actions={
      {DoSetInfo, info="{Headers: A2807}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="A2806",
    Conditions={
      {check.body_size, max=400000},
      "FROM_MAIL_FREE_HOSTING",
      "HEADERS_FROM_MATCHES_TO",
      {HeaderMatch, header="X-Mailer", regexp=[[Microsoft Office Outlook 12\.0]]},
      {HeaderMatch, header="Message-ID", regexp="<[A-Z0-9]{38}@"},
    },
    Actions={
      {DoSetInfo, info="{Headers: A2806}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="A2805",
    Conditions={
      {HeaderMatch, header="Content-Type", regexp=[[boundary=[a-f\d]{64}(?:\s|$)]]},
      "MAILER_OTHER",
      {HeaderMatch, header="X-Mailer", regexp=[[^\s*[a-z]++ \([A-Z0-9]++\)$]]},
    },
    Actions={
      {DoSetInfo, info="{Headers: A2805}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="A2804",
    Conditions={
      {check.body_size, max=200000},
      "CONTENT_TYPE_BOUNDARY_DRAGON",
      "HEADERS_NOT_IN_REPLY",
      "HEADERS_NOT_LIST",
      "MAILER_MISSED",
      "MSGID_DATE_DIGHT_CH",
    },
    Actions={
      {DoSetInfo, info="{Headers: A2804}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="A2802",
    Conditions={
      "CONTENT_TYPE_BOUNDARY_WRONGTIME",
      "HEADERS_NOT_IN_REPLY",
      "HEADERS_NOT_LIST",
      "MSGID_DATE_HEX32",
      "MAILER_PROB_PHISH_ENGINES",
      {check.msgid_second_level_domain, value=emlvalue.from_second_level_domain},
      {check.mime_headers_sequence, value="from:to:date:message-id:content-type:subject:"},
      {Any,
      subj={"SUBJECT_WITH_FWD_OR_RE"},
      from1={"FROM_BANKS_WO_CORRECT_DKIM"},
      from2={"FROM_KNOWN_COMPANIES_WO_CORRECT_DKIM"},
    },
    },
    Actions={
      {DoSetInfo, info="{Headers: A2802}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="A2800",
    Conditions={
      {check.body_size, max=150000},
      {check.from_domain, regexp=[=[[a-z-]+-\d{2}\.top]=]},
      {Any,
      msgid1={"MSGID_LOWHEX_8_4_4_4_12"},
      msgid2={{HeaderMatch, header="Message-Id", regexp=[[<\d{5}-\d{10}@]]}},
    },
    },
    Actions={
      {DoSetInfo, info="{Headers: A2800}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="A2799",
    Conditions={
      "HEADERS_NOT_IN_REPLY",
      "HEADERS_NOT_LIST",
      {HeaderMatch, header="X-Mailer", regexp=[[\bMicrosoft Office Outlook, Build 17\.551210\b]]},
      {Any,
      msd1={"MSGID_DATE_HEX32"},
      msgd2={{HeaderMatch, header="Message-Id", regexp=[[<20\d{10}\.\w{14}@]]}},
    },
    },
    Actions={
      {DoSetInfo, info="{Headers: A2799}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="A2798",
    Conditions={
      "HEADERS_DOMAIN_FROM_NOT_MATCHES_DOMAIN_REPLY_TO",
      "HEADERS_NOT_IN_REPLY",
      {HeaderMatch, header="User-Agent", regexp="SquirrelMail"},
    },
    Actions={
      {DoSetInfo, info="{Headers: A2798}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="A2797",
    Conditions={
      {check.body_size, max=500000},
      {check.uniq_non_av_urls, max=3, min=0},
      "CONTENT_RELATED",
      "CONTENT_TYPE_BOUNDARY_WRONGTIME",
      "HEADERS_NOT_IN_REPLY",
      "HEADERS_NOT_LIST",
      "MAILER_MISSED",
      {Any,
      seq1={{check.mime_headers_sequence, value="from:to:subject:date:content-type:"}},
      seq2={{check.mime_headers_sequence, value="from:to:subject:date:content-type:message-id:"}},
    },
    },
    Actions={
      {DoSetInfo, info="{Headers: A2797}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="A2795_vir",
    Conditions={
      {HeaderMatch, header="Message-ID", regexp=[[@sacx\d++\.[a-z]++\.[a-z]++>]]},
    },
    Actions={
      {DoSetInfo, info="{Headers: A2795_vir}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="A2794",
    Conditions={
      {check.smtp_from_domain, regexp=[[^[a-z]+\.pub$]]},
      "HEADERS_DOMAIN_FROM_NOT_MATCHES_SMTP",
      "MSGID_JAVAMAIL",
      "MSGID_SIMPLE",
      "NO_DKIM",
    },
    Actions={
      {DoSetInfo, info="{Headers: A2794}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="A2790",
    Conditions={
      "CONTENT_TYPE_BOUNDARY_WRONGTIME",
      "HEADERS_NOT_IN_REPLY",
      "HEADERS_NOT_LIST",
      "MAILER_MISSED",
      "MSGID_DATE_HEX32",
      {Any,
      f={"FROM_NOT_SPACE_LT"},
      seq1={{check.mime_headers_sequence, value="from:to:subject:date:message-id:content-type:"}},
      seq2={{check.mime_headers_sequence, value="from:subject:date:message-id:content-type:"}},
      seq3={{check.mime_headers_sequence, value="from:to:date:message-id:content-type:"}},
      seq4={{check.mime_headers_sequence, value="from:to:date:message-id:content-type:subject:"}},
      seq5={{check.mime_headers_sequence, value="from:to:subject:date:message-id:list-unsubscribe:content-type:"}},
      seq6={{check.mime_headers_sequence, value="from:to:subject:date:message-id:list-unsubscribe:organization:content-type:"}},
      seq7={{check.mime_headers_sequence, value="from:to:subject:date:message-id:content-type:precedence:"}},
      seq8={{check.mime_headers_sequence, value="to:subject:date:message-id:content-type:from:"}},
      sendgrid={"TEMPLATE_SENDGRID_EMAIL_SERVICE_PATTERN"},
    },
      {Exception, header="From", regexp=[[@caraudio\.su\b]]},
    },
    Actions={
      {DoSetInfo, info="{Headers: A2790}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="A2789",
    Conditions={
      {Any,
      xmlr1={{HeaderMatch, header="X-Mailer", regexp=[[\bMicrosoft Windows Live Mail 16\.4\.3528\.331\b]]}},
      xmlr2={{HeaderMatch, header="X-Mailer", regexp=[[\bMicrosoft Windows Live Mail 14\.0\.8117\.416\b]]}},
      xmlr3={{HeaderMatch, header="X-Mailer", regexp=[[\bMicrosoft Windows Live Mail 15\.4\.3538\.513\b]]}},
      xmlr4={{HeaderMatch, header="X-Mailer", regexp=[[\bMicrosoft Outlook Express 6\.00\.2900\.5931\b]]}},
    },
      {Any,
      seq1={{check.mime_headers_sequence, value="message-id:from:to:subject:date:content-type:x-mailer:precedence:list-unsubscribe:"}},
      seq2={{check.mime_headers_sequence, value="message-id:from:to:subject:date:organization:content-type:x-mailer:list-unsubscribe:"}},
      seq3={{check.mime_headers_sequence, value="message-id:from:to:subject:date:content-type:x-mailer:list-unsubscribe:"}},
      seq4={{check.mime_headers_sequence, value="message-id:from:to:date:content-type:x-mailer:precedence:list-unsubscribe:subject:"}},
      seq5={{check.mime_headers_sequence, value="date:subject:content-type:x-mailer:message-id:to:feedback-id:from:list-unsubscribe:"}},
      seq6={{check.mime_headers_sequence, value="date:subject:x-mailer:content-type:message-id:to:feedback-id:from:list-unsubscribe:"}},
      seq7={{check.mime_headers_sequence, value="from:to:subject:date:content-type:x-mailer:message-id:"},"MSGID_LOWHEX_8_4_4_4_12"},
    },
    },
    Actions={
      {DoSetInfo, info="{Headers: A2789}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="A2788",
    Conditions={
      "CONTENT_TYPE_BOUNDARY_EQ_LOW_LINE",
      "HEADERS_NOT_LIST",
      "MSGID_DATE_DIGHT_CH",
      {HeaderMatch, header="X-Mailer", regexp=[[\bFoxmail 6\b]]},
      {Any,
      msgid1={{BodyMatch, where="headers", regexp=[[(?i)Message-ID:\s*(<[^>]++>)(?:[^\r\n]*+[\r\n]++)*In-Reply-To:\s*\1]]}},
      msgid2={{BodyMatch, where="headers", regexp=[[(?i)In-Reply-To:\s*(<[^>]++>)(?:[^\r\n]*+[\r\n]++)*Message-ID:\s*\1]]}},
    },
    },
    Actions={
      {DoSetInfo, info="{Headers: A2788}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="A2783",
    Conditions={
      {check.body_size, max=5000000},
      "CONTENT_TYPE_BOUNDARY_EQ_LOW_LINE",
      "HEADERS_NOT_IN_REPLY",
      "MAILER_MISSED",
      {HeaderMatch, header="Message-Id", regexp="<[a-f0-9]{18}@"},
      {Exception, header="From", regexp=[[@kaizentc-nn\.ru>]]},
      {Exception, header="From", regexp=[[@tm-russia\.ru>]]},
      {Exception, header="From", regexp=[[\binfo@mlpj\.ru\b]]},
      {Exception, header="To", regexp=[[\bmilkavita\.by\b]]},
    },
    Actions={
      {DoSetInfo, info="{Headers: A2783}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="A2781",
    Conditions={
      {check.body_size, max=100000},
      "CONTENT_ALTERNATIVE",
      "CONTENT_TYPE_BOUNDARY_B1",
      "HEADERS_NOT_IN_REPLY",
      "HEADERS_NOT_LIST",
      "MAILER_MISSED",
      {HeaderMatch, header="Message-ID", regexp=[[^[^\{]++\{[^\}]++\}[^@]++@]]},
      {HeaderMatch, header="From", regexp=[[\bnep-logistics\.com\b]]},
    },
    Actions={
      {DoSetInfo, info="{Headers: A2781}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="A2780",
    Conditions={
      {HeaderMatch, header="Content-Type", regexp=[[boundary="----=_\d{3}_[a-f0-9]{16}_=----"]]},
    },
    Actions={
      {DoSetInfo, info="{Headers: A2780}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="A2779",
    Conditions={
      {check.body_size, max=500000},
      {HeaderMatch, header="Message-ID", regexp="<[a-f0-9]{64}@"},
      {HeaderMatch, header="Content-Type", regexp=[[boundary="=-.{22}=="]]},
      {Any,
      seq1={{check.mime_headers_sequence, value="message-id:from:to:subject:date:content-type:"}},
      seq2={{check.mime_headers_sequence, value="message-id:from:to:subject:date:priority:content-type:"}},
      seq3={{check.mime_headers_sequence, value="message-id:from:to:subject:date:content-type:feedback-id:list-unsubscribe:"}},
    },
    },
    Actions={
      {DoSetInfo, info="{Headers: A2779}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="A2778",
    Conditions={
      {check.body_size, max=2000000},
      "CONTENT_TYPE_BOUNDARY_MS",
      "CONTENT_TYPE_BOUNDARY_WRONGTIME",
      "HEADERS_NOT_IN_REPLY",
      "HEADERS_NOT_LIST",
      {Any,
      msgid1={"MSGID_OE",{HeaderMatch, header="Message-ID", regexp="@[a-z]++>"}},
      msgid2={{HeaderMatch, header="Message-ID", regexp=[[<[A-F0-9]{16}\+[A-F0-9]{32}@[a-z]++>]]}},
      msgid3={"MAILER_MISSED","MSGID_HEXADECIMAL_32",{HeaderMatch, header="Message-ID", regexp=[[@(?![a-z]++\.)[A-Za-z]++\.[a-z]++>]]}},
    },
    },
    Actions={
      {DoSetInfo, info="{Headers: A2778}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="A2776",
    Conditions={
      "HEADERS_NOT_IN_REPLY",
      "HEADERS_NOT_LIST",
      "MSGID_HEXADECIMAL_32",
      {HeaderMatch, header="X-Mailer", regexp="Microsoft CDO for Windows 2000"},
      {HeaderMatch, header="Message-Id", regexp="@USER20160605PI>|@LAPTOP4POAIT76>"},
    },
    Actions={
      {DoSetInfo, info="{Headers: A2776}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="A2774",
    Conditions={
      {HeaderMatch, header="X-Mailer", regexp=[[Foxmail 6, 13, 102, 15 \[cn]]},
    },
    Actions={
      {DoSetInfo, info="{Headers: A2774}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="A2773c",
    Conditions={
      {HeaderMatch, header="Content-Type", regexp=[[boundary="\d{10}_{2}\d{5}"]]},
    },
    Actions={
      {DoSetInfo, info="{Headers: A2773c}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="A2771",
    Conditions={
      "MAILER_CN_TRASH_MAILERS",
      {Any,
      msgid1={"MSGID_DATE_DIGHT_CH"},
      msgid2={"MSGID_HEXADECIMAL_32_LOWCAPS"},
      msgid3={"MSGID_HEXADECIMAL_32"},
      msgid4={{check.msgid_type, value="msgid_non_hex_high"}},
    },
      {Any,
      seq1={{check.mime_headers_sequence, value="message-id:from:to:subject:date:content-type:x-mailer:"}},
      seq2={{check.mime_headers_sequence, value="message-id:from:to:subject:date:x-mailer:content-type:"}},
      seq3={{check.mime_headers_sequence, value="x-mailer:from:to:subject:message-id:date:content-type:content-transfer-encoding:"}},
      seq4={{check.mime_headers_sequence, value="message-id:from:to:subject:date:content-type:content-transfer-encoding:x-mailer:"}},
      seq5={{check.mime_headers_sequence, regexp="^message-id:from:to:subject:date:x-mailer:content-type:content-transfer-encoding:(?:feedback-id:)?$"}},
      seq6={{check.mime_headers_sequence, value="from:message-id:to:subject:date:x-mailer:content-type:content-transfer-encoding:"}},
      seq7={{check.mime_headers_sequence, value="message-id:from:subject:date:x-mailer:content-type:content-transfer-encoding:"}},
      seq8={{check.mime_headers_sequence, value="message-id:from:to:date:x-mailer:content-type:subject:"}},
    },
      {Exception, header="From", regexp=[=[[@.]turkartekstil\.com>]=]},
    },
    Actions={
      {DoSetInfo, info="{Headers: A2771}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="A2771a",
    Conditions={
      "HEADERS_NOT_IN_REPLY",
      "HEADERS_NOT_LIST",
      "MAILER_OTHER",
      "MSGID_HEXADECIMAL_32_LOWCAPS",
      {check.mime_headers_sequence, value="x-mailer:from:to:subject:message-id:date:content-type:content-transfer-encoding:"},
    },
    Actions={
      {DoSetInfo, info="{Headers: A2771a}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="A2771b",
    Conditions={
      {check.body_size, max=100000},
      "HEADERS_DOMAIN_FROM_NOT_MATCHES_DOMAIN_REPLY_TO",
      "HEADERS_NOT_IN_REPLY",
      "MAILER_CN_TRASH_MAILERS",
      "MSGID_HEXADECIMAL_32_LOWCAPS",
    },
    Actions={
      {DoSetInfo, info="{Headers: A2771b}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="A2769",
    Conditions={
      "HEADERS_DOMAIN_FROM_NOT_MATCHES_SMTP",
      "FROM_REAL_NAME_MATCHES_EMAIL",
      "HEADERS_NOT_IN_REPLY",
      "HEADERS_NOT_LIST",
      "MSGID_SIMPLE",
      "NO_DKIM",
      "REPLY_TO_NO_REAL",
      {HeaderMatch, header="X-Mailer", regexp=[[^\s*tp-email ver\b]]},
      {HeaderMatch, header="Message-ID", regexp=[[<[A-Z0-9]++\.[A-Z0-9]++@]]},
    },
    Actions={
      {DoSetInfo, info="{Headers: A2769}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="A2767",
    Conditions={
      "HEADERS_NOT_IN_REPLY",
      "HEADERS_NOT_LIST",
      "MSGID_APPLE",
      "REPLY_TO_MISSED",
      "TO_AND_CC_MISSED_OR_UNDISCLOSED",
      {HeaderMatch, header="X-Mailer", regexp=[[^\s*+MailMasterPC]]},
      {Any,
      from1={"FROM_REAL_NAME_MATCHES_EMAIL"},
      from2={"FROM_MAIL_FREE_HOSTING"},
    },
    },
    Actions={
      {DoSetInfo, info="{Headers: A2767}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="A2766",
    Conditions={
      {check.body_size, max=90000, min=300},
      {check.uniq_non_av_urls, max=40, min=2},
      {HeaderMatch, header="Message-Id", regexp=[[<(?i)[a-z]{7}\.\d{5}\.\d{3}\.[a-z]{3}(?:-\[\w++\])?@]]},
    },
    Actions={
      {DoSetInfo, info="{Headers: A2766}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="A2765",
    Conditions={
      {check.body_size, max=500000},
      {HeaderMatch, header="List-Unsubscribe", regexp=[[\bfinancialanalystmail\.com\b]]},
    },
    Actions={
      {DoSetInfo, info="{Headers: A2765}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="A2764",
    Conditions={
      {check.body_size, max=500000},
      "HEADERS_NOT_IN_REPLY",
      "HEADERS_NOT_LIST",
      "NO_DKIM",
      "REPLY_TO_MISSED",
      {Any,
      c1={{HeaderMatch, header="From", regexp="@kernal"}},
      c2={{HeaderMatch, header="Subject", regexp=[[(?i)\bkernal\b]]}},
    },
      {HeaderMatch, header="X-Mailer", regexp="Microsoft Outlook"},
      {HeaderMatch, header="Received", regexp=[[by smtp\.aliyun-inc\.com|\bqq\.com\b]]},
    },
    Actions={
      {DoSetInfo, info="{Headers: A2764}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="A2759",
    Conditions={
      {check.body_size, max=3000000},
      "CONTENT_TYPE_BOUNDARY_MS",
      "CONTENT_TYPE_BOUNDARY_WRONGTIME",
      "HEADERS_FAKE_REPLY_TO_USERNAME",
      "HEADERS_NOT_IN_REPLY",
      "HEADERS_NOT_LIST",
      "MAILER_MISSED",
      "MSGID_DATE_HEX32",
    },
    Actions={
      {DoSetInfo, info="{Headers: A2759}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="A2758",
    Conditions={
      {HeaderMatch, header="Message-Id", regexp=[[<0{32}\.\w++\.\w++@]]},
    },
    Actions={
      {DoSetInfo, info="{Headers: A2758}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="A2756",
    Conditions={
      {check.body_size, max=100000, min=100},
      {HeaderMatch, header="Message-ID", regexp="@DESKTOP-JPR3HB2>"},
    },
    Actions={
      {DoSetInfo, info="{Headers: A2756}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="A2748",
    Conditions={
      "HEADERS_NOT_IN_REPLY",
      "HEADERS_NOT_LIST",
      "MAILER_MISSED",
      {HeaderMatch, header="Message-ID", regexp=[[<\d++#\d++#[^@]++@[^#]++#\w++#\d]]},
    },
    Actions={
      {DoSetInfo, info="{Headers: A2748}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="A2744",
    Conditions={
      {check.body_size, max=1000000},
      "MAILER_PROB_PHISH_ENGINES",
      {HeaderMatch, header="Message-ID", regexp=[[<\d++\.\d++-\{[^\}]++\}-\d++@]]},
      {Exception, header="From", regexp=[[(?i)[.@]seznam\.cz\b]]},
      {Exception, header="From", regexp=[[@ciie\.work]]},
    },
    Actions={
      {DoSetInfo, info="{Headers: A2744}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="A2739",
    Conditions={
      {check.body_size, max=2000000},
      {HeaderMatch, header="Message-ID", regexp=[[^\s*+<[A-Za-z\d_-]{43}\.[A-Za-z\d_-]{43}@]]},
      {Exception, header="From", regexp="clicplan|emagister"},
    },
    Actions={
      {DoSetInfo, info="{Headers: A2739}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="A2715",
    Conditions={
      {check.body_size, max=100000},
      "MAILER_MISSED",
      "MSGID_HEXADECIMAL_32_LOWCAPS",
      {HeaderMatch, header="List-Unsubscribe", regexp=[[<mailto:unsubscribe@em\.servidoresvip\.com\?subject=unsubscribe>]]},
    },
    Actions={
      {DoSetInfo, info="{Headers: A2715}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="A2712",
    Conditions={
      {check.body_size, max=5000},
      {HeaderMatch, header="Received", regexp=[[for <habibamed2020@gmail\.com>]], full_received=true},
    },
    Actions={
      {DoSetInfo, info="{Headers: A2712}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="A2674",
    Conditions={
      {HeaderMatch, header="To", regexp="[А-Яа-я]"},
      {HeaderMatch, header="To", regexp=[[ https?://\w[^<]++<]]},
      {HeaderMatch, header="To", regexp=[[@str\.mos\.ru>]], negative=true},
      {HeaderMatch, header="From", regexp=[[@stroimprosto-msk\.ru>]], negative=true},
      {HeaderMatch, header="From", regexp=[[\bgov\.kirovsk\.ru\b]], negative=true},
      {HeaderMatch, header="From", regexp=[[\bmts\.ru\b]], negative=true},
      {HeaderMatch, header="From", regexp=[=[[@.]mos\.ru\b]=], negative=true},
      {HeaderMatch, header="From", regexp=[=[[@.]mchs\.gov\.ru\b]=], negative=true},
    },
    Actions={
      {DoSetInfo, info="{Headers: A2674}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="A2525",
    Conditions={
      {check.body_size, max=5000000},
      "TO_CONTAINS_15_EMAILS",
      "HEADERS_NOT_LIST",
      "NO_DKIM",
      {HeaderMatch, header="Subject", regexp="^ (?:Главе|Руководителю|Начальнику|Главному бухгалтеру) "},
      "FROM_MAIL_FREE_HOSTING",
      {Exception, header="From", regexp=[[(?i)brestgorcom|\bzavod_ogt@|<vdvinsk-rk@|\bbrest\.mr@|<tasis13@]]},
      {Exception, header="To", regexp=[[@brestmr\.by\b]]},
      {Exception, header="To", regexp=[[@gzir\.by\b]]},
    },
    Actions={
      {DoSetInfo, info="{Headers: A2525}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="A2509",
    Conditions={
      {check.body_size, max=10},
      "MAILER_SOME_SPAM_MAILERS",
      "HEADERS_NOT_INTERNAL_OR_TEST_LETTER",
      {Any,
      from1={"FROM_HAS_MIXED_LETTERS"},
      from2={"FROM_LIKELY_RANDOM"},
    },
    },
    Actions={
      {DoSetInfo, info="{Headers: A2509}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="A2499",
    Conditions={
      {check.body_size, max=5000, min=1000},
      "HEADERS_DOMAIN_FROM_NOT_MATCHES_DOMAIN_REPLY_TO",
      "MAILER_ADVANCED_MASS_SENDER",
      "REPLY_TO_FREE_HOSTING",
      "TO_AND_CC_MISSED",
      "NO_DKIM",
      {HeaderMatch, header="Message-ID", regexp=[[<(?:[a-f\d]{8}\$[a-f\d]{8}\$[a-f\d]{8}\$?|[A-F\d]{32})@]], negative=true},
    },
    Actions={
      {DoSetInfo, info="{Headers: A2499}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="A2495",
    Conditions={
      {check.body_size, max=30},
      "CONTENT_TYPE_MISSED",
      "MAILER_MISSED",
      "MSGID_MISSED",
      "HEADERS_NOT_INTERNAL_OR_TEST_LETTER",
      {Any,
      subj_empt={"SUBJECT_EMPTY"},
      subj_missed={"SUBJECT_MISSED"},
    },
      {FromList, list="real_kaspersky_domains", negative=true},
      {check.from_domain, list="real_kaspersky_domains_new", negative=true},
    },
    Actions={
      {DoSetInfo, info="{Headers: A2495}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="A2489",
    Conditions={
      {check.body_size, max=10000},
      "SUBJECT_SINGLE_ENGLISH_WORD",
      "HEADERS_NOT_LIST",
      {Any,
      to={"TO_AND_CC_MISSED_OR_UNDISCLOSED"},
      from={{HeaderMatch, header="From", regexp=[[noreply@outlook\.com]]}},
    },
      "HEADERS_FROM_NOT_MATCHES_REPLY_TO",
      "REPLY_TO_FREE_HOSTING",
    },
    Actions={
      {DoSetInfo, info="{Headers: A2489}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="A2451",
    Conditions={
      {check.body_size, max=20},
      "CONTENT_TYPE_MISSED",
      "FROM_FORMAL_NAME_IN_EMAIL",
      "HEADERS_FROM_NOT_MATCHES_REPLY_TO",
      "REPLY_TO_FREE_HOSTING",
      "HEADERS_NOT_INTERNAL_OR_TEST_LETTER",
      {FromList, list="mail_free_hosting", negative=true},
    },
    Actions={
      {DoSetInfo, info="{Headers: A2451}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="A2450",
    Conditions={
      {check.body_size, max=20},
      "CONTENT_TYPE_MISSED",
      "FROM_NEW_DOMAIN_AVERAGE",
      "HEADERS_NOT_INTERNAL_OR_TEST_LETTER",
    },
    Actions={
      {DoSetInfo, info="{Headers: A2450}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="A2445",
    Conditions={
      {check.body_size, max=1000000},
      "CONTENT_MIXED",
      "HEADERS_NOT_LIST",
      {HeaderMatch, header="Subject", regexp=[[(?i)\b(?:Payment|Invoice)\b]]},
      {HeaderMatch, header="CC", regexp="(?:[^@]+@){50}"},
      {Exception, header="From", regexp=[=[[@.]ustay\.com\b]=]},
    },
    Actions={
      {DoSetInfo, info="{Headers: A2445}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="A2423",
    Conditions={
      {check.body_size, max=1500000},
      "TEMPLATE_MSGPANEL_EMAIL_SERVICE",
      "FROM_EMAIL_MARKETER",
      {HeaderMatch, header="Return-Path", regexp=[[^ <?postman\d*+@(?:\w++\.)?(?:justeml\.com|iqemail\.ru|emluni\.com|emlstart\.com|besteml\.com|starteml\.com|geteml\.com|goeml\.com|emlapp\.com)]]},
    },
    Actions={
      {DoSetInfo, info="{Headers: A2423}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="A2400",
    Conditions={
      {check.body_size, max=20},
      "FROM_NEW_DOMAIN",
      {Any,
      msgid={{HeaderMatch, header="Message-Id", regexp=[[<20\d{2}[01]\d[0-3]\d[0-2]\d[0-5]\d[0-5]\d\.(?![A-Fa-f\d]++%)[A-Za-z\d]{8,11}$[A-Z][a-z]++@]]}},
      subj_empt={"SUBJECT_EMPTY"},
      subj_missed={"SUBJECT_MISSED"},
    },
    },
    Actions={
      {DoSetInfo, info="{Headers: A2400}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="A2322",
    Conditions={
      {check.body_size, max=800000},
      "CONTENT_MULTIPART",
      "MAILER_MISSED",
      {Any,
      engine1={"CONTENT_TYPE_BOUNDARY_HEX_28","MSGID_HEXADECIMAL_32"},
      engine2={"CONTENT_TYPE_BOUNDARY_HEX_NOT_32_28","MSGID_LOWCAPS_HEX_NOT_32_28_WITH_40"},
    },
      {Any,
      from_free={{HeaderMatch, header="From", regexp=[[^\s*+"\."\s*+<]]},"FROM_MAIL_FREE_HOSTING"},
      from_reply={"REPLY_TO_FREE_HOSTING",{FromList, list="mail_free_hosting", negative=true}},
    },
      {Exception, header="From", regexp="@.*softline"},
      {Exception, header="Reply-To", regexp="@.*softline"},
      {Exception, header="From", regexp=[[@agroworld\.kz]]},
      {Exception, header="From", regexp=[[@ite-russia\.ru]]},
    },
    Actions={
      {DoSetInfo, info="{Headers: A2322}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="A2302",
    Conditions={
      {HeaderMatch, header="To", regexp="^ Recipients <"},
      "FROM_KNOWN_COMPANIES",
    },
    Actions={
      {DoSetInfo, info="{Headers: A2302}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="A2298",
    Conditions={
      {check.body_size, max=1093035},
      {HeaderMatch, header="X-Mailer", regexp=[[Alife12\s*+$]]},
    },
    Actions={
      {DoSetInfo, info="{Headers: A2298}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="A2277",
    Conditions={
      {check.body_size, max=10},
      "CONTENT_TYPE_MISSED",
      "MAILER_MISSED",
      "SUBJECT_MISSED",
      "TO_AND_CC_MISSED",
      {HeaderMatch, header="Message-Id", regexp="^[^@]++$"},
    },
    Actions={
      {DoSetInfo, info="{Headers: A2277}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="A2170",
    Conditions={
      {check.body_size, max=10000},
      {HasHeader, header="Received"},
      "MAILER_MISSED",
      "CONTENT_TYPE_MISSED",
      "MSGID_MISSED",
      "TO_AND_CC_MISSED",
      {Any,
      from={{HeaderMatch, header="From", regexp=[[^\s*+(?![A-Z]?[a-z]++[\s<]|[A-Z]++[\s<])([A-Za-z]++)\s*+<(?!\1)[a-z]++@]]}},
      subj={"SUBJECT_MISSED"},
    },
      {Exception, header="FROM", regexp=[[kaspersky@VirSCAN\.org]]},
      {Exception, header="Received", regexp=[[\b(?:techart\.ru|midbank\.com\.eg)\b]]},
      {FromList, list="real_kaspersky_domains", negative=true},
      {check.from_domain, list="real_kaspersky_domains_new", negative=true},
    },
    Actions={
      {DoSetInfo, info="{Headers: A2170}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="A2069",
    Conditions={
      {BodySize, max=10},
      "REPLY_TO_MISSED",
      "MAILER_MISSED",
      "CONTENT_TYPE_MISSED",
      "MSGID_FORGED",
    },
    Actions={
      {DoSetInfo, info="{Headers: A2069}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="Spam_B3_anomalies",
    Conditions={
      {HasHeader, header="From"},
      {FromList, list="b3_anomalies"},
    },
    Actions={
      {DoSetInfo, info="{Headers: Spam_B3_anomalies}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="A3102",
    Conditions={
      {check.body_size, max=10000, min=100},
      {HeaderMatch, header="Message-ID", regexp=[[<xserial\.[^@=]{100,}=+@]]},
      {HeaderMatch, header="From", regexp=[[(?:[ТтTt][ИиIiUu][НнHNn][Ььb]?[KkКк][ОоOo0][BВвФфFfVv]|[^A-Za-zА-Яа-я][ТтTt][\s.-]?[BbБб][AaАа][NnHhНн][KkКк])]]},
      "FROM_HAS_MIXED_LETTERS",
    },
    Actions={
      {DoSetInfo, info="{A3102}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="Spam_from_Google_Groups",
    Conditions={
      {HasHeader, header="X-Google-Group-Id"},
      {HasHeader, header="List-ID"},
      {Any,
      header1={{HeaderMatchList, list="google_groups_id", header="X-Google-Group-Id"}},
      header2={{HeaderMatchList, list="google_groups_list_id", header="List-Id"}},
    },
    },
    Actions={
      {DoSetInfo, info="{Spam_from_Google_Groups}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="Spam_rq_from",
    Conditions={
      {HasHeader, header="From"},
      {FromList, list="rq_from"},
      "CONTENT_TYPE_BOUNDARY_HEX_32_WITH_EQ",
      "MSGID_HEXADECIMAL_32_LOWCAPS",
    },
    Actions={
      {DoSetInfo, info="{Spam_rq_from}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="Spam_B3_stat_temporary",
    Conditions={
      {HasHeader, header="From"},
      {FromList, list="b3_stat"},
    },
    Actions={
      {DoSetInfo, info="{Headers: Spam_B3_stat_temporary}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="Spam_B52_spamware_reply_to",
    Conditions={
      {MessageSize, max=2500000},
      {HasHeader, header="Reply-To"},
      {HeaderMatchList, list="b52", header="Reply-To"},
    },
    Actions={
      {DoSetInfo, info="{Headers: Spam B52: spamware reply to}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="Spam_B3_hard_spamware_from_reg",
    Conditions={
      {HasHeader, header="From"},
      {FromList, list="b3_regex"},
    },
    Actions={
      {DoSetInfo, info="{Headers: Spam_B3_hard_spamware_from_reg}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="Spam_B3_spamware_from",
    Conditions={
      {MessageSize, max=19500000},
      {HasHeader, header="From"},
      "FROM_B3",
      {Exception, header="FROM", regexp=[[Brand Watch Малина <bwmalina@mail\.ru>]]},
      {Exception, header="FROM", regexp=[[Наталья Пракина \+7\(911\)758]]},
      {Exception, header="FROM", regexp=[[Журнал "?На стол руководителю"]]},
      {Exception, header="FROM", regexp=[[eminar_trud@i\.ua]]},
      {Exception, header="FROM", regexp=[[mieen\.ru]]},
      {Exception, header="FROM", regexp=[[viagra-shop\.ru]]},
      {Exception, header="FROM", regexp=[[omskalgebra@ofim\.oscsbras\.ru]]},
      {Exception, header="FROM", regexp="Омский Алгебраический Семинар"},
      {Exception, header="FROM", regexp="Firm Gardener's Green Pharmacy"},
      {Exception, header="FROM", regexp="Духовная семинария"},
      {Exception, header="FROM", regexp="ПОЛИТИЯ"},
      {Exception, header="FROM", regexp=[[kids-admin@mail\.ru]]},
      {Exception, header="FROM", regexp=[[<linux-admin@mail\.ru>]]},
      {Exception, header="FROM", regexp=[[Gardener\'s Green Pharmacy Co\., Ltd]]},
      {Exception, header="FROM", regexp=[[Департамент Семинаров "?РосФинАудит]]},
      {Exception, header="FROM", regexp=[[Слава Фамилия <ya_sportsmen@mail\.ru>]]},
      {Exception, header="FROM", regexp=[[On-Line Семинары <On-Line@garant\.tpi\.ru>]]},
      {Exception, header="MESSAGE-ID", regexp=[[@sender[0-9]\.mail\.ru]]},
      {Exception, header="FROM", regexp="Имя Фамилия <[^@]+@"},
      {Exception, header="FROM", regexp=[[seminar@ufanet\.ru]]},
      {Exception, header="MESSAGE-ID", regexp=[[@viagra-on-line\.com\.ua\b]]},
      {Exception, header="MESSAGE-ID", regexp=[[@ronnefeldt-ronnefeldt\.com]]},
      {Exception, header="FROM", regexp=[[@vash-repetitor\.ru>]]},
      {Exception, header="FROM", regexp="Еженедельник Есть предложение"},
      {Exception, header="FROM", regexp=[[@mlist\.biz ]]},
      {Exception, header="RECEIVED", regexp=[[us2\.mcsv\.net]]},
      {Exception, header="FROM", regexp=[[@zapp\.ru \(]]},
      {Exception, header="FROM", regexp=[[\(903\)531 53 23]]},
      {Exception, header="FROM", regexp="(?i)(?:Ronnefeldt|Hausbrandt)"},
      {Exception, header="FROM", regexp=[[@capin\.ru>]]},
      {Exception, header="FROM", regexp=[[@viagratoyou\.ru>]]},
      {Exception, header="FROM", regexp=[[(?i)VALIUM\s*<invernis@mail\.ru>]]},
      {Exception, header="FROM", regexp=[[\+7\(905\)1717022\s++<zakaz@diplomantica\.ru>]]},
      {Exception, header="FROM", regexp=[[\+7\(925\)036-38-57]]},
      {Exception, header="FROM", regexp=[[<erection@inbox\.ru>]]},
      {Exception, header="FROM", regexp=[[На стол руководителю"?\s*<na\.stol\.sochi@]]},
      {Exception, header="FROM", regexp=[=[[Аа]ртем\s*<erection_83@mail\.ru>]=]},
      {Exception, header="FROM", regexp=[[<4ka4@bk\.ru]]},
      {Exception, header="FROM", regexp=[[<swisswatchservice@gmail\.com>]]},
      {Exception, header="FROM", regexp=[[solnzekiev@gmail\.com]]},
      {Exception, header="FROM", regexp="Жалобы и предложения генеральному директору"},
      {Exception, header="FROM", regexp=[[yxodirk@mail\.ru]]},
      {Exception, header="FROM", regexp=[[<kulturagaksu\.2011@mail\.ru>]]},
      {Exception, header="FROM", regexp="Уход за могилами в Бишкеке"},
      {Exception, header="FROM", regexp=[[@game-pad\.ru]]},
      {Exception, header="FROM", regexp=[[<swatch8585@mail\.ru>]]},
      {Exception, header="FROM", regexp=[[<info@mybag\.ru>]]},
      {Exception, header="FROM", regexp=[[About\.com Weight Loss" <newsletters@about\.com>]]},
      {Exception, header="FROM", regexp=[[EduMarket Бухгалтеру"? <info@edu]]},
      {Exception, header="FROM", regexp=[[Размещение рекламы"? *+<mail@svahatv\.ru>]]},
      {Exception, header="FROM", regexp=[[Светлана <Devyatovskih@yandex\.ru <89220588707>]]},
      {Exception, header="FROM", regexp=[[<support@govoryastchij-homyak\.ru>]]},
      {Exception, header="FROM", regexp=[[<pronelat@yandex\.ru>]]},
      {Exception, header="FROM", regexp=[[admin@jazz-shop\.ru]]},
    },
    Actions={
      {DoSetSpamRate, info="{Headers: Spam B3: spamware from}"},
    },
  },
  {
    Id="Spam_B3_old_entries",
    Conditions={
      {MessageSize, max=200000},
      {HasHeader, header="From"},
      {FromList, list="to_be_removed"},
      {Exception, header="FROM", regexp=[[Наталья Пракина \+7\(911\)758]]},
      {Exception, header="FROM", regexp=[[Журнал "?На стол руководителю"]]},
      {Exception, header="FROM", regexp=[[eminar_trud@i\.ua]]},
      {Exception, header="FROM", regexp=[[mieen\.ru]]},
      {Exception, header="FROM", regexp=[[viagra-shop\.ru]]},
      {Exception, header="FROM", regexp=[[omskalgebra@ofim\.oscsbras\.ru]]},
      {Exception, header="FROM", regexp="Омский Алгебраический Семинар"},
      {Exception, header="FROM", regexp="Firm Gardener's Green Pharmacy"},
      {Exception, header="FROM", regexp="Духовная семинария"},
      {Exception, header="FROM", regexp="ПОЛИТИЯ"},
      {Exception, header="FROM", regexp=[[kids-admin@mail\.ru]]},
      {Exception, header="FROM", regexp=[[<linux-admin@mail\.ru>]]},
      {Exception, header="FROM", regexp=[[Gardener\'s Green Pharmacy Co\., Ltd]]},
      {Exception, header="FROM", regexp=[[Департамент Семинаров "?РосФинАудит]]},
      {Exception, header="FROM", regexp=[[Слава Фамилия <ya_sportsmen@mail\.ru>]]},
      {Exception, header="FROM", regexp=[[On-Line Семинары <On-Line@garant\.tpi\.ru>]]},
      {Exception, header="MESSAGE-ID", regexp=[[@sender[0-9]\.mail\.ru]]},
      {Exception, header="FROM", regexp="Имя Фамилия <[^@]+@"},
      {Exception, header="FROM", regexp=[[seminar@ufanet\.ru]]},
      {Exception, header="MESSAGE-ID", regexp=[[@viagra-on-line\.com\.ua\b]]},
      {Exception, header="MESSAGE-ID", regexp=[[@ronnefeldt-ronnefeldt\.com]]},
      {Exception, header="FROM", regexp=[[@vash-repetitor\.ru>]]},
      {Exception, header="FROM", regexp="Еженедельник Есть предложение"},
      {Exception, header="FROM", regexp=[[@mlist\.biz ]]},
      {Exception, header="RECEIVED", regexp=[[us2\.mcsv\.net]]},
      {Exception, header="FROM", regexp=[[@zapp\.ru \(]]},
      {Exception, header="FROM", regexp=[[\(903\)531 53 23]]},
      {Exception, header="FROM", regexp="(?i)(?:Ronnefeldt|Hausbrandt)"},
      {Exception, header="FROM", regexp=[[@capin\.ru>]]},
      {Exception, header="FROM", regexp=[[@viagratoyou\.ru>]]},
      {Exception, header="FROM", regexp=[[(?i)VALIUM\s*<invernis@mail\.ru>]]},
      {Exception, header="FROM", regexp=[[\+7\(905\)1717022\s++<zakaz@diplomantica\.ru>]]},
      {Exception, header="FROM", regexp=[[\+7\(925\)036-38-57]]},
      {Exception, header="FROM", regexp=[[На стол руководителю"?\s*<na\.stol\.sochi@]]},
    },
    Actions={
      {DoSetSpamRate, info="{Headers: Spam B3: old entries}"},
    },
  },
  {
    Id="Spam_from_drugs_spamware_from",
    Conditions={
      {MessageSize, max=200000},
      {HasHeader, header="From"},
      {FromList, list="from_drugs"},
      {Exception, header="FROM", regexp=[[Наталья Пракина \+7\(911\)758]]},
      {Exception, header="FROM", regexp=[[Журнал "?На стол руководителю"]]},
      {Exception, header="FROM", regexp=[[eminar_trud@i\.ua]]},
      {Exception, header="FROM", regexp=[[mieen\.ru]]},
      {Exception, header="FROM", regexp=[[viagra-shop\.ru]]},
      {Exception, header="FROM", regexp=[[omskalgebra@ofim\.oscsbras\.ru]]},
      {Exception, header="FROM", regexp="Омский Алгебраический Семинар"},
      {Exception, header="FROM", regexp="Firm Gardener's Green Pharmacy"},
      {Exception, header="FROM", regexp="Духовная семинария"},
      {Exception, header="FROM", regexp="ПОЛИТИЯ"},
      {Exception, header="FROM", regexp=[[kids-admin@mail\.ru]]},
      {Exception, header="FROM", regexp=[[<linux-admin@mail\.ru>]]},
      {Exception, header="FROM", regexp=[[Gardener\'s Green Pharmacy Co\., Ltd]]},
      {Exception, header="FROM", regexp=[[Департамент Семинаров "?РосФинАудит]]},
      {Exception, header="FROM", regexp=[[Слава Фамилия <ya_sportsmen@mail\.ru>]]},
      {Exception, header="FROM", regexp=[[On-Line Семинары <On-Line@garant\.tpi\.ru>]]},
      {Exception, header="MESSAGE-ID", regexp=[[@sender[0-9]\.mail\.ru]]},
      {Exception, header="FROM", regexp="Имя Фамилия <[^@]+@"},
      {Exception, header="FROM", regexp=[[seminar@ufanet\.ru]]},
      {Exception, header="MESSAGE-ID", regexp=[[@viagra-on-line\.com\.ua\b]]},
      {Exception, header="MESSAGE-ID", regexp=[[@ronnefeldt-ronnefeldt\.com]]},
      {Exception, header="FROM", regexp=[[@vash-repetitor\.ru>]]},
      {Exception, header="FROM", regexp="Еженедельник Есть предложение"},
      {Exception, header="FROM", regexp=[[@mlist\.biz ]]},
      {Exception, header="RECEIVED", regexp=[[us2\.mcsv\.net]]},
      {Exception, header="FROM", regexp=[[@zapp\.ru \(]]},
      {Exception, header="FROM", regexp=[[\(903\)531 53 23]]},
      {Exception, header="FROM", regexp="(?i)(?:Ronnefeldt|Hausbrandt)"},
      {Exception, header="FROM", regexp=[[@capin\.ru>]]},
      {Exception, header="FROM", regexp=[[@viagratoyou\.ru>]]},
      {Exception, header="FROM", regexp=[[(?i)VALIUM\s*<invernis@mail\.ru>]]},
      {Exception, header="FROM", regexp=[[<thomas\.vicodin@gmail\.com>]]},
      {Exception, header="FROM", regexp=[[<valium\.am@mail.ru>]]},
      {Exception, header="FROM", regexp="<walium@mail.ru>"},
      {Exception, header="FROM", regexp=[[(?i)Viagra\s*<egips@mail\.ru>]]},
      {Exception, header="FROM", regexp="(?i)prozac vicodin <l88l@bk.ru>"},
      {Exception, header="FROM", regexp=[[(?i)Levittra Hazard <shikamar@yandex\.ru>]]},
      {Exception, header="FROM", regexp=[[ppharma-consult\.com]]},
    },
    Actions={
      {DoSetSpamRate, info="{Headers: Spam from_drugs: spamware from}"},
    },
  },
  {
    Id="Spam_from_Icontact_Email_Marketer",
    Conditions={
      "TEMPLATE_ICONTACT_EMAIL_MARKETER_PATTERN",
      "FROM_EMAIL_MARKETER",
    },
    Actions={
      {DoSetSpamRate, info="{Headers: Spam from Icontact Email Marketer}"},
    },
  },
  {
    Id="Spam_from_Mailjet_Email_Marketer",
    Conditions={
      "TEMPLATE_MAILJET_MARKETER",
      "FROM_EMAIL_MARKETER",
    },
    Actions={
      {DoSetSpamRate, info="{Headers: Spam from Mailjet Email Marketer}"},
    },
  },
  {
    Id="Spam_from_Madmimi_Email_Marketer",
    Conditions={
      "TEMPLATE_MADMIMI_MARKETER",
      "FROM_EMAIL_MARKETER",
    },
    Actions={
      {DoSetSpamRate, info="{Headers: Spam from Madmimi Email Marketer}"},
    },
  },
  {
    Id="Spam_from_Dotmailer_Email_Marketer",
    Conditions={
      "TEMPLATE_DOTMAILER_MARKETER",
      "FROM_EMAIL_MARKETER",
    },
    Actions={
      {DoSetSpamRate, info="{Headers: Spam from Dotmailer Email Marketer}"},
    },
  },
  {
    Id="Spam_from_Rapidmail_Email_Marketer",
    Conditions={
      "TEMPLATE_RAPIDMAIL_EMAIL_MARKETER_PATTERN",
      "FROM_EMAIL_MARKETER",
    },
    Actions={
      {DoSetSpamRate, info="{Headers: Spam from Rapidmail Email Marketer}"},
    },
  },
  {
    Id="Spam_from_CreateSend_Email_Marketer",
    Conditions={
      "TEMPLATE_CREATESEND_EMAIL_MARKETER_PATTERN",
      "FROM_EMAIL_MARKETER",
    },
    Actions={
      {DoSetSpamRate, info="{Headers: Spam from CreateSend Email Marketer}"},
    },
  },
  {
    Id="Spam_from_CriticalImpact_Email_Marketer",
    Conditions={
      "TEMPLATE_CRITICAL_IMPACT_EMAIL_MARKETER_PATTERN",
      "FROM_EMAIL_MARKETER",
    },
    Actions={
      {DoSetSpamRate, info="{Headers: Spam from CriticalImpact Email Marketer}"},
    },
  },
  {
    Id="Spam_from_Mailup_Email_Marketer",
    Conditions={
      "TEMPLATE_MAILUP_EMAIL_MARKETER_PATTERN",
      "FROM_EMAIL_MARKETER",
    },
    Actions={
      {DoSetSpamRate, info="{Headers: Spam from Mailup Email Marketer}"},
    },
  },
  {
    Id="Spam_from_Mailxpertise_Email_Service",
    Conditions={
      {BodySize, max=900000},
      "TEMPLATE_MAILXPERTISE_EMAIL_SERVICE",
      "FROM_EMAIL_MARKETER",
    },
    Actions={
      {DoSetSpamRate, info="{Headers: Spam from Mailxpertise Email Service}"},
    },
  },
  {
    Id="Spam_from_Sparkpost_Email_Marketer",
    Conditions={
      "TEMPLATE_SPARKPOST_MARKETER",
      "FROM_EMAIL_MARKETER",
    },
    Actions={
      {DoSetSpamRate, info="{Headers: Spam from Sparkpost Email Marketer}"},
    },
  },
  {
    Id="Spam_from_Salsalabs_Email_Marketer",
    Conditions={
      "TEMPLATE_SALSALABS_EMAIL_MARKETER_PATTERN",
      "FROM_EMAIL_MARKETER",
    },
    Actions={
      {DoSetSpamRate, info="{Headers: Spam from Salsalabs Email Marketer}"},
    },
  },
  {
    Id="Spam_from_Silverpop_Email_Marketer",
    Conditions={
      "TEMPLATE_SILVERPOP_EMAIL_MARKETER_PATTERN",
      "FROM_EMAIL_MARKETER",
    },
    Actions={
      {DoSetSpamRate, info="{Headers: Spam from Silverpop Email Marketer}"},
    },
  },
  {
    Id="Spam_from_SW_Google_Marketer",
    Conditions={
      {BodySize, max=500000},
      "TEMPLATE_SW_GOOGLE_MARKETER",
      "FROM_EMAIL_MARKETER",
    },
    Actions={
      {DoSetSpamRate, info="{Headers: Spam from SW Google Marketer}"},
    },
  },
  {
    Id="Spam_from_Hubspot_Email_Marketer",
    Conditions={
      {BodySize, max=900000},
      "TEMPLATE_HUBSPOT_EMAIL_MARKETER_PATTERN",
      "FROM_EMAIL_MARKETER",
    },
    Actions={
      {DoSetSpamRate, info="{Headers: Spam from Hubspot Email Marketer}"},
    },
  },
  {
    Id="Spam_from_Ontraport_Email_Marketer",
    Conditions={
      {BodySize, max=900000},
      "TEMPLATE_ONTRAPORT_MARKETER_PATTERN",
      "FROM_EMAIL_MARKETER",
    },
    Actions={
      {DoSetSpamRate, info="{Headers: Spam from Ontraport Email Marketer}"},
    },
  },
  {
    Id="Spam_from_ContactLab_Email_Marketer",
    Conditions={
      {BodySize, max=900000},
      "TEMPLATE_CONTACTLAB_EMAIL_MARKETER_PATTERN",
      "FROM_EMAIL_MARKETER",
    },
    Actions={
      {DoSetSpamRate, info="{Headers: Spam from ContactLab Email Marketer}"},
    },
  },
  {
    Id="Spam_from_Campaigner_Email_Marketer",
    Conditions={
      "TEMPLATE_CAMPAIGNER_MARKETER_PATTERN",
      "FROM_EMAIL_MARKETER",
    },
    Actions={
      {DoSetSpamRate, info="{Headers: Spam from Campaigner Email Marketer}"},
    },
  },
  {
    Id="Spam_from_Mktomail_Email_Marketer",
    Conditions={
      {BodySize, max=900000},
      "TEMPLATE_MKTOMAIL_MARKETER_PATTERN",
      "FROM_EMAIL_MARKETER",
      {Exception, header="To", regexp=[=[[@.]attijariwafa\.com\.eg\b]=]},
    },
    Actions={
      {DoSetSpamRate, info="{Headers: Spam from Mktomail Email Marketer}"},
    },
  },
  {
    Id="Spam_from_Sendersrv_Email_Marketer",
    Conditions={
      {BodySize, max=900000},
      "TEMPLATE_SENDERSRV_MARKETER_PATTERN",
      "FROM_EMAIL_MARKETER",
    },
    Actions={
      {DoSetSpamRate, info="{Headers: Spam from Sendersrv Email Marketer}"},
    },
  },
  {
    Id="Spam_from_Mpst",
    Conditions={
      {BodySize, max=900000},
      "TEMPLATE_MPST_MARKETER",
      "FROM_EMAIL_MARKETER",
    },
    Actions={
      {DoSetSpamRate, info="{Headers: Spam from Mpst}"},
    },
  },
  {
    Id="Spam_from_Msgpanel",
    Conditions={
      {BodySize, max=5000000},
      "TEMPLATE_MSGPANEL_EMAIL_SERVICE",
      "FROM_EMAIL_MARKETER",
    },
    Actions={
      {DoSetSpamRate, info="{Headers: Spam from Msgpanel}"},
    },
  },
  {
    Id="Spam_from_Interspire_Email_Marketer",
    Conditions={
      {BodySize, max=900000},
      "TEMPLATE_EMAIL_MARKETER_PATTERN",
      "FROM_EMAIL_MARKETER",
    },
    Actions={
      {DoSetSpamRate, info="{Headers: Spam from Interspire Email Marketer}"},
    },
  },
  {
    Id="Spam_from_Interspire_Email_Marketer_v_1",
    Conditions={
      {BodySize, max=900000},
      "TEMPLATE_ANOTHER_EMAIL_MARKETER_PATTERN",
      "FROM_EMAIL_MARKETER",
    },
    Actions={
      {DoSetSpamRate, info="{Headers: Spam from Interspire Email Marketer v.1}"},
    },
  },
  {
    Id="Spam_from_Interspire_Email_Marketer_v_2",
    Conditions={
      {BodySize, max=900000},
      "TEMPLATE_COMPLETELY_DIFFERENT_EMAIL_MARKETER_PATTERN",
      "FROM_EMAIL_MARKETER",
    },
    Actions={
      {DoSetSpamRate, info="{Headers: Spam from Interspire Email Marketer v.2}"},
    },
  },
  {
    Id="Spam_from_Interspire_Email_Marketer_v_3",
    Conditions={
      {BodySize, max=900000},
      "TEMPLATE_AND_ANOTHER_EMAIL_MARKETER_PATTERN",
      "FROM_EMAIL_MARKETER",
    },
    Actions={
      {DoSetSpamRate, info="{Headers: Spam from Interspire Email Marketer v.3}"},
    },
  },
  {
    Id="Spam_from_Constant_Contact_Email_Marketer",
    Conditions={
      {BodySize, max=900000},
      "TEMPLATE_CONSTANT_CONTACT_EMAIL_MARKETER_PATTERN",
      "FROM_EMAIL_MARKETER",
    },
    Actions={
      {DoSetSpamRate, info="{Headers: Spam from Constant Contact Email Marketer}"},
    },
  },
  {
    Id="Spam_from_Convertkit_Marketer",
    Conditions={
      {BodySize, max=900000},
      "TEMPLATE_CONVERTKIT_PATTERN",
      "FROM_EMAIL_MARKETER",
    },
    Actions={
      {DoSetSpamRate, info="{Headers: Spam from Convertkit Marketer}"},
    },
  },
  {
    Id="Spam_from_Aweber_Email_Marketer",
    Conditions={
      "TEMPLATE_AWEBER_MARKETER_PATTERN",
      "FROM_EMAIL_MARKETER",
    },
    Actions={
      {DoSetSpamRate, info="{Headers: Spam from Aweber Email Marketer}"},
    },
  },
  {
    Id="Spam_from_Camp_Marketer",
    Conditions={
      {BodySize, max=900000},
      "TEMPLATE_CAMP_MARKETER_PATTERN",
      "FROM_EMAIL_MARKETER",
    },
    Actions={
      {DoSetSpamRate, info="{Headers: Spam from Camp Marketer}"},
    },
  },
  {
    Id="Spam_from_Sendpulse_Marketer",
    Conditions={
      {BodySize, max=900000},
      "TEMPLATE_SENDPULSE_PATTERN",
      "FROM_EMAIL_MARKETER",
    },
    Actions={
      {DoSetSpamRate, info="{Headers: Spam from Sendpulse Marketer}"},
    },
  },
  {
    Id="Spam_from_SendSay_Marketer",
    Conditions={
      {BodySize, max=900000},
      "TEMPLATE_SENDSAY_EMAIL_MARKETER_PATTERN",
      "FROM_EMAIL_MARKETER",
    },
    Actions={
      {DoSetSpamRate, info="{Headers: Spam from SendSay Marketer}"},
    },
  },
  {
    Id="Spam_from_Topicaplus_Marketer",
    Conditions={
      {BodySize, max=900000},
      "TEMPLATE_TOPICAPLUS_PATTERN",
      "FROM_EMAIL_MARKETER",
    },
    Actions={
      {DoSetSpamRate, info="{Headers: Spam from Topicaplus Marketer}"},
    },
  },
  {
    Id="Spam_from_SendGrid_Email_Service",
    Conditions={
      {BodySize, max=900000},
      "TEMPLATE_SENDGRID_EMAIL_SERVICE_PATTERN",
      "FROM_EMAIL_MARKETER",
    },
    Actions={
      {DoSetSpamRate, info="{Headers: Spam from SendGrid Email Service}"},
    },
  },
  {
    Id="Spam_from_devMail_Email_Marketer",
    Conditions={
      {BodySize, max=900000},
      "TEMPLATE_DEVMAIL_MARKETER_PATTERN",
      "FROM_EMAIL_MARKETER",
    },
    Actions={
      {DoSetSpamRate, info="{Headers: Spam from devMail Email Marketer}"},
    },
  },
  {
    Id="Spam_from_MailChimp_Email_Marketer",
    Conditions={
      {BodySize, max=900000},
      "TEMPLATE_MAILCHIMP_MARKETER_PATTERN",
      "FROM_EMAIL_MARKETER",
    },
    Actions={
      {DoSetSpamRate, info="{Headers: Spam from MailChimp Email Marketer}"},
    },
  },
  {
    Id="Spam_from_MailMinion_Email_Marketer",
    Conditions={
      {BodySize, max=900000},
      "TEMPLATE_MAILMINION_MARKETER_PATTERN",
      "FROM_EMAIL_MARKETER",
    },
    Actions={
      {DoSetSpamRate, info="{Headers: Spam from MailMinion Email Marketer}"},
    },
  },
  {
    Id="Spam_from_EfficiencyNetwork_Email_Marketer",
    Conditions={
      {BodySize, max=900000},
      "TEMPLATE_EFFICIENCYNETWORK_MARKETER_PATTERN",
      "FROM_EMAIL_MARKETER",
    },
    Actions={
      {DoSetSpamRate, info="{Headers: Spam from EfficiencyNetwork Email Marketer}"},
    },
  },
  {
    Id="Spam_from_MSGFocus",
    Conditions={
      {BodySize, max=900000},
      "TEMPLATE_MSGFOCUS_EMAIL_SERVICE",
      "FROM_EMAIL_MARKETER",
    },
    Actions={
      {DoSetSpamRate, info="{Headers: Spam from MSGFocus}"},
    },
  },
  {
    Id="Spam_from_MailBee",
    Conditions={
      {BodySize, max=900000},
      "TEMPLATE_MAILBEE_EMAIL_SERVICE",
      "FROM_EMAIL_MARKETER",
    },
    Actions={
      {DoSetSpamRate, info="{Headers: Spam from MailBee}"},
    },
  },
  {
    Id="Spam_from_LND_Communication",
    Conditions={
      {BodySize, max=900000},
      "TEMPLATE_LND_COMMUNICATION_EMAIL_SERVICE",
      "FROM_EMAIL_MARKETER",
    },
    Actions={
      {DoSetSpamRate, info="{Headers: Spam from LND Communication}"},
    },
  },
  {
    Id="Spam_from_ActiveTrail_Email_Marketer",
    Conditions={
      {BodySize, max=900000},
      "TEMPLATE_ACTIVETRAIL_EMAIL_MARKETER",
      "FROM_EMAIL_MARKETER",
    },
    Actions={
      {DoSetSpamRate, info="{Headers: Spam from ActiveTrail Email Marketer}"},
    },
  },
  {
    Id="Spam_from_EmailVision_Email_Marketer",
    Conditions={
      {BodySize, max=900000},
      "TEMPLATE_EMAILVISION_EMAIL_MARKETER",
      "FROM_EMAIL_MARKETER",
    },
    Actions={
      {DoSetSpamRate, info="{Headers: Spam from EmailVision Email Marketer}"},
    },
  },
  {
    Id="Spam_from_EMarketing_Suite",
    Conditions={
      {BodySize, max=900000},
      "TEMPLATE_EMARKETING_SUITE",
      "FROM_EMAIL_MARKETER",
      {Exception, header="From", regexp=[[<clients@e\.tektorg\.ru>]]},
    },
    Actions={
      {DoSetSpamRate, info="{Headers: Spam from EMarketing Suite}"},
    },
  },
  {
    Id="Spam_from_Embluejet_Marketer",
    Conditions={
      {BodySize, max=900000},
      "TEMPLATE_EMBLUEJET_EMAIL_MARKETER",
      "FROM_EMAIL_MARKETER",
    },
    Actions={
      {DoSetSpamRate, info="{Headers: Spam from Embluejet Marketer}"},
    },
  },
  {
    Id="Spam_from_MlSend2",
    Conditions={
      {BodySize, max=900000},
      "TEMPLATE_MLSEND2_EMAIL_MARKETER",
      "FROM_EMAIL_MARKETER",
    },
    Actions={
      {DoSetSpamRate, info="{Headers: Spam from MlSend2}"},
    },
  },
  {
    Id="Spam_from_Maropost",
    Conditions={
      {BodySize, max=900000},
      "TEMPLATE_MAROPOST_EMAIL_SERVICE",
      "FROM_EMAIL_MARKETER",
    },
    Actions={
      {DoSetSpamRate, info="{Headers: Spam from Maropost}"},
    },
  },
  {
    Id="Spam_from_Mailster",
    Conditions={
      {BodySize, max=900000},
      "TEMPLATE_MAILSTER_MARKETER",
      "FROM_EMAIL_MARKETER",
    },
    Actions={
      {DoSetSpamRate, info="{Headers: Spam from Mailster}"},
    },
  },
  {
    Id="Spam_from_Msndr",
    Conditions={
      {BodySize, max=900000},
      "TEMPLATE_MSNDR_MARKETER",
      "FROM_EMAIL_MARKETER",
    },
    Actions={
      {DoSetSpamRate, info="{Headers: Spam from Msndr}"},
    },
  },
  {
    Id="Spam_from_Marketion",
    Conditions={
      {BodySize, max=900000},
      "TEMPLATE_MARKETION_MARKETER",
      "FROM_EMAIL_MARKETER",
    },
    Actions={
      {DoSetSpamRate, info="{Headers: Spam from Marketion}"},
    },
  },
  {
    Id="Spam_from_Akna",
    Conditions={
      {BodySize, max=900000},
      "TEMPLATE_AKNA_MARKETER",
      "FROM_EMAIL_MARKETER",
    },
    Actions={
      {DoSetSpamRate, info="{Headers: Spam from Akna}"},
    },
  },
  {
    Id="Spam_from_Egoi",
    Conditions={
      {BodySize, max=900000},
      "TEMPLATE_EGOI_MARKETER",
      "FROM_EMAIL_MARKETER",
    },
    Actions={
      {DoSetSpamRate, info="{Headers: Spam from Egoi}"},
    },
  },
  {
    Id="Spam_from_Elasticemail_Marketer",
    Conditions={
      {BodySize, max=900000},
      "TEMPLATE_ELASTICEMAIL_PATTERN",
      "FROM_EMAIL_MARKETER",
    },
    Actions={
      {DoSetSpamRate, info="{Headers: Spam from Elasticemail Marketer}"},
    },
  },
  {
    Id="Spam_from_Mailrelay",
    Conditions={
      {BodySize, max=900000},
      "TEMPLATE_MAILRELAY_MARKETER",
      "FROM_EMAIL_MARKETER",
    },
    Actions={
      {DoSetSpamRate, info="{Headers: Spam from Mailrelay}"},
    },
  },
  {
    Id="Spam_from_Sgautorepondeur",
    Conditions={
      {BodySize, max=900000},
      "TEMPLATE_SGAUTORESPONDER_MARKETER",
      "FROM_EMAIL_MARKETER",
    },
    Actions={
      {DoSetSpamRate, info="{Headers: Spam from Sgautorepondeur}"},
    },
  },
  {
    Id="Spam_from_Pure360",
    Conditions={
      {BodySize, max=900000},
      "TEMPLATE_PURE360_MARKETER",
      "FROM_EMAIL_MARKETER",
    },
    Actions={
      {DoSetSpamRate, info="{Headers: Spam from Pure360}"},
    },
  },
  {
    Id="Spam_from_Cabestan",
    Conditions={
      {BodySize, max=900000},
      "TEMPLATE_CABESTAN_MARKETER",
      "FROM_EMAIL_MARKETER",
    },
    Actions={
      {DoSetSpamRate, info="{Headers: Spam from Cabestan}"},
    },
  },
  {
    Id="Spam_from_Cleverreach",
    Conditions={
      {BodySize, max=900000},
      "TEMPLATE_CLEVERREACH_MARKETER",
      "FROM_EMAIL_MARKETER",
    },
    Actions={
      {DoSetSpamRate, info="{Headers: Spam from Cleverreach}"},
    },
  },
  {
    Id="Spam_from_Clickdimension",
    Conditions={
      {BodySize, max=900000},
      "TEMPLATE_CLICKDIMENSION_MARKETER",
      "FROM_EMAIL_MARKETER",
    },
    Actions={
      {DoSetSpamRate, info="{Headers: Spam from Clickdimension}"},
    },
  },
  {
    Id="Spam_from_Email_Sending_System",
    Conditions={
      {BodySize, max=900000},
      "TEMPLATE_EMAIL_SENDING_SYSTEM_MARKETER",
      "FROM_EMAIL_MARKETER",
    },
    Actions={
      {DoSetSpamRate, info="{Headers: Spam from Email Sending System}"},
    },
  },
  {
    Id="Spam_from_Exacttarget",
    Conditions={
      {BodySize, max=900000},
      "TEMPLATE_EXACTTARGET_MARKETER",
      "FROM_EMAIL_MARKETER",
    },
    Actions={
      {DoSetSpamRate, info="{Headers: Spam from Exacttarget}"},
    },
  },
  {
    Id="Spam_from_Smart_Send",
    Conditions={
      {BodySize, max=900000},
      "TEMPLATE_SMART_SEND_MARKETER",
      "FROM_EMAIL_MARKETER",
    },
    Actions={
      {DoSetSpamRate, info="{Headers: Spam from Email Sending System}"},
    },
  },
  {
    Id="Spam_from_Sendinblue",
    Conditions={
      {BodySize, max=200000},
      "TEMPLATE_SENDINBLUE_MARKETER",
      "FROM_EMAIL_MARKETER",
    },
    Actions={
      {DoSetSpamRate, info="{Headers: Spam from Sendinblue}"},
    },
  },
  {
    Id="Spam_from_Send360_Marketer",
    Conditions={
      {BodySize, max=900000},
      "TEMPLATE_SEND360_PATTERN",
      "FROM_EMAIL_MARKETER",
    },
    Actions={
      {DoSetSpamRate, info="{Headers: Spam from Send360 Marketer}"},
    },
  },
  {
    Id="Spam_from_Masterbase_Marketer",
    Conditions={
      {BodySize, max=900000},
      "TEMPLATE_MASTERBASE_MARKETER",
      "FROM_EMAIL_MARKETER",
    },
    Actions={
      {DoSetSpamRate, info="{Headers: Spam from Masterbase Marketer}"},
    },
  },
  {
    Id="Spam_from_Zcsend_Marketer",
    Conditions={
      {BodySize, max=900000},
      "TEMPLATE_ZCSEND_MARKETER",
      "FROM_EMAIL_MARKETER",
    },
    Actions={
      {DoSetSpamRate, info="{Headers: Spam from Zcsend Marketer}"},
    },
  },
  {
    Id="Spam_from_Mailigen",
    Conditions={
      {BodySize, max=9000000},
      "TEMPLATE_MAILIGEN_MARKETER",
      "FROM_EMAIL_MARKETER",
    },
    Actions={
      {DoSetSpamRate, info="{Headers: Spam from Mailigen}"},
    },
  },
  {
    Id="Spam_from_Ypml",
    Conditions={
      {BodySize, max=900000},
      "TEMPLATE_YPML_MARKETER",
      "FROM_EMAIL_MARKETER",
    },
    Actions={
      {DoSetSpamRate, info="{Headers: Spam from Ypml}"},
    },
  },
  {
    Id="Spam_from_Mailinternetsub",
    Conditions={
      {check.body_size, max=1500000},
      "TEMPLATE_MAILINTERNETSUB_MARKETER",
      "FROM_EMAIL_MARKETER",
    },
    Actions={
      {DoSetSpamRate, info="{Headers: Spam from Mailinternetsub}"},
    },
  },
  {
    Id="Spam_from_Revotas",
    Conditions={
      {BodySize, max=900000},
      "TEMPLATE_REVOTAS_EMAIL_SERVICE",
      "FROM_EMAIL_MARKETER",
    },
    Actions={
      {DoSetSpamRate, info="{Headers: Spam from Revotas}"},
    },
  },
  {
    Id="Spam_from_Easysendy_Email_Marketer",
    Conditions={
      {BodySize, max=900000},
      "TEMPLATE_EASYSENDY_MARKETER",
      "FROM_EMAIL_MARKETER",
    },
    Actions={
      {DoSetSpamRate, info="{Headers: Spam from Easysendy Email Marketer}"},
    },
  },
  {
    Id="Spam_from_Infusionmail_Email_Marketer",
    Conditions={
      {BodySize, max=900000},
      "TEMPLATE_INFUSIONSOFT_MARKETER",
      "FROM_EMAIL_MARKETER",
    },
    Actions={
      {DoSetSpamRate, info="{Headers: Spam from Infusionmail Email Marketer}"},
    },
  },
  {
    Id="Spam_from_Benchmarkemail_Email_Marketer",
    Conditions={
      {BodySize, max=900000},
      "TEMPLATE_BENCHMARKEMAIL_MARKETER",
      "FROM_EMAIL_MARKETER",
    },
    Actions={
      {DoSetSpamRate, info="{Headers: Spam from Benchmarkemail Email Marketer}"},
    },
  },
  {
    Id="Spam_from_Fromdoppler_Email_Marketer",
    Conditions={
      {BodySize, max=900000},
      "TEMPLATE_FROMDOPPLER_MARKETER",
      "FROM_EMAIL_MARKETER",
    },
    Actions={
      {DoSetSpamRate, info="{Headers: Spam from Fromdoppler Email Marketer}"},
    },
  },
  {
    Id="Spam_from_EMMailer_Email_Marketer",
    Conditions={
      {BodySize, max=900000},
      "TEMPLATE_EMMAILER_MARKETER",
      "FROM_EMAIL_MARKETER",
    },
    Actions={
      {DoSetSpamRate, info="{Headers: Spam from EMMailer Email Marketer}"},
    },
  },
  {
    Id="Spam_from_MailWizz_Marketing_App",
    Conditions={
      {BodySize, max=900000},
      "TEMPLATE_MAILWIZZ_EMAIL_MARKETING_APP",
      "FROM_EMAIL_MARKETER",
    },
    Actions={
      {DoSetSpamRate, info="{Headers: Spam from MailWizz Marketing App}"},
    },
  },
  {
    Id="Spam_from_Apsis",
    Conditions={
      {BodySize, max=900000},
      "TEMPLATE_APSIS_EMAIL_MARKETER",
      "FROM_EMAIL_MARKETER",
    },
    Actions={
      {DoSetInfo, info="{Headers: Spam_from_Apsis}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="Spam_from_EC_messenger",
    Conditions={
      {BodySize, max=900000},
      "TEMPLATE_EC_MESSENGER_MARKETER",
      "FROM_EMAIL_MARKETER",
    },
    Actions={
      {DoSetInfo, info="{Headers: Spam_from_EC_messenger}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="Spam_from_Extravision",
    Conditions={
      {BodySize, max=900000},
      "TEMPLATE_EXTRAVISION",
      "FROM_EMAIL_MARKETER",
    },
    Actions={
      {DoSetInfo, info="{Headers: Spam_from_Extravision}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="Spam_from_Nixmail_Email_Marketer",
    Conditions={
      {BodySize, max=900000},
      "TEMPLATE_NIXMAIL_MARKETER_PATTERN",
      "FROM_EMAIL_MARKETER",
    },
    Actions={
      {DoSetInfo, info="{Headers: Spam from Nixmail Email Marketer}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="Spam_from_Virtualtarget_Email_Marketer",
    Conditions={
      {BodySize, max=900000},
      "TEMPLATE_VIRTUALTARGET_MARKETER",
      "FROM_EMAIL_MARKETER",
    },
    Actions={
      {DoSetSpamRate, info="{Headers: Spam from Virtualtarget Email Marketer}"},
    },
  },
  {
    Id="Spam_from_SmartLead_Marketer",
    Conditions={
      {BodySize, max=900000},
      "TEMPLATE_SMARTLEAD_MARKETER_PATTERN",
      "FROM_EMAIL_MARKETER",
    },
    Actions={
      {DoSetSpamRate, info="{Headers: Spam from SmartLead}"},
    },
  },
  {
    Id="Spam_B17_spamware_smtp",
    Conditions={
      {check.smtp_from_domain, regexp=[[\S]]},
      {check.smtp_from_domain, list="b17"},
    },
    Actions={
      {DoSetInfo, info="{Spam_B17_spamware_smtp}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="Spam from CampaignMaster Email Marketer",
    Conditions={
      {BodySize, max=900000},
      "TEMPLATE_CAMPAIGNMASTER_EMAIL_MARKETER",
      "FROM_EMAIL_MARKETER",
    },
    Actions={
      {DoSetInfo, info="{Spam from CampaignMaster Email Marketer}"},
      {DoSetSpamRate, info="{Headers: Spam from CampaignMaster Email Marketer}"},
    },
  },
}

