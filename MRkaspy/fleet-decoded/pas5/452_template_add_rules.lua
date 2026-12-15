Template_add_rules={
  {
    Id="Templates_Hlux_sequence_with_stocks",
    Conditions={
      {BodySize, max=2500, min=25},
      {AttributeRange, max=3, min=0, attribute="msg_urls"},
      {CategoryMatch, category="Content/Other/Stocks/StockSymbol"},
      {TemplateCheck, family="hlux_templates", template="hlux1"},
    },
    Actions={
      {DoSetSpamRate, info="{Templates: Hlux sequence with stocks}"},
    },
  },
  {
    Id="Templates_Hlux_2_sequence_with_stocks",
    Conditions={
      {BodySize, max=5000, min=25},
      {AttributeRange, max=3, min=0, attribute="msg_urls"},
      "FROM_NO_REAL",
      "TO_NO_REAL",
      {CategoryMatch, category="Content/Other/Stocks/StockSymbol"},
      {HasHeader, header="Content-Type", negative=true},
      {TemplateGroupCheck, family="hlux_templates"},
    },
    Actions={
      {DoSetSpamRate, info="{Templates: Hlux 2 sequence with stocks}"},
    },
  },
  {
    Id="Templates_Hlux_2_sequence_with_stocks_2",
    Conditions={
      {BodySize, max=5000, min=25},
      {AttributeRange, max=3, min=0, attribute="msg_urls"},
      "FROM_NO_REAL",
      "TO_NO_REAL",
      {CategoryMatch, category="Content/Other/Stocks/StocksGeneral"},
      {HasHeader, header="Content-Type", negative=true},
      {TemplateGroupCheck, family="hlux_templates"},
    },
    Actions={
      {DoSetSpamRate, info="{Templates: Hlux 2 sequence with stocks 2}"},
    },
  },
  {
    Id="Templates_Hlux_sequence_with_drugs",
    Conditions={
      {BodySize, max=5000, min=25},
      {Attribute, value=1, attribute="msg_urls"},
      {CategoryMatch, category="Content/Drugs/General"},
      {HasHeader, header="Content-Type", negative=true},
      {TemplateCheck, family="hlux_templates", template="hlux1"},
    },
    Actions={
      {DoSetSpamRate, info="{Templates: Hlux sequence with drugs}"},
    },
  },
  {
    Id="Templates_Hlux_2_sequence_with_drugs",
    Conditions={
      {BodySize, max=5000, min=25},
      {AttributeRange, max=3, min=0, attribute="msg_urls"},
      "FROM_NO_REAL",
      "TO_NO_REAL",
      {CategoryMatch, category="Content/Drugs/General"},
      {HasHeader, header="Content-Type", negative=true},
      {TemplateGroupCheck, family="hlux_templates"},
    },
    Actions={
      {DoSetSpamRate, info="{Templates: Hlux 2 sequence with drugs}"},
    },
  },
  {
    Id="Templates_Maazben_with_Casino",
    Conditions={
      {BodySize, max=5000},
      {CategoryMatch, category="Content/Casino/General"},
      {HeaderMatch, header="Content-Type", regexp="iso-8859-1"},
      {HeaderMatch, header="Message-Id", regexp="<201", negative=true},
      {HeaderMatch, header="Message-Id", regexp=[[\.201]], negative=true},
      {TemplateCheck, family="maazben_templates", template="maazben_1"},
    },
    Actions={
      {DoSetInfo, info="{Templates: Maazben with Casino}"},
      {DoRateAdd, value=50},
    },
  },
  {
    Id="Templates_Maazben_with_German_Casino",
    Conditions={
      {BodySize, max=5000},
      {CategoryMatch, category="Content/Casino/General/German"},
      {HeaderMatch, header="Content-Type", regexp="iso-8859-1"},
      {HeaderMatch, header="Message-Id", regexp="<201", negative=true},
      {HeaderMatch, header="Message-Id", regexp=[[\.201]], negative=true},
      {TemplateCheck, family="maazben_templates", template="maazben_1"},
    },
    Actions={
      {DoSetSpamRate, info="{Templates: Maazben with German Casino}"},
    },
  },
  {
    Id="Templates_Maazben_with_French_Casino",
    Conditions={
      {BodySize, max=5000},
      {CategoryMatch, category="Content/Casino/General/French"},
      {HeaderMatch, header="Content-Type", regexp="iso-8859-1"},
      {HeaderMatch, header="Message-Id", regexp="<201", negative=true},
      {HeaderMatch, header="Message-Id", regexp=[[\.201]], negative=true},
      {TemplateCheck, family="maazben_templates", template="maazben_1"},
    },
    Actions={
      {DoSetSpamRate, info="{Templates: Maazben with French Casino}"},
    },
  },
  {
    Id="Templates_Cutwail_health_weightloss",
    Conditions={
      {BodySize, max=50000},
      {CategoryMatch, category="Content/Drugs/Weightloss"},
      {TemplateCheck, family="cutwail_templates", template="cutwail1"},
    },
    Actions={
      {DoSetInfo, info="{Templates: Cutwail_health_weightloss}"},
      {DoRateAdd, value=50},
    },
  },
  {
    Id="Templates_Cutwail_health2_drugs",
    Conditions={
      {BodySize, max=50000},
      {CategoryMatch, category="Content/Drugs/General"},
      {HeaderMatch, header="Message-Id", regexp="<[A-F0-9]{32}@"},
      {TemplateCheck, family="cutwail_templates", template="cutwail5"},
    },
    Actions={
      {DoSetSpamRate, info="{Templates: Cutwail_health2_drugs}"},
    },
  },
  {
    Id="Templates_Cutwail_Win32_Zbot_ver2",
    Conditions={
      {BodySize, max=30000},
      {TextSize, max=10000},
      {AttributeRange, max=2, min=0, attribute="msg_urls"},
      "CONTENT_MIXED",
      {CategoryMatch, category="Tricks/ReadAttachment"},
      {TemplateCheck, family="cutwail_templates", template="cutwail7"},
      {HeaderMatch, header="Received", regexp=[[from \[\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\] \(port=\d++ helo=\[\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\]\)]]},
      "ATTACHMENT_CONTENT_TYPE_ZIP",
    },
    Actions={
      {DoSetSpamRate, info="{Templates: Cutwail_Win32.Zbot.ver2}"},
    },
  },
  {
    Id="Templates_Cutwail_Thunderbird",
    Conditions={
      {BodySize, max=20000, min=5000},
      {TextSize, max=4000, min=2000},
      "URLS_SINGLE_URL",
      "REPLY_TO_MISSED",
      "CONTENT_ALTERNATIVE",
      "MAILER_THUNDERBIRD",
      {CategoryMatch, category="Content/Phishing/General/Banks"},
      {CategoryMatch, category="Tricks/ReadAttachment"},
      "CONTENT_TYPE_PATTERN_0D0D0D00D0D",
      "RECEIVED_PATTERN_192_168_1",
      {SequenceCheck, sequence="Received:Message-ID:Date:From:User-Agent:MIME-Version:To:Subject:Content-Type:"},
      "ATTACHMENT_CONTENT_TYPE_ZIP",
    },
    Actions={
      {DoSetInfo, info="{Templates: Cutwail_Thunderbird}"},
      {DoRateAdd, value=60},
      {DoQuarantineRecommend},
    },
  },
  {
    Id="Templates_Lethic_DRUGS",
    Conditions={
      {BodySize, max=1000},
      {CategoryMatch, category="Content/Drugs/General"},
      {TemplateGroupCheck, family="lethic_templates"},
      {BodyMatch, where="text", regexp=[[\(Click UNBLOCK]]},
    },
    Actions={
      {DoSetSpamRate, info="{Templates: Lethic_DRUGS}"},
    },
  },
  {
    Id="Templates_Lethic_PORNDATING",
    Conditions={
      {BodySize, max=1000},
      {CategoryMatch, category="Content/PornoDating/Dating"},
      {TemplateGroupCheck, family="lethic_templates"},
      {BodyMatch, where="text", regexp=[[\(Click UNBLOCK]]},
    },
    Actions={
      {DoSetSpamRate, info="{Templates: Lethic_PORNDATING}"},
    },
  },
  {
    Id="Templates_Lethic_PORNDATING_2",
    Conditions={
      {BodySize, max=1000},
      {CategoryMatch, category="Content/PornoDating/Dating"},
      {TemplateGroupCheck, family="lethic_templates"},
      {BodyMatch, where="text", regexp=[[id="[a-z]++" name="[a-z]++" value="CLICK HERE]]},
    },
    Actions={
      {DoSetSpamRate, info="{Templates: Lethic_PORNDATING_2}"},
    },
  },
  {
    Id="Templates_Lethic_DRUGS_2",
    Conditions={
      {BodySize, max=1000},
      {CategoryMatch, category="Content/Drugs/General"},
      {TemplateGroupCheck, family="lethic_templates"},
      {BodyMatch, where="text", regexp=[["[a-z]++" name="[a-z]++" value="CLICK HERE]]},
    },
    Actions={
      {DoSetSpamRate, info="{Templates: Lethic_DRUGS_2}"},
    },
  },
  {
    Id="Templates_gheg_temlate_drugs",
    Conditions={
      {BodySize, max=10000},
      {CategoryMatch, category="Content/Drugs"},
      {TemplateGroupCheck, family="gheg_templates"},
    },
    Actions={
      {DoSetInfo, info="{Templates: gheg_temlate_drugs}"},
      {DoRateAdd, value=20},
    },
  },
  {
    Id="Templates_gheg_temlate_2_dating",
    Conditions={
      {BodySize, max=10000},
      {CategoryMatch, category="Content/PornoDating"},
      {TemplateCheck, family="gheg_templates", template="gheg2"},
    },
    Actions={
      {DoSetInfo, info="{Templates: gheg_temlate_2_dating}"},
      {DoRateAdd, value=10},
    },
  },
  {
    Id="Templates_vasnasea_drugs",
    Conditions={
      {BodySize, max=100000},
      {CategoryMatch, category="Content/Drugs"},
      {TemplateGroupCheck, family="vasnasea_templates"},
    },
    Actions={
      {DoSetInfo, info="{Templates: vasnasea_drugs}"},
      {DoRateAdd, value=50},
    },
  },
  {
    Id="Templates_vasnasea_drugs_distorted",
    Conditions={
      {BodySize, max=100000},
      {CategoryMatch, category="Content/Drugs/Distorted"},
      {TemplateGroupCheck, family="vasnasea_templates"},
    },
    Actions={
      {DoSetInfo, info="{Templates: vasnasea_drugs_distorted}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="Templates_Medic_1",
    Conditions={
      {TextSize, max=600},
      {AttributeRange, max=4, min=2, attribute="msg_urls"},
      "CONTENT_ALTERNATIVE",
      "IMAGE_SINGLE_JPG",
      "MAILER_MISSED",
      "HEADERS_H8BIT",
      "HEADERS_SUBJ_NEED_ENCODING",
      {TemplateGroupCheck, family="doctormedic_templates"},
      "URLS_PHARMACY",
      "URLS_RU_URL",
      "URLS_THIRD_LEVEL_DOMAIN",
    },
    Actions={
      {DoSetSpamRate, info="{Templates: Medic_1}"},
    },
  },
}

