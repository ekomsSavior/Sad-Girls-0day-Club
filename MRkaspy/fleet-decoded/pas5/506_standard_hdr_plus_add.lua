Standard_hdr_plus_add_rules={
  {
    Id="Std_Databases",
    Conditions={
      "TEXT_SIZE_AVERAGE",
      {check.uniq_non_av_urls, value=0},
      {CategoryMatch, category="Content/Other/B2b/ContactToDiscuss"},
      {CategoryMatch, category="Content/Other/Databases"},
      "CATEGORY_IF_YOU_INTERESTED",
      "TEXT_GREETINGS_AT_BEGINNING",
    },
    Actions={
      {DoSetInfo, info="{Std_Databases}"},
      {DoRateAdd, value=80},
    },
  },
  {
    Id="Std_Britspam_Broken_Msgid",
    Conditions={
      {check.uniq_non_av_urls, min=1},
      {check.text_size, max=10000},
      {HeaderMatch, header="Message-ID", regexp=[[\?@|<[^>]{2,10}\s*+$|[:@А-ЯЁа-яё\x{00A0}-\x{00FF}\x{2020}\x{2122}\x{2219}\x{2264}\x{2265}\x{223B}-\x{22A0}\x{250C}-\x{254B}\x{2552}-\x{256C}\x{253C}\x{25A0}\x{2580}-\x{259F}\x{0404}\x{0409}-\x{040C}\x{0454}\x{0459}-\x{045C}\x{0490}\x{0491}\x{FFFC}\x{FFFD}]{2}]]},
      {CheckUrlsCount, min=1, regexp=[[http://(?i)(?:[a-z\d-]++\.+){1,6}(?:eu|co|me|org)\.*+uk/.+\.php]]},
    },
    Actions={
      {DoSetInfo, info="{Std_Britspam_Broken_Msgid}"},
      {DoRateAdd, value=90},
    },
  },
  {
    Id="Std_Amspam_From_Body",
    Conditions={
      {check.text_size, max=50000},
      {check.uniq_non_av_urls, min=1},
      "FROM_AMSPAM_THEMES",
      {Any,
      hbit={"HEADERS_H8BIT"},
      tocc={"TO_AND_CC_MISSED_OR_UNDISCLOSED"},
      tono={"TO_NO_AT"},
      toqu={"TO_QUOT_QUOT"},
      ctyp0={"CONTENT_TYPE_TEXT_WITHOUT_CHARSET"},
      ctyp1={"CONTENT_MULTIPART_WITH_SINGLE_PART"},
      ctyp2={"CONTENT_TYPE_INCORRECT_BIT_FOR_C_TRANSFER_ENCODING"},
      from1={"FROM_HAS_MIXED_LETTERS"},
      from2={"FROM_LETTERS_MIXED_DIGHTS"},
      from3={"FROM_DOMAIN_LETTERS_MIXED_DIGHTS"},
      from4={"FROM_SUSPICIOUS_SPACE"},
      from5={"FROM_LIKELY_RANDOM"},
      from6={"FROM_SENSI_LETTERS"},
      from7={"FROM_QUOT_QUOT"},
      from8={"FROM_EMOJI"},
      from9={"FROM_NEW_DOMAIN"},
      subj1={"SUBJECT_GAPS"},
      subj2={"SUBJECT_UNDERSCORE"},
      subj3={"SUBJECT_AMSPAM_THEMES"},
      subj4={"SUBJECT_WEIRD_SYMBOLS"},
      urls0={{check.uniq_non_av_urls, max=12, min=2},{CheckUrlsCount, all=true, regexp=[[bee-eu\.customeriomail\.com/|\.(?:eu|co|me|org)\.+uk/]]}},
      urls1={"URLS_SPAM_LINKS_IN_PHISHING"},
      urls2={"URLS_POP_FREE_CLOUD_HOSTING"},
      urls3={"URLS_IMAGE_HOSTING"},
      urls4={"URLS_SHORT_URL_HASHED"},
      urls5={"URLS_SUSP_TLD_ONLY"},
      urls6={"URLS_FALSE_MAILING"},
      urls7={"URLS_ALTERATION"},
      urls8={"URLS_IP"},
      from10={"FROM_MAIL_FREE_HOSTING"},
      msgid1={"MSGID_MASH_TLD"},
    },
      "BODY_AMSPAM_TEXT_ONLY_URLS",
    },
    Actions={
      {DoSetInfo, info="{Std_Amspam_From_Body}"},
      {DoRateAdd, value=90},
    },
  },
  {
    Id="Std_Crypto_Blackmail_Strong",
    Conditions={
      {check.text_size, min=200},
      {check.uniq_non_av_urls, max=10},
      {CategoryMatch, category="Test/Crypto/Blackmail_Strong"},
      {Any,
      domains={{check.uniq_non_av_urls, min=3},{CheckUrlsCount, all=true, regexp=[[^(?i)(?:https?://(?:www\.)?|www\.)[a-z\d-.]++(?:/$|$)|^mailto:]]}},
      few_url={{check.uniq_non_av_urls, max=2}},
    },
      {Any,
      full={"TEXT_BTC_ADDRESS"},
      split={"TEXT_BTC_ADDRESS_SPLIT"},
    },
    },
    Actions={
      {DoSetInfo, info="{Std_Crypto_Blackmail_Strong}"},
      {DoRateAdd, value=90},
    },
  },
  {
    Id="Std_Crypto_Blackmail_Categories",
    Conditions={
      {check.text_size, min=200},
      {CategoryMatch, category="Test/Crypto/Intro"},
      {CategoryMatch, category="Test/Crypto/Evidence"},
      {CategoryMatch, category="Test/Crypto/Threat"},
      {CategoryMatch, category="Test/Crypto/GiveMe"},
    },
    Actions={
      {DoSetInfo, info="{Std_Crypto_Blackmail_Categories}"},
      {DoRateAdd, value=90},
    },
  },
  {
    Id="Std_msgid_mailsys",
    Conditions={
      {check.body_size, max=700000},
      "MAILER_MISSED",
      "MSGID_PROBABLE_AMSPAM",
      "MSGID_SIMPLE",
      {HeaderMatch, header="Message-ID", regexp="@mailsys>"},
    },
    Actions={
      {DoSetInfo, info="{Std_msgid_mailsys}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="Std_shurl_strange_mailer2",
    Conditions={
      {MessageSize, max=15000, min=200},
      {AttributeRange, max=4, min=1, attribute="msg_urls"},
      {TextSize, max=2500, min=10},
      {HeaderMatch, header="X-Mailer", regexp="Microsoft Outlook Express"},
      {HasHeader, header="X-MimeOLE", negative=true},
      {HeaderMatch, header="Received", regexp=[[from\s\[?\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\]?\sby\s\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3};\s[A-Z][a-z]{2},]]},
      "CATEGORY_URLS_SHORT_URL_SERVICE",
      {Exception, header="RECEIVED", regexp=[[forex-mmcis\.ru]]},
      {Exception, header="FROM", regexp=[[infa-plus@ya\.ru]]},
      {Exception, header="FROM", regexp=[[pisem-nul@yandex\.ru]]},
      {Exception, header="TO", regexp=[[\b\d++@sms\.]]},
      {Exception, header="RECEIVED", regexp=[[@(?:spasibo|oborot)\.kz]]},
    },
    Actions={
      {DoSetInfo, info="{Std_shurl_strange_mailer2}"},
      {DoRateAdd, value=90},
    },
  },
  {
    Id="Std_shurl_rec_mail_subj",
    Conditions={
      {MessageSize, max=15000, min=200},
      {TextSize, max=300},
      "URLS_SINGLE_URL",
      "HEADERS_TO_IN_SUBJ",
      "CATEGORY_URLS_SHORT_URL_SERVICE",
      {Exception, header="RECEIVED", regexp=[[forex-mmcis\.ru]]},
      {Exception, header="FROM", regexp=[[infa-plus@ya\.ru]]},
      {Exception, header="FROM", regexp=[[pisem-nul@yandex\.ru]]},
      {Exception, header="TO", regexp=[[\b\d++@sms\.]]},
      {Exception, header="FROM", regexp="via PAPY <"},
      {Exception, header="RECEIVED", regexp=[[@(?:spasibo|oborot)\.kz]]},
    },
    Actions={
      {DoSetInfo, info="{Std_shurl_rec_mail_subj}"},
      {DoRateAdd, value=90},
    },
  },
  {
    Id="Std_GetMoney_Strong_from_and_to",
    Conditions={
      {CategoryMatch, category="Content/Other/GetMoney/General/Strong"},
      {Any,
      to_no_at={"TO_NO_AT"},
      to_missed={"TO_AND_CC_MISSED"},
      to_undisclosed={"TO_UNDISCLOSED"},
    },
      {Any,
      From_cn={"FROM_SUSPICIOUS_CN"},
      from_new={"FROM_NEW_DOMAIN_AVERAGE"},
      from_free={"FROM_MAIL_FREE_HOSTING"},
      from_no_at={"FROM_NO_AT"},
      from_quot_quot={"FROM_QUOT_QUOT"},
      from_other_mail={"FROM_OTHER_MAIL_USED_AS_NAME"},
    },
    },
    Actions={
      {DoSetInfo, info="{Std_GetMoney_Strong_from_and_to}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="Std_GetMoney_general_plus_mixed",
    Conditions={
      {CategoryMatch, category="Content/Other/GetMoney/General"},
      {HasHeader, header="List-Unsubscribe", negative=true},
      {HasHeader, header="X-Mailing-List", negative=true},
      {Any,
      from_mixed={"FROM_HAS_MIXED_LETTERS"},
      subject_mixed={"SUBJECT_HAS_MIXED_LETTERS"},
    },
      {BodyMatch, where="urls", regexp="/unsub", negative=true},
      {Exception, header="FROM", regexp=[[(?i)vigoda\.ru]]},
      {Exception, header="FROM", regexp=[[(?i)[@.]rosneft\.ru>?\s*+$]]},
      {Exception, header="FROM", regexp=[[(?i)[@.]gazprom-neft\.ru>?\s*+$]]},
      {Exception, header="FROM", regexp=[[(?i)[@.]gosuslugi\.ru>?\s*+$]]},
      {Exception, header="FROM", regexp=[[(?i)[@.]avito.ru>?\s*+$]]},
      {Exception, header="FROM", regexp=[[(?i)[@.]astralinux\.ru>?\s*+$]]},
      {Exception, header="FROM", regexp=[[(?i)[@.]hh\.ru>?\s*+$]]},
    },
    Actions={
      {DoSetInfo, info="{Std_GetMoney_general_plus_mixed}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="Std_GetMoney_general_plus_short_url",
    Conditions={
      {check.msg_urls, max=10},
      {CategoryMatch, category="Content/Other/GetMoney/General"},
      {HasHeader, header="List-Unsubscribe", negative=true},
      {HasHeader, header="X-Mailing-List", negative=true},
      "CATEGORY_URLS_SHORT_URL_SERVICE",
    },
    Actions={
      {DoSetInfo, info="{Std_GetMoney_general_plus_short_url}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="virus_in_archive_1",
    Conditions={
      {Any,
      to1={{check.from_second_level_domain, value=emlvalue.to_second_level_domain, negative=true}},
      to2={"FROM_OTHER_MAIL_USED_AS_NAME"},
    },
      {Any,
      danger={{check.files_from_archive_count, value=1},{check.filenames_from_archive, regexp=[[(?i)\.(?:js|vbs|scr|wsf|lnk)\s*+$]]}},
      double_ext={{check.filenames_from_archive, regexp=[[(?i)\.[a-z\d]{3,4}\.++(?:exe|com|bat|cmd|pif|ace|cab|jar|lnk)\s*+$]]}},
    },
      {Exception, header="TO", regexp=[[@kaspersky\.[a-z]{2,3}\b]]},
      {Exception, header="From", regexp=[[<support@valmaster\.ru>]]},
      {Exception, header="From", regexp=[[(?i)@IBS\.RU>]]},
      {Exception, header="From", regexp=[[(?:^\s*+|<)haniqadri@yahoo\.com(?:>|\s*+$)]]},
      {Exception, header="From", regexp=[[(?i)@gazprom-neft\.ru>]]},
      {Exception, header="From", regexp=[[(?i)@soft-division\.ru>]]},
      {Exception, header="From", regexp=[[(?i)@skbkontur\.ru>]]},
      {Exception, header="From", regexp=[[<support@infowatch\.ru>]]},
      {Exception, header="From", regexp=[=[[@.]aeroflot\.ru>]=]},
      {Exception, header="From", regexp=[[@kav\.gosnadzor\.gov\.ru\b]]},
      {Exception, header="From", regexp=[[@cbr\.ru\b]]},
      {Exception, header="From", regexp=[[@mts\.ru\b]]},
      {Exception, header="From", regexp=[[@sudrf\.ru\b]]},
    },
    Actions={
      {DoSetInfo, info="{Headers: virus_in_archive_1}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="virus_in_archive_2",
    Conditions={
      {check.files_from_archive_count, value=1},
      {check.filenames_from_archive, regexp=[[(?i)\.(?:exe|com\s*+$|cmd|pif|ace|cab|lnk)]]},
      {Any,
      invoice={{CategoryMatch, category="Content/AttachmentTypes/General/Invoice"}},
      subject={{HeaderMatch, header="Subject", regexp=[[(?i)[Ii]n[vc]oice|[Pp]ayment|[Rr]echnung|[Oo]rder|Outstanding Account|Account Deleted|[Rr]emittance [Aa]d[iv]{2}ce|[Aa]uftragsbest.{1,2}tigung|[Kk]alenderbestellung|[Rr]efund|Rechnung|[Rr]eceipt|[Rr]efund|[Ss]tatement|[Bb]ooking|[Bb]ill|[Yy]our [Bb]alance|Price list|FINAL NOTICE|[Ww]eekly [Rr]eport|fa[ct]tuu?r|\Wp\.?o\.?(?:\W|\d)|parcel|swift|notifica|shipment|[Ei]nquiry|dhl|fedex|amazon|\Wus?ps\W|Quotation|konn?to|bank details|inv number]]}},
    },
    },
    Actions={
      {DoSetInfo, info="{Headers: virus_in_archive_2}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="virus_in_archive_3",
    Conditions={
      "FROM_KNOWN_COMPANIES",
      "NO_DKIM",
      {Any,
      attach_1={{check.filenames_from_archive, regexp=[[(?i)\.(?:exe|com|cmd|pif|ace|cab|lnk)\s*+$]]}},
      attach_2={{AttachmentHeaderMatch, header="Content-Type", regexp=[[\.(?:js|docm|com|cmd|ace|scr|pif|vbs|bat|jar|lnk)"]]}},
    },
      {Exception, header="From", regexp=[[\.rosneft\.ru\b]]},
      {Exception, header="From", regexp=[[mvideo\.ru\b]]},
      {Exception, header="From", regexp=[=[[.@]linkedin\.com\b]=]},
      {Exception, header="From", regexp=[[@[a-z]++\.so-ups\.ru\b]]},
    },
    Actions={
      {DoSetInfo, info="{Headers: virus_in_archive_3}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="virus_in_archive_4",
    Conditions={
      {HeaderMatch, header="To", regexp="@", negative=true},
      {check.filenames_from_archive, regexp=[[(?i)\.(?:js\b|vbs|bat|scr|wsf|jar|exe|com|cmd|pif|ace|cab|docm|lnk)]]},
      {Exception, header="From", regexp=[[\bmts\.ru\b]]},
      {Exception, header="From", regexp=[[\bsberbank\.ru\b]]},
    },
    Actions={
      {DoSetInfo, info="{Headers: virus_in_archive_4}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="Std_Suspicion_boundary_SPLITOR",
    Conditions={
      {check.body_size, max=2000000},
      {check.text_size, max=100000},
      {CategoryMatch, category="Tricks/BulkUnsubscribe/Latino"},
      "TO_NO_REAL",
      "MSGID_HEXADECIMAL_32_LOWCAPS",
      "CONTENT_MULTIPART",
      "MAILER_MISSED",
      "MISC_X_PRIORITY_MISSED",
      {HeaderMatch, header="Content-Type", regexp=[[boundary="----=SPLITOR00A_001_-?\d++D"]]},
    },
    Actions={
      {DoSetInfo, info="{Std_Suspicion_boundary_SPLITOR}"},
      {DoRateAdd, value=80},
    },
  },
  {
    Id="private_insur_de",
    Conditions={
      {check.body_size, max=15000, min=400},
      {check.text_size, max=5000, min=400},
      {check.msg_urls, max=5, min=1},
      {check.att_number, max=2, min=1},
      {CategoryMatch, category="Content/Insurance/German"},
      "MSGID_LOWHEX_8_4_4_4_12",
      "SUBJECT_AT_LEAST_2_WORDS",
      {UrlAndFromSameDomain},
      {HeaderMatch, header="From", regexp=[[@[a-z2017-]++\.(?:org|com|co|net|info|online)>\s*+$]]},
      {HeaderMatch, header="Message-ID", regexp=[[@[a-z2017-]++\.(?:org|com|co|net|info|online)>\s*+$]]},
      {HasHeader, header="List-Unsubscribe"},
      {Any,
      list_id={{HeaderMatch, header="List-ID", regexp=[[^\s*+[A-F\d]{10}\s*+$]]}},
      from_info={{HeaderMatch, header="From", regexp="<info@"}},
    },
    },
    Actions={
      {DoSetInfo, info="{Headers: private_insur_de}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="private_insur_de_2",
    Conditions={
      {check.body_size, max=15000},
      {check.text_size, max=5000},
      {check.att_number, max=2, min=1},
      {CategoryMatch, category="Content/LGS/De"},
      "MSGID_LOWHEX_8_4_4_4_12",
      "SUBJECT_AT_LEAST_2_WORDS",
      {UrlAndFromSameDomain},
      {HeaderMatch, header="From", regexp=[[@[a-z2017-]++\.(?:org|com|co|net|info|online)>\s*+$]]},
      {HeaderMatch, header="Message-ID", regexp=[[@[a-z2017-]++\.(?:org|com|co|net|info|online)>\s*+$]]},
      {HasHeader, header="List-Unsubscribe"},
      {Any,
      list_id={{HeaderMatch, header="List-ID", regexp=[[^\s*+[A-F\d]{10}\s*+$]]}},
      from_info={{HeaderMatch, header="From", regexp="<info@"}},
    },
    },
    Actions={
      {DoSetInfo, info="{Headers: private_insur_de_2}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="Std_Phishing_with_deleted_attachment_dosetph",
    Conditions={
      {BodySize, max=5000, min=500},
      {CategoryMatch, category="Content/Phishing/General"},
      "ATTACHMENT_TXT_FILE",
      "TEXT_DELETED_VIRUS",
    },
    Actions={
      {DoSetInfo, info="{Std_Phishing_with_deleted_attachment_dosetph}"},
      {DoRateAdd, value=100},
      {DoSetPhishing},
    },
  },
  {
    Id="Std_Seminar_with_masked_tel",
    Conditions={
      {BodySize, max=90000, min=3000},
      {TextSize, max=40000, min=300},
      {Attribute, value=0, attribute="msg_urls"},
      {CategoryMatch, category="Content/Seminar/SeminarStrong"},
      "CONTENT_ALTERNATIVE",
      "FROM_RUS_LETTER",
      {Any,
      ua={{HeaderMatch, header="User-Agent", regexp=[[\bThunderbird]]}},
      mailer={{HeaderMatch, header="X-Mailer", regexp=[[Microsoft (?:Windows Mail 6\.0\.|Outlook Express 6\.00\.|Windows Live Mail 14\.0|Office Outlook, Build 11\.)]]}},
    },
      {HeaderMatch, header="Subject", regexp=[[^\s*Re:\s*$|[А-ЯЁа-яё]{3}]]},
      {Exception, header="FROM", regexp=[[@listentoyourbody-kiev\.com]]},
      {Exception, header="FROM", regexp=[[diplom\.nsk@rambler\.ru]]},
      {Exception, header="FROM", regexp=[[n\.a\.timchenko@mail\.ru]]},
      {Exception, header="FROM", regexp=[[info@oh-cards\.ru]]},
      {Exception, header="FROM", regexp=[[zhedyaev@mail\.ru]]},
      {Exception, header="FROM", regexp=[[pilotprojekt_pov@ivdk\.ru]]},
      {Exception, header="FROM", regexp=[[west_company@mail\.ru]]},
      {Exception, header="FROM", regexp=[[Kristina-Vetlugaeva@mail\.ru]]},
      {Exception, header="FROM", regexp=[[@gpb\.ural\.ru]]},
      {Exception, header="MESSAGE-ID", regexp=[[@minfin\.local>]]},
      "TEXT_PROBABLE_MASKED_TEL",
    },
    Actions={
      {DoSetInfo, info="{Std_Seminar_with_masked_tel}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="Std_dmspammer_viagra",
    Conditions={
      {MessageSize, max=10000},
      {CategoryMatch, category="Content/Drugs/Distorted/dmspammer"},
      {Exception, header="FROM", regexp=[[<viagr@mail\.ru>]]},
      {Exception, header="FROM", regexp=[[<support@corp\.mail\.ru>]]},
      {Exception, header="FROM", regexp=[[<vigar@sibsutis\.ru>]]},
      {Exception, header="TO", regexp=[[<vigar@sibsutis\.ru>]]},
      {Exception, header="CC", regexp=[[<vigar@sibsutis\.ru>]]},
    },
    Actions={
      {DoSetInfo, info="{Std_dmspammer_viagra}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="Std_shurl_drugs_short_text",
    Conditions={
      {BodySize, max=100000},
      {TextSize, max=3000},
      {AttributeRange, max=10, attribute="msg_urls"},
      {CategoryMatch, category="Content/Drugs"},
      "CATEGORY_URLS_SHORT_URL_SERVICE",
    },
    Actions={
      {DoSetInfo, info="{Std_shurl_drugs_short_text}"},
      {DoRateAdd, value=90},
    },
  },
  {
    Id="Std_shurl_V080430",
    Conditions={
      {MessageSize, max=15000, min=200},
      {AttributeRange, max=4, min=1, attribute="msg_urls"},
      {TextSize, max=2500, min=10},
      {CategoryMatch, category="Content/Casino/General"},
      "CATEGORY_URLS_SHORT_URL_SERVICE",
      {Exception, header="RECEIVED", regexp=[[forex-mmcis\.ru]]},
      {Exception, header="FROM", regexp=[[infa-plus@ya\.ru]]},
      {Exception, header="FROM", regexp=[[pisem-nul@yandex\.ru]]},
      {Exception, header="TO", regexp=[[\b\d++@sms\.]]},
      {Exception, header="RECEIVED", regexp=[[@(?:spasibo|oborot)\.kz]]},
      {Exception, header="FROM", regexp=[[Александр Вотинцев <vot_aleks@mail\.ru]]},
    },
    Actions={
      {DoSetInfo, info="{Std_shurl_V080430}"},
      {DoRateAdd, value=90},
    },
  },
  {
    Id="Std_shurl_phishing_short_text_dosetph",
    Conditions={
      {MessageSize, max=100000, min=200},
      {check.text_size, max=3000, min=100},
      {AttributeRange, max=10, min=1, attribute="msg_urls"},
      {CategoryMatch, category="Content/Phishing/General/Banks"},
      "CATEGORY_URLS_SHORT_URL_SERVICE",
    },
    Actions={
      {DoSetInfo, info="{Std_shurl_phishing_short_text_dosetph}"},
      {DoRateAdd, value=100},
      {DoSetPhishing},
    },
  },
  {
    Id="Std_msgid_missed_nigerian",
    Conditions={
      {check.body_size, max=3500, min=120},
      {check.text_size, max=2500, min=60},
      {check.msg_urls, value=0},
      "CONTENT_PLAIN",
      "CONTENT_TYPE_CHARSET_ISO_8859_1",
      {CategoryMatch, category="Content/Nigerian/ContactMe"},
      "MAILER_MISSED",
      "HEADERS_FROM_NOT_MATCHES_REPLY_TO",
      "REPLY_TO_FREE_HOSTING",
      "MSGID_MISSED",
      "HEADERS_FROM_MATCHES_TO",
      "HEADERS_NOT_LIST",
      {Exception, header="From", regexp=[[@mosgoldrealty\.ru]]},
    },
    Actions={
      {DoSetInfo, info="{Std_msgid_missed_nigerian}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="Std_Seminar_phones_strong",
    Conditions={
      {BodySize, max=50000},
      {CategoryMatch, category="Content/Seminar/SeminarStrong"},
      "TEXT_SEMINAR_PHONES",
      {Exception, header="From", regexp=[=[[.@](?:sberbank-ast\.ru|superjob\.ru|gosuslugi\.ru)]=]},
    },
    Actions={
      {DoSetInfo, info="{Std_Seminar_phones_strong}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="Std_amspam_1489_any",
    Conditions={
      {check.body_size, max=300000},
      "ATTRIBUTE_WITH_URLS",
      {Any,
      to_1={"TO_AND_CC_MISSED"},
      to_2={"TO_UNDISCLOSED"},
      subj_1={{HeaderMatch, header="Subject", regexp="[A-Z][A-Za-z]++_[A-Z]"}},
      from_dot={{HeaderMatch, header="From", regexp=[[\.\s*+<]]}},
      from_known={"FROM_KNOWN_COMPANIES"},
      from_mixed={{HeaderMatch, header="From", regexp=[[(?i)<(?!(?:\d++|[a-z]++|[a-z]++\d++)@)[a-z0-9]++@]]},"FROM_NEW_DOMAIN"},
      from_no_at={"FROM_NO_AT"},
      from_third={{HeaderMatch, header="From", regexp=[[<(?!(?:[A-Z]++|\d++|[a-z]++)@)[A-Za-z0-9]++@]]},{HeaderMatch, header="From", regexp="<[A-Z][a-z0-9]++(?:[A-Z][a-z0-9]++)?@", negative=true},"FROM_THIRD_LEVEL_DOMAIN"},
      from_amspam={{HeaderMatch, header="From", regexp=[[(?i)\b(?:mortgage|weight|bills|oz|doctorate|medicare|credit|insurance|walmart|lasik|loan|diabete|amazon|printer(\s|-)?ink|kohl|life(\s|-)?coverage|billing|health|payday|debt|ppi(?:-| )?(?:claim|return)|bankruptcy|warranty|sold(?:-| )?PPI|refinance|lending|pre(\s|-)?approval|fidelity|metlife|replacement|walkintub|Satellite|solar|wireless|e(\s|-)?cig|Home(\s|-)?Security|Voucher|savings|coupon|Hair(\s|-)?Removal|Hair(\s|-|\.)?Care|Nursing|Xarelto|Obama|VoIP|Vision|Walk(\s|-)?in(\s|-)?Tubs?|Life(\s|-)?Quotes|E(\s|-)?Harmony(\s|-)?Partner|1ink|DISH|AARP|laser|anti(\s|-)?aging|student(\s|-)?loan|private(\s|-)?loan|Penny(\s|-|\.)?Stock)]]},{HeaderMatch, header="From", regexp=[=[[A-Z][A-Za-z]++\W[A-Z]]=]},{HeaderMatch, header="Subject", regexp=[=[[A-Z][a-z]++[\W][A-Z]]=]}},
      from_brackets={{HeaderMatch, header="From", regexp=[[\([A-Za-z0-9]++\)]]}},
      from_no_space={{HeaderMatch, header="From", regexp="[a-z]<"}},
      from_underline={{HeaderMatch, header="From", regexp="[A-Z][A-Za-z]++_[A-Z]"}},
      from_no_space_1={{HeaderMatch, header="From", regexp=[[^\w]]}},
      from_empty_brackets={{HeaderMatch, header="From", regexp=[[<\s*+>]]}},
    },
      {UrlsSameDomain},
      {Any,
      ip={"URLS_IP"},
      us={{BodyMatch, where="urls", regexp=[[https?://(?:[^.]++\.{1,2}){1,2}us]]}},
      new={{Has2013LaterGenericTLD}},
      short={"CATEGORY_URLS_SHORT_URL_SERVICE"},
      new_new={{Has2015GenericOrUnknownTLD}},
      pop_short={"URLS_POP_SHORT_URLS"},
    },
      "BODY_AMSPAM_TEXT_ONLY_URLS",
      {Exception, header="From", regexp=[[@zoko\.co\.il]]},
      {Exception, header="From", regexp=[[@beeline\.ru\b]]},
      {Exception, header="From", regexp=[[\bmos\.ru\b]]},
    },
    Actions={
      {DoSetInfo, info="{Std_amspam_1489_any}"},
      {DoRateAdd, value=80},
    },
  },
  {
    Id="Std_split_btc_mix_cat",
    Conditions={
      {check.body_size, max=10000, min=1000},
      {check.uniq_non_av_urls, value=0},
      {CategoryMatch, category="Content/Other/Bitcoin/Blackmail"},
      "TEXT_BTC_ADDRESS_SPLIT",
    },
    Actions={
      {DoSetInfo, info="{Std_split_btc_mix_cat}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="Tracking_seo_region",
    Conditions={
      "HEADERS_NOT_IN_REPLY",
      "HEADERS_NOT_LIST",
      {Any,
      bb1={{CategoryMatch, category="Content/ChinaFactory/IfYouInterested"}},
      bb2={{CategoryMatch, category="Content/Other/B2b/IfYouInterested"}},
      bb3={{CategoryMatch, category="Content/Nigerian/ContactMe"}},
      bb4={{CategoryMatch, category="Content/ChinaFactory/WeAre"}},
      bb5={{CategoryMatch, category="Content/Other/B2b"}},
      bb6={{CategoryMatch, category="Content/Other/Databases"}},
    },
      {Any,
      txt1={{BodyMatch, where="text", regexp="(?i)(?:Data|Info|Global) Coverage"}},
      txt2={{BodyMatch, where="text", regexp=[[North America|\bNA\b]]},{BodyMatch, where="text", regexp=[[\bEMEA\b]]},{BodyMatch, where="text", regexp=[[\bAPAC\b]]},{BodyMatch, where="text", regexp=[[\bLATAM\b]]}},
    },
    },
    Actions={
      {DoSetInfo, info="{Tracking_seo_region}"},
    },
  },
  {
    Id="Std_invalid_space_smtp2",
    Conditions={
      {AttributeMatch, regexp=[[\s@]], attribute="mail_from"},
    },
    Actions={
      {DoSetInfo, info="{Std_invalid_space_smtp2}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="Std_invalid_smtp_from2_dosetph",
    Conditions={
      {AttributeMatch, regexp=[[@\s]], attribute="mail_from"},
    },
    Actions={
      {DoSetInfo, info="{Std_invalid_smtp_from2_dosetph}"},
      {DoRateAdd, value=100},
      {DoSetPhishing},
    },
  },
  {
    Id="Prob_quaran_tb",
    Conditions={
      {check.body_size, max=100000, min=100},
      {check.uniq_non_av_urls, max=4, min=1},
      {FromList, list="tinkoff_emails", negative=true},
      {UrlsList, list="tinkoff_emails", negative=true},
      "FROM_TINK",
      "HEADERS_NOT_IN_REPLY",
      "URLS_THIRD_LEVEL_DOMAIN",
    },
    Actions={
      {DoSetInfo, info="{Prob_quaran_tb}"},
      {DoRateAdd, value=20},
      {DoQuarantineRecommend},
    },
  },
  {
    Id="Tracking_ml_letters",
    Conditions={
      {check.text_size, max=3000},
      {Any,
      var1={{check.burstiness, max=12, min=1}},
      var2={{check.burstiness, max=10, min=1}},
      var3={{check.burstiness, max=6, min=1}},
      var4={{check.burstiness, max=4, min=1}},
      var5={{check.burstiness, max=1, min=1}},
      var6={{check.burstiness, max=12, min=4}},
      var7={{check.burstiness, max=12, min=6}},
      var8={{check.burstiness, max=12, min=10}},
      var9={{check.burstiness, max=10, min=4}},
      var10={{check.perelman_burstiness, max=-1}},
      var11={{check.perelman_burstiness, max=-0.6}},
      var12={{check.perelman_burstiness, max=-0.2}},
      var13={{check.perelman_burstiness, max=0}},
      var14={{check.perelman_burstiness, max=0.5}},
      var15={{check.perelman_burstiness, max=1}},
      var16={{check.burstiness, max=12, min=1},{check.perelman_burstiness, max=1}},
      var17={{check.burstiness, max=12, min=1},{check.perelman_burstiness, max=0}},
      var18={{check.burstiness, max=12, min=1},{check.perelman_burstiness, max=-1}},
      var19={{check.burstiness, max=10, min=1},{check.perelman_burstiness, max=1}},
      var20={{check.burstiness, max=6, min=1},{check.perelman_burstiness, max=0}},
      var21={{check.burstiness, max=12, min=1},{check.perelman_burstiness, max=0.5}},
    },
    },
    Actions={
    },
  },
  {
    Id="Std_rental_scam_fr",
    Conditions={
      {check.body_size, max=1000000, min=300},
      {check.text_size, max=5000, min=300},
      {check.uniq_non_av_urls, max=1},
      {CategoryMatch, category="Test/Scam_Fr"},
      "HEADERS_NOT_LIST",
      {Any,
      var1={"HEADERS_NOT_IN_REPLY"},
      var2={"IN_REPLY_TO_OWN_MESSAGE"},
    },
      {Any,
      from_free={"FROM_MAIL_FREE_HOSTING"},
      reply_to_free={"HEADERS_DOMAIN_FROM_NOT_MATCHES_DOMAIN_REPLY_TO","REPLY_TO_FREE_HOSTING"},
    },
      {Any,
      to={"TO_AND_CC_MISSED_OR_UNDISCLOSED"},
      bb1={{CategoryMatch, category="Content/Nigerian/ContactMe/Fr"}},
      bb2={{CategoryMatch, category="Content/Phishing/Vishing/CallUs"}},
      bb3={{CategoryMatch, category="Test/Prob_phish/Bank"}},
      bb4={{CategoryMatch, category="Test/Prob_phish/Input"}},
      bb5={{CategoryMatch, category="Test/Prob_phish/Urgent"}},
    },
    },
    Actions={
      {DoSetInfo, info="{Std_rental_scam_fr}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="Std_pdf_with_bad_url",
    Conditions={
      {check.body_size, max=100000, min=1000},
      "CONTENT_MIXED",
      "ATTACHMENT_PDF",
      "ATTACHMENT_PDF_WITH_URL",
      {check.pdf_urls, regexp=[[\bxhakw\.store\b]]},
    },
    Actions={
      {DoSetInfo, info="{Std_pdf_with_bad_url}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="Prob_quaran_go_vir",
    Conditions={
      {HeaderMatch, header="Message-Id", regexp=[=[<\d{19}\.\d++\.\d++[@>]]=]},
      {check.mime_headers_sequence, regexp="^(?:feedback-id:)?date:"},
      {Any,
      seq_end1={{check.mime_headers_sequence, regexp=":content-transfer-encoding:$"}},
      seq_end2={{check.mime_headers_sequence, regexp=":content-transfer-encoding:content-type:$"}},
      seq_end3={{check.mime_headers_sequence, regexp=":content-type:$"},{check.mime_headers_sequence, regexp="content-transfer-encoding:", negative=true}},
    },
      {HeaderMatch, header="From", regexp=[[(?i)[.@](?:utair\.io|safetyculture\.io|lahta-spb\.ru|hippoparking\.ru|uniqlo\.com|miidas\.jp|\bshopee(?:pay)?|chinatour\.ru|sonicwall\.com|spxexpress\.com|emol\.cl|pushkininstitute\.ru|thalia\.de|tabby\.ai|tvil\.ru)\b]], negative=true},
    },
    Actions={
      {DoSetInfo, info="{Prob_quaran_go_vir}"},
      {DoRateAdd, value=20},
      {DoQuarantineRecommend},
    },
  },
  {
    Id="Prob_quaran_fake_kaspersky_domain",
    Conditions={
      {Any,
      to1={{HeaderMatch, header="To", regexp=[[(?i)@kaspersky\.]]}},
      to2={{check.rcpts_to_second_level_domains, hash="6f0c9e8027ef9720f9caedaef4e200b5"}},
      rec1={{check.received_for_second_level_domains, hash="6f0c9e8027ef9720f9caedaef4e200b5"}},
      rec2={{check.received_by_second_level_domains, hash="6f0c9e8027ef9720f9caedaef4e200b5"}},
    },
      {check.from_domain, regexp="(?i)kaspersky"},
      {FromList, list="real_kaspersky_domains", negative=true},
      {check.from_domain, list="real_kaspersky_domains_new", negative=true},
      {HeaderMatch, header="From", regexp=[=[[@.](?:kasperskypartners\.com|kaspersky-events\.com|ariba\.com|successfactors\.com|kaspersky-labs\.com|kasperskylab\.freshdesk\.com|salesforce\.com|avp\.ru|k-asap\.com)]=], negative=true},
      {Exception, header="From", regexp=[[(?i)[@.]kasperskyclub\.ru(?:>|\s*+$)]]},
      {Exception, header="From", regexp=[[(?i)[@.]kaspersky-tw\.com(?:>|\s*+$)]]},
      {Exception, header="From", regexp=[[(?i)[@.]kaspersky-xtraining\.com(?:>|\s*+$)]]},
      {Exception, header="From", regexp=[[(?i)[@.]kaspersky-market\.ru(?:>|\s*+$)]]},
      {Exception, header="From", regexp=[[(?i)[@.]zendesk\.com(?:>|\s*+$)]]},
      {Exception, header="From", regexp=[[(?i)[@.]kaspersky-greece\.com(?:>|\s*+$)]]},
      {Exception, header="From", regexp=[[(?i)[@.]kfp-kaspersky\.com(?:>|\s*+$)]]},
      {Exception, header="From", regexp=[[(?i)[@.]onmicrosoft\.com(?:>|\s*+$)]]},
      {Exception, header="From", regexp=[[(?i)[@.]kasperskylab\.nl(?:>|\s*+$)]]},
      {Exception, header="From", regexp=[[(?i)[@.]kasperskyitaly\.it(?:>|\s*+$)]]},
      {Exception, header="From", regexp=[[(?i)[@.]kasperskyxtraining\.com(?:>|\s*+$)]]},
      {Exception, header="From", regexp=[[(?i)[@.]kasperskyAPAC\.com(?:>|\s*+$)]]},
      {Exception, header="From", regexp=[[(?i)[@.]kasperskyclubru\.smweb\.tech(?:>|\s*+$)]]},
      {Exception, header="From", regexp=[[(?i)[@.]atlassian\.net(?:>|\s*+$)]]},
      {Exception, header="From", regexp=[[(?i)[@.]kaspersky-apc\.com(?:>|\s*+$)]]},
      {Exception, header="From", regexp=[[(?i)[@.]HQIMFSUPPORT\.imf\.kaspersky\.net(?:>|\s*+$)]]},
      {Exception, header="From", regexp=[[(?i)[@.]sales-kaspersky\.com(?:>|\s*+$)]]},
      {Exception, header="From", regexp=[[(?i)[@.]kasperskybrandprotection\.com(?:>|\s*+$)]]},
      {Exception, header="From", regexp=[[(?i)[@.]kaspersky-gift\.com(?:>|\s*+$)]]},
      {Exception, header="From", regexp=[[(?i)[@.]kasperskymy\.com(?:>|\s*+$)]]},
      {Exception, header="From", regexp=[[(?i)[@.]kaspersky-security\.ru(?:>|\s*+$)]]},
      {Exception, header="From", regexp=[[(?i)[@.]kaspersky-dach\.de(?:>|\s*+$)]]},
      {Exception, header="From", regexp=[[(?i)[@.]store-kaspersky\.ru(?:>|\s*+$)]]},
      {Exception, header="From", regexp=[[(?i)[@.]kasperskyos-day2020\.online(?:>|\s*+$)]]},
      {Exception, header="From", regexp=[[(?i)[@.]kaspersky\.marketing-copilot\.com(?:>|\s*+$)]]},
      {Exception, header="From", regexp=[[(?i)[@.]virtualcyberinsightskaspersky2026\.ooffle\.com(?:>|\s*+$)]]},
      {Exception, header="From", regexp=[[(?i)\bkaspersky\.com\W*$]]},
      {check.from_domain, regexp=[[(?i)^kaspersky\.com$]], negative=true},
    },
    Actions={
      {DoSetInfo, info="{Prob_quaran_fake_kaspersky_domain}"},
      {DoRateAdd, value=40},
      {DoQuarantineRecommend},
    },
  },
  {
    Id="Prob_C20576_dosetph",
    Conditions={
      {check.body_size, max=120000, min=800},
      {check.uniq_non_av_urls, max=16, min=1},
      "CONTENT_HTML",
      "HEADERS_CN_CHARSET_OR_SYMBOLS",
      "HEADERS_NOT_IN_REPLY",
      "HEADERS_NOT_LIST",
      "MAILER_MISSED",
      "MSGID_DATE_HEX32",
      "MSGID_START_DATE",
      {check.mime_headers_sequence, value="from:to:subject:date:message-id:content-type:content-transfer-encoding:"},
    },
    Actions={
      {DoSetInfo, info="{Prob_C20576_dosetph}"},
      {DoRateAdd, value=10},
    },
  },
  {
    Id="Prob_amspam_url_with_dash",
    Conditions={
      {check.body_size, max=100000},
      {check.uniq_non_av_urls, min=3},
      "CONTENT_MULTIPART",
      "MAILER_MISSED",
      {BodyMatch, where="urls", regexp=[[^http://www\.[^/]++/[A-Za-z]++-[A-Za-z]++/[\w@.-]{40,90}$]]},
      {BodyMatch, where="urls", regexp=[[^http://www\.[^/]++/[\w@.-]{40,90}/[A-Za-z]++-[A-Za-z]++$]]},
      {CheckUrlsCount, all=true, regexp=[[/[A-Za-z]++-[A-Za-z]++/[\w@.-]{40,90}$|/[\w@.-]{40,90}/[A-Za-z]++-[A-Za-z]++$]]},
      {HasHeader, header="List-Unsubscribe"},
      "URLS_SINGLE_OR_SAME",
    },
    Actions={
      {DoSetInfo, info="{Prob_amspam_url_with_dash}"},
      {DoRateAdd, value=10},
    },
  },
  {
    Id="Prob_cert_spam",
    Conditions={
      {check.body_size, max=100000, min=1000},
      {check.uniq_non_av_urls, max=50, min=5},
      {CategoryMatch, category="Content/Other/Deals/Russian"},
      "HEADERS_NOT_IN_REPLY",
      {HeaderMatch, header="from", regexp="[cs]ert"},
      {Any,
      from={{HeaderMatch, header="from", regexp="[СсCc][ЕеEe][РрPp][ТтT][ИиUu][Фф]"}},
      reply_to={{HeaderMatch, header="reply-to", regexp="[СсCc][ЕеEe][РрPp][ТтT][ИиUu][Фф]"}},
    },
    },
    Actions={
      {DoSetInfo, info="{Prob_cert_spam}"},
      {DoRateAdd, value=20},
    },
  },
  {
    Id="Prob_msgid_digit_first",
    Conditions={
      "CONTENT_ALTERNATIVE",
      "MSGID_SENSI_LETTERS_STRONG",
      {HeaderMatch, header="Message-ID", regexp=[[<[0-9]{1,2}-\w{12}-\w{12}@]]},
    },
    Actions={
      {DoSetInfo, info="{Prob_msgid_digit_first}"},
      {DoRateAdd, value=20},
    },
  },
  {
    Id="Prob_databases_php",
    Conditions={
      {check.body_size, max=150000},
      {check.uniq_non_av_urls, max=15, min=1},
      {CategoryMatch, category="Content/Other/Databases"},
      {CategoryMatch, category="Content/Other/B2b/B2bWeak/B2bStrong"},
      "MAILER_PHP",
    },
    Actions={
      {DoSetInfo, info="{Prob_databases_php}"},
      {DoRateAdd, value=10},
    },
  },
  {
    Id="Prob_quaran_companies_weird_spelling",
    Conditions={
      {check.body_size, max=200000},
      "FROM_KNOWN_COMPANIES_WITH_MIXED_LETTERS",
      {Exception, header="To", regexp=[[SpamAnalytics@kaspersky\.com]]},
    },
    Actions={
      {DoSetInfo, info="{Prob_quaran_companies_weird_spelling}"},
      {DoRateAdd, value=10},
    },
  },
  {
    Id="Prob_html_voice",
    Conditions={
      {check.text_size, max=3000},
      "CATEGORY_VOICE_MESSAGE",
      "ATTACHMENT_HTML_FILE",
      {Exception, header="FROM", regexp=[[(?i)[.@](?:nottinghamcity\.gov\.uk|notts.police.uk|cardiff.gov.uk|Massmail\.State\.ma\.us)]]},
    },
    Actions={
      {DoSetInfo, info="{Prob_html_voice}"},
      {DoRateAdd, value=40},
    },
  },
  {
    Id="Prob_CN_TRASH_MAILERS",
    Conditions={
      "MAILER_CN_TRASH_MAILERS",
      {Exception, header="From", regexp=[[\bleszelles\.fr\b]]},
      {Exception, header="From", regexp=[[\brisa\.gov\.rw\b]]},
    },
    Actions={
      {DoSetInfo, info="{Prob_CN_TRASH_MAILERS}"},
      {DoRateAdd, value=40},
    },
  },
  {
    Id="Prob_conflict_massmail",
    Conditions={
      {check.body_size, max=750000, min=2500},
      {check.text_size, max=25000, min=500},
      {check.uniq_non_av_urls, max=20},
      {CategoryMatch, category="Content/Conflict/General"},
      {CategoryMatch, category="Content/Conflict/Short"},
      "TO_CONTAINS_15_EMAILS",
    },
    Actions={
      {DoSetInfo, info="{Prob_conflict_massmail}"},
      {DoRateAdd, value=60},
    },
  },
  {
    Id="Prob_weird_hosting_notification",
    Conditions={
      {check.body_size, max=30000, min=700},
      {check.text_size, max=10000, min=500},
      {check.uniq_non_av_urls, max=20, min=1},
      "CATEGORY_EMAIL_NOTIFICATION",
      "NO_DKIM",
      {BodyMatch, where="urls", regexp=[[https?://(?:[^.]++\.){2,4}[a-z]++/[\w-]++$]]},
      {CheckUrlsCount, all=true, regexp=[[https?://(?:[^.]++\.){2,4}[a-z]++/[\w-]++$|\.(?:jpe?g|png|bmp|gif|svg)$]]},
      "URLS_WEIRD_FREE_HOSTING",
    },
    Actions={
      {DoSetInfo, info="{Prob_weird_hosting_notification}"},
      {DoRateAdd, value=60},
    },
  },
  {
    Id="Prob_amspam_themes_and_macro",
    Conditions={
      {check.body_size, max=200000},
      {check.text_size, max=100000},
      {check.msg_urls, max=20, min=4},
      {Any,
      bb1={{CategoryMatch, category="Content/Amspam/Bills"}},
      bb2={{CategoryMatch, category="Content/Amspam/Mortgage"}},
      bb3={{CategoryMatch, category="Content/Amspam/Different"}},
      bb4={{CategoryMatch, category="Content/Amspam/Healthcare"}},
      bb5={{CategoryMatch, category="Content/Insurance/General"}},
      bb6={{CategoryMatch, category="Content/Loan/General/LoanStrong"}},
      am_from={"FROM_AMSPAM_THEMES"},
      am_subj={"SUBJECT_AMSPAM_THEMES"},
    },
      "BODY_AMSPAM_TEXT_ONLY_URLS",
      {Exception, header="From", regexp=[[@ergo\.ee>]]},
      {Exception, header="From", regexp=[[(?i)[@.]messages\.ba\.com\b]]},
    },
    Actions={
      {DoSetInfo, info="{Prob_amspam_themes_and_macro}"},
      {DoRateAdd, value=60},
    },
  },
  {
    Id="Prob_from_symbols_after_email",
    Conditions={
      {HeadersList, list="charset_cn", negative=true},
      {HeadersList, list="charset_kr", negative=true},
      {HeadersList, list="charset_jp", negative=true},
      {Chinese_Charcode, negative=true},
      {HeaderMatch, header="From", regexp=[[>(?! \([A-Za-z]|,)\S?\s*+\S[^<>]++$]]},
    },
    Actions={
      {DoSetInfo, info="{Prob_from_symbols_after_email}"},
      {DoRateAdd, value=20},
    },
  },
  {
    Id="Prob_avg_categories_susp_url",
    Conditions={
      {check.body_size, max=300000},
      {check.msg_urls, max=15, min=1},
      {Any,
      money={{CategoryMatch, category="Content/Other/GetMoney/General"}},
      lottery={{CategoryMatch, category="Content/Lottery/General"}},
      dating_one={{CategoryMatch, category="Content/PornoDating/Dating"}},
      dating_two={{CategoryMatch, category="Content/PornoDating/Porno"}},
    },
      "HEADERS_NOT_LIST",
      "URLS_SINGLE_OR_SAME",
      {Any,
      free={"CATEGORY_URLS_FREE_HOSTING"},
      cloud={"URLS_CLOUD_STORAGE",{CategoryMatch, category="Content/Other/GetMoney/General", negative=true}},
      shorts={"CATEGORY_URLS_SHORT_URLS_UNION"},
    },
      {HeaderMatch, header="From", regexp=[[@rozum\.com]], negative=true},
      {HeaderMatch, header="From", regexp="@vitkovicesteel", negative=true},
    },
    Actions={
      {DoSetInfo, info="{Prob_avg_categories_susp_url}"},
      {DoRateAdd, value=60},
    },
  },
  {
    Id="Prob_sensi_domain_from_jp",
    Conditions={
      {check.text_size, max=4000},
      {HeaderMatch, header="From", regexp=[[@(?![a-z-]++\d*+\.)[a-z\d-]++\.[a-z]++>?\s*+$]]},
      {UrlAndFromSameDomain},
      "BODY_OR_HEADERS_JP",
    },
    Actions={
      {DoSetInfo, info="{Prob_sensi_domain_from_jp}"},
      {DoRateAdd, value=20},
    },
  },
  {
    Id="Std_btc_mix_cat",
    Conditions={
      {check.body_size, max=10000, min=1000},
      {check.uniq_non_av_urls, value=0},
      {CategoryMatch, category="Content/Other/Bitcoin/Blackmail"},
      {CategoryMatch, category="Content/Other/Bitcoin/Cryptocurrency"},
      "NO_DKIM",
      "TEXT_BTC_ADDRESS",
    },
    Actions={
      {DoSetInfo, info="{Std_btc_mix_cat}"},
      {DoRateAdd, value=90},
    },
  },
  {
    Id="Prob_FROM_empty",
    Conditions={
      "FROM_EMPTY",
      {Exception, header="X-Mailer", regexp=[[by Tobit\.Software]]},
      {Exception, header="X-PHP-SCRIPT", regexp=[[restko\.ru]]},
      {Exception, header="CONTENT-TYPE", regexp="multipart/report;"},
      {Exception, header="AUTHENTICATION-RESULTS", regexp=[[order9388@h29\.hvosting\.ua]]},
      {Exception, header="SUBJECT", regexp=[[bestiffany\.ru]]},
      {Exception, header="X-RETURN-PATH", regexp="zhdanov@scent.ru"},
      {Exception, header="MESSAGE-ID", regexp=[[@relay\.psbank\.ru]]},
      {Exception, header="MESSAGE-ID", regexp=[[@mx\.us30\.ru]]},
      {Exception, header="X-EVENT_NAME", regexp="RECORD_WIZARD"},
      {Exception, header="MESSAGE-ID", regexp=[[@\w+\.openclinic\.kz>]]},
      {Exception, header="RECEIVED", regexp=[[school-mgr\.mpei\.ac\.ru]]},
      {Exception, header="RECEIVED", regexp=[[mephi\.ru]]},
      {Exception, header="RECEIVED", regexp=[[^\s*+from 10\.]]},
      {AttachmentHeaderMatch, header="Content-Type", regexp=[[\.wav"?\s*+$]], negative=true},
      {HasHeader, header="X-EVENT_NAME", negative=true},
      {check.smtp_from_domain, regexp=[[tatar\.ru]], negative=true},
    },
    Actions={
      {DoSetInfo, info="{Prob_FROM_empty}"},
      {DoRateAdd, value=70},
    },
  },
  {
    Id="Prob_Bitcoin_Blackmail_Freehost",
    Conditions={
      {check.body_size, max=50000, min=1000},
      {check.text_size, max=10000, min=500},
      {check.msg_urls, max=20},
      {CategoryMatch, category="Content/Other/Bitcoin/Cryptocurrency"},
      {CategoryMatch, category="Content/Other/Bitcoin/Blackmail"},
      "FROM_MAIL_FREE_HOSTING",
      "TEXT_BTC_ADDRESS",
    },
    Actions={
      {DoSetInfo, info="{Prob_Bitcoin_Blackmail_Freehost}"},
      {DoRateAdd, value=50},
    },
  },
  {
    Id="Prob_subj_url_text_empty",
    Conditions={
      "SUBJECT_WITH_URL",
      "TEXT_EMPTY",
      {Any,
      url1={"URLS_FREE_DOMAIN_URL"},
      url2={"URLS_CLOUD_STORAGE"},
      url3={"CATEGORY_URLS_SHORT_URL_SERVICE"},
      url4={"URLS_REDIRECT"},
    },
    },
    Actions={
      {DoSetInfo, info="{Prob_subj_url_text_empty}"},
      {DoRateAdd, value=30},
    },
  },
  {
    Id="Prob_smtpfrom_not_equal_mixed",
    Conditions={
      {HeaderMatch, header="Content-Type", regexp=[[boundary="mixed-[a-f\d]{32}"]]},
      {check.smtp_from, substr=emlvalue.from, negative=true},
      {Exception, header="From", regexp=[[\bne_pas_repondre@interencheres\.com\b]]},
    },
    Actions={
      {DoSetInfo, info="{Prob_smtpfrom_not_equal_mixed}"},
      {DoRateAdd, value=80},
    },
  },
  {
    Id="Prob_bec_from_other_mail_used_as_name",
    Conditions={
      {check.body_size, max=5000, min=300},
      {check.text_size, max=1500, min=100},
      {Any,
      bb1={{CategoryMatch, category="Content/Nigerian/ContactMe"}},
      bb2={{CategoryMatch, category="Content/Other/B2b/ContactToDiscuss"}},
    },
      "FROM_OTHER_MAIL_USED_AS_NAME",
      "NO_DKIM",
      "HEADERS_TO_DOMAIN_USED_IN_REAL_FROM",
      {Exception, header="FROM", regexp=[[@googlegroups\.com]]},
      {Exception, header="FROM", regexp=[[@yahoogroups\.com]]},
    },
    Actions={
      {DoSetInfo, info="{Prob_bec_from_other_mail_used_as_name}"},
      {DoRateAdd, value=50},
    },
  },
  {
    Id="Prob_Money_mixed_letters",
    Conditions={
      {check.body_size, max=80000},
      {check.text_size, max=8000},
      {check.msg_urls, max=10, min=1},
      {Any,
      money={{CategoryMatch, category="Content/Other/GetMoney/MoneySynonims"}},
      transfer={{CategoryMatch, category="Content/Other/GetMoney/Remittance/Transfer"}},
    },
      {Any,
      subj1={"SUBJECT_HAS_CYR_LETTERS_IN_LATIN"},
      subj2={"SUBJECT_HAS_MIXED_LETTERS"},
    },
      {Any,
      google1={{BodyMatch, where="urls", regexp=[[https?://(?:\d++\.{1,2})?drive\.{1,2}google\.{1,2}com/(?:(?:document|file|presentation)/d/\w|open\?id=[-\w#\?]|uc\?export=(?:view|download)&id=)]]}},
      google2={{BodyMatch, where="urls", regexp=[[https://(?:docs|(?:[\w-]++\.{1,2})?drive)\.{1,2}google\.{1,2}com/(?:(?:document|forms|file|presentation|spreadsheets)/d/\w|(?:open|uc)\?(?:id|export)=[\w#\?-])]]}},
    },
      "TEXT_HAS_MIXED_LETTERS",
    },
    Actions={
      {DoSetInfo, info="{Prob_Money_mixed_letters}"},
      {DoRateAdd, value=30},
    },
  },
  {
    Id="Prob_1part_digit_boundary_add",
    Conditions={
      {check.att_number, value=1},
      {check.body_size, max=50000},
      {check.msg_urls, max=6, min=1},
      "CONTENT_MULTIPART",
      {HeaderMatch, header="Content-Type", regexp=[[boundary="\d++"]]},
      "URLS_SINGLE_OR_SAME",
      {Any,
      cloud={"URLS_CLOUD_STORAGE"},
      short={"URLS_SHORT_URLS_UNION"},
      susp_tld={"URLS_SUSP_TLD"},
      spam_urls={"URLS_SPAM_LINKS_IN_PHISHING"},
      free_domain={"URLS_FREE_DOMAIN_URL"},
      urls_tail_13={"URLS_TAIL_13_ALL"},
    },
    },
    Actions={
      {DoSetInfo, info="{Prob_1part_digit_boundary_add}"},
      {DoRateAdd, value=50},
    },
  },
  {
    Id="Prob_1part_non_hex_boundary_add",
    Conditions={
      {check.body_size, max=50000},
      {check.msg_urls, max=6, min=1},
      "CONTENT_MULTIPART_WITH_SINGLE_PART",
      {HeaderMatch, header="Content-Type", regexp=[[boundary="\d*+(?:_++(?![A-F\d]++")[A-Z\d]++)"]]},
      "URLS_SINGLE_OR_SAME",
      {Any,
      cloud={"URLS_CLOUD_STORAGE"},
      short={"URLS_SHORT_URLS_UNION"},
      susp_tld={"URLS_SUSP_TLD"},
      spam_urls={"URLS_SPAM_LINKS_IN_PHISHING"},
      free_domain={"URLS_FREE_DOMAIN_URL"},
      urls_tail_13={"URLS_TAIL_13_ALL"},
    },
    },
    Actions={
      {DoSetInfo, info="{Prob_1part_non_hex_boundary_add}"},
      {DoRateAdd, value=60},
    },
  },
  {
    Id="Prob_b2b_newcat",
    Conditions={
      {check.body_size, max=300000, min=1000},
      {check.text_size, max=50000, min=700},
      "ATTRIBUTE_WITH_URLS",
      {Any,
      rec1={"IS_EUGENE"},
      rec2={{HeaderMatch, header="Received", regexp=[[(?i)andrey\.efremov@kaspersky\.com]], full_received=true}},
    },
      {CategoryMatch, category="Content/Massmail/Unsub_hard_eng"},
      {Any,
      bb1={{CategoryMatch, category="Content/Other/B2b/General"}},
      bb2={{CategoryMatch, category="Content/Other/B2b/ContactToDiscuss"},{CategoryMatch, category="Content/Other/B2b/Themes"},{CategoryMatch, category="Content/ChinaFactory/IfYouInterested"}},
    },
      "MAILER_MISSED",
      "FROM_DOUBLE_ENG_NAME",
      "TEXT_ENDS_WITH_URL",
    },
    Actions={
      {DoSetInfo, info="{Prob_b2b_newcat}"},
      {DoRateAdd, value=40},
    },
  },
  {
    Id="Std_googleapi_susp",
    Conditions={
      {check.body_size, max=200000},
      {check.msg_urls, max=20, min=1},
      "HEADERS_NOT_LIST",
      {CheckUrlsCount, min=1, regexp=[[(?i)^https?://storage\.googleapis\.com/(?:[^/]++/)+[^\.]++\.++htm]]},
      {CheckUrlsCount, all=true, regexp=[[(?i)^https?://storage\.googleapis\.com/(?:[^/]++/)+[^\.]++\.++htm|\.(?:jpe?g|png|bmp|gif|svg)$]]},
      {Exception, header="From", regexp=[[@facc\.info\b]]},
    },
    Actions={
      {DoSetInfo, info="{Std_googleapi_susp}"},
      {DoRateAdd, value=90},
    },
  },
  {
    Id="Prob_cloud_cid_virus",
    Conditions={
      {check.body_size, max=60000, min=6000},
      {check.text_size, max=1500, min=150},
      {check.msg_urls, max=6, min=1},
      {check.att_number, max=3, min=2},
      "IMAGE_SINGLE_PNG",
      "HEADERS_NOT_LIST",
      "URLS_SINGLE_OR_SAME",
      {BodyMatch, where="text", regexp=[[\s\{http[^}]++\} *+\{cid:[^}]++\}\s*+$]]},
      "URLS_CLOUD_STORAGE",
      {Any,
      to_undis={"TO_UNDISCLOSED"},
      urls_susp={{CategoryMatch, category="Content/AttachmentTypes/General/Invoice"},{CheckUrlsCount, all=true, regexp=[[/[^.]++(?:\.pdf)?\.(?:com|cmd|pif|dat|exe|scr|bat|iso|vbs|jar|z(?:ip)?|rar|7z|ace|(?:doc|xls)x?)(?:\?[^/]*+)$]]}},
    },
    },
    Actions={
      {DoSetInfo, info="{Prob_cloud_cid_virus}"},
      {DoRateAdd, value=20},
    },
  },
  {
    Id="Prob_short_url_mail_free_hosting",
    Conditions={
      {check.body_size, max=15000, min=200},
      {check.uniq_non_av_urls, max=4, min=1},
      "CATEGORY_URLS_SHORT_URL_SERVICE",
      "FROM_MAIL_FREE_HOSTING",
      {Exception, header="RECEIVED", regexp=[[forex-mmcis\.ru]]},
      {Exception, header="FROM", regexp=[[infa-plus@ya\.ru]]},
      {Exception, header="FROM", regexp=[[pisem-nul@yandex\.ru]]},
      {Exception, header="TO", regexp=[[\b\d++@sms\.]]},
      {Exception, header="RECEIVED", regexp=[[@(?:spasibo|oborot)\.kz]]},
    },
    Actions={
      {DoSetInfo, info="{Prob_short_url_mail_free_hosting}"},
      {DoRateAdd, value=20},
    },
  },
  {
    Id="Std_shurl_engine_x",
    Conditions={
      {check.body_size, max=15000, min=200},
      "MAILER_MISSED",
      "TO_NO_REAL",
      "FROM_NO_REAL",
      "URLS_SINGLE_URL",
      "CATEGORY_URLS_SHORT_URL_SERVICE",
      {Exception, header="RECEIVED", regexp=[[forex-mmcis\.ru]]},
      {Exception, header="FROM", regexp=[[infa-plus@ya\.ru]]},
      {Exception, header="FROM", regexp=[[pisem-nul@yandex\.ru]]},
      {Exception, header="TO", regexp=[[\b\d++@sms\.]]},
      {Exception, header="RECEIVED", regexp=[[@(?:spasibo|oborot)\.kz]]},
    },
    Actions={
      {DoSetInfo, info="{Std_shurl_engine_x}"},
      {DoRateAdd, value=90},
    },
  },
  {
    Id="Prob_shurl_strange_subject",
    Conditions={
      {MessageSize, max=15000, min=200},
      {AttributeRange, max=4, min=1, attribute="msg_urls"},
      {TextSize, max=2500, min=10},
      {HeaderMatch, header="Subject", regexp=[[^\s*(?:\[!! SPAM\]|\[!!Spam\]|\[\?\? Probable Spam\]|\[!!Probable_Spam\]|\*{3,}(?:Possible )?SPAM\*{3,})? ?([A-Z][a-z]++[A-Z]?){3}]]},
      {HeaderMatch, header="Subject", regexp=[[^\s*(?:\[!! SPAM\]|\[!!Spam\]|\[\?\? Probable Spam\]|\[!!Probable_Spam\]|\*{3,}(?:Possible )?SPAM\*{3,})? ?[A-Za-z'&]{10,}\s*$]]},
      "CATEGORY_URLS_SHORT_URL_SERVICE",
      {Exception, header="RECEIVED", regexp=[[forex-mmcis\.ru]]},
      {Exception, header="FROM", regexp=[[infa-plus@ya\.ru]]},
      {Exception, header="FROM", regexp=[[pisem-nul@yandex\.ru]]},
      {Exception, header="TO", regexp=[[\b\d++@sms\.]]},
      {Exception, header="RECEIVED", regexp=[[@(?:spasibo|oborot)\.kz]]},
    },
    Actions={
      {DoSetInfo, info="{Prob_shurl_strange_subject}"},
      {DoRateAdd, value=70},
    },
  },
  {
    Id="Prob_shurl_many_cc",
    Conditions={
      {MessageSize, max=15000, min=200},
      {AttributeRange, max=4, min=1, attribute="msg_urls"},
      {TextSize, max=2500, min=10},
      {HeaderMatch, header="CC", regexp="(?:[^@]+@){5}"},
      "CATEGORY_URLS_SHORT_URL_SERVICE",
      {Exception, header="RECEIVED", regexp=[[forex-mmcis\.ru]]},
      {Exception, header="FROM", regexp=[[infa-plus@ya\.ru]]},
      {Exception, header="FROM", regexp=[[pisem-nul@yandex\.ru]]},
      {Exception, header="TO", regexp=[[\b\d++@sms\.]]},
      {Exception, header="RECEIVED", regexp=[[@(?:spasibo|oborot)\.kz]]},
    },
    Actions={
      {DoSetInfo, info="{Prob_shurl_many_cc}"},
      {DoRateAdd, value=20},
    },
  },
  {
    Id="Prob_shurl_suscn",
    Conditions={
      {MessageSize, max=100000, min=200},
      {AttributeRange, max=10, min=1, attribute="msg_urls"},
      "FROM_SUSPICIOUS_CN",
      {HeaderMatch, header="From", regexp=[[(?:<|^\s*+)\d++@]], negative=true},
      "CATEGORY_URLS_SHORT_URL_SERVICE",
    },
    Actions={
      {DoSetInfo, info="{Prob_shurl_suscn}"},
      {DoRateAdd, value=40},
    },
  },
  {
    Id="Prob_shurl_nodkim",
    Conditions={
      {MessageSize, max=100000, min=200},
      {AttributeRange, max=10, min=1, attribute="msg_urls"},
      "MISC_NO_REQUIRED_DKIM_SIGNATURE",
      "CATEGORY_URLS_SHORT_URL_SERVICE",
    },
    Actions={
      {DoSetInfo, info="{Prob_shurl_nodkim}"},
      {DoRateAdd, value=40},
    },
  },
  {
    Id="Prob_sh_url",
    Conditions={
      {MessageSize, max=100000},
      {check.uniq_non_av_urls, max=10, min=1},
      "CATEGORY_URLS_SHORT_URL_SERVICE",
      "HEADERS_NOT_LIST",
      {BodyMatch, where="urls", regexp=[[(?i)(?:https?://|www\.)[^/]++/[\w-]{2,8}(?:\?.++)?$]]},
    },
    Actions={
      {DoSetInfo, info="{Prob_sh_url}"},
      {DoRateAdd, value=10},
    },
  },
  {
    Id="Prob_sh_image_url",
    Conditions={
      {MessageSize, max=100000},
      {check.uniq_non_av_urls, max=10, min=1},
      "CATEGORY_URLS_SHORT_URL_SERVICE",
      "HEADERS_NOT_LIST",
      {BodyMatch, where="urls", regexp=[[(?i)(?:https?://|www\.)[^/]++/[\w-]{2,8}(?:\?.++)?$]]},
      {BodyMatch, where="urls", regexp=[[(?i)\.(?:jpe?g|png|bmp|gif|svg)]]},
      {CheckUrlsCount, all=true, regexp=[[(?i)(?:https?://|www\.)[^/]++/[\w-]{2,8}(?:\?.++)?$|\.(?:jpe?g|png|bmp|gif|svg)]]},
    },
    Actions={
      {DoSetInfo, info="{Prob_sh_image_url}"},
      {DoRateAdd, value=50},
    },
  },
  {
    Id="Prob_only_sh_url",
    Conditions={
      {AttributeRange, max=10, min=1, attribute="msg_urls"},
      "CATEGORY_URLS_SHORT_URL_SERVICE",
      "URLS_SINGLE_OR_SAME",
      "HEADERS_NOT_LIST",
      {CheckUrlsCount, all=true, regexp=[[https?://[^/]++/[A-Za-z\d]{1,12}$]]},
      {Exception, header="From", regexp=[[@sba\.net\.ae\b]]},
    },
    Actions={
      {DoSetInfo, info="{Prob_only_sh_url}"},
      {DoRateAdd, value=20},
    },
  },
  {
    Id="Prob_Stox_Reply_short_url",
    Conditions={
      {HeaderMatch, header="Content-Type", regexp="text/plain.*reply-type=original"},
      {HeaderMatch, header="Subject", regexp=[[^\s*(?:[Rr][Ee]|[Ff][Ww]):]], negative=true},
      "CATEGORY_URLS_SHORT_URL_SERVICE",
    },
    Actions={
      {DoSetInfo, info="{Prob_Stox_Reply_short_url}"},
      {DoRateAdd, value=50},
    },
  },
  {
    Id="Prob_Themes_Suspicious_Weightloss",
    Conditions={
      {BodySize, max=15000, min=150},
      {AttributeRange, max=12, min=2, attribute="msg_urls"},
      {CategoryMatch, category="Content/Drugs/Weightloss"},
      {CategoryMatch, category="Tricks/BulkUnsubscribe"},
      "URLS_THIRD_LEVEL_DOMAIN",
    },
    Actions={
      {DoSetInfo, info="{Prob_Themes_Suspicious_Weightloss}"},
      {DoRateAdd, value=50},
    },
  },
  {
    Id="Prob_ChinaFactory_content",
    Conditions={
      {BodySize, max=500000, min=500},
      {TextSize, max=11000, min=150},
      {AttributeRange, max=3, min=0, attribute="msg_urls"},
      {CategoryMatch, category="Content/ChinaFactory/Manufacture"},
      {CategoryMatch, category="Content/ChinaFactory/WeAre"},
      {Exception, header="FROM", regexp="@tradekey.com"},
      {Exception, header="TO", regexp="@tradekey.com"},
      {Exception, header="FROM", regexp=[[@ammon\.com\.tw]]},
      {Exception, header="TO", regexp=[[@ammon\.com\.tw]]},
      {Exception, header="FROM", regexp=[[@zonsenmed\.com]]},
      {Exception, header="TO", regexp=[[@zonsenmed\.com]]},
    },
    Actions={
      {DoSetInfo, info="{Prob_ChinaFactory_content}"},
      {DoRateAdd, value=25},
    },
  },
  {
    Id="Prob_ChinaFactory_content_impersonal",
    Conditions={
      {BodySize, max=500000, min=500},
      {TextSize, max=11000, min=150},
      {AttributeRange, max=3, min=0, attribute="msg_urls"},
      {CategoryMatch, category="Content/ChinaFactory/Manufacture"},
      {CategoryMatch, category="Content/ChinaFactory/WeAre"},
      {CategoryMatch, category="Content/ChinaFactory/ImpersonalAppeal"},
      {Exception, header="FROM", regexp="@tradekey.com"},
      {Exception, header="TO", regexp="@tradekey.com"},
      {Exception, header="FROM", regexp=[[@ammon\.com\.tw]]},
      {Exception, header="TO", regexp=[[@ammon\.com\.tw]]},
      {Exception, header="FROM", regexp=[[<1279689606@qq\.com>]]},
      {Exception, header="FROM", regexp=[[@zonsenmed\.com]]},
      {Exception, header="TO", regexp=[[@zonsenmed\.com]]},
    },
    Actions={
      {DoSetInfo, info="{Prob_ChinaFactory_content_impersonal}"},
      {DoRateAdd, value=25},
    },
  },
  {
    Id="Prob_ChinaFactory_autogen",
    Conditions={
      {BodySize, max=800000},
      {TextSize, max=6000},
      {CategoryMatch, category="Content/ChinaFactory/CoLtd"},
      {CategoryMatch, category="Content/ChinaFactory/Geography"},
      {CategoryMatch, category="Content/ChinaFactory/WeAre"},
      "URLS_AUTOGENERATED_URLS",
      {Exception, header="FROM", regexp=[[@vectorrecorp\.com>\s*+$]]},
      {BodyMatch, where="text", regexp=[[-- ?Original Message ?--|-- ?Исходное сообщение ?--|-- ?Пересылаемое сообщение ?--|_{10}|(?:^|\n)\s*[A-Za-zА-ЯЁа-яё0-9_.-]*+>|From:|Subject:|Sent:|Тема:|Кому:]], negative=true},
      {HasHeader, header="In-Reply-To", negative=true},
    },
    Actions={
      {DoSetInfo, info="{Prob_ChinaFactory_autogen}"},
      {DoRateAdd, value=40},
    },
  },
  {
    Id="Prob_ChinaFactory_from_real_match",
    Conditions={
      {BodySize, max=2125770, min=578},
      {TextSize, max=6980, min=246},
      {CategoryMatch, category="Content/ChinaFactory/WeAre"},
      {CategoryMatch, category="Content/ChinaFactory/Manufacture"},
      "DATE_CHINA",
      "FROM_REAL_NAME_MATCHES_EMAIL",
    },
    Actions={
      {DoSetInfo, info="{Prob_ChinaFactory_from_real_match}"},
      {DoRateAdd, value=30},
    },
  },
  {
    Id="Prob_ChinaFactory_Bad_Proposal_Template",
    Conditions={
      {BodySize, max=1200000},
      {TextSize, max=60000},
      {CategoryMatch, category="Content/ChinaFactory/WeAre"},
      {CategoryMatch, category="Content/ChinaFactory/IfYouInterested"},
      {CategoryMatch, category="Content/ChinaFactory/CoLtd"},
      {CategoryMatch, category="Content/ChinaFactory/Geography"},
      {Exception, header="FROM", regexp=[[eclat\.int@msa\.hinet\.net]]},
      {Exception, header="FROM", regexp=[[@livewest\.co\.uk]]},
      {Exception, header="FROM", regexp=[[@kaspersky\.com]]},
      {Exception, header="FROM", regexp=[[\brtabulk\.com\b]]},
      {Exception, header="To", regexp=[[@mgtt\.ru]]},
      {BodyMatch, where="text", regexp=[[-- ?Original Message ?--|-- ?Исходное сообщение ?--|-- ?Пересылаемое сообщение ?--|-- ?原始邮件 ?--|_{10}|(?:^|\n)\s*[A-Za-zА-ЯЁа-яё0-9_.-]*+>|From:|Subject:|Sent:|Тема:|Кому:]], negative=true},
      {HasHeader, header="In-Reply-To", negative=true},
    },
    Actions={
      {DoSetInfo, info="{Prob_ChinaFactory_Bad_Proposal_Template}"},
      {DoRateAdd, value=20},
    },
  },
  {
    Id="Prob_ChinaFactory_Bad_Proposal_Template_Impersonal",
    Conditions={
      {BodySize, max=1200000},
      {TextSize, max=60000},
      {CategoryMatch, category="Content/ChinaFactory/WeAre"},
      {CategoryMatch, category="Content/ChinaFactory/IfYouInterested"},
      {CategoryMatch, category="Content/ChinaFactory/CoLtd"},
      {CategoryMatch, category="Content/ChinaFactory/Geography"},
      {CategoryMatch, category="Content/ChinaFactory/ImpersonalAppeal"},
      {Exception, header="FROM", regexp=[[eclat\.int@msa\.hinet\.net]]},
      {Exception, header="FROM", regexp=[[eclat\.int@msa\.hinet\.net]]},
      {Exception, header="FROM", regexp=[[@livewest\.co\.uk]]},
      {Exception, header="To", regexp=[[@mgtt\.ru]]},
      {BodyMatch, where="text", regexp=[[-- ?Original Message ?--|-- ?Исходное сообщение ?--|-- ?Пересылаемое сообщение ?--|_{10}|(?:^|\n)\s*[A-Za-zА-ЯЁа-яё0-9_.-]*+>|From:|Subject:|Sent:|Тема:|Кому:]], negative=true},
      {HasHeader, header="In-Reply-To", negative=true},
    },
    Actions={
      {DoSetInfo, info="{Prob_ChinaFactory_Bad_Proposal_Template_Impersonal}"},
      {DoRateAdd, value=15},
    },
  },
  {
    Id="Prob_ChinaFactory_Bad_Proposal_Template_Product",
    Conditions={
      {BodySize, max=1200000},
      {TextSize, max=60000},
      {CategoryMatch, category="Content/ChinaFactory/WeAre"},
      {CategoryMatch, category="Content/ChinaFactory/IfYouInterested"},
      {CategoryMatch, category="Content/ChinaFactory/CoLtd"},
      {CategoryMatch, category="Content/ChinaFactory/Geography"},
      {CategoryMatch, category="Content/ChinaFactory/Product"},
      {Exception, header="FROM", regexp=[[@mst-plastic\.com]]},
      {Exception, header="To", regexp=[[@monolit\.by]]},
      {Exception, header="To", regexp=[[@peitel\.com]]},
      {Exception, header="To", regexp=[[@mgtt\.ru]]},
      {Exception, header="From", regexp=[[@himount\.com\b]]},
    },
    Actions={
      {DoSetInfo, info="{Prob_ChinaFactory_Bad_Proposal_Template_Product}"},
      {DoRateAdd, value=10},
    },
  },
  {
    Id="Prob_ChinaFactory_Bad_Proposal_Template_Manufacture",
    Conditions={
      {BodySize, max=1200000},
      {TextSize, max=60000},
      {CategoryMatch, category="Content/ChinaFactory/WeAre"},
      {CategoryMatch, category="Content/ChinaFactory/IfYouInterested"},
      {CategoryMatch, category="Content/ChinaFactory/Geography"},
      {CategoryMatch, category="Content/ChinaFactory/Manufacture"},
      {Exception, header="FROM", regexp="@tradekey.com"},
      {Exception, header="TO", regexp="@tradekey.com"},
      {Exception, header="FROM", regexp=[[@ammon\.com\.tw]]},
      {Exception, header="TO", regexp=[[@ammon\.com\.tw]]},
      {Exception, header="FROM", regexp=[[@insightoilandgas\.com]]},
      {Exception, header="FROM", regexp=[=[[@.]globalsources\.com>]=]},
      {BodyMatch, where="text", regexp=[[-- ?Original Message ?--|-- ?Исходное сообщение ?--|-- ?Пересылаемое сообщение ?--|-- ?原始邮件 ?--|_{10}|(?:^|\n)\s*[A-Za-zА-ЯЁа-яё0-9_.-]*+>|From:|Subject:|Sent:|Тема:|Кому:]], negative=true},
      {HasHeader, header="In-Reply-To", negative=true},
    },
    Actions={
      {DoSetInfo, info="{Prob_ChinaFactory_Bad_Proposal_Template_Manufacture}"},
      {DoRateAdd, value=20},
    },
  },
  {
    Id="Prob_ChinaFactory_Single_Image",
    Conditions={
      {BodySize, max=1200000},
      {TextSize, max=15000},
      {CategoryMatch, category="Content/ChinaFactory/WeAre"},
      {CategoryMatch, category="Content/ChinaFactory/IfYouInterested"},
      {CategoryMatch, category="Content/ChinaFactory/CoLtd"},
      {CategoryMatch, category="Content/ChinaFactory/Geography"},
      "IMAGE_SINGLE_GIF_PNG_OR_JPG",
      {Exception, header="FROM", regexp=[[@mst-plastic\.com]]},
      {Exception, header="FROM", regexp=[[@livewest\.co\.uk]]},
      {Exception, header="From", regexp=[[@kaisisensor\.com]]},
      {Exception, header="To", regexp=[[@monolit\.by]]},
      {Exception, header="To", regexp=[[@asm-tm\.ru]]},
      {Exception, header="To", regexp=[[@mgtt\.ru]]},
      {Exception, header="To", regexp=[[@kamertonpinsk\.by]]},
      {HasHeader, header="In-Reply-To", negative=true},
    },
    Actions={
      {DoSetInfo, info="{Prob_ChinaFactory_Single_Image}"},
      {DoRateAdd, value=20},
    },
  },
  {
    Id="Prob_ChinaFactory_Single_Image_Not_Logo",
    Conditions={
      {BodySize, max=1200000},
      {TextSize, max=15000},
      {check.most_wide_img_height, min=300},
      {check.most_wide_img_width, min=200},
      {CategoryMatch, category="Content/ChinaFactory/WeAre"},
      {CategoryMatch, category="Content/ChinaFactory/IfYouInterested"},
      {CategoryMatch, category="Content/ChinaFactory/CoLtd"},
      {CategoryMatch, category="Content/ChinaFactory/Geography"},
      "IMAGE_SINGLE_GIF_PNG_OR_JPG",
      {Exception, header="To", regexp=[[@kamertonpinsk\.by]]},
    },
    Actions={
      {DoSetInfo, info="{Prob_ChinaFactory_Single_Image_Not_Logo}"},
      {DoRateAdd, value=10},
    },
  },
  {
    Id="Prob_ChinaFactory_Spammy_MsgId",
    Conditions={
      {BodySize, max=1200000},
      {TextSize, max=60000},
      {CategoryMatch, category="Content/ChinaFactory/WeAre"},
      {CategoryMatch, category="Content/ChinaFactory/IfYouInterested"},
      {CategoryMatch, category="Content/ChinaFactory/CoLtd"},
      {CategoryMatch, category="Content/ChinaFactory/Geography"},
      {AnotherSpammyMsgId},
    },
    Actions={
      {DoSetInfo, info="{Prob_ChinaFactory_Spammy_MsgId}"},
      {DoRateAdd, value=15},
    },
  },
  {
    Id="Prob_ChinaFactory_Msgid_Strong",
    Conditions={
      {BodySize, max=1200000},
      {TextSize, max=60000},
      {CategoryMatch, category="Content/ChinaFactory/WeAre"},
      {CategoryMatch, category="Content/ChinaFactory/IfYouInterested"},
      {CategoryMatch, category="Content/ChinaFactory/CoLtd"},
      {CategoryMatch, category="Content/ChinaFactory/Geography"},
      "MSGID_MISSED",
      {Exception, header="FROM", regexp=[[@([\w-]++\.)tradeindia\.com]]},
      {Exception, header="FROM", regexp=[[@tradekey\.com]]},
      {Exception, header="TO", regexp=[[@tradekey\.com]]},
      {Exception, header="FROM", regexp=[[@kaspersky\.com]]},
    },
    Actions={
      {DoSetInfo, info="{Prob_ChinaFactory_Msgid_Strong}"},
      {DoRateAdd, value=40},
    },
  },
  {
    Id="Prob_ChinaFactory_From_Freehosting",
    Conditions={
      {BodySize, max=1200000},
      {TextSize, max=60000},
      {CategoryMatch, category="Content/ChinaFactory/WeAre"},
      {CategoryMatch, category="Content/ChinaFactory/IfYouInterested"},
      {CategoryMatch, category="Content/ChinaFactory/CoLtd"},
      {CategoryMatch, category="Content/ChinaFactory/Geography"},
      "FROM_MAIL_FREE_HOSTING",
      {Exception, header="From", regexp=[[\bangie\.maosheng@yahoo\.com]]},
      {Exception, header="From", regexp=[[\.cemsa@gmail\.com]]},
    },
    Actions={
      {DoSetInfo, info="{Prob_ChinaFactory_From_Freehosting}"},
      {DoRateAdd, value=30},
    },
  },
  {
    Id="Prob_ChinaFactory_Received_Susp",
    Conditions={
      {BodySize, max=1200000},
      {TextSize, max=80000},
      {CategoryMatch, category="Content/ChinaFactory/WeAre"},
      {CategoryMatch, category="Content/ChinaFactory/IfYouInterested"},
      {CategoryMatch, category="Content/ChinaFactory/CoLtd"},
      {CategoryMatch, category="Content/ChinaFactory/Geography"},
      {HeaderMatch, header="Received", regexp=[=[(?:from |[Hh]ello[ =]|HELO[ =])(?:(?:XP|SKY|OEM|PC|USER|WIN(?:DOWS)?)-[A-Z0-9]{3}|[A-Z][A-Z0-9]{4})|from \[[0-9.-]++\];]=]},
      {Exception, header="From", regexp=[[@kaisisensor\.com]]},
      {Exception, header="To", regexp=[[@monolit\.by]]},
      {Exception, header="To", regexp=[[@asm-tm\.ru]]},
      {Exception, header="To", regexp=[[@kamertonpinsk\.by]]},
      {HasHeader, header="In-Reply-To", negative=true},
    },
    Actions={
      {DoSetInfo, info="{Prob_ChinaFactory_Received_Susp}"},
      {DoRateAdd, value=20},
    },
  },
  {
    Id="Prob_ChinaFactory_Little_Msg_Without_Links",
    Conditions={
      {BodySize, max=20000},
      {TextSize, max=1000},
      {Attribute, value=0, attribute="msg_urls"},
      {CategoryMatch, category="Content/ChinaFactory/CoLtd"},
      {CategoryMatch, category="Content/ChinaFactory/Geography"},
      {CategoryMatch, category="Content/ChinaFactory/IfYouInterested"},
      {CategoryMatch, category="Content/ChinaFactory/WeAre"},
      {Exception, header="FROM", regexp=[[@bancoagricola\.com]]},
      {Exception, header="FROM", regexp=[[@chescorp\.com]]},
      {Exception, header="FROM", regexp=[[@fedex\.com]]},
      {Exception, header="FROM", regexp=[[\brtabulk\.com\b]]},
    },
    Actions={
      {DoSetInfo, info="{Prob_ChinaFactory_Little_Msg_Without_Links}"},
      {DoRateAdd, value=60},
    },
  },
  {
    Id="Prob_ChinaFactory_This_Is_From",
    Conditions={
      {BodySize, max=1200000},
      {TextSize, max=60000},
      "HEADERS_NOT_IN_REPLY",
      {Any,
      bb1={{CategoryMatch, category="Content/ChinaFactory/Geography"},{CategoryMatch, category="Content/ChinaFactory/CoLtd"}},
      bb2={{CategoryMatch, category="Content/ChinaFactory/WeAre/WeAreStrong"}},
      bb3={{CategoryMatch, category="Content/ChinaFactory/ChinaFactoryStrong"},{CategoryMatch, category="Content/ChinaFactory/IfYouInterested"}},
      bb4={{CategoryMatch, category="Content/ChinaFactory/CoLtd"},{HeaderMatch, header="from", regexp=[[(?i)\.cn(?:>|$)]]}},
      bb5={{CategoryMatch, category="Content/ChinaFactory/CoLtd"},{CategoryMatch, category="Content/ChinaFactory/Product"},{HeaderMatch, header="reply-to", regexp=[[(?i)\.cn(?:>|$)]]}},
      bb6={{CategoryMatch, category="Content/ChinaFactory/CoLtd"},{CategoryMatch, category="Content/ChinaFactory/Product"},{HeaderMatch, header="from", regexp=[[(?i)\.cn(?:>|$)]]}},
    },
      {BodyMatch, where="text", regexp=[[(?:[Tt]his is|[Ii] am|[Ii]'m)\s+(?:[A-Z][a-z]++\s+[A-Z][a-z]++|[A-Z][a-z]++)(?: in \w+)? from ]]},
      {BodyMatch, where="text", regexp="This is really from", negative=true},
      {Exception, header="From", regexp="@mailer"},
      {Exception, header="From", regexp=[[o2\.co\.uk]]},
      {Exception, header="From", regexp=[[multicare-eg\.com]]},
      {Exception, header="From", regexp="equitymaster"},
      {Exception, header="From", regexp="hsbc"},
      {Exception, header="From", regexp="clickjobs"},
      {Exception, header="From", regexp=[[\blinkedin\.com\b]]},
      {Exception, header="From", regexp=[[\bthreewaysteel\.com\b]]},
      {Exception, header="To", regexp=[[@peitel\.com]]},
      {Exception, header="To", regexp=[[@monolit\.by]]},
      {Exception, header="From", regexp=[[@kpmg\.com\b]]},
      {Exception, header="From", regexp=[[@kaisisensor\.com]]},
      {Exception, header="To", regexp=[[@asm-tm\.ru]]},
      {Exception, header="From", regexp=[[\brtabulk\.com\b]]},
      {Exception, header="From", regexp=[[@highlight86\.com\b]]},
      {Exception, header="To", regexp=[[@kamertonpinsk\.by]]},
    },
    Actions={
      {DoSetInfo, info="{Prob_ChinaFactory_This_Is_From}"},
      {DoRateAdd, value=40},
    },
  },
  {
    Id="Prob_ChinaFactory_We_Manufacture_Specialize",
    Conditions={
      {BodySize, max=1200000},
      {TextSize, max=60000},
      {CategoryMatch, category="Content/ChinaFactory/Geography"},
      {CategoryMatch, category="Content/ChinaFactory/WeAre"},
      {CategoryMatch, category="Content/ChinaFactory/Manufacture"},
      {CategoryMatch, category="Content/ChinaFactory/Specialize"},
    },
    Actions={
      {DoSetInfo, info="{Prob_ChinaFactory_We_Manufacture_Specialize}"},
      {DoRateAdd, value=10},
    },
  },
  {
    Id="Prob_ChinaFactory_Received_localhost_by_localhost",
    Conditions={
      {BodySize, max=1200000},
      {TextSize, max=60000},
      {CategoryMatch, category="Content/ChinaFactory/WeAre"},
      {CategoryMatch, category="Content/ChinaFactory/IfYouInterested"},
      {HeaderMatch, header="Received", regexp=[[\(\[127\.0\.0\.1\]\)\s*+by\s++localhost\s++via\s++TCP\s++with\s++ESMTPA]]},
      {Any,
      bb_1={{CategoryMatch, category="Content/ChinaFactory/CoLtd"}},
      bb_2={{CategoryMatch, category="Content/ChinaFactory/Manufacture"}},
      bb_3={{CategoryMatch, category="Content/ChinaFactory/Geography"}},
    },
    },
    Actions={
      {DoSetInfo, info="{Prob_ChinaFactory_Received_localhost_by_localhost}"},
      {DoRateAdd, value=60},
    },
  },
  {
    Id="Prob_ChinaFactory_WeAreStrong_Freehosting",
    Conditions={
      {check.body_size, max=200000},
      {check.msg_urls, max=10},
      {CategoryMatch, category="Content/ChinaFactory/WeAre/WeAreStrong"},
      {Any,
      factory={{CategoryMatch, category="Content/ChinaFactory/ChinaFactoryStrong"}},
      interested={{CategoryMatch, category="Content/ChinaFactory/IfYouInterested"}},
    },
      "FROM_MAIL_CHINESE_FREE_HOSTING",
    },
    Actions={
      {DoSetInfo, info="{Headers: Prob_ChinaFactory_WeAreStrong_Freehosting}"},
      {DoRateAdd, value=80},
    },
  },
  {
    Id="Prob_ChinaFactory_C11839a",
    Conditions={
      {BodySize, max=10000},
      {TextSize, max=2500},
      {AttributeRange, max=7, min=0, attribute="msg_urls"},
      "CONTENT_HTML",
      {CategoryMatch, category="Content/ChinaFactory/CoLtd"},
      {CategoryMatch, category="Content/ChinaFactory/Geography"},
      {CategoryMatch, category="Content/ChinaFactory/WeAre"},
      {Exception, header="From", regexp=[[\brtabulk.com\b]]},
    },
    Actions={
      {DoSetInfo, info="{Prob_ChinaFactory_C11839a}"},
      {DoRateAdd, value=40},
    },
  },
  {
    Id="Prob_ChinaFactory_C11839b",
    Conditions={
      {BodySize, max=25000},
      {TextSize, max=4500},
      {AttributeRange, max=10, min=0, attribute="msg_urls"},
      "CONTENT_ALTERNATIVE",
      {CategoryMatch, category="Content/ChinaFactory/CoLtd"},
      {CategoryMatch, category="Content/ChinaFactory/Geography"},
      {CategoryMatch, category="Content/ChinaFactory/WeAre"},
      {Exception, header="FROM", regexp=[[<eric1833@163\.com>]]},
      {Exception, header="FROM", regexp=[[@gdolivia\.com]]},
      {Exception, header="SUBJECT", regexp=[[^\s*(?:Re:|Fwd?:)]]},
      {Exception, header="FROM", regexp=[[<1279689606@qq\.com>]]},
      {Exception, header="FROM", regexp=[[kaspersky\.com]]},
    },
    Actions={
      {DoSetInfo, info="{Prob_ChinaFactory_C11839b}"},
      {DoRateAdd, value=20},
    },
  },
  {
    Id="Prob_Seminars_FS62",
    Conditions={
      {BodySize, max=70000, min=3000},
      {TextSize, max=40000, min=300},
      {Attribute, value=0, attribute="msg_urls"},
      {CategoryMatch, category="Content/Seminar/SeminarStrong"},
      "CONTENT_ALTERNATIVE",
      "FROM_RUS_LETTER",
      {HeaderMatch, header="X-Mailer", regexp=[[Microsoft (?:Windows Mail 6\.0\.|Outlook Express 6\.00\.|Windows Live Mail 14\.0|Office Outlook, Build 11\.)]]},
      {HeaderMatch, header="Subject", regexp=[[^\s*Re:\s*$|[А-ЯЁа-яё]{3}]]},
      {Exception, header="FROM", regexp=[[@listentoyourbody-kiev\.com]]},
      {Exception, header="FROM", regexp=[[diplom\.nsk@rambler\.ru]]},
      {Exception, header="FROM", regexp=[[n\.a\.timchenko@mail\.ru]]},
      {Exception, header="FROM", regexp=[[info@oh-cards\.ru]]},
      {Exception, header="FROM", regexp=[[zhedyaev@mail\.ru]]},
      {Exception, header="FROM", regexp=[[pilotprojekt_pov@ivdk\.ru]]},
      {Exception, header="FROM", regexp=[[west_company@mail\.ru]]},
      {Exception, header="FROM", regexp=[[Kristina-Vetlugaeva@mail\.ru]]},
      {Exception, header="FROM", regexp=[[@gpb\.ural\.ru]]},
      {Exception, header="MESSAGE-ID", regexp=[[@minfin\.local>]]},
    },
    Actions={
      {DoSetInfo, info="{Prob_Seminars_FS62}"},
      {DoRateAdd, value=40},
    },
  },
  {
    Id="Std_shurl_drugs",
    Conditions={
      {BodySize, max=100000},
      {TextSize, max=20000},
      {AttributeRange, max=10, attribute="msg_urls"},
      {CategoryMatch, category="Content/Drugs"},
      "CATEGORY_URLS_SHORT_URL_SERVICE",
    },
    Actions={
      {DoSetInfo, info="{Std_shurl_drugs}"},
      {DoRateAdd, value=90},
    },
  },
  {
    Id="Std_shurl_dating",
    Conditions={
      {MessageSize, max=100000, min=200},
      {AttributeRange, max=10, min=1, attribute="msg_urls"},
      {CategoryMatch, category="Content/PornoDating/Dating"},
      "CATEGORY_URLS_SHORT_URL_SERVICE",
    },
    Actions={
      {DoSetInfo, info="{Std_shurl_dating}"},
      {DoRateAdd, value=90},
    },
  },
  {
    Id="Prob_bulk_hacked",
    Conditions={
      {BodySize, max=5000},
      {TextSize, max=2000},
      {AttributeRange, max=5, min=1, attribute="msg_urls"},
      {CategoryMatch, category="Content/Bulk/General"},
      "SUBJECT_RUS_LETTER",
    },
    Actions={
      {DoSetInfo, info="{Prob_bulk_hacked}"},
      {DoRateAdd, value=20},
    },
  },
  {
    Id="Prob_jp_bound_60_msgid_date",
    Conditions={
      "CONTENT_TYPE_BOUNDARY_WITHOUT_QUOT",
      "DATE_JAPAN",
      {check.boundary_info, value="60,0,0,0,0"},
      {check.msgid_type, value="msgid_start_date"},
      {HeaderMatch, header="Message-ID", regexp=[[<\d++@]]},
    },
    Actions={
      {DoSetInfo, info="{Prob_jp_bound_60_msgid_date}"},
      {DoRateAdd, value=40},
    },
  },
  {
    Id="Prob_quaran_xss",
    Conditions={
      {Exception, header="From", regexp=[[(?i)[@.](?:softdebut\.com|forticloud\.com|neareastbank\.com|kerama-marazzi\.ru|km-union\.ru|ttk\.ru|t2\.ru|wildberries\.ru|goldapple\.ru|source\.com|omprussia\.ru)\b]]},
      {check.smtp_from_domain, regexp=[[\.(?:rsnet|avito)\.ru\b]], negative=true},
      {BodyMatch, where="urls", regexp=[[\bfortinet\.com/]], negative=true},
      {Any,
      url={{BodyMatch, where="urls", regexp=[[\bxss\.report/|\bbxss\.me/]]}},
      subj={{HeaderMatch, header="Subject", regexp=[[(?i)"/?><|(?:%[A-Z\d]{2}|\b)src(?:%[A-Z\d]{2}|=)|xss\.report|\bbxss\.me\b|(?:%[A-Z\d]{2}|[</])(?:NO)script(?:%[A-Z\d]{2}|[>/])|textarea|appendChild|getScript|createElement|SrcDoc|javascript[%:]|xss0r\.com|img[%\d]++src|onerror=eval|atob\(this\.id\)|(?:>|%3E|”) enquiry\s*$]]}},
      reply={{HeaderMatch, header="Reply-To", regexp=[[(?i)"/?><|(?:%[A-Z\d]{2}|\b)src(?:%[A-Z\d]{2}|=)|xss\.report|\bbxss\.me\b|(?:%[A-Z\d]{2}|[</])(?:NO)script(?:%[A-Z\d]{2}|[>/])|textarea|appendChild|getScript|createElement|SrcDoc|javascript[%:]|xss0r\.com|img[%\d]++src|onerror=eval|atob\(this\.id\)]]}},
    },
    },
    Actions={
      {DoSetInfo, info="{Prob_quaran_xss}"},
      {DoRateAdd, value=40},
      {DoQuarantineRecommend},
    },
  },
  {
    Id="Prob_quaran_xss_txt",
    Conditions={
      {Exception, header="From", regexp=[[(?i)[@.](?:softdebut\.com|forticloud\.com|neareastbank\.com|kerama-marazzi\.ru|maxmaraorders\.com|proxmox\.com)\b]]},
      {check.smtp_from_domain, regexp=[[\.(?:rsnet|avito)\.ru\b]], negative=true},
      {BodyMatch, where="urls", regexp=[[\bfortinet\.com/]], negative=true},
      {Any,
      bb={{CategoryMatch, category="Tricks/Forms"}},
      to={"TO_CONTAINS_SEVERAL_EMAILS"},
      from={"FROM_MAIL_FREE_HOSTING"},
      subj={"HEADERS_TO_IN_SUBJ"},
      xmlr={{HeaderMatch, header="X-Mailer", regexp="(?i)PHP|MyBB|vBulletin|phplist|WPMailSMTP|EasyWPSMTP|Postman|WordPress"}},
      c_type1={"CONTENT_TYPE_INCORRECT_BIT_FOR_C_TRANSFER_ENCODING"},
      c_type2={"CONTENT_TYPE_WITHOUT_C_TRANSFER_ENCODING"},
    },
      {Any,
      gen={{BodyMatch, where="text", regexp=[[\bxss\.report/|\bbxss\.me/]]}},
      new={{BodyMatch, where="text", regexp=[[(?:onload|onerror|javascript)[:=]["']?(?:alert|eval|atob)]]}},
    },
    },
    Actions={
      {DoSetInfo, info="{Prob_quaran_xss_txt}"},
      {DoRateAdd, value=40},
      {DoQuarantineRecommend},
    },
  },
  {
    Id="Prob_quaran_am_large",
    Conditions={
      {check.uniq_non_av_urls, max=10, min=1},
      "CONTENT_ALTERNATIVE",
      "HEADERS_NOT_IN_REPLY",
      "HEADERS_NOT_LIST",
      "REPLY_TO_NO_REAL",
      {BodyMatch, where="urls", regexp=[[^https?://www\.[^/]++/\w]]},
      {CheckUrlsCount, all=true, regexp="^https?://www"},
      {check.second_level_domains, value=emlvalue.from_second_level_domain, caseless=true},
      {BodyMatch, where="urls", regexp=[[^www\.|^mailto:|https?://[^/]++/?$|\bunsub\b|unsubscribe]], negative=true},
      {BodyMatch, where="urls", regexp="https?://[^/]++/.{120}", negative=true},
      {Exception, header="From", regexp=[[(?i)[@.](?:servicecannel\.com|keyence\.|bitrix24\.net|standardbank\.co\.za|energopromsbyt\.ru|cognitoforms\.com|tooicode\.com|azubiheft\.de|cvent\.com|jotform\.com|imseismology\.org|delta-battery\.ru|\biek\.ru|beltelecom\.by|maxis\.com\.my)\b]]},
      {Any,
      bound1={{check.boundary_type, value="unknown"},{check.boundary_info, value="34,0,0,1,1", negative=true}},
      bound2={{check.boundary_info, value="38,0,4,2,0"}},
      msgid1={"MSGID_SENSI_LETTERS_STRONG"},
      msgid2={{check.msgid_type, value="unknown"}},
    },
      {Any,
      url1={"URLS_SINGLE_OR_SAME"},
      url2={{BodyMatch, where="urls", regexp=[[https?://www[\w-]++\.com/\w]]},{CheckUrlsCount, all=true, regexp=[[^https?://www\.[^/]++/\w|https?://www[\w-]++\.com/\w]]}},
    },
    },
    Actions={
      {DoSetInfo, info="{Prob_quaran_am_large}"},
      {DoRateAdd, value=10},
      {DoQuarantineRecommend},
    },
  },
  {
    Id="Tracking_one_msdos_url",
    Conditions={
      {check.uniq_non_av_urls, value=1},
      "URLS_END_MSDOS",
    },
    Actions={
      {DoSetInfo, info="{Tracking_one_msdos_url}"},
    },
  },
  {
    Id="Tracking_one_susp_tld",
    Conditions={
      {check.uniq_non_av_urls, value=1},
      "URLS_SUSP_TLD",
    },
    Actions={
      {DoSetInfo, info="{Tracking_one_susp_tld}"},
    },
  },
  {
    Id="Tracking_one_weird_sym_url",
    Conditions={
      {check.uniq_non_av_urls, value=1},
      "URLS_WEIRD_SYMBOLS_FULL",
    },
    Actions={
      {DoSetInfo, info="{Tracking_one_weird_sym_url}"},
    },
  },
  {
    Id="Tracking_one_free_url",
    Conditions={
      {check.uniq_non_av_urls, value=1},
      "URLS_FREE_DOMAIN_URL",
    },
    Actions={
      {DoSetInfo, info="{Tracking_one_free_url}"},
    },
  },
  {
    Id="Tracking_one_weird_free",
    Conditions={
      {check.uniq_non_av_urls, value=1},
      "URLS_WEIRD_FREE_HOSTING",
    },
    Actions={
      {DoSetInfo, info="{Tracking_one_weird_free}"},
    },
  },
  {
    Id="Prob_Frfr_toh100",
    Conditions={
      {check.uniq_non_av_urls, min=100},
      "FROM_MAIL_FREE_HOSTING",
      {BodyMatch, where="urls", regexp="^mailto", negative=true},
      {UrlsSameDomain, negative=true},
      {Any,
      cc={{HeaderMatch, header="Cc", regexp="(?:[^@]+@){100}"}},
      to={{HeaderMatch, header="To", regexp="(?:[^@]+@){100}"}},
    },
    },
    Actions={
      {DoSetInfo, info="{Prob_Frfr_toh100}"},
      {DoRateAdd, value=80},
    },
  },
  {
    Id="Prob_GGroups_to",
    Conditions={
      {check.uniq_non_av_urls, min=20},
      "FROM_MAIL_FREE_HOSTING",
      {HeaderMatch, header="To", regexp="(?:[^@]+@){50}"},
      {BodyMatch, where="urls", regexp=[[https://groups\.google\.com/]]},
    },
    Actions={
      {DoSetInfo, info="{Prob_GGroups_to}"},
      {DoRateAdd, value=80},
    },
  },
  {
    Id="Prob_nuts_to15",
    Conditions={
      {CategoryMatch, category="Test/Nuts"},
      "HEADERS_NOT_IN_REPLY",
      "HEADERS_NOT_LIST",
      "FROM_MAIL_FREE_HOSTING",
      {Any,
      cc={{HeaderMatch, header="Cc", regexp="(?:[^@]+@){50}"}},
      to={"TO_CONTAINS_15_EMAILS",{HeaderMatch, header="To", regexp=".{998}"}},
    },
    },
    Actions={
      {DoSetInfo, info="{Prob_nuts_to15}"},
      {DoRateAdd, value=80},
    },
  },
  {
    Id="Prob_from_free_to100",
    Conditions={
      {check.msg_urls, value=0},
      "HEADERS_NOT_IN_REPLY",
      "HEADERS_NOT_LIST",
      "ATTACHMENT_IMAGE_TYPE",
      "FROM_MAIL_FREE_HOSTING",
      "TO_CONTAINS_100_EMAILS",
      "TO_RECIPIENTS",
    },
    Actions={
      {DoSetInfo, info="{Prob_from_free_to100}"},
      {DoRateAdd, value=80},
    },
  },
  {
    Id="Prob_from_free_emj_txt",
    Conditions={
      {Any,
      fe={{check.msg_urls, value=0}},
      se={{CheckUrlsCount, all=true, regexp="^mailto:"}},
    },
      {check.text_size, min=4000},
      "HEADERS_NOT_IN_REPLY",
      "HEADERS_NOT_LIST",
      "FROM_MAIL_FREE_HOSTING",
      {BodyMatch, where="text", regexp=[[(?:[\x{203C}\x{2300}-\x{23FF}\x{25A0}-\x{27BF}\x{2B00}-\x{2BFF}\x{1F170}-\x{1F1AC}\x{1F300}-\x{1F480}\x{1F482}-\x{1F5FF}\x{1F600}-\x{1F6FF}\x{1F900}-\x{1F9FF}]\s*+){30}]]},
    },
    Actions={
      {DoSetInfo, info="{Prob_from_free_emj_txt}"},
      {DoRateAdd, value=80},
    },
  },
  {
    Id="Prob_quaran_am_large_themes",
    Conditions={
      {check.body_size, max=150000, min=2000},
      {check.uniq_non_av_urls, max=10, min=1},
      "CONTENT_ALTERNATIVE",
      "HEADERS_NOT_IN_REPLY",
      "HEADERS_NOT_LIST",
      "REPLY_TO_NO_REAL",
      {BodyMatch, where="urls", regexp=[[^https?://www\.[^/]++/\w]]},
      {CheckUrlsCount, all=true, regexp=[[^https?://www|fonts\.googleapis\.com]]},
      {check.second_level_domains, value=emlvalue.from_second_level_domain, caseless=true},
      {BodyMatch, where="urls", regexp=[[^www\.|^mailto:|\bunsub\b|unsubscribe|https?://(?!fonts\.googleapis\.com)[^/]++/?$]], negative=true},
      {BodyMatch, where="urls", regexp="https?://[^/]++/.{120}", negative=true},
      {Exception, header="From", regexp=[[(?i)[@.](?:servicecannel\.com|keyence\.|bitrix24\.net|standardbank\.co\.za|energopromsbyt\.ru|cognitoforms\.com|tooicode\.com|azubiheft\.de|cvent\.com|jotform\.com|marques\.org|mezzoteam\.com)\b]]},
      {Any,
      am_f={"FROM_AMSPAM_THEMES"},
      am_s={"SUBJECT_AMSPAM_THEMES"},
      surv={{CategoryMatch, category="Content/Other/Survey"}},
      wh_t={"BODY_HAS_INVISIBLE_TEXT"},
    },
    },
    Actions={
      {DoSetInfo, info="{Prob_quaran_am_large_themes}"},
      {DoRateAdd, value=20},
      {DoQuarantineRecommend},
    },
  },
  {
    Id="Prob_QR_BLOCKS",
    Conditions={
      {check.body_size, max=500000, min=100},
      {check.text_size, max=25000, min=100},
      {check.uniq_non_av_urls, max=25},
      {BodyMatch, where="text", regexp=[[(?:[\x{2580}\x{2584}\x{2588}\x{258C}\x{2590}]+\s{1,3}){100}]]},
      {BodyMatch, where="urls", regexp=[[sberbank-ast\.ru]], negative=true},
    },
    Actions={
      {DoRateAdd, value=80},
    },
  },
  {
    Id="Prob_fake_registration_short_url",
    Conditions={
      {check.body_size, max=20000, min=200},
      {check.text_size, max=10000},
      {check.msg_urls, max=15, min=1},
      {CategoryMatch, category="Tricks/Registration"},
      "CATEGORY_URLS_SHORT_URLS_UNION",
      "FROM_FORMAL_NAME_IN_EMAIL",
      "TEXT_EMAIL_IN_BODY",
      {Exception, header="From", regexp="htimebook.ru"},
      {Exception, header="DKIM-Signature", regexp=[[d=zoom\.us;]]},
      {BodyMatch, where="urls", regexp=[[^https://(?:t\.me/(?:\+)?\w|we\.tl/support)]], negative=true},
      {Exception, header="From", regexp=[[@forumtechnoprom\.ru>]]},
      {Exception, header="From", regexp=[[\bnoreply@tilda\.ws\b]]},
    },
    Actions={
      {DoSetInfo, info="{Prob_fake_registration_short_url}"},
      {DoRateAdd, value=60},
    },
  },
  {
    Id="Tracking_gray_host_phishing",
    Conditions={
      {check.uniq_non_av_urls, value=1},
      "URLS_GRAY_HOSTING",
      "URLS_PROB_PHISHING_AVG",
    },
    Actions={
      {DoSetInfo, info="{Tracking_gray_host_phishing}"},
    },
  },
  {
    Id="Prob_S412",
    Conditions={
      {check.body_size, max=5000},
      {check.uniq_non_av_urls, value=1},
      "CATEGORY_EMAIL_NOTIFICATION",
      {UrlAndFromSameDomain, negative=true},
      {BodyMatch, where="urls", regexp=[[^\s*+https?://[^/]++/[\w-]++\.(?:php|html?)\s*+$]]},
      {Exception, header="To", regexp=[[SpamAnalytics@kaspersky\.com]]},
    },
    Actions={
      {DoSetInfo, info="{Prob_S412}"},
      {DoRateAdd, value=20},
    },
  },
  {
    Id="Tracking_ctype_boundary_hex_not_32_28_caps",
    Conditions={
      "CONTENT_MULTIPART",
      {HeaderMatch, header="Content-Type", regexp=[[boundary="?(?!(?:[A-F\d]{32}|[A-F\d]{28}|[A-F\d]{60}|\d++|[A-F]++)(?:"|\s|$))[A-F\d]{20}[A-F\d]*+(?:"|\s|$)]]},
    },
    Actions={
      {DoSetInfo, info="{Tracking_ctype_boundary_hex_not_32_28_caps}"},
    },
  },
  {
    Id="Prob_quaran_phish_with_email_in_url",
    Conditions={
      {check.uniq_non_av_urls, value=1},
      {BodyMatch, where="urls", regexp=[[^http://[^/]++/.+\.(html?|php)([^#=?]*+[#=?]){1,2}[A-Za-z0-9.-]+@[A-Za-z0-9.-]++(?:$|[^A-Za-z\d.-])]]},
      {BodyMatch, where="urls", regexp=[[/(?:register|(?:un)subscribe|activation|compose|create_new_user)\.(html?|php)]], negative=true},
      {BodyMatch, where="urls", regexp=[[groupe\.dyneff\.com]], negative=true},
      {UrlAndFromSameDomain, negative=true},
      {Exception, header="To", regexp=[[SpamAnalytics@kaspersky\.com]]},
      {Exception, header="From", regexp=[[(?i)[@.](?:mercado7\.com\.br|72to\.ru|evcmo\.ru)\b]]},
      {BodyMatch, where="urls", regexp=[[^https?://(?:www\.)?(?:4exol|(?:[\w-]++\.)?tyumen\.gov)\.ru]], negative=true},
    },
    Actions={
      {DoSetInfo, info="{Prob_quaran_phish_with_email_in_url}"},
      {DoRateAdd, value=40},
      {DoQuarantineRecommend},
    },
  },
  {
    Id="Tracking_cloud_url_prob_phish",
    Conditions={
      {check.uniq_non_av_urls, max=3, min=1},
      {BodyMatch, where="urls", regexp=[[\.(?:html?|php)([^?#=]*+[?#=]){1,2}[A-Za-z\d.-]++@[A-Za-z\d.-]++$]]},
      {Any,
      wp={{BodyMatch, where="urls", regexp="/wp-[a-z]++/"}},
      free_cloud={"CATEGORY_URLS_AVG_FREE_CLOUD_HOSTING"},
      probable_ddns_cdn={{check.second_level_domains, regexp=[=[[\w-](?:dns|cdn)\.]=]}},
    },
    },
    Actions={
      {DoSetInfo, info="{Tracking_cloud_url_prob_phish}"},
    },
  },
  {
    Id="Tracking_prob_webmail_url_phish_for_elastalert",
    Conditions={
      {check.uniq_non_av_urls, max=2, min=1},
      {BodyMatch, where="urls", regexp=[[https?://[A-Za-z0-9-]*(owa|webmail|outlook|webaccess|domainupdate|google)[A-Za-z0-9-]*+\.[A-Za-z\d-]{4,}(?:\.[a-z]++|(?:\.[a-z]{2,3}){1,2})(?:/|$)]]},
      {BodyMatch, where="urls", regexp=[[\b(?:aka\.ms|www\.microsoft\.com|app\.salesforceiq\.com|outlook\.office(?:365)?\.com|\.cafe24\.com)\b]], negative=true},
      {Exception, header="To", regexp=[[SpamAnalytics@kaspersky\.com]]},
      {Exception, header="From", regexp=[[kaspersky\.com]]},
      {Exception, header="From", regexp=[[barmer\.de]]},
      {Exception, header="From", regexp=[[kyowahakko-bio\.co\.jp]]},
      {Exception, header="From", regexp=[[pandharpurbank\.com]]},
      {Exception, header="From", regexp=[[iposm\.ru]]},
      {Exception, header="From", regexp=[=[[@.]lemanapro\.ru]=]},
      {Exception, header="From", regexp=[=[[@.]infowatch\.ru]=]},
      {Exception, header="From", regexp=[=[[@.]hec\.co\.kr]=]},
      {Exception, header="From", regexp=[=[[@.]accesstpa\.com]=]},
      {FromList, list="real_kaspersky_domains", negative=true},
      {check.from_domain, list="real_kaspersky_domains_new", negative=true},
    },
    Actions={
      {DoSetInfo, info="{Tracking_prob_webmail_url_phish_for_elastalert}"},
    },
  },
  {
    Id="Tracking_prob_phish_for_elastalert",
    Conditions={
      {Any,
      url1={{BodyMatch, where="urls", regexp=[[http://[^/]++/.+\.(html?|php)([^#=?]*+[#=?]){1,2}[A-Za-z0-9.-]+@[A-Za-z0-9.-]++(?:$|[^A-Za-z\d.-])]]}},
      url2={{BodyMatch, where="urls", regexp=[[(?i)#(?:[a-z\d][^A-Za-z\d._@-]|\*)?[a-z\d._-]++@[a-z\d-]++(?:\.[a-z]++){1,2}\*?$]]}},
      url3={{BodyMatch, where="urls", regexp=[[(?i)https?://[^/]++/[A-Za-z\d-]++/\?[A-Za-z\d]=[A-Za-z\d]\&[A-Za-z\d]=[A-Za-z\d._-]++@[A-Za-z\d.-]++$]]}},
    },
      {BodyMatch, where="urls", regexp=[[/(?:register|(?:un)?subscribe|activation|compose|newsletter|remote_call|desinscription(?:_liste)?)\.(html?|php)]], negative=true},
      {BodyMatch, where="urls", regexp=[[http://red2mail\.cl/]], negative=true},
      {Exception, header="To", regexp=[[SpamAnalytics@kaspersky\.com]]},
      {Exception, header="From", regexp=[=[[@.](mercado7\.com\.br|voicenter\.com\.py)\b]=]},
    },
    Actions={
      {DoSetInfo, info="{Tracking_prob_phish_for_elastalert}"},
    },
  },
  {
    Id="Prob_quaran_wp_phish_for_elastalert",
    Conditions={
      {check.body_size, max=200000},
      {check.uniq_non_av_urls, value=1},
      {BodyMatch, where="urls", regexp=[[\.(?:jpe?g|png|bmp|gif|svg)$]], negative=true},
      {BodyMatch, where="urls", regexp=[[(?i)^https://[^/]+/(?:[^/]++/)*wp-[a-z]+/(?:(?:[^/]++/)++|.*(?:\.(?:php|html?)|#[^@]+@.*))$]]},
      {BodyMatch, where="urls", regexp=[[https://kasperskydaily\.com]], negative=true},
      {Exception, header="To", regexp=[[SpamAnalytics@kaspersky\.com]]},
      {Exception, header="From", regexp=[[\bit-kosmos\.ru\b|\bsm\.kaspersky\.com\b]]},
      {BodyMatch, where="urls", regexp=[[^https?://(?:www\.)?gosedo\.ru\b]], negative=true},
    },
    Actions={
      {DoSetInfo, info="{Prob_quaran_wp_phish_for_elastalert}"},
      {DoRateAdd, value=20},
      {DoQuarantineRecommend},
    },
  },
  {
    Id="Tracking_elastalert_exceptions",
    Conditions={
      {Any,
      url={{UrlsList, list="elastalert_exceptions"}},
      from={{HasHeader, header="From"},{FromList, list="elastalert_exceptions_from"}},
    },
    },
    Actions={
      {DoSetInfo, info="{Tracking_elastalert_exceptions}"},
    },
  },
  {
    Id="Tracking_cluster_exceptions",
    Conditions={
      {Any,
      url={{UrlsList, list="cluster_exceptions"}},
      from={{HasHeader, header="From"},{FromList, list="cluster_exceptions_from"}},
      msgid={{HeaderMatch, header="Message-ID", regexp=[[\bactionmedia\b]]}},
      from_kas={{FromList, list="real_kaspersky_domains"}},
      from_kas2={{check.from_domain, list="real_kaspersky_domains_new"}},
    },
    },
    Actions={
      {DoSetInfo, info="{Tracking_cluster_exceptions}"},
    },
  },
  {
    Id="Tracking_stat_x_php_phish",
    Conditions={
      {check.uniq_non_av_urls, value=1},
      {check.att_number, value=1},
      "CONTENT_HTML",
      "MAILER_MISSED",
      "MISC_X_PHP_SCRIPT",
      "NO_DKIM",
      "REPLY_TO_MISSED",
      {HeaderMatch, header="Message-ID", regexp=[[<202\d{11}\.[^@]++@[A-Za-z\d]++\.[A-Za-z\d-]{4,}\.]]},
      {HeaderMatch, header="X-PHP-Originating-Script", regexp=[[^\s*+\d++:[a-z\d]++\.php$]]},
      {HeaderMatch, header="Received", regexp=[[ u(?:ser)?id \d++\)]]},
      {check.from_second_level_domain, value=emlvalue.msgid_second_level_domain, negative=true},
      "URLS_PROB_PHISHING",
      "URLS_THIRD_LEVEL_DOMAIN",
    },
    Actions={
      {DoSetInfo, info="{Tracking_stat_x_php_phish}"},
    },
  },
  {
    Id="Tracking_prob_phish_b1_x_php",
    Conditions={
      "CONTENT_TYPE_BOUNDARY_B1",
      "MAILER_MISSED",
      "MISC_X_PHP_SCRIPT",
      "MSGID_HEXADECIMAL_32_LOWCAPS",
      {Exception, header="From", regexp=[=[[.@]tadvisor\.ru\b]=]},
    },
    Actions={
      {DoSetInfo, info="{Tracking_prob_phish_b1_x_php}"},
    },
  },
  {
    Id="Tracking_quaran_prob_phish_mash",
    Conditions={
      "MAILER_MISSED",
      "MISC_X_PHP_SCRIPT",
      {Any,
      mash_with_dash={"CONTENT_TYPE_BOUNDARY_MASH_WITH_DASH"},
      dash_10_symbols={{HeaderMatch, header="Content-type", regexp=[[boundary="?--[A-Za-z\d]{10}(?:"|;|\s*+$)]]}},
    },
      {Exception, header="To", regexp=[[SpamAnalytics@kaspersky\.com]]},
    },
    Actions={
      {DoSetInfo, info="{Tracking_quaran_prob_phish_mash}"},
    },
  },
  {
    Id="Tracking_phishing_bb_with_picture",
    Conditions={
      {check.frame_count, value=1},
      "CATEGORY_EMAIL_NOTIFICATION",
      "CONTENT_MIXED_OR_RELATED",
      "ATTACHMENT_IMAGE_TYPE",
      {check.best_frame_text_percentage, min=50},
    },
    Actions={
      {DoSetInfo, info="{Tracking_phishing_bb_with_picture}"},
    },
  },
  {
    Id="Tracking_wixsite_phishing",
    Conditions={
      {check.msg_urls, max=10, min=1},
      {Any,
      bb_false={{CategoryMatch, category="Tricks/FalseNotifications"}},
      bb_known={{CategoryMatch, category="Content/Phishing/Known_Companies_Names_weak"}},
      subj_known={"SUBJECT_KNOWN_COMPANIES_WO_CORRECT_DKIM"},
      bb_phishing={{CategoryMatch, category="Content/Phishing/General"}},
    },
      {Any,
      all={{CheckUrlsCount, all=true, regexp=[[^https?://[A-Za-z\d]++\.(?:wixsite|000webhostapp)\.[a-z]++/[a-z\d-]*+/?$]]}},
      out={{BodyMatch, where="urls", regexp=[[https?://[\w-]++\.wixsite\.com/.*(?:outlook|webmail).*+$]]}},
    },
      {FromList, list="known_companies", negative=true},
    },
    Actions={
      {DoSetInfo, info="{Tracking_wixsite_phishing}"},
    },
  },
  {
    Id="Tracking_rus_virus_phishing",
    Conditions={
      {Any,
      url3={{BodyMatch, where="urls", regexp="^ftp://"}},
      urls1={"URLS_END_MSDOS"},
      urls2={"URLS_GOOGLE_REDIRECT","URLS_ZIP"},
    },
      "TEXT_INPUT_URL",
    },
    Actions={
      {DoSetInfo, info="{Tracking_rus_virus_phishing}"},
    },
  },
  {
    Id="Tracking_susp_virus_url",
    Conditions={
      {Any,
      ip={"URLS_IP"},
      dos={"URLS_END_MSDOS"},
      ftp={{BodyMatch, where="urls", regexp="^ftp://"}},
      zip={"URLS_ZIP"},
    },
    },
    Actions={
      {DoSetInfo, info="{Tracking_susp_virus_url}"},
    },
  },
  {
    Id="Track_M12261",
    Conditions={
      {check.body_size, max=50000, min=1000},
      {Any,
      banks={{CategoryMatch, category="Content/Phishing/General/Banks"}},
      Paypal={{CategoryMatch, category="Content/Phishing/General/Paypal/PaypalReal"}},
    },
      "CONTENT_MULTIPART",
      "FROM_KNOWN_COMPANIES_WO_CORRECT_DKIM",
      {Any,
      new_url={{Has2013LaterGenericTLD}},
      short_url={"CATEGORY_URLS_SHORT_URLS_UNION"},
      hacked_url={"URLS_HACKED_SITE"},
    },
    },
    Actions={
      {DoSetInfo, info="{Track_M12261}"},
    },
  },
  {
    Id="Prob_quaran_shurl_phishing",
    Conditions={
      {MessageSize, max=100000, min=200},
      {AttributeRange, max=10, min=1, attribute="msg_urls"},
      "CATEGORY_EMAIL_NOTIFICATION",
      "CATEGORY_URLS_SHORT_URL_SERVICE",
      {Exception, header="To", regexp=[[SpamAnalytics@kaspersky\.com]]},
      {Exception, header="From", regexp=[[groteck\.ru|[@.]cloud\.oracle\.com|[@.]oraclecloud\.com|[@.]digtp\.com|[@.]barvainvest\.com\b|[@.]post\.xero\.com\b]]},
      {FromList, list="real_kaspersky_domains", negative=true},
      {check.from_domain, list="real_kaspersky_domains_new", negative=true},
    },
    Actions={
      {DoSetInfo, info="{Prob_quaran_shurl_phishing}"},
      {DoRateAdd, value=60},
      {DoQuarantineRecommend},
    },
  },
  {
    Id="Tracking_phishing_bb",
    Conditions={
      {Any,
      bb1={"CATEGORY_EMAIL_NOTIFICATION"},
      bb2={{CategoryMatch, category="Content/Phishing/General"}},
      bb3={"CATEGORY_VOICE_MESSAGE"},
    },
    },
    Actions={
      {DoSetInfo, info="{Tracking_phishing_bb}"},
    },
  },
  {
    Id="Tracking_voicemail_no_wav",
    Conditions={
      {check.body_size, max=500000},
      {check.text_size, max=5000},
      "CATEGORY_VOICE_MESSAGE",
      {Any,
      att={{AttachmentHeaderMatch, header="Content-Type", regexp="name"}},
      url={{check.uniq_non_av_urls, min=1}},
    },
      {BodyMatch, where="urls", regexp=[[(?i)\.(?:wav|mp3)]], negative=true},
      {UrlAndFromSameDomain, negative=true},
      {AttachmentHeaderMatch, header="Content-Disposition", regexp=[[(?i)\.(?:wav|mp3)"?\s*+$]], negative=true},
    },
    Actions={
      {DoSetInfo, info="{Tracking_voicemail_no_wav}"},
      {DoRateAdd, value=10},
    },
  },
  {
    Id="Tracking_phish_url_known",
    Conditions={
      "FROM_DIFFERENT_KNOWN",
      "URLS_PROB_PHISHING",
      {Exception, header="To", regexp=[[SpamAnalytics@kaspersky\.com]]},
    },
    Actions={
      {DoSetInfo, info="{Tracking_phish_url_known}"},
    },
  },
  {
    Id="Tracking_phish_url_bb",
    Conditions={
      {Any,
      bb1={"CATEGORY_EMAIL_NOTIFICATION"},
      bb2={{CategoryMatch, category="Content/Phishing/General"}},
      bb3={"CATEGORY_VOICE_MESSAGE"},
    },
      "URLS_PROB_PHISHING_AVG",
      {Any,
      wp={"URLS_WP_CONTENT"},
      free={"CATEGORY_URLS_FREE_HOSTING"},
      from={{UrlAndFromSameDomain, negative=true}},
      short={"CATEGORY_URLS_SHORT_URLS_UNION"},
    },
      {Exception, header="To", regexp=[[SpamAnalytics@kaspersky\.com]]},
    },
    Actions={
      {DoSetInfo, info="{Tracking_phish_url_bb}"},
    },
  },
  {
    Id="Tracking_trash_mailers_phishing",
    Conditions={
      "MAILER_TRASH_MAILERS",
      {Any,
      bb1={"CATEGORY_EMAIL_NOTIFICATION"},
      bb2={{CategoryMatch, category="Content/Phishing/General"}},
      bb3={"CATEGORY_VOICE_MESSAGE"},
    },
    },
    Actions={
      {DoSetInfo, info="{Tracking_trash_mailers_phishing}"},
    },
  },
  {
    Id="Tracking_subject_gaps_phishing",
    Conditions={
      "SUBJECT_GAPS",
      {Any,
      bb1={"CATEGORY_EMAIL_NOTIFICATION"},
      bb2={{CategoryMatch, category="Content/Phishing/General"}},
      bb3={"CATEGORY_VOICE_MESSAGE"},
    },
    },
    Actions={
      {DoSetInfo, info="{Tracking_subject_gaps_phishing}"},
    },
  },
  {
    Id="Tracking_from_known_trash_mailers",
    Conditions={
      "MAILER_TRASH_MAILERS",
      {Any,
      subj_std_from={"SUBJECT_KNOWN_COMPANIES_WO_CORRECT_DKIM","FROM_STD_REAL_NAME"},
      from_diff_known={"FROM_DIFFERENT_KNOWN"},
      from_known_dkim={"FROM_KNOWN_COMPANIES_WO_CORRECT_DKIM"},
    },
    },
    Actions={
      {DoSetInfo, info="{Tracking_from_known_trash_mailers}"},
    },
  },
  {
    Id="Tracking_cat_url_ultimate",
    Conditions={
      {check.body_size, max=700000, min=700},
      {check.text_size, max=50000, min=300},
      {check.uniq_non_av_urls, max=20, min=1},
      {Any,
      cat_1={{CategoryMatch, category="Tricks/FalseNotifications"}},
      cat_3={{CategoryMatch, category="Content/AttachmentTypes/General/Invoice"}},
      cat_4={{CategoryMatch, category="Content/Phishing/General"}},
    },
      {Any,
      url_1={"URLS_CLOUD_STORAGE"},
      url_2={{check.uniq_non_av_urls, max=2},"URLS_REDIRECT"},
      url_3={"URLS_END_MSDOS"},
      url_4={{check.uniq_non_av_urls, max=2},"URLS_IP"},
      url_5={"URLS_POP_SHORT_URLS_ALL_HASHED"},
      url_6={"URLS_PROB_PHISHING_AVG"},
      url_7={"URLS_ZIP"},
      url_8={"URLS_FREE_DOMAIN_URL"},
      url_9={"BODY_HTTP_HTTPS_MISMATCH"},
      url_10={"BODY_FAKE_URLS"},
    },
    },
    Actions={
      {DoSetInfo, info="{Tracking_cat_url_ultimate}"},
    },
  },
  {
    Id="Prob_cat_headers_ultimate",
    Conditions={
      {check.body_size, max=700000, min=700},
      {check.text_size, max=50000, min=300},
      {check.uniq_non_av_urls, max=20},
      {Any,
      cat_1={"CATEGORY_EMAIL_NOTIFICATION"},
      cat_3={{CategoryMatch, category="Content/AttachmentTypes/General/Invoice"}},
      cat_4={"CATEGORY_VOICE_MESSAGE"},
    },
      {check.smtp_from, regexp=[[\S]]},
      {check.smtp_from, substr=emlvalue.from_second_level_domain, caseless=true, negative=true},
      {check.smtp_from, regexp=[[@kaspersky\.com]], negative=true},
      {HeaderMatch, header="Content-Type", regexp="(?i)multipart/report", negative=true},
      {AttachmentHeaderMatch, header="Content-Type", regexp="(?i)message/rfc", negative=true},
      {Exception, header="Message-Id", regexp=[[\.exchangelabs\.com>]]},
      {Any,
      to1={"TO_AND_CC_MISSED_OR_UNDISCLOSED"},
      to2={"HEADERS_FROM_MATCHES_TO"},
      from={"HEADERS_TO_DOMAIN_USED_AS_NAME_IN_REAL_FROM"},
      from1={"FROM_DIFFERENT_KNOWN"},
      from2={"FROM_OTHER_MAIL_DOMAIN_USED_AS_NAME"},
    },
    },
    Actions={
      {DoSetInfo, info="{Prob_cat_headers_ultimate}"},
      {DoRateAdd, value=20},
    },
  },
  {
    Id="Prob_quaran_oneurl_headers_ultimate",
    Conditions={
      {check.uniq_non_av_urls, value=1},
      {BodyMatch, where="urls", regexp=[[\bjanis\.or\.jp\b]], negative=true},
      {check.second_level_domains, value="gpb.ru", negative=true},
      {Exception, header="From", regexp=[[\betpgpb\.ru\b]]},
      {Exception, header="From", regexp=[[\bgroupsoftware\.com\.br\b]]},
      {Any,
      to1={"TO_AND_CC_MISSED_OR_UNDISCLOSED"},
      to2={"HEADERS_FROM_MATCHES_TO"},
      from={"HEADERS_TO_DOMAIN_USED_AS_NAME_IN_REAL_FROM"},
      from1={"FROM_DIFFERENT_KNOWN"},
      from2={"FROM_OTHER_MAIL_DOMAIN_USED_AS_NAME"},
    },
      {Any,
      url_1={"CATEGORY_ONLY_AVG_FREE_CLOUD_HOSTING"},
      url_2={"URLS_END_MSDOS"},
      url_3={"URLS_POP_SHORT_URLS_ALL_HASHED"},
      url_4={"URLS_PROB_PHISHING_AVG"},
      url_5={"URLS_ZIP"},
      url_6={"URLS_FREE_DOMAIN_URL"},
    },
    },
    Actions={
      {DoSetInfo, info="{Prob_quaran_oneurl_headers_ultimate}"},
      {DoRateAdd, value=10},
      {DoQuarantineRecommend},
    },
  },
  {
    Id="Tracking_oneurl_with_sharp",
    Conditions={
      {check.uniq_non_av_urls, value=1},
      {BodyMatch, where="urls", regexp=[[\bjanis\.or\.jp\b]], negative=true},
      {check.second_level_domains, value="gpb.ru", negative=true},
      {Exception, header="From", regexp=[[\betpgpb\.ru\b]]},
      "URLS_FROM_DIF_DOMAIN",
      {BodyMatch, where="urls", regexp=[[https?://[\w-]++\.[\w-]++\.[a-z]++/{1,3}#]]},
      {Any,
      to1={"TO_AND_CC_MISSED_OR_UNDISCLOSED"},
      to2={"HEADERS_FROM_MATCHES_TO"},
      from={"HEADERS_TO_DOMAIN_USED_AS_NAME_IN_REAL_FROM"},
      from1={"FROM_DIFFERENT_KNOWN"},
      from2={"FROM_OTHER_MAIL_DOMAIN_USED_AS_NAME"},
    },
    },
    Actions={
      {DoSetInfo, info="{Tracking_oneurl_with_sharp}"},
    },
  },
  {
    Id="Tracking_url_headers_ultimate",
    Conditions={
      {check.body_size, max=700000, min=700},
      {check.text_size, max=50000, min=300},
      {check.uniq_non_av_urls, max=20, min=1},
      {Any,
      to1={"TO_AND_CC_MISSED_OR_UNDISCLOSED"},
      to2={"HEADERS_FROM_MATCHES_TO"},
      from={"HEADERS_TO_DOMAIN_USED_AS_NAME_IN_REAL_FROM"},
      from1={"FROM_DIFFERENT_KNOWN"},
      from2={"FROM_OTHER_MAIL_DOMAIN_USED_AS_NAME"},
    },
      {Any,
      url_1={"URLS_CLOUD_STORAGE"},
      url_2={{check.uniq_non_av_urls, max=2},"URLS_REDIRECT"},
      url_3={"URLS_END_MSDOS"},
      url_4={{check.uniq_non_av_urls, max=2},"URLS_IP"},
      url_5={"URLS_POP_SHORT_URLS_ALL_HASHED"},
      url_6={"URLS_PROB_PHISHING_AVG"},
      url_7={"URLS_ZIP"},
      url_8={"URLS_FREE_DOMAIN_URL"},
      url_9={"BODY_HTTP_HTTPS_MISMATCH"},
      url_10={"BODY_FAKE_URLS"},
    },
    },
    Actions={
      {DoSetInfo, info="{Tracking_url_headers_ultimate}"},
    },
  },
  {
    Id="Prob_quaran_phish_free_url",
    Conditions={
      {check.msg_urls, value=1},
      {UrlAndFromSameDomain, negative=true},
      "CATEGORY_URLS_AVG_FREE_CLOUD_HOSTING",
      "URLS_PROB_PHISHING",
      {Exception, header="To", regexp=[[SpamAnalytics@kaspersky\.com]]},
      {Exception, header="To", regexp=[[\btkmtvproject@bvrs\.ru]]},
    },
    Actions={
      {DoSetInfo, info="{Prob_quaran_phish_free_url}"},
      {DoRateAdd, value=60},
      {DoQuarantineRecommend},
    },
  },
  {
    Id="Prob_phish_pochta",
    Conditions={
      {check.body_size, max=50000},
      {check.uniq_non_av_urls, max=3, min=1},
      {HeaderMatch, header="From", regexp=[=[^\s*+"?[Пп][Оо][Чч][Тт][Аа][ _-]?[Рр][Оо][Сс][Сс][Ии][Ии]]=]},
      {check.from_second_level_domain, regexp=[=[[@.](?:pochta(?:bank)?|russianpost)\.ru]=], negative=true},
      {check.second_level_domains, regexp=[=[[@.](?:pochta(?:bank)?|russianpost)\.ru]=], negative=true},
      {HeaderMatch, header="DKIM-Signature", regexp=[[(?:pochta(?:bank)?|russianpost)\.ru]], negative=true},
    },
    Actions={
      {DoSetInfo, info="{Prob_phish_pochta}"},
      {DoRateAdd, value=20},
    },
  },
  {
    Id="Prob_phish_html",
    Conditions={
      {check.text_size, max=1000},
      {Any,
      bb1={{CategoryMatch, category="Content/AttachmentTypes/General/Invoice"}},
      bb3={"CATEGORY_EMAIL_NOTIFICATION"},
    },
      "CONTENT_MULTIPART",
      "ATTACHMENT_HTML_FILE",
      {Exception, header="FROM", regexp=[[(?i)@GLOUCESTERSHIRE\.GOV\.UK\b]]},
      {Exception, header="FROM", regexp=[[(?i)@greens\.com\.mt\b]]},
      {Exception, header="FROM", regexp=[[(?i)@gponutec\.com\b]]},
      {Exception, header="From", regexp=[=[[@.]sita\.co\.za\b]=]},
    },
    Actions={
      {DoSetInfo, info="{Prob_phish_html}"},
      {DoRateAdd, value=40},
    },
  },
  {
    Id="Prob_phish_known_html",
    Conditions={
      {check.text_size, max=1000},
      {Any,
      bb1={{CategoryMatch, category="Content/AttachmentTypes/General/Invoice"}},
      bb2={{CategoryMatch, category="Content/Phishing/General/Banks"}},
      bb3={"CATEGORY_EMAIL_NOTIFICATION"},
    },
      "CONTENT_MIXED",
      "FROM_DIFFERENT_KNOWN",
      "ATTACHMENT_HTML_FILE",
    },
    Actions={
      {DoSetInfo, info="{Prob_phish_known_html}"},
      {DoRateAdd, value=30},
    },
  },
  {
    Id="Prob_dhl_in_text",
    Conditions={
      {check.body_size, max=3000, min=2000},
      {check.text_size, max=700, min=300},
      {check.msg_urls, max=5, min=2},
      "NO_DKIM",
      {check.from_second_level_domain, list="known_companies", negative=true},
      {check.second_level_domains, list="known_companies", negative=true},
      {check.msgid_second_level_domain, list="known_companies", negative=true},
      {BodyMatch, where="text", regexp=[[(?i)\bfedex|dhl|us?ps\b]]},
    },
    Actions={
      {DoSetInfo, info="{Prob_dhl_in_text}"},
      {DoRateAdd, value=30},
    },
  },
  {
    Id="Prob_known_comp_fake_url",
    Conditions={
      {check.body_size, max=150000},
      {check.text_size, max=7500},
      {check.msg_urls, max=25, min=2},
      "FROM_KNOWN_COMPANIES_WO_CORRECT_DKIM",
      {HeaderMatch, header="Message-ID", regexp=[[(?i)@(?:x\.com|dhl\d*+|amazon|fedex|us?ps|apple|itunes|facebook|google|twitter|ikea|linkedin|paypal|ebay|walmart|aliexpress|vmware|citi(?:bank|corp|\.)|bankofamerica|santander|booking|(?:ros)?telecom|avangate|vodafone|dropbox|microsoft|standardbank|chase|bradesco|match|usaa|netflix|lotto24|wells\s*+fargo|alibaba|walgreens|intermarche|airfrance|sephora|pandora|westpac|fidelity\s++investments|ANZ|CVS|CIBC|LATAM|CDON|lloyds|american\s*+express|western\s*+union|elgiganten|telstra)]], negative=true},
      {check.second_level_domains, value=emlvalue.msgid_second_level_domain, negative=true},
      {UrlsSameDomain, negative=true},
      {Exception, header="Message-Id", regexp=[=[[@.]marketo\.org]=]},
      "BODY_FAKE_URLS",
    },
    Actions={
      {DoSetInfo, info="{Prob_known_comp_fake_url}"},
      {DoRateAdd, value=20},
    },
  },
  {
    Id="Prob_banks_wo_dkim_with_fake_urls",
    Conditions={
      {check.text_size, max=15000},
      {HasHeader, header="DKIM-Signature"},
      {Any,
      bank={"FROM_BANKS_WO_CORRECT_DKIM"},
      comp={"FROM_KNOWN_COMPANIES_WO_CORRECT_DKIM"},
    },
      {Exception, header="From", regexp=[[\.gov\.uk]]},
      {Exception, header="From", regexp=[[techdata\.com]]},
      {Exception, header="From", regexp=[[axisbank\.com]]},
      {Exception, header="Message-Id", regexp=[[@zendesk\.com]]},
      {Exception, header="Message-Id", regexp=[[@x\.com]]},
      {Exception, header="Message-Id", regexp=[=[[@.]marketo\.org]=]},
      {Exception, header="From", regexp=[[culture\.mos\.ru]]},
      {UrlsSameDomain, negative=true},
      "BODY_FAKE_URLS",
    },
    Actions={
      {DoSetInfo, info="{Prob_banks_wo_dkim_with_fake_urls}"},
      {DoRateAdd, value=35},
    },
  },
  {
    Id="Prob_banks_wo_dkim_with_short_urls",
    Conditions={
      {check.text_size, max=15000},
      "FROM_BANKS_WO_CORRECT_DKIM",
      "FROM_BANKS_WO_CORRECT_FROM_DOMAIN",
      "URLS_SHORT_URLS_UNION",
    },
    Actions={
      {DoSetInfo, info="{Prob_banks_wo_dkim_with_short_urls}"},
      {DoRateAdd, value=30},
    },
  },
  {
    Id="Prob_comp_wo_dkim_with_short_urls",
    Conditions={
      {check.text_size, max=15000},
      "FROM_KNOWN_COMPANIES_WO_CORRECT_DKIM",
      "FROM_KNOWN_COMPANIES_WO_KNOWN_DOMAIN",
      "URLS_SINGLE_OR_SAME",
      "URLS_SHORT_URLS_UNION",
    },
    Actions={
      {DoSetInfo, info="{Prob_comp_wo_dkim_with_short_urls}"},
      {DoRateAdd, value=30},
    },
  },
  {
    Id="Prob_banks_wo_dkim_with_phish_urls",
    Conditions={
      {check.text_size, max=15000},
      "FROM_DIFFERENT_KNOWN",
      {Exception, header="From", regexp=[[techdata\.com]]},
      {BodyMatch, where="urls", regexp=[[\?(?:userid|email|login|access|loge?)=[\w.@\s-]++$]]},
      {Exception, header="To", regexp=[[SpamAnalytics@kaspersky\.com]]},
    },
    Actions={
      {DoSetInfo, info="{Prob_banks_wo_dkim_with_phish_urls}"},
      {DoRateAdd, value=20},
    },
  },
  {
    Id="Prob_phishing_engines",
    Conditions={
      "MAILER_PROB_PHISH_ENGINES",
      {Exception, header="From", regexp=[[@fsh\.cat\b]]},
      {Exception, header="From", regexp=[[@e-zidor\.net]]},
      {Exception, header="From", regexp=[[@kksrsb\.org]]},
      {Exception, header="From", regexp=[[@rozum\.com\b]]},
      {Exception, header="From", regexp=[[@facc\.info\b]]},
      {Exception, header="From", regexp=[[@kapcity\.ru\b]]},
      {Exception, header="From", regexp=[=[[@.]garant\.ru\b]=]},
      {Exception, header="From", regexp=[[(?i)@DeepL\.com\b]]},
      {Exception, header="From", regexp="MAILER-DAEMON@"},
      {Exception, header="From", regexp=[[(?i)[.@](?:etisalat|eand)\.]]},
      {Exception, header="From", regexp=[[(?i)[.@]sakimo\.rk\.gov\.ru\b]]},
      {Exception, header="From", regexp=[[(?i)[.@]mosreg\.ru\b]]},
      {Exception, header="From", regexp=[[(?i)[.@]EASTCOOL\.COM\b]]},
      {Exception, header="From", regexp=[[(?i)[.@]indaiatuba\.sp\.gov\.br\b]]},
      {Exception, header="From", regexp=[[(?i)[.@]huntflow\.ru\b]]},
      {check.second_level_domains, value="bnpp.lk", negative=true},
      {check.second_level_domains, value="linkedin.com", negative=true},
    },
    Actions={
      {DoSetInfo, info="{Prob_phishing_engines}"},
      {DoRateAdd, value=15},
    },
  },
  {
    Id="Prob_phish_eng_with_known",
    Conditions={
      {Any,
      amaz={"FROM_PROBABLE_FAKE_AMAZON"},
      from={"FROM_KNOWN_COMPANIES_WO_KNOWN_DOMAIN"},
      apple={"FROM_PROBABLE_FAKE_APPLE"},
      banks={"FROM_BANKS_WO_CORRECT_FROM_DOMAIN"},
    },
      "MAILER_PROB_PHISH_ENGINES",
      {Exception, header="To", regexp=[[SpamAnalytics@kaspersky\.com]]},
      {check.second_level_domains, value="bnpp.lk", negative=true},
      {check.second_level_domains, value="linkedin.com", negative=true},
      {check.second_level_domains, value="defense.gov", negative=true},
      {check.second_level_domains, value="trustyou.com", negative=true},
    },
    Actions={
      {DoSetInfo, info="{Prob_phish_eng_with_known}"},
      {DoRateAdd, value=10},
    },
  },
  {
    Id="Prob_fake_pop",
    Conditions={
      {check.msg_urls, value=2},
      "URLS_POP_SHORT_URLS",
      {check.second_level_domains, list="known_companies"},
      "BODY_FAKE_URLS",
    },
    Actions={
      {DoSetInfo, info="{Prob_fake_pop}"},
      {DoRateAdd, value=50},
    },
  },
  {
    Id="Prob_known_with_many_to",
    Conditions={
      "FROM_DIFFERENT_KNOWN",
      "TO_CONTAINS_15_EMAILS",
    },
    Actions={
      {DoSetInfo, info="{Prob_known_with_many_to}"},
      {DoRateAdd, value=30},
    },
  },
  {
    Id="Prob_to_in_real_from",
    Conditions={
      "HEADERS_REAL_FROM_IN_TO_DOMAIN",
      "NO_DKIM",
      "HEADERS_NOT_LIST",
      {Exception, header="To", regexp=[[SpamAnalytics@kaspersky\.com]]},
      {Exception, header="To", regexp=[[moltenifarma\.it]]},
      {Exception, header="From", regexp=[[\bno-reply@fssp\.gov\.ru\b]]},
      {Exception, header="Message-ID", regexp=[[\beu-west-1\.amazonses\.com\b]]},
      {HeaderMatch, header="From", regexp=[[\s(?:on|via|über|uber|at)\s]], negative=true},
    },
    Actions={
      {DoSetInfo, info="{Prob_to_in_real_from}"},
      {DoRateAdd, value=40},
    },
  },
  {
    Id="Prob_wixsite_phishing",
    Conditions={
      {check.msg_urls, max=2, min=1},
      {Any,
      bb_false={{CategoryMatch, category="Tricks/FalseNotifications"}},
      bb_known={{CategoryMatch, category="Content/Phishing/Known_Companies_Names_weak"}},
      subj_known={"SUBJECT_KNOWN_COMPANIES_WO_CORRECT_DKIM"},
    },
      "URLS_WEIRD_FREE_HOSTING",
      {FromList, list="known_companies", negative=true},
      {SequenceCheck, sequence="From:To:Subject:Date:Message-ID:Content-Type:"},
    },
    Actions={
      {DoSetInfo, info="{Prob_wixsite_phishing}"},
      {DoRateAdd, value=60},
    },
  },
  {
    Id="Prob_stat_invoice_to_undisclosed",
    Conditions={
      {check.body_size, max=1000000},
      "TO_AND_CC_MISSED_OR_UNDISCLOSED",
      {Exception, header="From", regexp=[[@embou\.com\b]]},
      {Exception, header="From", regexp=[[\btelefonica\.es]]},
      {Exception, header="From", regexp=[[@astm\.org>?\s*+$]]},
      {Exception, header="From", regexp=[[\.gov\.uk\b]]},
      {Exception, header="From", regexp=[[@uponor\.com\b]]},
      {Exception, header="From", regexp=[[@westcoast-seafood\.de>?\s*+$]]},
      {Exception, header="Message-ID", regexp=[[(?i)@[\w-]++\.ADRES\.HSBC>?\s*+$]]},
      {BodyMatch, where="urls", regexp=[[^https://linkprotect\.cudasvc\.com/url]], negative=true},
      {HeaderMatch, header="Content-Type", regexp="(?i)multipart/report", negative=true},
      {AttachmentHeaderMatch, header="Content-Type", regexp="(?i)message/rfc", negative=true},
      {Exception, header="From", regexp=[[@ariba\.com\b]]},
      {Exception, header="From", regexp=[[(?i)[.@]gachancipa-cundinamarca\.gov\.co\b]]},
      {Any,
      bb1={{CategoryMatch, category="Content/AttachmentTypes/General/Invoice"}},
      bb2={"CATEGORY_VOICE_MESSAGE"},
      bb3={"CATEGORY_EMAIL_NOTIFICATION"},
    },
    },
    Actions={
      {DoSetInfo, info="{Prob_stat_invoice_to_undisclosed}"},
      {DoRateAdd, value=10},
    },
  },
  {
    Id="Prob_stat_invoice_from_other_mail_other_domain_used_as_name",
    Conditions={
      {check.body_size, max=1000000},
      {Any,
      bb1={{CategoryMatch, category="Content/AttachmentTypes/General/Invoice"}},
      bb2={"CATEGORY_EMAIL_NOTIFICATION"},
      bb3={"CATEGORY_VOICE_MESSAGE"},
    },
      "HEADERS_TO_DOMAIN_USED_AS_NAME_IN_REAL_FROM",
      {UrlAndFromSameDomain, negative=true},
      {Exception, header="From", regexp=[[@bizbox\.eu]]},
      {Exception, header="FROM", regexp=[[@gsm\.ro>]]},
      {Exception, header="FROM", regexp=[[@ConservativeWoman\.com>]]},
      {Exception, header="FROM", regexp=[[@arcelormittal\.com>]]},
      {Exception, header="FROM", regexp=[[@nyrstar\.com>]]},
      {check.from_second_level_domain, regexp=[[inttra\.com|egyptianbanks\.net|dell\.com|paypal\.[a-z]|foxitsign\.com]], negative=true},
      {FromList, list="real_kaspersky_domains", negative=true},
      {check.from_domain, list="real_kaspersky_domains_new", negative=true},
    },
    Actions={
      {DoSetInfo, info="{Prob_stat_invoice_from_other_mail_other_domain_used_as_name}"},
      {DoRateAdd, value=30},
    },
  },
  {
    Id="Prob_stat_cat_headers_ultimate",
    Conditions={
      {check.body_size, max=700000, min=700},
      {check.text_size, max=50000, min=300},
      {check.uniq_non_av_urls, max=5},
      {Any,
      cat5={"CATEGORY_DRUGS"},
      cat6={{CategoryMatch, category="Content/PornoDating/Dating"}},
      cat_1={"CATEGORY_VOICE_MESSAGE"},
      cat_3={{CategoryMatch, category="Content/AttachmentTypes/General/Invoice"}},
      cat_4={"CATEGORY_VOICE_MESSAGE"},
    },
      {Any,
      to1={"TO_AND_CC_MISSED_OR_UNDISCLOSED"},
      to2={"HEADERS_FROM_MATCHES_TO"},
      from={"HEADERS_TO_DOMAIN_USED_AS_NAME_IN_REAL_FROM"},
      from1={"FROM_DIFFERENT_KNOWN"},
      from2={"FROM_OTHER_MAIL_DOMAIN_USED_AS_NAME"},
    },
      {Any,
      frame={{check.best_frame_text_percentage, min=40}},
      url11={"CATEGORY_URLS_SHORT_URL_SERVICE"},
      url_1={"CATEGORY_URLS_AVG_FREE_CLOUD_HOSTING",{BodyMatch, where="urls", regexp=[[\Shttp]], negative=true}},
      url_2={{check.uniq_non_av_urls, max=2},"URLS_REDIRECT"},
      url_3={"URLS_END_MSDOS"},
      url_4={{check.uniq_non_av_urls, max=2},"URLS_IP"},
      url_5={"URLS_POP_SHORT_URLS_ALL_HASHED"},
      url_6={"URLS_PROB_PHISHING_AVG"},
      url_7={"URLS_ZIP"},
      url_8={"URLS_FREE_DOMAIN_URL"},
      url_9={"BODY_HTTP_HTTPS_MISMATCH"},
      url_10={"BODY_FAKE_URLS"},
    },
    },
    Actions={
      {DoSetInfo, info="{Prob_stat_cat_headers_ultimate}"},
      {DoRateAdd, value=10},
    },
  },
  {
    Id="Prob_stat_notspam_from_attach",
    Conditions={
      {check.uniq_non_av_urls, max=3},
      "HEADERS_NOT_LIST",
      "NO_DKIM",
      "FROM_MAIL_TOP_NOTSPAM",
      {HeaderMatchList, list="mail_top_notspam", header="Message-iD", negative=true},
      {Exception, header="FROM", regexp=[=[[@.]arbitr\.ru]=]},
      {Any,
      att1={"ATTACHMENT_EXECUTABLE_FILE_IN_ARCHIVE"},
      att2={"ATTACHMENT_ARCHIVED_ZIP_FILE"},
      att3={"ATTACHMENT_MSDOS"},
      att4={"ATTACHMENT_WEIRD_MSDOS"},
    },
    },
    Actions={
      {DoSetInfo, info="{Prob_stat_notspam_from_attach}"},
      {DoRateAdd, value=10},
    },
  },
  {
    Id="Prob_stat_notspam_from_url",
    Conditions={
      {check.uniq_non_av_urls, max=10},
      "HEADERS_NOT_LIST",
      "NO_DKIM",
      "FROM_MAIL_TOP_NOTSPAM",
      {HeaderMatchList, list="mail_top_notspam", header="Message-iD", negative=true},
      {BodyMatch, where="urls", regexp=[[\Shttp]], negative=true},
      {Any,
      url1={"URLS_FREE_DOMAIN_URL"},
      url2={"CATEGORY_URLS_AVG_FREE_CLOUD_HOSTING"},
      url3={"CATEGORY_URLS_SHORT_URL_SERVICE",{CheckUrlsCount, all=true, regexp=[[^https?://[^/]++/[A-Za-z\d]{3,8}$]]}},
    },
    },
    Actions={
      {DoSetInfo, info="{Prob_stat_notspam_from_url}"},
      {DoRateAdd, value=10},
    },
  },
  {
    Id="Prob_stat_subj_url",
    Conditions={
      "SUBJECT_WITH_URL",
      {Any,
      url1={"URLS_FREE_DOMAIN_URL"},
      url3={"URLS_SHORT_URLS_UNION",{CheckUrlsCount, all=true, regexp=[[http://[^/]++/[A-Za-z\d]{3,8}$|\.(?:jpe?g|png|bmp|gif|svg)$]]}},
    },
    },
    Actions={
      {DoSetInfo, info="{Prob_stat_subj_url}"},
      {DoRateAdd, value=10},
    },
  },
  {
    Id="Prob_stat_one_url_from_free",
    Conditions={
      {check.uniq_non_av_urls, value=1},
      "FROM_MAIL_FREE_HOSTING",
      {Exception, header="To", regexp=[[SpamAnalytics@kaspersky\.com]]},
      {BodyMatch, where="urls", regexp=[[(?i)(?:\Shttp|^\s*+mailto|t\.me|wa\.me|admtyumen\.ru)]], negative=true},
      {Any,
      url1={"URLS_PROB_PHISHING_AVG"},
      url2={"CATEGORY_URLS_AVG_FREE_CLOUD_HOSTING"},
      url4={"CATEGORY_URLS_SHORT_URLS_UNION"},
      url5={{BodyMatch, where="urls", regexp=[[^\s*+https?://feedproxy\.google\.com/~r]]}},
    },
    },
    Actions={
      {DoSetInfo, info="{Prob_stat_one_url_from_free}"},
      {DoRateAdd, value=10},
    },
  },
  {
    Id="Prob_quaran_stat_susp_url_only",
    Conditions={
      "URLS_SINGLE_OR_SAME",
      {BodyMatch, where="urls", regexp=[[\Shttp]], negative=true},
      {Exception, header="From", regexp=[[@sba\.net\.ae\b]]},
      {Exception, header="From", regexp=[[@klgreat\.info\b]]},
      {Exception, header="From", regexp=[[@vietteltelecom\.vn\b]]},
      {Exception, header="From", regexp=[[@support\.honda\.com\.sa\b]]},
      {Exception, header="From", regexp=[[@avito\.ru\b]]},
      {Exception, header="From", regexp=[=[[@.]aeonshop\.com\b]=]},
      {Exception, header="From", regexp=[=[[@.]lwcom\.ru\b]=]},
      {Exception, header="From", regexp=[=[[@.]karma\.com\.tw\b]=]},
      {Any,
      url1={"URLS_FREE_DOMAIN_URL"},
      url2={"CATEGORY_URLS_AVG_FREE_CLOUD_HOSTING"},
      url3={"CATEGORY_URLS_SHORT_URL_SERVICE",{CheckUrlsCount, all=true, regexp=[[^https?://[^/]++/[A-Za-z\d]{3,8}$]]}},
    },
    },
    Actions={
      {DoSetInfo, info="{Prob_quaran_stat_susp_url_only}"},
      {DoRateAdd, value=10},
      {DoQuarantineRecommend},
    },
  },
  {
    Id="Std_stat_short_img",
    Conditions={
      {check.text_size, max=10000},
      {check.uniq_non_av_urls, max=10, min=2},
      "CATEGORY_URLS_SHORT_URLS_UNION",
      "BODY_AMSPAM_TEXT_ONLY_URLS",
      {CheckUrlsCount, all=true, regexp=[[https?://[^/]++/[A-Za-z\d]{3,8}$|\.(?:jpe?g|png|bmp|gif|svg)$]]},
    },
    Actions={
      {DoSetInfo, info="{Std_stat_short_img}"},
      {DoRateAdd, value=90},
    },
  },
  {
    Id="Prob_stat_short_amspam_url",
    Conditions={
      {check.body_size, max=12000},
      {check.uniq_non_av_urls, max=6, min=1},
      "BODY_AMSPAM_TEXT_ONLY_URLS",
      "CATEGORY_URLS_SHORT_URL_SERVICE",
    },
    Actions={
      {DoSetInfo, info="{Prob_stat_short_amspam_url}"},
      {DoRateAdd, value=40},
    },
  },
  {
    Id="Tracking_stat_virus",
    Conditions={
      {check.text_size, max=10000},
      {check.from_second_level_domain, regexp=[[avp\.ru|testvirus\.org|lukoil\.com|rosneft\.ru|psbank\.ru|eurobankequities\.gr|kaspersky\.com|rosneft\.ru|realtek\.com|russdragmet\.ru|sp\.gov\.br|rosneft\.ru]], negative=true},
      {AttachmentHeaderMatch, header="Content-Disposition", regexp=[[deleted_attachments?\.txt]], negative=true},
      {Exception, header="FROM", regexp=[=[[@.]arbitr\.ru]=]},
      {Any,
      att1={"ATTACHMENT_EXECUTABLE_FILE_IN_ARCHIVE"},
      att2={"ATTACHMENT_ARCHIVED_ZIP_FILE"},
      att3={"ATTACHMENT_MSDOS"},
      att4={"ATTACHMENT_WEIRD_MSDOS"},
    },
    },
    Actions={
      {DoSetInfo, info="{Tracking_stat_virus}"},
    },
  },
  {
    Id="Std_stat_amspam_html",
    Conditions={
      {check.uniq_non_av_urls, min=10},
      {UrlsSameDomain},
      {CheckUrlsCount, all=true, regexp=[[\.(?:jpe?g|png|bmp|gif|svg|html)]]},
      {CheckUrlsCount, min=1, regexp=[[\.html]]},
      "URLS_POP_FREE_CLOUD_HOSTING",
      {BodyMatch, where="urls", regexp=[[\Shttp]], negative=true},
      {check.from_second_level_domain, regexp=[[rabota\.ru]], negative=true},
    },
    Actions={
      {DoSetInfo, info="{Std_stat_amspam_html}"},
      {DoRateAdd, value=90},
    },
  },
  {
    Id="Prob_stat_amspam_hbit_one",
    Conditions={
      "HEADERS_H8BIT",
      {HeaderMatch, header="subject", regexp="[a-z]", negative=true},
      "BODY_AMSPAM_TEXT_ONLY_URLS",
    },
    Actions={
      {DoSetInfo, info="{Prob_stat_amspam_hbit_one}"},
      {DoRateAdd, value=20},
    },
  },
  {
    Id="Prob_stat_amspam_from_one",
    Conditions={
      {check.uniq_non_av_urls, min=1},
      "FROM_AMSPAM_THEMES",
      "BODY_AMSPAM_TEXT_ONLY_URLS",
      {Exception, header="From", regexp=[[(?i)[@.]messages\.ba\.com\b]]},
    },
    Actions={
      {DoSetInfo, info="{Prob_stat_amspam_from_one}"},
      {DoRateAdd, value=30},
    },
  },
  {
    Id="Prob_stat_amspam_from_two",
    Conditions={
      {check.uniq_non_av_urls, min=1},
      "FROM_SENSI_LETTERS",
      "FROM_LETTERS_MIXED_DIGHTS",
      "BODY_AMSPAM_TEXT_ONLY_URLS",
    },
    Actions={
      {DoSetInfo, info="{Prob_stat_amspam_from_two}"},
      {DoRateAdd, value=25},
    },
  },
  {
    Id="Prob_stat_amspam_from_three",
    Conditions={
      {check.uniq_non_av_urls, min=1},
      "FROM_DOMAIN_LETTERS_MIXED_DIGHTS",
      "BODY_AMSPAM_TEXT_ONLY_URLS",
      {HeaderMatch, header="from", regexp=[=[[@.](?:12storeez\.com|2checkout\.com|23andme\.com|b2b-logist\.com)]=], negative=true},
    },
    Actions={
      {DoSetInfo, info="{Prob_stat_amspam_from_three}"},
      {DoRateAdd, value=10},
    },
  },
  {
    Id="Prob_stat_amspam_from_four",
    Conditions={
      {check.uniq_non_av_urls, min=1},
      "FROM_SENSI_LETTERS",
      "FROM_LIKELY_RANDOM",
      "BODY_AMSPAM_TEXT_ONLY_URLS",
    },
    Actions={
      {DoSetInfo, info="{Prob_stat_amspam_from_four}"},
      {DoRateAdd, value=30},
    },
  },
  {
    Id="Prob_stat_britspam_one",
    Conditions={
      {check.uniq_non_av_urls, min=1},
      {check.text_size, max=10000},
      "HEADERS_H8BIT",
      {CheckUrlsCount, min=1, regexp=[[http://(?i)(?:[a-z\d-]++\.+){1,6}(?:eu|co|me|org)\.*+uk/]]},
    },
    Actions={
      {DoSetInfo, info="{Prob_stat_britspam_one}"},
      {DoRateAdd, value=15},
    },
  },
  {
    Id="Tracking_cat_factory",
    Conditions={
      {Any,
      cat1={{CategoryMatch, category="Content/ChinaFactory/WeAre/WeAreStrong"}},
      cat2={{CategoryMatch, category="Content/ChinaFactory/ChinaFactoryStrong"}},
    },
      {check.from_second_level_domain, regexp=[[etisalat\.ae|eand\.com|kaspersky\.com|hdfcbank\.com]], negative=true},
    },
    Actions={
      {DoSetInfo, info="{Tracking_cat_factory}"},
    },
  },
  {
    Id="Tracking_cat_dating",
    Conditions={
      {Any,
      cat1={{CategoryMatch, category="Content/PornoDating/Dating"}},
      cat2={{CategoryMatch, category="Content/PornoDating/Porno"}},
    },
      {check.from_second_level_domain, regexp=[[etisalat\.ae|eand\.com|kaspersky\.com|linkedin\.com|loveplanet\.ru]], negative=true},
    },
    Actions={
      {DoSetInfo, info="{Tracking_cat_dating}"},
    },
  },
  {
    Id="Tracking_cat_phish",
    Conditions={
      {Any,
      cat1={"CATEGORY_EMAIL_NOTIFICATION"},
      cat2={"CATEGORY_VOICE_MESSAGE"},
    },
      {check.from_second_level_domain, regexp=[[etisalat\.ae|eand\.com|kaspersky\.com|kaspersky-labs\.com|microsoft\.com|ariba\.com|oraclecloud\.com|oracle\.com|jamanetwork\.org|redbanc\.cl]], negative=true},
    },
    Actions={
      {DoSetInfo, info="{Tracking_cat_phish}"},
    },
  },
  {
    Id="Tracking_cat_sem",
    Conditions={
      {CategoryMatch, category="Content/Seminar/SeminarStrong"},
      {check.from_second_level_domain, regexp=[[etisalat\.ae|eand\.com|kaspersky\.com|profkadrovik\.ru|superjob\.ru|invitro\.ru|nic\.ru]], negative=true},
    },
    Actions={
      {DoSetInfo, info="{Tracking_cat_sem}"},
    },
  },
  {
    Id="Tracking_cat_seo",
    Conditions={
      {Any,
      cat1={{CategoryMatch, category="Content/SEO/General"}},
      cat2={{CategoryMatch, category="Content/SEO/GreatSeo"}},
    },
      {check.from_second_level_domain, regexp=[[etisalat\.ae|eand\.com|kaspersky\.com|superjob\.ru]], negative=true},
    },
    Actions={
      {DoSetInfo, info="{Tracking_cat_seo}"},
    },
  },
  {
    Id="Tracking_cat_drugs",
    Conditions={
      "CATEGORY_DRUGS",
      {check.from_second_level_domain, regexp=[[etisalat\.ae|eand\.com|kaspersky\.com]], negative=true},
    },
    Actions={
      {DoSetInfo, info="{Tracking_cat_drugs}"},
    },
  },
  {
    Id="Tracking_cat_b2b",
    Conditions={
      {Any,
      cat1={{CategoryMatch, category="Content/Other/B2b/B2bWeak/B2bStrong"}},
      cat2={{CategoryMatch, category="Content/Other/B2b/General"}},
    },
      {check.from_second_level_domain, regexp=[=[etisalat\.ae|eand\.com|kaspersky\.com|beeline\.ru|salary\.com|comcast\.com|linkedin\.com|eurobank\.[a-z]]=], negative=true},
    },
    Actions={
      {DoSetInfo, info="{Tracking_cat_b2b}"},
    },
  },
  {
    Id="Tracking_cat_bc",
    Conditions={
      {CategoryMatch, category="Content/Other/Bitcoin/Blackmail"},
      {CategoryMatch, category="Content/Other/Bitcoin/Cryptocurrency"},
      {check.from_second_level_domain, regexp=[[etisalat\.ae|eand\.com|kaspersky\.com]], negative=true},
    },
    Actions={
      {DoSetInfo, info="{Tracking_cat_bc}"},
    },
  },
  {
    Id="Tracking_cat_db",
    Conditions={
      {CategoryMatch, category="Content/Other/Databases"},
      {check.from_second_level_domain, regexp=[[etisalat\.ae|eand\.com|kaspersky\.com|eurobank\.[a-z]++|2gis\.com]], negative=true},
    },
    Actions={
      {DoSetInfo, info="{Tracking_cat_db}"},
    },
  },
  {
    Id="Tracking_cat_casino",
    Conditions={
      {CategoryMatch, category="Content/Casino/General"},
      {check.from_second_level_domain, regexp=[[etisalat\.ae|eand\.com|kaspersky\.com]], negative=true},
    },
    Actions={
      {DoSetInfo, info="{Tracking_cat_casino}"},
    },
  },
  {
    Id="Tracking_cat_lot",
    Conditions={
      {CategoryMatch, category="Content/Lottery/General"},
      {check.from_second_level_domain, regexp=[[etisalat\.ae|eand\.com|kaspersky\.com|sbermarket\.ru|uber\.com]], negative=true},
    },
    Actions={
      {DoSetInfo, info="{Tracking_cat_lot}"},
    },
  },
  {
    Id="Tracking_cat_money",
    Conditions={
      {CategoryMatch, category="Content/Other/GetMoney/General"},
      {check.from_second_level_domain, regexp=[[etisalat\.ae|eand\.com|kaspersky\.com|nic\.ru|beeline\.ru|subscribe\.ru|kommersant\.ru|mail\.ru|garant\.ru]], negative=true},
    },
    Actions={
      {DoSetInfo, info="{Tracking_cat_money}"},
    },
  },
  {
    Id="Tracking_cat_nig",
    Conditions={
      {CategoryMatch, category="Content/Nigerian/MoneyAmount"},
      {Any,
      cat1={{CategoryMatch, category="Content/Nigerian/Greeting"}},
      cat2={{CategoryMatch, category="Content/Nigerian/Proposal"}},
    },
      {check.from_second_level_domain, regexp=[[etisalat\.ae|eand\.com|kaspersky\.com]], negative=true},
    },
    Actions={
      {DoSetInfo, info="{Tracking_cat_nig}"},
    },
  },
  {
    Id="Tracking_cat_job",
    Conditions={
      {CategoryMatch, category="Content/Job/General"},
      {check.from_second_level_domain, regexp=[[etisalat\.ae|eand\.com|kaspersky\.com|hh\.[a-z]++|superjob\.ru|rabota\.[a-z]++|mos\.ru|invitro\.ru]], negative=true},
    },
    Actions={
      {DoSetInfo, info="{Tracking_cat_job}"},
    },
  },
  {
    Id="Tracking_cat_conf",
    Conditions={
      {CategoryMatch, category="Content/Massmail/Events"},
      {check.from_second_level_domain, regexp=[[garant\.ru|kaspersky\.com|superjob\.ru|webinar\.ru|vostockcapital\.com|ran-nauka\.ru|kommersant\.ru]], negative=true},
    },
    Actions={
      {DoSetInfo, info="{Tracking_cat_conf}"},
    },
  },
  {
    Id="Tracking_eml_att",
    Conditions={
      {AttachmentHeaderMatch, header="Content-Type", regexp=[[\.eml"?\s*+$]]},
    },
    Actions={
      {DoSetInfo, info="{Tracking_eml_att}"},
    },
  },
  {
    Id="Tracking_FROM_QUARAN_all",
    Conditions={
      {Any,
      cyou={{check.from_quaran_rules, substr="Prob_quaran_new_cyou"}},
      sign={{check.from_quaran_rules, substr="Tracking_quaran_from_sign"}},
      go_vir={{check.from_quaran_rules, substr="Prob_quaran_go_vir"}},
      one_wp={{check.from_quaran_rules, substr="Tracking_quaran_one_wp_url"}},
      eGroups={{check.from_quaran_rules, substr="Prob_X_MAILER_eGroups_Message_Poster"}},
      fake_kas={{check.from_quaran_rules, substr="Prob_quaran_fake_kaspersky_domain"}},
      phish_bb={{check.from_quaran_rules, substr="Tracking_quaran_phish_bb_url"}},
      susp_tld={{check.from_quaran_rules, substr="Prob_quaran_notif_susp_tld_only"}},
      newsmaker={{check.from_quaran_rules, substr="Sent_by_NewsMaker"}},
      phish_free={{check.from_quaran_rules, substr="Prob_quaran_phish_free_url"}},
      shurl_phish={{check.from_quaran_rules, substr="Prob_quaran_shurl_phishing"}},
      email_in_url={{check.from_quaran_rules, substr="Prob_quaran_phish_with_email_in_url"}},
      one_head_ult={{check.from_quaran_rules, substr="Prob_quaran_oneurl_headers_ultimate"}},
    },
    },
    Actions={
      {DoSetInfo, info="{Tracking_FROM_QUARAN_all}"},
    },
  },
  {
    Id="Tracking_wp_list_with_phish",
    Conditions={
      {check.urls_uniq, list="wp_urls", regexp=[[@[A-Za-z\d.-]++(?<!\.(?:jpg|gif|png|bmp))$]]},
    },
    Actions={
      {DoSetInfo, info="{Tracking_wp_list_with_phish}"},
    },
  },
  {
    Id="Tracking_list_with_phish1",
    Conditions={
      {Any,
      list1={{check.urls_uniq, list="free_hosting", regexp=[[(?:\?|\&)(?:userid|email(?:id)?|login|access|id|loge?|cliente?|memberid|mes(?:sage)?\d*+)={1,2}[\w.@\s-]++(?:={0,2},?|:[\w.=-]++)$|/[\w-]++\.php\?(?:[\w-]++=)?[\w.-]++@[\w.-]++\s*+$|\?\w++=(?:[\w&-]++=)?[\w.-]++@[\w.-]++(?:=[\w.-]++)?\s*+$|(?:\?|\&|/)(?:uuid=)?[\w.-]++@[\w.-]++,?\s*+$|/\?=?\[email\]\s*+$]]}},
      list2={{check.urls_uniq, list="free_dns_hosting", regexp=[[(?:\?|\&)(?:userid|email(?:id)?|login|access|id|loge?|cliente?|memberid|mes(?:sage)?\d*+)={1,2}[\w.@\s-]++(?:={0,2},?|:[\w.=-]++)$|/[\w-]++\.php\?(?:[\w-]++=)?[\w.-]++@[\w.-]++\s*+$|\?\w++=(?:[\w&-]++=)?[\w.-]++@[\w.-]++(?:=[\w.-]++)?\s*+$|(?:\?|\&|/)(?:uuid=)?[\w.-]++@[\w.-]++,?\s*+$|/\?=?\[email\]\s*+$]]}},
      list3={{check.urls_uniq, list="cloud_storage", regexp=[[(?:\?|\&)(?:userid|email(?:id)?|login|access|id|loge?|cliente?|memberid|mes(?:sage)?\d*+)={1,2}[\w.@\s-]++(?:={0,2},?|:[\w.=-]++)$|/[\w-]++\.php\?(?:[\w-]++=)?[\w.-]++@[\w.-]++\s*+$|\?\w++=(?:[\w&-]++=)?[\w.-]++@[\w.-]++(?:=[\w.-]++)?\s*+$|(?:\?|\&|/)(?:uuid=)?[\w.-]++@[\w.-]++,?\s*+$|/\?=?\[email\]\s*+$]]}},
      list4={{check.urls_uniq, list="weird_free_cloud_hosting", regexp=[[(?:\?|\&)(?:userid|email(?:id)?|login|access|id|loge?|cliente?|memberid|mes(?:sage)?\d*+)={1,2}[\w.@\s-]++(?:={0,2},?|:[\w.=-]++)$|/[\w-]++\.php\?(?:[\w-]++=)?[\w.-]++@[\w.-]++\s*+$|\?\w++=(?:[\w&-]++=)?[\w.-]++@[\w.-]++(?:=[\w.-]++)?\s*+$|(?:\?|\&|/)(?:uuid=)?[\w.-]++@[\w.-]++,?\s*+$|/\?=?\[email\]\s*+$]]}},
    },
    },
    Actions={
      {DoSetInfo, info="{Tracking_list_with_phish1}"},
    },
  },
  {
    Id="Tracking_new_to_domain",
    Conditions={
      "HEADERS_NEW_TO_DOMAIN_USED_IN_REAL_FROM",
      {check.smtp_from_domain, list="mail_top_notspam", negative=true},
    },
    Actions={
      {DoSetInfo, info="{Tracking_new_to_domain}"},
    },
  },
  {
    Id="Tracking_old_date",
    Conditions={
      {HeaderMatch, header="Date", regexp=[[\b20(?:[01]\d|2[0-5])\b]]},
    },
    Actions={
      {DoSetInfo, info="{Tracking_old_date}"},
    },
  },
  {
    Id="Tracking_trash_mime_headers",
    Conditions={
      {BodyMatch, where="headers", regexp="This is a multi-part message"},
    },
    Actions={
      {DoSetInfo, info="{Tracking_trash_mime_headers}"},
    },
  },
  {
    Id="Tracking_dig_url",
    Conditions={
      {check.body_size, max=50000},
      {check.uniq_non_av_urls, min=1},
      "HEADERS_NOT_IN_REPLY",
      "HEADERS_NOT_LIST",
      {BodyMatch, where="urls", regexp=[[/\?\d++$]]},
      {BodyMatch, where="urls", regexp=[[forms\.yandex\.ru]], negative=true},
    },
    Actions={
      {DoSetInfo, info="{Tracking_dig_url}"},
    },
  },
  {
    Id="Tracking_kubot",
    Conditions={
      {check.body_size, max=50000},
      {check.uniq_non_av_urls, max=50},
      "HEADERS_NOT_IN_REPLY",
      "HEADERS_NOT_LIST",
      "MAILER_MISSED",
      "MSGID_LOWHEX_8_4_4_4_12",
      "URLS_SINGLE_OR_SAME",
      "URLS_FROM_DIF_DOMAIN",
    },
    Actions={
      {DoSetInfo, info="{Tracking_kubot}"},
    },
  },
  {
    Id="Tracking_r20",
    Conditions={
      {HeaderMatch, header="X-Mailer", regexp="Constant Contact", negative=true},
      {HeaderMatch, header="From", regexp=[[ccsend\.com]], negative=true},
      {BodyMatch, where="urls", regexp=[[https?://(?:r20|a)\.rs6\.net]]},
      {BodyMatch, where="urls", regexp=[[constantcontact\.com]], negative=true},
    },
    Actions={
      {DoSetInfo, info="{Tracking_r20}"},
    },
  },
  {
    Id="Tracking_list_gov",
    Conditions={
      {check.from_second_level_domain, list="rus_gov_dom", negative=true},
      {FromList, list="rus_gov_real"},
      {HeaderMatch, header="From", regexp=[[(?i)[@.](?:webinar\.ru|holdingadd\.com|bftcom\.com|avtoban\.ru|seminar\.ru|red-soft\.ru|invitro\.(?:by|ru)|avtonalogi\.ru|ftender\.ru|ropniz\.ru|med\.me|vologda\.ru|gasvybory2\.ru|rt\.ru|ntconsult\.ru|cge78\.ru|sberinsur\.ru|mmts9\.ru|ecp-mis\.ru|mts-nn\.ru)\b]], negative=true},
      {HeaderMatch, header="From", regexp=[[(?i)[@.](?:cuks23\.ru|tatar\.ru|fccps\.ru|grfc\.ru|vniitruda\.ru|e-mordovia\.ru|altkadastr\.ru|so-ups\.ru|cmdlab\.ru|rchuv\.ru|rosreestr02\.ru|mgimo\.ru\b|mednet\.ru|gnivc\.ru|gosnadzor42\.ru|uraltransmash\.ru|minjust-expert\d++\.ru|dchguvd\.shtab\.peter|76mchs\.ru|mari-el\.ru|gosnadzor\.gov\.ru|mvd\.gov\.by|vniiimt\.ru|rmapo\.ru|endocrincentr\.ru|vcot\.info|ivcmf\.by|fmbamail\.ru|govrb\.ru|fnslab\.ru|fnkc-fmba\.ru)\b]], negative=true},
    },
    Actions={
      {DoSetInfo, info="{Tracking_list_gov}"},
    },
  },
  {
    Id="Tracking_list_gov_vir",
    Conditions={
      {check.from_second_level_domain, list="rus_gov_dom", negative=true},
      {FromList, list="rus_gov_real_vir"},
    },
    Actions={
      {DoSetInfo, info="{Tracking_list_gov_vir}"},
    },
  },
  {
    Id="Tracking_gov_weird_bb",
    Conditions={
      {check.from_second_level_domain, list="rus_gov_dom"},
      {Any,
      cat_1={"CATEGORY_EMAIL_NOTIFICATION"},
      cat_3={{CategoryMatch, category="Content/AttachmentTypes/General/Invoice"}},
      cat_4={"CATEGORY_VOICE_MESSAGE"},
    },
      {check.smtp_from, regexp=[[\S]]},
      {check.smtp_from, substr=emlvalue.from_second_level_domain, caseless=true, negative=true},
    },
    Actions={
      {DoSetInfo, info="{Tracking_gov_weird_bb}"},
    },
  },
  {
    Id="Tracking_gov_weird_headers",
    Conditions={
      {check.from_second_level_domain, list="rus_gov_dom"},
      {Any,
      to1={"TO_AND_CC_MISSED_OR_UNDISCLOSED"},
      to2={"HEADERS_FROM_MATCHES_TO"},
      from={"HEADERS_TO_DOMAIN_USED_AS_NAME_IN_REAL_FROM"},
      from1={"FROM_DIFFERENT_KNOWN"},
      from2={"FROM_OTHER_MAIL_DOMAIN_USED_AS_NAME"},
    },
      {check.smtp_from, regexp=[[\S]]},
      {check.smtp_from, substr=emlvalue.from_second_level_domain, caseless=true, negative=true},
    },
    Actions={
      {DoSetInfo, info="{Tracking_gov_weird_headers}"},
    },
  },
  {
    Id="Prob_mailru_money",
    Conditions={
      {check.body_size, max=10000},
      {check.uniq_non_av_urls, max=2},
      {Any,
      bb1={"CATEGORY_MONEY_AVG"},
      bb2={{CategoryMatch, category="Content/Other/GetMoney/Cabinet"},{CategoryMatch, category="Content/Other/GetMoney/Create"}},
    },
      "MAILER_MAILRU_WEB",
      "SUBJECT_RUS_LETTER",
      "FROM_MAIL_FREE_HOSTING",
    },
    Actions={
      {DoSetInfo, info="{Prob_mailru_money}"},
      {DoRateAdd, value=10},
    },
  },
  {
    Id="Prob_free_email_phish_avg",
    Conditions={
      {check.body_size, max=100000},
      {check.uniq_non_av_urls, max=20, min=1},
      "FROM_MAIL_FREE_HOSTING",
      {Any,
      eng={{CategoryMatch, category="Content/AttachmentTypes/General/Invoice"},"TEMPLATE_SENDGRID_EMAIL_SERVICE_PATTERN"},
      url={"URLS_PROB_PHISHING_AVG"},
    },
    },
    Actions={
      {DoSetInfo, info="{Prob_free_email_phish_avg}"},
      {DoRateAdd, value=10},
    },
  },
  {
    Id="Tracking_from_task_5923302",
    Conditions={
      {Any,
      multi={{HeaderMatch, header="From", regexp=[[(?:^\s*+|<)[\w.-]++@[\w.-]++>?,[^@]++@\w]]}},
      space={{HeaderMatch, header="From", regexp=[[(?:^\s*+|<)[^@]++@[А-ЯЁа-яёA-Za-z\d_.-]*+\s++[А-ЯЁа-яёA-Za-z\d_.-][А-ЯЁа-яёA-Za-z\d\s_.-]*+>?\s*+$]]}},
      brackets={{HeaderMatch, header="From", regexp=[=[<[^@]++@[А-ЯЁа-яёA-Za-z\d-]*+[^А-ЯЁа-яёA-Za-z\d".>-]]=]}},
      no_brackets={{HeaderMatch, header="From", regexp=[[^\s*+[^<@\s]++@[А-ЯЁа-яёA-Za-z\d.-]*+[^А-ЯЁа-яёA-Za-z\d"\s<>.-][^\s]*+\s*+$]]}},
    },
    },
    Actions={
      {DoSetInfo, info="{Tracking_from_task_5923302}"},
    },
  },
  {
    Id="Tracking_invoice_dang",
    Conditions={
      {check.body_size, max=75000},
      {check.uniq_non_av_urls, max=7, min=1},
      {CategoryMatch, category="Content/AttachmentTypes/General/Invoice"},
      "HEADERS_NOT_LIST",
      "NO_DKIM",
      "URLS_FROM_DIF_DOMAIN",
      {Any,
      url_dns={"URLS_PROB_DDNS_OR_CLOUD"},
      url_dos={"URLS_END_EXE"},
      url_php={{BodyMatch, where="urls", regexp=[[\.php\s*+$]]}},
      url_weird={"CATEGORY_ONLY_AVG_FREE_CLOUD_HOSTING"},
    },
    },
    Actions={
      {DoSetInfo, info="{Tracking_invoice_dang}"},
    },
  },
  {
    Id="Tracking_real_kaspersky_domains",
    Conditions={
      {FromList, list="real_kaspersky_domains"},
    },
    Actions={
      {DoSetInfo, info="{Tracking_real_kaspersky_domains}"},
    },
  },
  {
    Id="Tracking_maybe_gov_false",
    Conditions={
      {check.text_size, max=10000},
      {check.uniq_non_av_urls, max=5, min=1},
      {HeaderMatch, header="From", regexp=[[@[\w-]++\.[a-z]++\.gov>?\s*+$]]},
      {HeaderMatch, header="DKIM-Signature", regexp=[[d=[\w-]++\.[a-z]++\.gov;]]},
      "URLS_SINGLE_OR_SAME",
      {check.second_level_domains, value=emlvalue.from_second_level_domain, negative=true},
    },
    Actions={
      {DoSetInfo, info="{Tracking_maybe_gov_false}"},
    },
  },
  {
    Id="Tracking_microsoft",
    Conditions={
      {check.text_size, max=10000},
      {Any,
      from={{HeaderMatch, header="From", regexp=[[(?i)(?:Microsoft|\bMS\b|Outlook)[^<]++<]]}},
      subj={{HeaderMatch, header="Subject", regexp=[[(?i)\b(?:Microsoft|MS|Outlook)\b]]},{HeaderMatch, header="Subject", regexp=[[(?i)(?:E?-?mail|Mail Delivery|Alert|Admin(?:ista?rator|istration)?|System|Domain|WebMaster|Mailbox|webmail|Server|servi(?:ces?|zio)|Support|Security|Contact|Help|Notifications?|Customers?)|Team|Manager|DEPARTMENT|Officer|Deactivation|Postmaster|clienti?|update|Notice|upgrade|Alert|Secur(?:ity|e)(?: TEAM)?|Warning|Account(?: validation|s)?|(?:HELP)?\s*+DESK]]}},
      text={{BodyMatch, where="text", regexp=[[(?i)(?:Microsoft|\bMS|Outlook)[ _-](?:user|team|support)]]}},
    },
      {check.from_second_level_domain, regexp="(?:microsoft|outlook|Office365|cloudappsecurity)", negative=true},
      {HeaderMatch, header="DKIM-Signature", regexp=[[(?i)\b(?:microsoft|outlook|Office365|cloudappsecurity)\b]], negative=true},
    },
    Actions={
      {DoSetInfo, info="{Tracking_microsoft}"},
    },
  },
  {
    Id="Tracking_from_microsoft",
    Conditions={
      {check.text_size, max=10000},
      {HeaderMatch, header="From", regexp=[[(?i)(?:Microsoft|\bMS\b|Outlook)[^<]++<]]},
      {check.from_second_level_domain, regexp="(?:microsoft|outlook|Office365|cloudappsecurity)", negative=true},
      {HeaderMatch, header="DKIM-Signature", regexp=[[(?i)\b(?:microsoft|outlook|Office365|cloudappsecurity)\b]], negative=true},
    },
    Actions={
      {DoSetInfo, info="{Tracking_from_microsoft}"},
    },
  },
  {
    Id="Tracking_text_microsoft",
    Conditions={
      {check.text_size, max=10000},
      {BodyMatch, where="text", regexp=[[(?i)(?:Microsoft|\bMS|Outlook)[ _-](?:user|team\b|support)]]},
      {check.from_second_level_domain, regexp="(?:microsoft|outlook|Office365|cloudappsecurity)", negative=true},
      {HeaderMatch, header="DKIM-Signature", regexp=[[(?i)\b(?:microsoft|outlook|Office365|cloudappsecurity)\b]], negative=true},
    },
    Actions={
      {DoSetInfo, info="{Tracking_text_microsoft}"},
    },
  },
  {
    Id="Tracking_smtp_not_equal_from",
    Conditions={
      {check.smtp_from, regexp=[[\S]]},
      {check.smtp_from, substr=emlvalue.from_second_level_domain, caseless=true, negative=true},
      {check.second_level_domains, substr=emlvalue.from_second_level_domain, negative=true},
    },
    Actions={
      {DoSetInfo, info="{Tracking_smtp_not_equal_from}"},
    },
  },
  {
    Id="Tracking_smtp_not_equal_from_weird",
    Conditions={
      {check.smtp_from, regexp=[[\S]]},
      {check.smtp_from, substr=emlvalue.from_second_level_domain, caseless=true, negative=true},
      {Any,
      to1={"TO_AND_CC_MISSED"},
      reply={"REPLY_TO_FREE_HOSTING","HEADERS_DOMAIN_FROM_NOT_MATCHES_DOMAIN_REPLY_TO"},
      from_to={"HEADERS_NEW_TO_DOMAIN_USED_IN_REAL_FROM"},
    },
    },
    Actions={
      {DoSetInfo, info="{Tracking_smtp_not_equal_from_weird}"},
    },
  },
  {
    Id="Tracking_free_reply_not_from",
    Conditions={
      "HEADERS_DOMAIN_FROM_NOT_MATCHES_DOMAIN_REPLY_TO",
      "REPLY_TO_FREE_HOSTING",
    },
    Actions={
      {DoSetInfo, info="{Tracking_free_reply_not_from}"},
    },
  },
  {
    Id="Tracking_redir_with_at",
    Conditions={
      {BodyMatch, where="urls", regexp=[[(?i)https?://(?:www\.)?([\w.-]++)/(?:[^/]++/)+?/(?!\1@)[\w.-]++@[\w.-]++/]]},
      {BodyMatch, where="urls", regexp=[[https://[\w-]++\.safelinks\.protection\.outlook\.com]], negative=true},
    },
    Actions={
      {DoSetInfo, info="{Tracking_redir_with_at}"},
    },
  },
  {
    Id="Tracking_mixed_text",
    Conditions={
      {check.text_size, max=5000},
      {Any,
      greek={"TEXT_HAS_MIXED_GREEK_LETTERS"},
      mixed={"TEXT_HAS_MIXED_LETTERS"},
      white={"WHITE_TEXT_HAS_MIXED_LETTERS"},
    },
    },
    Actions={
      {DoSetInfo, info="{Tracking_mixed_text}"},
    },
  },
  {
    Id="Tracking_nig_from_to",
    Conditions={
      "HEADERS_FROM_MATCHES_TO",
      {Any,
      rec={"TO_RECIPIENTS"},
      amount={{CategoryMatch, category="Content/Nigerian/MoneyAmount"}},
      reason={{CategoryMatch, category="Content/Nigerian/Reason"}},
      proposal={{CategoryMatch, category="Content/Nigerian/Proposal"}},
    },
    },
    Actions={
      {DoSetInfo, info="{Tracking_nig_from_to}"},
    },
  },
  {
    Id="Tracking_one_url",
    Conditions={
      {check.uniq_non_av_urls, value=1},
      {Any,
      url1={"URLS_PROB_PHISHING_AVG"},
      url2={"CATEGORY_URLS_AVG_FREE_CLOUD_HOSTING"},
      url3={"URLS_POP_FREE_CLOUD_HOSTING"},
      url4={"CATEGORY_URLS_SHORT_URLS_UNION"},
      url5={"CATEGORY_URLS_FREE_HOSTING"},
    },
    },
    Actions={
      {DoSetInfo, info="{Tracking_one_url}"},
    },
  },
  {
    Id="Tracking_quaran_one_wp_url",
    Conditions={
      {check.uniq_non_av_urls, max=2, min=1},
      {Any,
      mailto={{CheckUrlsCount, all=true, regexp=[[(?i)^mailto:|\.(html?|php)\s*+$]]}},
      one_url={{check.uniq_non_av_urls, value=1}},
    },
      "URLS_WP_CONTENT",
      {BodyMatch, where="urls", regexp=[[\.(html?|php)\s*+$]]},
      {BodyMatch, where="urls", regexp=[[wp-admin/update-core\.php]], negative=true},
      {UrlAndFromSameDomain, negative=true},
      {Exception, header="To", regexp=[[SpamAnalytics@kaspersky\.com]]},
      {Exception, header="From", regexp=[[\bsm\.kaspersky\.com\b]]},
    },
    Actions={
      {DoSetInfo, info="{Tracking_quaran_one_wp_url}"},
      {DoRateAdd, value=0},
      {DoQuarantineRecommend},
    },
  },
  {
    Id="Tracking_quaran_phish_bb_url",
    Conditions={
      {check.uniq_non_av_urls, max=3, min=1},
      {Any,
      bb1={{CategoryMatch, category="Content/Massmail/Subscribe/Login_password"}},
      bb2={{CategoryMatch, category="Content/AttachmentTypes/General/Invoice"}},
      bb3={"CATEGORY_EMAIL_NOTIFICATION"},
    },
      {Any,
      url1={"URLS_PROB_PHISHING_AVG"},
      url2={"CATEGORY_URLS_AVG_FREE_CLOUD_HOSTING"},
    },
      {Exception, header="To", regexp=[[SpamAnalytics@kaspersky\.com]]},
      {check.from_domain, regexp=[[tin-admin-prd\.firebaseapp\.com|e-queo\.online]], negative=true},
      {BodyMatch, where="urls", regexp=[[(?i)[./](?:tin-admin-prd\.firebaseapp\.com|academyfd\.tilda\.ws)(?:/|$)]], negative=true},
    },
    Actions={
      {DoSetInfo, info="{Tracking_quaran_phish_bb_url}"},
      {DoRateAdd, value=0},
      {DoQuarantineRecommend},
    },
  },
  {
    Id="Tracking_msgid_8",
    Conditions={
      "MAILER_MISSED",
      "MSGID_LOWHEX_8_4_4_4_12",
    },
    Actions={
      {DoSetInfo, info="{Tracking_msgid_8}"},
    },
  },
  {
    Id="Tracking_two_fake_url",
    Conditions={
      {check.uniq_non_av_urls, value=2},
      "BODY_FAKE_URLS",
    },
    Actions={
      {DoSetInfo, info="{Tracking_two_fake_url}"},
    },
  },
  {
    Id="Prob_quaran_new_cyou",
    Conditions={
      {check.uniq_non_av_urls, min=1},
      {check.first_level_domains, value="cyou"},
      {Exception, header="To", regexp=[[SpamAnalytics@kaspersky\.com]]},
    },
    Actions={
      {DoSetInfo, info="{Prob_quaran_new_cyou}"},
      {DoRateAdd, value=30},
      {DoQuarantineRecommend},
    },
  },
  {
    Id="Prob_quaran_notif_susp_tld_only",
    Conditions={
      {check.uniq_non_av_urls, max=100, min=1},
      "CATEGORY_EMAIL_NOTIFICATION",
      {check.second_level_domains, value=emlvalue.from_second_level_domain, negative=true},
      "URLS_SUSP_TLD_ONLY",
      {BodyMatch, where="urls", regexp=[[(?i)\.onelink\.me/|\.mailtrack\.me|url\.emailprotection\.link|\burl\.avanan\.click\b]], negative=true},
      {Exception, header="To", regexp=[[SpamAnalytics@kaspersky\.com]]},
      {Exception, header="From", regexp=[[(?i)[@.]mosmedzdrav\.ru(?:>|\s*+$)]]},
    },
    Actions={
      {DoSetInfo, info="{Prob_quaran_notif_susp_tld_only}"},
      {DoRateAdd, value=20},
      {DoQuarantineRecommend},
    },
  },
  {
    Id="Prob_M16055",
    Conditions={
      {check.body_size, max=50000},
      {check.text_size, max=10000},
      "MAILER_MISSED",
      "MSGID_GOOGLE",
      "HEADERS_NOT_LIST",
      {HasHeader, header="List-Unsubscribe", negative=true},
      {HeaderMatch, header="From", regexp="gmail", negative=true},
      {HeaderMatch, header="From", regexp=[[(?:^\s*+|<)[a-z]++(?:\.[a-z]++)?@[a-z\d-]{6}[a-z\d-]*+\.(?:[a-z]++|[a-z]{2,3}\.[a-z]{2,3})(?:\s*+$|>)]]},
      {HeaderMatch, header="Received", regexp=[[^\s*+from \d++ named unknown by gmailapi\.google\.com]]},
      "TEXT_GREETINGS_AT_BEGINNING",
      {HeaderMatch, header="To", regexp=[[@rlseg\.com]], negative=true},
      {HeaderMatch, header="From", regexp=[[@mount7\.com]], negative=true},
    },
    Actions={
      {DoSetInfo, info="{Prob_M16055}"},
      {DoRateAdd, value=30},
    },
  },
  {
    Id="Prob_M13516",
    Conditions={
      {check.msg_urls, max=7, min=1},
      "CONTENT_HTML",
      "MAILER_MISSED",
      "MSGID_DATE_HEX32",
      {UrlAndFromSameDomain, negative=true},
      {SequenceCheck, sequence="From:To:Subject:Date:Message-ID:MIME-Version:Content-Type:Content-Transfer-Encoding:"},
      "URLS_PROB_PHISHING",
    },
    Actions={
      {DoSetInfo, info="{Prob_M13516}"},
      {DoRateAdd, value=30},
    },
  },
  {
    Id="Tracking_E21135",
    Conditions={
      "CONTENT_TYPE_BOUNDARY_MASH",
      {HeaderMatch, header="Content-Type", regexp=[[boundary="[A-Za-z\d]{32}"]]},
    },
    Actions={
      {DoSetInfo, info="{Tracking_E21135}"},
    },
  },
  {
    Id="Prob_feedback_form_url",
    Conditions={
      {check.body_size, max=22000},
      {check.text_size, max=5223},
      {check.msg_urls, max=2, min=1},
      {HeaderMatch, header="Subject", regexp=[[^\s*+Сообщение с сайта| форма обратной связи]]},
      {Any,
      url_susp={{CheckUrlsCount, all=true, regexp=[[://(?:www\.++)?[a-z\d-]++\.[a-z]++/[A-Za-z]++[^\w/]?\d{3,10}\s*+$]]}},
      url_short={"CATEGORY_URLS_SHORT_URLS_UNION"},
      url_dating={{BodyMatch, where="urls", regexp=[[(?i)://[^/]++/[a-z]*(?:dating|sexy)[a-z]*+\d++\s*+$]]}},
      url_new_tld={"URLS_SUSP_TLD"},
    },
    },
    Actions={
      {DoSetInfo, info="{Prob_feedback_form_url}"},
      {DoRateAdd, value=30},
    },
  },
  {
    Id="Tracking_newaverage_msgidsensi",
    Conditions={
      {check.body_size, max=15000},
      "FROM_NEW_DOMAIN_AVERAGE",
      "MSGID_SENSI_LETTERS_STRONG",
    },
    Actions={
      {DoSetInfo, info="{Tracking_newaverage_msgidsensi}"},
      {DoRateAdd, value=20},
    },
  },
  {
    Id="Tracking_enormous_att_number",
    Conditions={
      {check.body_size, min=3000000},
      {check.att_number, min=500},
    },
    Actions={
      {DoSetInfo, info="{Tracking_enormous_att_number}"},
    },
  },
  {
    Id="Tracking_fake_registration",
    Conditions={
      {check.body_size, max=1000, min=200},
      {check.msg_urls, min=1},
      {CategoryMatch, category="Tricks/Registration"},
      {check.msgid_second_level_domain, value=emlvalue.from_second_level_domain},
      {check.second_level_domains, value=emlvalue.msgid_second_level_domain, negative=true},
    },
    Actions={
      {DoSetInfo, info="{Tracking_fake_registration}"},
    },
  },
  {
    Id="Track_S330",
    Conditions={
      {check.text_size, max=100000},
      {Any,
      bb1={{CategoryMatch, category="Content/ChinaFactory/IfYouInterested"},{CategoryMatch, category="Content/Nigerian/ContactMe"},{HeaderMatch, header="From", regexp=[=[^\s*+"?[A-Z][a-z]++[.,]? [A-Z]]=]}},
      bb2={{CategoryMatch, category="Content/Other/B2b"},{CategoryMatch, category="Content/Other/Databases"}},
      bb3={{CategoryMatch, category="Content/ChinaFactory/IfYouInterested"},{CategoryMatch, category="Content/ChinaFactory/Product"},{CategoryMatch, category="Content/ChinaFactory/Specialize"}},
      bb4={{CategoryMatch, category="Content/Special/SEO_Nightmare"}},
      bb5={{CategoryMatch, category="Content/Other/B2b/B2bWeak"},"FROM_MAIL_FREE_HOSTING"},
      bb6={{CategoryMatch, category="Content/Other/B2b/B2bWeak"},"FROM_NEW_DOMAIN"},
      bb7={{CategoryMatch, category="Content/Other/B2b/B2bWeak"},{CategoryMatch, category="Tricks/ReadAttachment"}},
      bb8={{CategoryMatch, category="Content/Other/B2b/B2bWeak"},"TEXT_INPUT_URL"},
      bb9={{CategoryMatch, category="Content/Other/B2b/B2bWeak"},{CategoryMatch, category="Content/Nigerian/ContactMe"}},
      bb10={{CategoryMatch, category="Content/Other/B2b/B2bWeak"},{CategoryMatch, category="Content/ChinaFactory/IfYouInterested"}},
      bb11={{CategoryMatch, category="Content/Other/B2b/General"}},
      bb12={{CategoryMatch, category="Content/Other/B2b/Themes"},{CategoryMatch, category="Content/Other/B2b/ContactToDiscuss"}},
    },
      "DATE_NOT_MOSCOW",
      "FROM_NOT_RUS_CHARSET",
      {Any,
      bb={{CategoryMatch, category="Content/Other/GetMoney/MoneySynonims"},{CategoryMatch, category="Content/Other/GetMoney/TimeSynonims"}},
      we={{CategoryMatch, category="Content/ChinaFactory/WeAre"}},
      gree={"TEXT_GREETINGS_AT_BEGINNING"},
      text={{BodyMatch, where="text", regexp=[[(?i)^\s*+(?:Dear|Eugene|Mr)\b]]}},
    },
    },
    Actions={
      {DoSetInfo, info="{Track_S330}"},
    },
  },
  {
    Id="Track_S330_new",
    Conditions={
      {check.text_size, max=100000},
      {HeaderMatch, header="To", regexp=[[(?i)Vyacheslav\.Zakorzhevsky@kaspersky(?:partners)?\.com]]},
      {Any,
      cn={{Chinese_Charcode},"BODY_OR_HEADERS_CN"},
      gr={"TEMPLATE_PROB_GRAY_MARKETERS","TEXT_HAS_GREEK_LETTERS"},
      bb1={{CategoryMatch, category="Content/ChinaFactory/IfYouInterested"},{CategoryMatch, category="Content/Nigerian/ContactMe"},{HeaderMatch, header="From", regexp=[=[^\s*+"?[A-Z][a-z]++[.,]? [A-Z]]=]}},
      bb2={{CategoryMatch, category="Content/Other/B2b"},{CategoryMatch, category="Content/Other/Databases"}},
      bb3={{CategoryMatch, category="Content/ChinaFactory/IfYouInterested"},{CategoryMatch, category="Content/ChinaFactory/Product"},{CategoryMatch, category="Content/ChinaFactory/Specialize"}},
      bb4={{CategoryMatch, category="Content/Special/SEO_Nightmare"},{CategoryMatch, category="Content/Nigerian/ContactMe"},"FROM_MAIL_FREE_HOSTING"},
      bb5={{CategoryMatch, category="Content/Other/B2b/B2bWeak"},"FROM_MAIL_FREE_HOSTING"},
      bb6={{CategoryMatch, category="Content/Other/B2b/B2bWeak"},"FROM_NEW_DOMAIN"},
      bb7={{CategoryMatch, category="Content/Other/B2b/B2bWeak"},{CategoryMatch, category="Tricks/ReadAttachment"}},
      bb8={{CategoryMatch, category="Content/Other/B2b/B2bWeak"},"TEXT_INPUT_URL"},
      bb9={{CategoryMatch, category="Content/Other/B2b/B2bWeak"},{CategoryMatch, category="Content/Nigerian/ContactMe"}},
      edt={{CategoryMatch, category="Content/Other/B2b/Themes"},{CategoryMatch, category="Content/Massmail/EventsDetails"},{CategoryMatch, category="Content/Massmail/Unsubscribe"}},
      bb10={{CategoryMatch, category="Content/Other/B2b/B2bWeak"},{CategoryMatch, category="Content/ChinaFactory/IfYouInterested"}},
      bb11={{CategoryMatch, category="Content/Other/B2b/General"}},
      bb12={{CategoryMatch, category="Content/Other/B2b/Themes"},{CategoryMatch, category="Content/Other/B2b/ContactToDiscuss"}},
      bb13={{CategoryMatch, category="Content/Other/B2b/B2bWeak"},{CategoryMatch, category="Content/Other/B2b/ContactToDiscuss"}},
      bb14={{CategoryMatch, category="Content/SEO"}},
      bb15={{CategoryMatch, category="Content/Other/B2b/Trainings"}},
      bb16={{CategoryMatch, category="Content/Massmail/Events"}},
      bb18={{CategoryMatch, category="Content/Other/Databases"},{CategoryMatch, category="Content/Special/SEO_Nightmare"}},
      bb19={{CategoryMatch, category="Content/Nigerian/ContactMe"},{CategoryMatch, category="Content/Other/B2b/Repeated"},{CategoryMatch, category="Content/Other/B2b/ContactToDiscuss"}},
      bb20={{CategoryMatch, category="Content/Other/Databases"},{CategoryMatch, category="Content/Nigerian/ContactMe"}},
      bb21={{CategoryMatch, category="Content/Special/SEO_Nightmare"},{CategoryMatch, category="Content/Other/B2b/Themes"},{CategoryMatch, category="Tricks/BulkUnsubscribe"}},
      bb22={{CategoryMatch, category="Content/Investment/General"},{CategoryMatch, category="Content/Other/B2b/Themes"}},
      bb23={{CategoryMatch, category="Content/Other/Deals/CodeDiscount"},{CategoryMatch, category="Content/Other/B2b/Themes"}},
      bb24={{CategoryMatch, category="Content/ChinaFactory/IfYouInterested"},{CategoryMatch, category="Content/Nigerian/ContactMe"},{CategoryMatch, category="Content/Special/SEO_Nightmare"}},
      bb25={{CategoryMatch, category="Content/Other/B2b/Partnership"}},
      bb26={{CategoryMatch, category="Content/Other/Databases"},"FROM_MAIL_FREE_HOSTING"},
      bb27={{CategoryMatch, category="Content/Other/B2b/B2bWeak/B2bStrong"}},
      bb28={{check.uniq_non_av_urls, value=0},{CategoryMatch, category="Content/Other/B2b/Themes"},"FROM_MAIL_FREE_HOSTING"},
      text={{check.text_size, max=10000},{BodyMatch, where="text", regexp=[[Not the right person for this email\?]]}},
      bb10a={{CategoryMatch, category="Content/Other/B2b"},{CategoryMatch, category="Content/ChinaFactory/IfYouInterested"},{CategoryMatch, category="Content/Other/B2b/Themes", negative=true},{CategoryMatch, category="Content/Other/B2b/ContactToDiscuss", negative=true}},
      short={{CategoryMatch, category="Tricks/ShortMessage"},"FROM_REAL_NAME_IN_EMAIL_ADD"},
      short1={{CategoryMatch, category="Tricks/ShortMessage"},"FROM_MAIL_FREE_HOSTING"},
      survey={{check.text_size, max=10000},{BodyMatch, where="text", regexp=[[(?i)\bsurvey\b]]},{BodyMatch, where="text", regexp=[[(?i)\bgift[ _-]?card\b]]}},
    },
      {CheckUrlsCount, all=true, regexp=[[\bsalesforce\.com]], negative=true},
      {BodyMatch, where="urls", regexp=[[\bjira\b|\bsalesforce\.com|\b(?:etisalat\.ae|eand\.com)\b|BOSystemAlias=SAP|https?://adfs\.|\bkaspersky-my\.sharepoint\.com/|\bariba\.com]], negative=true},
      {Exception, header="From", regexp=[[(?i)\bnotifications?@|@crm\.]]},
      {HeaderMatch, header="References", regexp=[[@(?:[\w-]++\.)?kaspersky\.com>]], negative=true},
      {HeaderMatch, header="In-Reply-To", regexp=[[@(?:[\w-]++\.)?kaspersky\.com>]], negative=true},
      {check.from_second_level_domain, regexp="kaspersky", negative=true},
      {Exception, header="From", regexp=[[(?i)[@.]successfactors\.com(?:>|\s*+$)]]},
      {Exception, header="From", regexp=[[(?i)@twitter\.com>?\s*+$]]},
      {Exception, header="From", regexp=[[(?i)@notifications\.miro\.com>?\s*+$]]},
      {Exception, header="From", regexp=[[(?i)@cyberserval\.cn>?\s*+$]]},
      {Exception, header="Subject", regexp="(?i)False Positive"},
    },
    Actions={
      {DoSetInfo, info="{Track_S330_new}"},
    },
  },
  {
    Id="Track_S333",
    Conditions={
      {check.body_size, max=5000000},
      {Any,
      php={{HeaderMatch, header="X-PHP-Originating-Script", regexp=[[^\s*\d{3,5}:(?:Send[Mm]ail|redsistem|nifigasebe)\.php\s*$]]}},
      urls={{CheckUrlsCount, all=true, regexp=[[(?i)email-marketing\.co\.za]]}},
      mailer={{HeaderMatch, header="X-Mailer", regexp=[[^\s*+(?:Sendinblue|EmailStrategie|Edatis Mailing Software)\s*+$]]}},
      marketer_1={"CONTENT_TYPE_BOUNDARY_DIG","MAILER_MISSED",{HasHeader, header="GAN-id"},{HeaderMatch, header="Message-ID", regexp=[[@gansend\d*+\.com>]]}},
      marketer_2={{HeaderMatch, header="Sender", regexp=[=[[@.]bronto\.com>]=]},{HeaderMatch, header="List-Unsubscribe", regexp=[[<https?://app\.bronto\.com/]]}},
      marketer_3={"ATTRIBUTE_WITH_URLS",{HeaderMatch, header="Message-ID", regexp=[=[[@.]criticalimpactinc\.com>]=]},{BodyMatch, where="urls", regexp=[[(?i)^https?://portal\.criticalimpact\.com/]]}},
      marketer_4={"ATTRIBUTE_WITH_URLS",{HeaderMatch, header="List-Unsubscribe", regexp=[[^\s*+<mailto:[^@]++@eversrv\.com>]]},{BodyMatch, where="urls", regexp=[[(?i)^https?://(?:www\.)?(?:[a-z\d-]++\.)+everlytic\.[a-z]++/]]}},
    },
    },
    Actions={
      {DoSetInfo, info="{Track_S333}"},
    },
  },
  {
    Id="Track_S337",
    Conditions={
      {check.body_size, max=200000, min=2000},
      {check.text_size, max=30000, min=500},
      "ATTRIBUTE_WITH_URLS",
      {CategoryMatch, category="Content/Massmail/Unsub_hard_eng"},
      {Any,
      b2b1={{CategoryMatch, category="Content/Other/B2b/General"},{CategoryMatch, category="Content/Other/B2b/ContactToDiscuss"}},
      b2b2={{CategoryMatch, category="Content/Other/B2b/General"},{CategoryMatch, category="Content/Other/B2b/Themes"},{CategoryMatch, category="Content/ChinaFactory/IfYouInterested"}},
      b2b3={{CategoryMatch, category="Content/Other/B2b/B2bWeak"},{CategoryMatch, category="Content/Other/B2b/Themes"},{CategoryMatch, category="Content/Other/B2b/ContactToDiscuss"}},
      event={{CategoryMatch, category="Content/Massmail/Events"}},
      training={{CategoryMatch, category="Content/Other/B2b/Trainings"}},
    },
      "MISC_X_PRIORITY_MISSED",
      {Any,
      tld={{HasUnknownTLD}},
      gray1={"TEMPLATE_MAILSTER_MARKETER"},
      gray2={{HeaderMatch, header="X-List-Unsubscribe", regexp=[[<https://app\.icontact\.com]]}},
      gray3={"MAILER_MIME_LITE"},
      gray4={"TEMPLATE_SENDGRID_EMAIL_SERVICE_PATTERN"},
      gray5={"TEMPLATE_EMAIL_MARKETER_PATTERN"},
      gray6={"TEMPLATE_BENCHMARKEMAIL_MARKETER"},
      gray7={"TEMPLATE_PURE360_MARKETER"},
      gray8={"TEMPLATE_MAILWIZZ_EMAIL_MARKETING_APP"},
      gray9={{HeaderMatch, header="X-Mailer", regexp="MailChimp Mailer"}},
      error1={{HasHtmlError}},
      gray10={{HeaderMatch, header="X-Mailer", regexp="BME Mailer"}},
      gray11={{HeaderMatch, header="X-Mailer", regexp="Sendy"}},
      gray12={{HeaderMatch, header="X-Mailer", regexp="dmDroid"}},
      gray13={{HeaderMatch, header="X-Mailer", regexp="CheetahMailer"}},
      gray14={{HeaderMatch, header="X-Mailer", regexp="Zoho Campaigns"}},
      gray15={{BodyMatch, where="urls", regexp=[=[[/.]trainhr\.com]=]}},
      gray16={{HeaderMatch, header="Message-ID", regexp=[[act-on\.net>]]}},
      gray17={{HeaderMatch, header="Return-Path", regexp=[[exacttarget\.com]]}},
      gray18={"TEMPLATE_MKTOMAIL_MARKETER_PATTERN"},
      gray19={"TEMPLATE_SMART_SEND_MARKETER"},
      gray20={{check.msg_urls, max=50},{BodyMatch, where="urls", regexp=[=[[/.]campaigner\.com/]=]}},
    },
    },
    Actions={
      {DoSetInfo, info="{Track_S337}"},
    },
  },
  {
    Id="Track_S340",
    Conditions={
      {check.body_size, max=200000, min=2000},
      {check.text_size, max=40000, min=1000},
      "ATTRIBUTE_WITH_URLS",
      {CategoryMatch, category="Content/ChinaFactory/WeAre"},
      {CategoryMatch, category="Content/ChinaFactory/IfYouInterested"},
      {CategoryMatch, category="Content/Massmail/Unsub_hard_eng"},
      "TEXT_ENDS_WITH_URL",
      {HeaderMatch, header="From", regexp=[[(?:[A-Z][a-z]++\s++){2}]]},
      {HeaderMatch, header="Subject", regexp=[[(?:[A-Z][a-z]++\s++){2}]]},
    },
    Actions={
      {DoSetInfo, info="{Track_S340}"},
    },
  },
  {
    Id="Tracking_b2b_test_cert_from_list",
    Conditions={
      {check.from_second_level_domain, value=emlvalue.to_second_level_domain, negative=true},
      {FromList, list="b2b_test_cert_from"},
    },
    Actions={
      {DoSetInfo, info="{Tracking_b2b_test_cert_from_list}"},
    },
  },
  {
    Id="Tracking_b2b_test_auto_from_list",
    Conditions={
      {check.from_second_level_domain, value=emlvalue.to_second_level_domain, negative=true},
      {FromList, list="b2b_test_auto_from"},
    },
    Actions={
      {DoSetInfo, info="{Tracking_b2b_test_auto_from_list}"},
    },
  },
  {
    Id="Tracking_b2b_categories",
    Conditions={
      {Any,
      bb1={{CategoryMatch, category="Content/Other/B2b/Trainings"}},
      bb2={{CategoryMatch, category="Content/Massmail/Events"}},
      bb3={{CategoryMatch, category="Content/Other/B2b/General"}},
      bb4={{CategoryMatch, category="Content/Other/Databases"}},
      bb6={{CategoryMatch, category="Content/Other/B2b/B2bWeak/B2bStrong"}},
      bb7={{CategoryMatch, category="Content/ChinaFactory/ChinaFactoryStrong"}},
      bb8={{CategoryMatch, category="Content/Other/B2b/Partnership"}},
      bb9={{CategoryMatch, category="Content/Other/B2b/PublishYourPaper"}},
      bb10={{CategoryMatch, category="Content/Other/B2b/B2bRus"}},
      bb11={{CategoryMatch, category="Content/Seminar/SeminarStrong"},"HEADERS_NOT_IN_REPLY"},
      bb12={{CategoryMatch, category="Content/Other/FirmRegistration"}},
      bb13={{CategoryMatch, category="Content/Other/Freight"}},
      bb19={{CategoryMatch, category="Content/Other/B2b/Themes"},{CategoryMatch, category="Content/Other/B2b/IfYouInterested"},{CategoryMatch, category="Content/Other/B2bException", negative=true},{CategoryMatch, category="Tricks/Registration", negative=true},{HeaderMatch, header="Content-Type", regexp=[[(?i)reply-type="?original]], negative=true},{FromList, list="mail_top_notspam", negative=true}},
      bb20={{CategoryMatch, category="Content/Other/B2b/Themes"},{CategoryMatch, category="Content/Other/B2b/ContactToDiscuss"},{CategoryMatch, category="Content/Other/B2bException", negative=true},{CategoryMatch, category="Tricks/Registration", negative=true},{HeaderMatch, header="Content-Type", regexp=[[(?i)reply-type="?original]], negative=true},{FromList, list="mail_top_notspam", negative=true}},
      bb21={{CategoryMatch, category="Content/Other/B2b/Themes"},{CategoryMatch, category="Content/Massmail/EventsDetails"},{CategoryMatch, category="Content/Massmail/Unsubscribe"},{HeaderMatch, header="Subject", regexp=[[(?i)(?:^\s*|\] ?)(Re:|Fwd?:)]], negative=true},{CategoryMatch, category="Content/Other/B2bException", negative=true},{CategoryMatch, category="Tricks/Registration", negative=true},{HeaderMatch, header="Content-Type", regexp=[[(?i)reply-type="?original]], negative=true},{FromList, list="mail_top_notspam", negative=true}},
      bb22={{CategoryMatch, category="Content/Other/B2b/Themes"},{CategoryMatch, category="Content/Special/SEO_Nightmare"},{CategoryMatch, category="Content/Other/B2bException", negative=true},{CategoryMatch, category="Tricks/Registration", negative=true},{HeaderMatch, header="Content-Type", regexp=[[(?i)reply-type="?original]], negative=true},{FromList, list="mail_top_notspam", negative=true}},
      bb23={{CategoryMatch, category="Content/Other/B2b/Themes"},{CategoryMatch, category="Content/ChinaFactory/WeAre"},{CategoryMatch, category="Content/Other/B2bException", negative=true},{CategoryMatch, category="Tricks/Registration", negative=true},{HeaderMatch, header="Content-Type", regexp=[[(?i)reply-type="?original]], negative=true},{FromList, list="mail_top_notspam", negative=true}},
      list_from={{HeaderMatch, header="To", regexp=[[(?i)Yury\.Slobodyanuk@kaspersky\.com|Vyacheslav\.Zakorzhevsky@kaspersky\.com|Andrey\.Efremov@kaspersky\.com|Konstantin\.Ignatev@kaspersky\.com|Andrey\.Tikhonov@kaspersky\.com]]},{FromList, list="b2b_test_cert_from"}},
    },
      {FromList, list="real_kaspersky_domains", negative=true},
      {check.from_domain, list="real_kaspersky_domains_new", negative=true},
      {HeaderMatch, header="In-Reply-To", regexp=[[kaspersky\.com]], negative=true},
      {FromList, list="b2b_exception_from", negative=true},
      {UrlsList, list="b2b_exception_urls", negative=true},
    },
    Actions={
      {DoSetInfo, info="{Tracking_b2b_categories}"},
    },
  },
  {
    Id="B2B_1",
    Conditions={
      {Any,
      bb1={{CategoryMatch, category="Content/Other/B2b/Trainings"}},
      bb2={{CategoryMatch, category="Content/Massmail/Events"}},
      bb3={{CategoryMatch, category="Content/Other/B2b/General"}},
      bb4={{CategoryMatch, category="Content/Other/Databases"}},
      bb5={{CategoryMatch, category="Content/Other/B2b/B2bWeak/B2bStrong"}},
      bb6={{CategoryMatch, category="Content/ChinaFactory/ChinaFactoryStrong"}},
      bb7={{CategoryMatch, category="Content/Other/B2b/Partnership"}},
      bb8={{CategoryMatch, category="Content/Other/B2b/PublishYourPaper"}},
      bb9={{CategoryMatch, category="Content/Other/B2b/B2bRus"}},
      bb10={{CategoryMatch, category="Content/Seminar/SeminarStrong"}},
      bb11={{CategoryMatch, category="Content/Other/FirmRegistration"}},
      bb12={{CategoryMatch, category="Content/Other/Freight"}},
      bb14={{CategoryMatch, category="Content/Other/B2b/Themes"},{CategoryMatch, category="Content/Massmail/EventsDetails"},{CategoryMatch, category="Content/Massmail/Unsubscribe"},{HeaderMatch, header="Subject", regexp=[[(?i)(?:^\s*|\] ?)(Re:|Fwd?:)]], negative=true},{CategoryMatch, category="Tricks/Registration", negative=true},{HeaderMatch, header="Content-Type", regexp=[[(?i)reply-type="?original]], negative=true},{FromList, list="mail_top_notspam", negative=true}},
    },
      {CategoryMatch, category="Content/Other/B2bException", negative=true},
      {HeaderMatch, header="In-Reply-To", regexp=[[kaspersky\.com]], negative=true},
      {check.from_second_level_domain, value=emlvalue.to_second_level_domain, negative=true},
      {FromList, list="b2b_exception_from", negative=true},
      {UrlsList, list="b2b_exception_urls", negative=true},
      {HeaderMatch, header="To", regexp=[[@nzpp\.ru]], negative=true},
    },
    Actions={
      {DoSetInfo, info="{B2B_1}"},
      {DoSetCategoryInfo, category="b2b"},
      {DoRateAdd, value=0},
    },
  },
  {
    Id="B2B_2",
    Conditions={
      {CategoryMatch, category="Content/Other/B2b/Themes"},
      {Any,
      bb1={{CategoryMatch, category="Content/Other/B2b/IfYouInterested"}},
      bb2={{CategoryMatch, category="Content/Other/B2b/ContactToDiscuss"}},
      bb3={{CategoryMatch, category="Content/ChinaFactory/WeAre"}},
      bb4={{CategoryMatch, category="Content/Special/SEO_Nightmare"}},
    },
      {HasHeader, header="References", negative=true},
      {HeaderMatch, header="Thread-Index", regexp=[[^\s*+\S{33,}\s*+$]], negative=true},
      {CategoryMatch, category="Content/Other/B2bException", negative=true},
      {CategoryMatch, category="Tricks/Registration", negative=true},
      {HeaderMatch, header="Content-Type", regexp=[[(?i)reply-type="?original]], negative=true},
      {FromList, list="mail_top_notspam", negative=true},
      {HeaderMatch, header="In-Reply-To", regexp=[[kaspersky\.com]], negative=true},
      {FromList, list="b2b_exception_from", negative=true},
      {UrlsList, list="b2b_exception_urls", negative=true},
    },
    Actions={
      {DoSetInfo, info="{B2B_2}"},
      {DoSetCategoryInfo, category="b2b"},
      {DoRateAdd, value=0},
    },
  },
  {
    Id="Tracking_text_in_subj",
    Conditions={
      {check.body_size, max=300000},
      {check.uniq_non_av_urls, value=0},
      {HeaderMatch, header="Subject", regexp=".{150}"},
      "FROM_MAIL_FREE_HOSTING",
      {BodyMatch, where="text", regexp=[[^\s*+$]]},
    },
    Actions={
      {DoSetInfo, info="{Tracking_text_in_subj}"},
    },
  },
  {
    Id="Tracking_list_headers",
    Conditions={
      {check.body_size, max=1000000},
      {Any,
      id={{HasHeader, header="List-Id"}},
      archive={{HasHeader, header="List-Archive"}},
      subscribe={{HasHeader, header="List-Subscribe"}},
    },
    },
    Actions={
      {DoSetInfo, info="{Tracking_list_headers}"},
    },
  },
  {
    Id="Tracking_amspam_only_ip_urls",
    Conditions={
      {check.body_size, max=1000000, min=1500},
      {check.text_size, max=20000, min=200},
      {check.uniq_non_av_urls, max=20, min=2},
      "URLS_SINGLE_OR_SAME",
      "BODY_AMSPAM_TEXT_ONLY_URLS",
      "URLS_IP",
    },
    Actions={
      {DoSetInfo, info="{Tracking_amspam_only_ip_urls}"},
    },
  },
  {
    Id="Tracking_47_37_scam",
    Conditions={
      {check.body_size, max=50000, min=500},
      {check.text_size, max=10000, min=100},
      {Any,
      to={{HeaderMatch, header="To", regexp=[[(?i)@inbox\.lv]]}},
      received={{HeaderMatch, header="Received", regexp=[[(?i)by [^\.]++\.inbox\.lv]], full_received=true}},
    },
      {Any,
      cat_1={{CategoryMatch, category="Content/Other/GetMoney/Remittance/Transfer"}},
      cat_2={{CategoryMatch, category="Content/Lottery/General"}},
      cat_3={"CATEGORY_MONEY_AVG"},
    },
    },
    Actions={
      {DoSetInfo, info="{Tracking_47_37_scam}"},
    },
  },
  {
    Id="Tracking_weird_micro",
    Conditions={
      {check.body_size, max=10000, min=300},
      {check.text_size, max=5000, min=300},
      {check.uniq_non_av_urls, max=20, min=1},
      {HeaderMatch, header="From", regexp=[[@microsoft\.com>]]},
      {HeaderMatch, header="DKIM-Signature", regexp=[[microsoft\.com>]], negative=true},
      {BodyMatch, where="urls", regexp=[[microsoft\.com/]], negative=true},
      {BodyMatch, where="urls", regexp="(?i)mi[ck]rosoft"},
      {HeaderMatch, header="Received", regexp=[[microsoft\.com]], negative=true, full_received=true},
    },
    Actions={
      {DoSetInfo, info="{Tracking_weird_micro}"},
    },
  },
  {
    Id="Track_E24939",
    Conditions={
      {check.body_size, max=50000, min=700},
      {check.text_size, max=20000, min=300},
      "MAILER_MISSED",
      "SUBJECT_RUS_LETTER",
      {HeaderMatch, header="Message-ID", regexp="@mailsys>"},
      {Any,
      url={{BodyMatch, where="urls", regexp=[[images\.vfl\.ru]]}},
      from={{HeaderMatch, header="From", regexp=[[\d[._-]\d]]}},
      subj={"SUBJECT_HAS_MIXED_LETTERS"},
      from1={{HeaderMatch, header="From", regexp=[[@(?:[\w_-]++\.){2,6}[a-z]++>]]}},
    },
    },
    Actions={
      {DoSetInfo, info="{Track_E24939}"},
    },
  },
  {
    Id="Track_M16735",
    Conditions={
      {check.body_size, max=60000},
      {check.text_size, max=4000},
      {check.uniq_non_av_urls, max=13, min=1},
      {Any,
      bb1={{CategoryMatch, category="Tricks/Registration"}},
      bb2={"CATEGORY_EMAIL_NOTIFICATION"},
      from={{HeaderMatch, header="From", regexp=[=[[@.]gov\.]=]},"NO_DKIM"},
    },
      {Any,
      to1={"TO_AND_CC_MISSED_OR_UNDISCLOSED"},
      to2={"HEADERS_FROM_MATCHES_TO"},
    },
      {Any,
      same={"CATEGORY_URLS_FREE_HOSTING"},
      redir={"URLS_GOOGLE_REDIRECT"},
      short={"CATEGORY_URLS_SHORT_URLS_UNION"},
      sendgrid={{BodyMatch, where="urls", regexp=[[sendgrid\.net]]}},
    },
    },
    Actions={
      {DoSetInfo, info="{Track_M16735}"},
    },
  },
  {
    Id="Tracking_african_spam",
    Conditions={
      {check.body_size, max=1000000},
      {check.text_size, max=15000},
      {CategoryMatch, category="Content/Nigerian/ContactMe"},
      "TO_AND_CC_MISSED_OR_UNDISCLOSED",
      {Any,
      subj={{HeaderMatch, header="Subject", regexp=[[(?i)\b(?:URGENT|BENEFICIARY|Investment|IMPORTANT|Att(?:entio)?n)]]}},
      reason={{CategoryMatch, category="Content/Nigerian/Reason"}},
      proposal={{CategoryMatch, category="Content/Nigerian/Proposal"}},
    },
      {Any,
      funds={{CategoryMatch, category="Content/Nigerian/Funds"}},
      money={{CategoryMatch, category="Content/Nigerian/MoneyAmount"}},
    },
      {Any,
      dear={{BodyMatch, where="text", regexp=[[(?i)^\s*+(?:Dear|Att(?:entio)?n|Beloved|Beneficiary|Sir/Madam)]]}},
      greetings={{CategoryMatch, category="Content/Nigerian/Greeting"}},
    },
    },
    Actions={
      {DoSetInfo, info="{Tracking_african_spam}"},
    },
  },
  {
    Id="Tracking_phish_test_categories",
    Conditions={
      {check.body_size, max=10000, min=200},
      {check.uniq_non_av_urls, max=4, min=1},
      {CategoryMatch, category="Test/Prob_phish/Problem"},
      {CategoryMatch, category="Test/Prob_phish/Urgent"},
      {CategoryMatch, category="Test/Prob_phish/Input"},
      {Any,
      bank={{CategoryMatch, category="Test/Prob_phish/Bank"}},
      account={{CategoryMatch, category="Test/Prob_phish/Account"}},
      mailbox={{CategoryMatch, category="Test/Prob_phish/Mailbox"}},
    },
    },
    Actions={
      {DoSetInfo, info="{Tracking_phish_test_categories}"},
    },
  },
  {
    Id="Tracking_input_phish_url",
    Conditions={
      {check.uniq_non_av_urls, min=1},
      {Any,
      fake={"BODY_FAKE_URLS"},
      input={"TEXT_INPUT_URL"},
      phish={{CategoryMatch, category="Content/Phishing/General"}},
      voice={"CATEGORY_VOICE_MESSAGE"},
      invoice={{CategoryMatch, category="Content/AttachmentTypes/General/Invoice"}},
      readattach={{CategoryMatch, category="Tricks/ReadAttachment/DownloadDocument"}},
      falsenotification={{CategoryMatch, category="Tricks/FalseNotifications"}},
    },
      {check.second_level_domains, value=emlvalue.from_second_level_domain, negative=true},
      "MAILER_THUNDERBIRD",
    },
    Actions={
      {DoSetInfo, info="{Tracking_input_phish_url}"},
    },
  },
  {
    Id="Tracking_rec_or_stat",
    Conditions={
      {HeaderMatch, header="Received", regexp=[[(?i)(?:eugene(?:\.kaspersky)?@kaspersky\.|eugene@avp\.ru)]], full_received=true},
    },
    Actions={
      {DoSetInfo, info="{Tracking_rec_or_stat}"},
    },
  },
  {
    Id="Tracking_from_fake_kaspersky",
    Conditions={
      {HeaderMatch, header="From", regexp="(?i)kaspersky"},
      {FromList, list="real_kaspersky_domains", negative=true},
      {HeaderMatch, header="From", regexp=[=[[@.](?:kasperskypartners\.com|ariba\.com|successfactors\.com|kaspersky-labs\.com|kasperskylab\.freshdesk\.com|salesforce\.com|avp\.ru|k-asap\.com|bnesim\.com\b|\bkaspersky-events\.com\b|kaspersky\.marketing-copilot\.com)]=], negative=true},
    },
    Actions={
      {DoSetInfo, info="{Tracking_from_fake_kaspersky}"},
    },
  },
  {
    Id="Tracking_phishing_dating_url",
    Conditions={
      {check.body_size, max=14000, min=700},
      {check.text_size, max=1800, min=60},
      {check.uniq_non_av_urls, max=5, min=1},
      {BodyMatch, where="urls", regexp=[[https?://(?:[^/]++/)++[a-z]++\.php\?[a-z]++=[a-z]++&[a-z]++=[a-z]++$]]},
    },
    Actions={
      {DoSetInfo, info="{Tracking_phishing_dating_url}"},
    },
  },
  {
    Id="Tracking_utm_url",
    Conditions={
      {check.body_size, max=100000},
      {check.uniq_non_av_urls, max=5, min=1},
      {BodyMatch, where="urls", regexp=[[(?i)(?:\?utm_source=|/\?u=)]]},
    },
    Actions={
      {DoSetInfo, info="{Tracking_utm_url}"},
    },
  },
  {
    Id="Track_E27087",
    Conditions={
      {check.body_size, max=10000},
      {check.text_size, max=2000},
      {check.uniq_non_av_urls, value=1},
      "URLS_FROM_DIF_DOMAIN",
      {Any,
      url={{BodyMatch, where="urls", regexp=[[http://(?:[^/]++/){1,4}[a-z]++\.php\?[^/]*+$]]}},
      msgid={{HeaderMatch, header="Message-ID", regexp=[[<(?:[a-f\d]{4,9}[\._-])?[a-f\d]{4,15}[\._-][a-f\d]{3,15}@]]}},
    },
    },
    Actions={
      {DoSetInfo, info="{Track_E27087}"},
    },
  },
  {
    Id="Tracking_whiteness",
    Conditions={
      {HeaderMatch, header="From", regexp=[[@varikocele\.com|[@.]edu\.eg|@aeromexico\.com|@kontur\.ru|inforeports@mts\.ru|[@.]govdelivery\.com]]},
    },
    Actions={
      {DoSetInfo, info="{Tracking_whiteness}"},
    },
  },
  {
    Id="Tracking_send_as_mark",
    Conditions={
      {check.body_size, max=10000},
      {HeaderMatch, header="X-MS-Exchange-MessageSentRepresentingType", regexp=[[^\s*+1\s*+$]]},
    },
    Actions={
      {DoSetInfo, info="{Tracking_send_as_mark}"},
    },
  },
  {
    Id="Tracking_susp_dotmer",
    Conditions={
      {check.body_size, max=500000, min=100000},
      {check.text_size, max=1000},
      {check.uniq_non_av_urls, value=0},
      "CONTENT_MIXED",
      "FROM_RUS_LETTER",
      "HEADERS_NOT_IN_REPLY",
      "MAILER_MISSED",
      "DATE_GMT",
      {HeaderMatch, header="From", regexp=[[\.ru>]]},
      {HeaderMatch, header="Message-ID", regexp=[[\.local>]]},
      {AttachmentHeaderMatch, header="Content-Type", regexp=[[application/vnd\.openxmlformats-officedocument\.wordprocessingml\.document;]]},
    },
    Actions={
      {DoSetInfo, info="{Tracking_susp_dotmer}"},
    },
  },
  {
    Id="Tracking_onenote",
    Conditions={
      {check.body_size, max=200000, min=2000},
      "CONTENT_MIXED_OR_RELATED",
      {AttachmentHeaderMatch, header="Content-Type", regexp=[[\.one]]},
    },
    Actions={
      {DoSetInfo, info="{Tracking_onenote}"},
    },
  },
  {
    Id="Tracking_exe_and_to_missed",
    Conditions={
      "TO_AND_CC_MISSED_OR_UNDISCLOSED",
      "ATTACHMENT_EXECUTABLE_FILE_IN_ARCHIVE",
    },
    Actions={
      {DoSetInfo, info="{Tracking_exe_and_to_missed}"},
    },
  },
  {
    Id="Tracking_img_src_data",
    Conditions={
      {check.body_size, max=1000000},
      {check.frame_count, min=1},
      {TagsAttributeMatch, tag="img", regexp=[[^\s*+data:image]], attribute="src"},
    },
    Actions={
      {DoSetInfo, info="{Tracking_img_src_data}"},
    },
  },
  {
    Id="Track_M17759",
    Conditions={
      {check.body_size, max=300000, min=20000},
      {check.uniq_non_av_urls, max=3},
      {BodyMatch, where="body", regexp=[[(?i)</pre>\s*+</body>\s*+</html>\s*+$]]},
    },
    Actions={
      {DoSetInfo, info="{Headers: Track_M17759}"},
    },
  },
  {
    Id="Tracking_strtt",
    Conditions={
      {check.body_size, max=1000},
      {check.text_size, max=100},
      {check.uniq_non_av_urls, value=0},
      "CONTENT_TYPE_CHARSET_KOI8_R",
      "CONTENT_TYPE_ENCODING_BASE64",
      "FROM_FORMAL_NAME_IN_EMAIL",
      "HEADERS_NOT_IN_REPLY",
      {BodyMatch, where="body", regexp=[[(?i)body bgcolor="#ffffff"]]},
      "TEXT_SINGLE_LINE",
    },
    Actions={
      {DoSetInfo, info="{Tracking_strtt}"},
    },
  },
  {
    Id="Std_Precedance_header",
    Conditions={
      {check.body_size, max=600000},
      {check.text_size, max=10000},
      {check.msg_urls, max=30},
      {HasHeader, header="Precedance"},
    },
    Actions={
      {DoSetInfo, info="{Std_Precedance_header}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="Std_Charset_utf_b64",
    Conditions={
      "CONTENT_HTML",
      {HeaderMatch, header="Content-Type", regexp=[[(?i)charset="UTF-8-Base64"]]},
    },
    Actions={
      {DoSetInfo, info="{Std_Charset_utf_b64}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="Tracking_all_Bitcoin",
    Conditions={
      {check.body_size, max=1000000},
      {Any,
      bb={{CategoryMatch, category="Content/Other/Bitcoin"}},
      text={"TEXT_BTC_ADDRESS",{check.att_number, min=1}},
    },
    },
    Actions={
      {DoSetInfo, info="{Tracking_all_Bitcoin}"},
    },
  },
  {
    Id="Tracking_invoice_free_dom",
    Conditions={
      {CategoryMatch, category="Content/AttachmentTypes/General/Invoice"},
      {Any,
      from={"FROM_FREE_DOMAIN_URL"},
      url1={"URLS_FREE_DOMAIN_URL"},
      url2={{check.uniq_non_av_urls, value=1},"URLS_PROB_PHISHING"},
      reply={"REPLY_TO_FREE_DOMAIN_URL"},
    },
    },
    Actions={
      {DoSetInfo, info="{Tracking_invoice_free_dom}"},
    },
  },
  {
    Id="Tracking_php_localhost",
    Conditions={
      "MSGID_LOCALHOST_LOCALDOMAIN",
      "MSGID_HEXADECIMAL_32_LOWCAPS",
      "MAILER_PHP",
      {check.second_level_domains, value=emlvalue.from_second_level_domain, negative=true},
    },
    Actions={
      {DoSetInfo, info="{Tracking_php_localhost}"},
    },
  },
  {
    Id="Track_M15309",
    Conditions={
      {check.uniq_non_av_urls, max=3, min=1},
      {check.second_level_domains, value=emlvalue.from_domain, negative=true},
      {BodyMatch, where="urls", regexp=[=[[a-z\d\.]*+#[a-z\d\.]++@[^/]++$]=]},
    },
    Actions={
      {DoSetInfo, info="{Track_M15309}"},
    },
  },
  {
    Id="Track_M15970",
    Conditions={
      "MAILER_MISSED",
      {HeaderMatch, header="Message-ID", regexp=[[<[a-f\d]++_[a-f\d]++@]]},
      {check.second_level_domains, value=emlvalue.from_second_level_domain, negative=true},
    },
    Actions={
      {DoSetInfo, info="{Track_M15970}"},
    },
  },
  {
    Id="Track_M15309_p",
    Conditions={
      {HeaderMatch, header="Content Type", regexp="text/plain", negative=true},
      {BodyMatch, where="urls", regexp=[[firebasestorage\.googleapis\.com/]]},
      {Any,
      fr={"FROM_OTHER_MAIL_DOMAIN_USED_AS_NAME"},
      sg={"TEMPLATE_SENDGRID_EMAIL_SERVICE_PATTERN"},
      bb1={{CategoryMatch, category="Content/AttachmentTypes/General/Invoice"}},
      bb2={"CATEGORY_VOICE_MESSAGE"},
      bb3={"CATEGORY_EMAIL_NOTIFICATION"},
      fr0={"FROM_LIGHT_STD_REAL_NAME"},
      fr1={"FROM_FORMAL_NAME_IN_EMAIL"},
      fr2={"FROM_DIFFERENT_KNOWN"},
      fr3={"FROM_HAS_MIXED_LETTERS"},
      fr4={"FROM_MAIL_FREE_HOSTING"},
      fr5={"FROM_WEIRD_SYMBOLS"},
      fr6={"FROM_NEW_DOMAIN_AVERAGE"},
      rep={"HEADERS_DOMAIN_FROM_NOT_MATCHES_DOMAIN_REPLY_TO"},
    },
    },
    Actions={
      {DoSetInfo, info="{Track_M15309_p}"},
      {DoRateAdd, value=30},
    },
  },
  {
    Id="Track_M17020",
    Conditions={
      {check.body_size, max=30000},
      {check.uniq_non_av_urls, max=8, min=1},
      "MAILER_MICROSOFT",
      {Any,
      msg1={"MSGID_MISSED_OR_DATE_HEX32"},
      msg2={"MSGID_ANOTHER_DATE"},
    },
      {Any,
      bb1={{CategoryMatch, category="Content/AttachmentTypes/General/Invoice"}},
      bb2={"CATEGORY_EMAIL_NOTIFICATION"},
      bb3={{CategoryMatch, category="Content/Phishing/General/Banks/Portuguese"}},
    },
      {check.second_level_domains, value=emlvalue.from_second_level_domain, negative=true},
    },
    Actions={
      {DoSetInfo, info="{Track_M17020}"},
    },
  },
  {
    Id="Track_M17021",
    Conditions={
      {HeaderMatch, header="Message-ID", regexp=[[^\s*+<\d{11}[A-F\d]{13}[\$_-][A-F\d]{10}@]]},
      {Any,
      c1={{HeaderMatch, header="Content-Type", regexp=[[boundary="(?:[^"]{34,35}|[^"]{41})"]]}},
      c2={"CONTENT_TEXT_PLAIN_OR_HTML"},
    },
      {check.second_level_domains, value=emlvalue.from_second_level_domain, negative=true},
    },
    Actions={
      {DoSetInfo, info="{Track_M17021}"},
    },
  },
  {
    Id="Tracking_arrow_text",
    Conditions={
      {check.text_size, max=1000},
      {BodyMatch, where="text", regexp=[=[[^>]\s*+>{2,}\s*+(?:[^>]|$)]=]},
    },
    Actions={
      {DoSetInfo, info="{Tracking_arrow_text}"},
    },
  },
  {
    Id="Track_SCP",
    Conditions={
      {check.uniq_non_av_urls, min=1},
      {CategoryMatch, category="Content/LGS/Es"},
      {Any,
      fc={{HeaderMatch, header="From", regexp=[[(?i)\bCorreos\b]]}},
      sc={{HeaderMatch, header="Subject", regexp=[[(?i)\bCORREOS\b]]}},
    },
      {Any,
      dkim={{HeaderMatch, header="DKIM-Signature", regexp=[[correos\.es]], negative=true}},
      from={{check.smtp_from, regexp=[[\S]]},{check.smtp_from, substr=emlvalue.from_second_level_domain, caseless=true, negative=true}},
    },
    },
    Actions={
      {DoSetInfo, info="{Track_SCP}"},
    },
  },
  {
    Id="Track_fdu",
    Conditions={
      {check.body_size, max=20000},
      {check.msg_urls, min=1},
      {HeaderMatch, header="From", regexp=[[@[^\.]++\.freshdesk\.com]]},
      {BodyMatch, where="urls", regexp=[[freshdesk\.com]], negative=true},
      {Any,
      one={{check.uniq_non_av_urls, value=1}},
      same={{UrlsSameDomain, negative=true}},
    },
    },
    Actions={
      {DoSetInfo, info="{Track_fdu}"},
    },
  },
  {
    Id="Tracking_uf_ne_domains",
    Conditions={
      {check.uniq_non_av_urls, min=1},
      {HasHeader, header="From"},
      {HeaderMatch, header="From", regexp=[[^\s*+<?\s*+>?\s*+$]], negative=true},
      {check.second_level_domains, value=emlvalue.from_second_level_domain, negative=true},
    },
    Actions={
      {DoSetInfo, info="{Tracking_uf_ne_domains}"},
    },
  },
  {
    Id="Tracking_attach_html_add",
    Conditions={
      {AttachmentHeaderMatch, header="Content-Disposition", regexp=[[(?i)\.(?:xls|rtf|rar|doc|pdf|zip)[\da-z ]*+\.html?"?\s*+$]]},
    },
    Actions={
      {DoSetInfo, info="{Tracking_attach_html_add}"},
    },
  },
  {
    Id="Tracking_msgdig_su",
    Conditions={
      {HeaderMatch, header="Message-ID", regexp=[[@[A-Za-z]++\d++\.]]},
      {Any,
      f1={{HeaderMatch, header="Subject", regexp=[[\x{2705}]]}},
      f2={{HeaderMatch, header="From", regexp=[[\x{2705}]]}},
    },
    },
    Actions={
      {DoSetInfo, info="{Tracking_msgdig_su}"},
    },
  },
  {
    Id="Tracking_es_p_mes",
    Conditions={
      {HeaderMatch, header="Content-Type", regexp=[[(?i)^\s*multipart/report;]], negative=true},
      {HasHeader, header="From"},
      {HasHeader, header="To"},
      {check.from_second_level_domain, value=emlvalue.to_second_level_domain, negative=true},
      {check.second_level_domains, value=emlvalue.from_second_level_domain, negative=true},
      {HeaderMatch, header="Message-Id", regexp=[[<20[012]\d{8,}\.[A-Za-z\d]++@[A-Za-z]++\d++\.]]},
      "MAILER_MISSED",
    },
    Actions={
      {DoSetInfo, info="{Tracking_es_p_mes}"},
    },
  },
  {
    Id="Std_nf_img",
    Conditions={
      {check.uniq_non_av_urls, min=2},
      {check.second_level_domains, value=emlvalue.from_second_level_domain, negative=true},
      {HeaderMatch, header="From", regexp=[=[[@\.]netflix\.com>]=], negative=true},
      {BodyMatch, where="urls", regexp=[[https?://(?:cdn\.nflximg\.|assets\.nflxext\.)com/us/email/[^\.]++\.png$|(?i)Netflix(?:_\d++)?[_-]logo\.(?:svg|png)]]},
      {CheckUrlsCount, all=true, regexp="^mailto:|(?:jpe?g|png|bmp|gif|png)$", negative=true},
      {Any,
      url1={{BodyMatch, where="urls", regexp=[[https?://(?:[a-z\d]++\.){0,3}(?!netflix\.|nflximg\.)[a-z]{2}[a-z]*+(?:\.[a-z]{2,3}){1,2}/]]}},
      url2={"CATEGORY_URLS_SHORT_URL_SERVICE"},
    },
    },
    Actions={
      {DoSetInfo, info="{Std_nf_img}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="Track_M17138",
    Conditions={
      {check.body_size, max=1500000},
      {check.uniq_non_av_urls, min=2},
      "MAILER_MISSED",
      "REPLY_TO_MISSED",
      {CheckUrlsCount, min=1, regexp=[[\.(?:jpe?g|png|bmp|gif|svg)$]]},
      {HeaderMatch, header="From", regexp=[[(?i)\bvivo\b]]},
      {HeaderMatch, header="Message-ID", regexp=[[(?i)\bvivo\b]], negative=true},
      {HeaderMatch, header="DKIM-Signature", regexp=[[(?i)\bvivo\b]], negative=true},
      {check.second_level_domains, value=emlvalue.from_second_level_domain, negative=true},
    },
    Actions={
      {DoSetInfo, info="{Track_M17138}"},
    },
  },
  {
    Id="Tracking_img_url",
    Conditions={
      {check.uniq_non_av_urls, max=3, min=2},
      {check.second_level_domains, value=emlvalue.from_second_level_domain, negative=true},
      {UrlsSameDomain, negative=true},
      {CheckUrlsCount, value=1, regexp=[[(?i)\.(?:jpe?g|png|bmp|gif|svg)$]]},
      {CheckUrlsCount, all=true, regexp="^http"},
      {BodyMatch, where="urls", regexp=[[^https://fonts\.googleapis\.com/]], negative=true},
      {Any,
      url={"URLS_IMAGE_HOSTING"},
      from={"FROM_DIFFERENT_KNOWN"},
      ctype={{HeaderMatch, header="Content-Type", regexp=[[(?i)^\s*multipart/report;]], negative=true}},
    },
    },
    Actions={
      {DoSetInfo, info="{Tracking_img_url}"},
    },
  },
  {
    Id="Tracking_frk_ud",
    Conditions={
      {check.uniq_non_av_urls, min=1},
      {CheckUrlsCount, min=1, regexp="^http"},
      {check.second_level_domains, value=emlvalue.from_second_level_domain, negative=true},
      {Any,
      u1={"FROM_DIFFERENT_KNOWN"},
      u2={"FROM_BANKS_WO_CORRECT_DKIM"},
    },
      {Any,
      u1={{BodyMatch, where="urls", regexp="^https?://[^/]++//"}},
      u2={{BodyMatch, where="urls", regexp="/-++/"}},
      u3={{BodyMatch, where="urls", regexp="https?://https?:"}},
      u4={{BodyMatch, where="urls", regexp="https?:///"}},
    },
    },
    Actions={
      {DoSetInfo, info="{Tracking_frk_ud}"},
    },
  },
  {
    Id="Track_E23258a",
    Conditions={
      {check.text_size, max=5000},
      {check.msg_urls, max=3, min=1},
      "CONTENT_HTML",
      {check.second_level_domains, value=emlvalue.from_second_level_domain, negative=true},
      {BodyMatch, where="text", regexp=[[\x{a9}]]},
    },
    Actions={
      {DoSetInfo, info="{Track_E23258a}"},
    },
  },
  {
    Id="Tracking_sdcf",
    Conditions={
      {check.uniq_non_av_urls, min=1},
      {HeaderMatch, header="From", regexp=[[(?i)(?:Servicio|soporte|servidor)\s*+(?:\W|de\s*+)correo|correo\s*+web|Atenci.n\s*+al\s*+Cliente|Facturaci.n|soporte\Waviso]]},
      {HeaderMatch, header="From", regexp="@serviciodecorreo.es>", negative=true},
    },
    Actions={
      {DoSetInfo, info="{Tracking_sdcf}"},
    },
  },
  {
    Id="Tracking_dfsp",
    Conditions={
      {HeaderMatch, header="From", regexp=[[\d{2,}\s*+<[A-Za-z]++\d++@[A-Za-z]++\d]]},
    },
    Actions={
      {DoSetInfo, info="{Headers: Tracking_dfsp}"},
    },
  },
  {
    Id="Track_M18658",
    Conditions={
      {check.uniq_non_av_urls, max=3, min=1},
      {CategoryMatch, category="Content/LGS/De"},
      {check.second_level_domains, value=emlvalue.from_second_level_domain, negative=true},
      {Any,
      url1={{BodyMatch, where="urls", regexp=[[http://(?:(?![a-z]++\.)\w++\.|[a-z]{1,2}\.)[a-z-]++\d*+\.[a-z]++$]]}},
      url2={{UrlsSameDomain},{BodyMatch, where="urls", regexp=[[http://www\.[^/]++$]]},{CheckUrlsCount, all=true, regexp="http://[^/]++$"}},
    },
    },
    Actions={
      {DoSetInfo, info="{Track_M18658}"},
    },
  },
  {
    Id="Tracking_fmhmt",
    Conditions={
      {check.body_size, max=20000000},
      {check.text_size, max=15000},
      "HEADERS_NOT_LIST",
      "FROM_MAIL_FREE_HOSTING",
      {HeaderMatch, header="To", regexp=".{998}"},
    },
    Actions={
      {DoSetInfo, info="{Tracking_fmhmt}"},
    },
  },
  {
    Id="Ombmb",
    Conditions={
      {check.uniq_non_av_urls, max=70},
      {CategoryMatch, category="Tricks/Registration"},
      {CategoryMatch, category="Tricks/ReadAttachment", negative=true},
      {CategoryMatch, category="Content/Other/Rus_orders/Order_in_subj", negative=true},
      {CategoryMatch, category="Content/Other/B2b/B2bWeak/B2bStrong", negative=true},
      {HeaderMatch, header="User-Agent", regexp="Thunderbird", negative=true},
      {HeaderMatch, header="X-Mailer", regexp="Microsoft|Redmine|SAP NetWeaver|Event System|1C:Enterprise", negative=true},
      {check.from_second_level_domain, value=emlvalue.to_second_level_domain, negative=true},
      {FromList, list="known_banks", negative=true},
      {FromList, list="known_companies", negative=true},
      {FromList, list="mail_top_notspam", negative=true},
      {AttachmentHeaderMatch, header="Content-Disposition", regexp=[[\.txt|attachment;]], negative=true},
      {AttachmentHeaderMatch, header="Content-Type", regexp=[[(?i)application/(?:pdf|zip|msword|(?:x-)?msexcel|vnd\.ms-excel|vnd\.ms-word|vnd\.ms-powerpoint|vnd\.(?:[\w-]++\.)?opendocument\.text|vnd\.ms-access|msword doc|rtf|x-msword|vnd\.openxmlformats-officedocument)|message/rfc|name="?(?:[^.]++\.)++(7z|bzip2|b1|pk2|js|vbs|bat|scr|wsf|jar|exe|com|cmd|pif|ace|cab|docm|g?zip|rar|tar(?:-gz)|ace|pdf|cmd|dat|(?:doc|xls)[xm]?|x?html?|xml|txt|bin|cbr|deb|gz|one|pak|ppt|spl|tgz|xar|zipx|css|xps|iso|rtf|csv|odt|ics|psw|xll)"?\s*+(?:;|$)]], negative=true},
      {HeaderMatch, header="Subject", regexp=[[(?i)(?:^[\s\x{FEFF}]*+|\][\s\x{FEFF}]*+|\*{3}[\s\x{FEFF}]*+)(?:R[ev]\s*+[\[:]|Fwd?\s*+:)]], negative=true},
      {FromList, list="listlinking_exception_from", negative=true},
      {UrlsList, list="listlinking_exception_urls", negative=true},
      {HeaderMatch, header="List-Unsubscribe", regexp="/daily/", negative=true},
      {CheckUrlsCount, all=true, regexp=[[(?i)\bmedia-amazon\.com|https?://[^\./]++/|https?://adfs\.]], negative=true},
      {HasHeader, header="List-Subscribe", negative=true},
      {HasHeader, header="List-Post", negative=true},
    },
    Actions={
      {DoSetInfo, info="{ListLinking_1}"},
      {DoSetListLinking},
      {DoRateAdd, value=0},
    },
  },
  {
    Id="Ombmb_gd",
    Conditions={
      {Any,
      bb={{CategoryMatch, category="Tricks/Registration"}},
      fr={{HeaderMatch, header="From", regexp="@(?:subscription|update|service)"}},
      txt={{BodyMatch, where="text", regexp="GovDelivery Communications Cloud"}},
    },
      {check.uniq_non_av_urls, min=8},
      "CONTENT_ALTERNATIVE",
      "MAILER_MISSED",
      {HeaderMatch, header="Subject", regexp=[[(?i)(?:^[\s\x{FEFF}]*+|\][\s\x{FEFF}]*+|\*{3}[\s\x{FEFF}]*+)(?:R[ev]\s*+[\[:]|Fwd?\s*+:)]], negative=true},
      {HeaderMatch, header="From", regexp=[[\.gov]]},
      {HeaderMatch, header="Message-ID", regexp=[[<\d++\.\d++@]]},
      {BodyMatch, where="urls", regexp=[[\.govdelivery\.com\b|\blnks\.gd\b]]},
      {HeaderMatch, header="Errors-To", regexp=[[\.gov]]},
      "BODY_LOADABLE_IMAGE_URLS",
    },
    Actions={
      {DoSetInfo, info="{ListLinking_1}"},
      {DoSetListLinking},
      {DoRateAdd, value=0},
    },
  },
  {
    Id="list_linking_eternal",
    Conditions={
      {HeaderMatch, header="Subject", regexp="^ f04ebe728609450d80b18c73c01cdf05$"},
    },
    Actions={
      {DoSetInfo, info="{list_linking_eternal}"},
      {DoSetListLinking},
      {DoRateAdd, value=0},
    },
  },
  {
    Id="Track_E26662",
    Conditions={
      {HeaderMatch, header="Content-Type", regexp=[[boundary="--==_mimepart_]]},
      {Any,
      fr1={"FROM_DIGITAL"},
      fr2={{HeaderMatch, header="From", regexp=[[\d{2,}[A-Za-z]*+\s*+<[A-Za-z\d]++@(?:\d++\.)?[A-Za-z]++\d|<[A-Za-z\.]++\d++@[A-Za-z]++\d++\.|\d{2,}[A-Za-z]*+\s*+<[A-Za-z]++\d++@]]}},
      fr3={{HeaderMatch, header="From", regexp=[[<[a-z-]++\.?\d++@]]},{HeaderMatch, header="Subject", regexp=[[\b\d{3,}\b]]}},
    },
    },
    Actions={
      {DoSetInfo, info="{Track_E26662}"},
    },
  },
  {
    Id="Tracking_tbc_1",
    Conditions={
      {CategoryMatch, category="Content/Other/B2b/Themes"},
      {Any,
      bb1={{CategoryMatch, category="Content/Other/B2b/IfYouInterested"}},
      bb2={{CategoryMatch, category="Content/Other/B2b/ContactToDiscuss"}},
      bb3={{CategoryMatch, category="Content/ChinaFactory/WeAre"}},
      bb4={{CategoryMatch, category="Content/Special/SEO_Nightmare"}},
    },
      {CategoryMatch, category="Content/Other/B2bException", negative=true},
      {CategoryMatch, category="Tricks/Registration", negative=true},
      {FromList, list="mail_top_notspam", negative=true},
      {check.from_second_level_domain, value=emlvalue.to_second_level_domain, negative=true},
      {Exception, header="From", regexp=[[(?i)\bgooglealerts\b]]},
      {Exception, header="From", regexp=[[(?i)@twitter\.com>?\s*+$]]},
      {Exception, header="From", regexp=[[(?i)@quora\.com>?\s*+$]]},
      {Exception, header="From", regexp=[[(?i)@kra\.go\.ke>?\s*+$]]},
      {Exception, header="From", regexp=[[(?i)@kontur\.ru>?\s*+$]]},
      {Exception, header="From", regexp=[[(?i)@maillist\.codeproject\.com>?\s*+$]]},
      {Exception, header="From", regexp=[[(?i)[@.]successfactors\.com(?:>|\s*+$)]]},
      {Exception, header="From", regexp=[[(?i)[@.]apple\.com(?:>|\s*+$)]]},
      {Exception, header="From", regexp=[[(?i)[@.]selabs\.uk(?:>|\s*+$)]]},
    },
    Actions={
      {DoSetInfo, info="{Tracking_tbc_1}"},
    },
  },
  {
    Id="Track_E25351",
    Conditions={
      {HeaderMatch, header="Message-ID", regexp=[[^\s*+<(?![a-f\d\.-]++@|[\d\.-]++@|\d++\.[a-z]++@)(?:[a-z\d]{6,}(?:[\.-][a-z\d]{6,})?)@]]},
      {HeaderMatch, header="Message-ID", regexp=[[^\s*+<[a-z\d\.-]{20,}@]]},
    },
    Actions={
      {DoSetInfo, info="{Track_E25351}"},
    },
  },
  {
    Id="Track_M19120",
    Conditions={
      {Any,
      u1={{BodyMatch, where="urls", regexp=[[/(?:[a-z]++)?\?[a-z]++=24t2[a-z\d]2[a-z\d]++&l[a-z]*+=\d++$]]}},
      u2={{BodyMatch, where="urls", regexp=[[/(?:[a-z]++)?\?[a-z]++=[a-z]5(?:[a-z\d]4){4}[a-z\d]++$]]}},
    },
    },
    Actions={
      {DoSetInfo, info="{Track_M19120}"},
    },
  },
  {
    Id="Tracking_mkt_prb",
    Conditions={
      {Any,
      akna={"TEMPLATE_AKNA_MARKETER"},
      camp={"TEMPLATE_CAMP_MARKETER_PATTERN"},
      egoi={"TEMPLATE_EGOI_MARKETER"},
      mpst={"TEMPLATE_MPST_MARKETER"},
      ypml={"TEMPLATE_YPML_MARKETER"},
      apsis={"TEMPLATE_APSIS_EMAIL_MARKETER"},
      msndr={"TEMPLATE_MSNDR_MARKETER"},
      awever={"TEMPLATE_AWEBER_MARKETER_PATTERN"},
      effnet={"TEMPLATE_EFFICIENCYNETWORK_MARKETER_PATTERN"},
      emrktg={"TEMPLATE_EMARKETING_SUITE"},
      mailup={"TEMPLATE_MAILUP_EMAIL_MARKETER_PATTERN"},
      topica={"TEMPLATE_TOPICAPLUS_PATTERN"},
      zcsend={"TEMPLATE_ZCSEND_MARKETER"},
      devmail={"TEMPLATE_DEVMAIL_MARKETER_PATTERN"},
      easysnd={"TEMPLATE_EASYSENDY_MARKETER"},
      getresp={"TEMPLATE_GETRESPONSE_MARKETER"},
      hubspot={"TEMPLATE_HUBSPOT_EMAIL_MARKETER_PATTERN"},
      infsoft={"TEMPLATE_INFUSIONSOFT_MARKETER"},
      lndcomm={"TEMPLATE_LND_COMMUNICATION_EMAIL_SERVICE"},
      madmimi={"TEMPLATE_MADMIMI_MARKETER"},
      mlsend2={"TEMPLATE_MLSEND2_EMAIL_MARKETER"},
      revotas={"TEMPLATE_REVOTAS_EMAIL_SERVICE"},
      send360={"TEMPLATE_SEND360_PATTERN"},
      sendsay={"TEMPLATE_SENDSAY_MARKETER"},
      virttrg={"TEMPLATE_VIRTUALTARGET_MARKETER"},
      xvision={"TEMPLATE_EXTRAVISION"},
      benchmkt={"TEMPLATE_BENCHMARKEMAIL_MARKETER"},
      cabestan={"TEMPLATE_CABESTAN_MARKETER"},
      campaign={"TEMPLATE_CAMPAIGNER_MARKETER_PATTERN"},
      emailvsn={"TEMPLATE_EMAILVISION_EMAIL_MARKETER"},
      emmailer={"TEMPLATE_EMMAILER_MARKETER"},
      esputnik={"TEMPLATE_ESPUTNIK_MARKETER"},
      mailigen={"TEMPLATE_MAILIGEN_MARKETER"},
      maropost={"TEMPLATE_MAROPOST_EMAIL_SERVICE"},
      msgfocus={"TEMPLATE_MSGFOCUS_EMAIL_SERVICE"},
      cheapsndr={"TEMPLATE_CHEAPSENDER_MARKETER"},
      dotmailer={"TEMPLATE_DOTMAILER_MARKETER"},
      mailrelay={"TEMPLATE_MAILRELAY_MARKETER"},
      ontraport={"TEMPLATE_ONTRAPORT_MARKETER_PATTERN"},
      rapidmail={"TEMPLATE_RAPIDMAIL_EMAIL_MARKETER_PATTERN"},
      salsalabs={"TEMPLATE_SALSALABS_EMAIL_MARKETER_PATTERN"},
      sgautores={"TEMPLATE_SGAUTORESPONDER_MARKETER"},
      silverpop={"TEMPLATE_SILVERPOP_EMAIL_MARKETER_PATTERN"},
      smartresp={"TEMPLATE_SMARTRESPONDER_EMAIL_SERVICE"},
      sparkpost={"TEMPLATE_SPARKPOST_MARKETER"},
      contactlab={"TEMPLATE_CONTACTLAB_EMAIL_MARKETER_PATTERN"},
      convertkit={"TEMPLATE_CONVERTKIT_PATTERN"},
      createsend={"TEMPLATE_CREATESEND_EMAIL_MARKETER_PATTERN"},
      mailintsub={"TEMPLATE_MAILINTERNETSUB_MARKETER"},
      mailminion={"TEMPLATE_MAILMINION_MARKETER_PATTERN"},
      masterbase={"TEMPLATE_MASTERBASE_MARKETER"},
      creverreach={"TEMPLATE_CLEVERREACH_MARKETER"},
      fromdoppler={"TEMPLATE_FROMDOPPLER_MARKETER"},
    },
    },
    Actions={
      {DoSetInfo, info="{Tracking_mkt_prb}"},
    },
  },
  {
    Id="Track_S472",
    Conditions={
      {Any,
      rcpts_to={{check.rcpts_to_count, value=1},{check.rcpts_to, list="ics_pir_emails"}},
      received={{check.received_for_email, list="ics_pir_emails"}},
    },
    },
    Actions={
      {DoSetInfo, info="{Track_S472}"},
    },
  },
  {
    Id="Track_S472a",
    Conditions={
      {HeaderMatch, header="Message-ID", regexp=[[^\s*+<20\d++-0\.\d(?:\.[a-z\d]++){2}\.0\.[a-z\d]{10}@]]},
      {HeaderMatch, header="X-Mailer", regexp=[[mail\.]]},
    },
    Actions={
      {DoSetInfo, info="{Track_S472a}"},
    },
  },
  {
    Id="Tracking_dpt",
    Conditions={
      {check.uniq_non_av_urls, min=1},
      {check.text_size, max=10000},
      {BodyMatch, where="text", regexp=[[(?)©\s*+202[56]\b]]},
    },
    Actions={
      {DoSetInfo, info="{Tracking_dpt}"},
    },
  },
  {
    Id="Track_M13409",
    Conditions={
      {check.body_size, max=500000, min=3000},
      {check.text_size, max=40000, min=1000},
      {check.uniq_non_av_urls, max=1},
      {Any,
      bb1={{CategoryMatch, category="Tricks/PhoneICQ/DistortedPhone"}},
      bb2={{CategoryMatch, category="Tricks/PhoneICQ/PhonePrefix"}},
      bb3={"CATEGORY_MONEY_AVG"},
    },
      {Any,
      msgid={{HeaderMatch, header="Message-ID", regexp=[[<\d++\.\d++@|<[A-F0-9]{32}@]]}},
      msgid2={"MSGID_LOWHEX_8_4_4_4_12"},
    },
      "HEADERS_NOT_IN_REPLY",
      {HeaderMatch, header="Message-ID", regexp=[[@(?![\d\.]++>)[A-Z\d\.]++>|\bmail\.ru\b|\brambler\.ru\b]]},
      {check.from_second_level_domain, value=emlvalue.to_second_level_domain, negative=true},
      {check.second_level_domains, substr=emlvalue.from_second_level_domain, negative=true},
      {CheckUrlsCount, all=true, regexp="^mailto:"},
    },
    Actions={
      {DoSetInfo, info="{Track_M13409}"},
    },
  },
  {
    Id="Tracking_niece_cat",
    Conditions={
      {Any,
      dis={{CategoryMatch, category="Content/Other/Rus_donations/Disease"}},
      rel={{CategoryMatch, category="Content/Other/Rus_donations/Relatives"}},
    },
      "FROM_MAIL_FREE_HOSTING",
    },
    Actions={
      {DoSetInfo, info="{Tracking_niece_cat}"},
    },
  },
  {
    Id="Track_14312",
    Conditions={
      {check.body_size, min=1000},
      {check.text_size, max=30000},
      {check.uniq_non_av_urls, min=1},
      {Any,
      bb={{CategoryMatch, category="Content/Other/Rus_donations/Relatives"}},
      su={"SUBJECT_RUS_LETTER"},
      bb2={{CategoryMatch, category="Content/Other/Rus_donations/Disease"}},
      su2={"SUBJECT_WITH_FWD_OR_RE"},
    },
      "FROM_MAIL_FREE_HOSTING",
      {BodyMatch, where="urls", regexp=[[https?://xn---|\btelegram\b|telesco\.pe|\bт\.click|\btx?\.me/|\btelega\.one/|t?e?legra\.+ph|t?graph\.+(?:org|io)|rentry\.co|l\.?ink|\.bio|\.blogspot(?:\.[a-z]++){1,2}(?:$|/)|/f-rkn\.com/|\btlgrm\.|\.html?(?:$|#)|https://[^/]++/s/.{5,30}$]]},
      {FromList, list="niece_exceptions_from", negative=true},
      {HeaderMatchList, list="niece_exceptions_to", header="To", negative=true},
      {UrlsList, list="niece_exceptions_urls", negative=true},
    },
    Actions={
      {DoSetInfo, info="{Track_14312}"},
    },
  },
  {
    Id="Track_14312a",
    Conditions={
      {check.uniq_non_av_urls, min=1},
      "FROM_MAIL_FREE_HOSTING",
      {BodyMatch, where="urls", regexp=[[\btelegram\b|telesco\.pe|\bт\.click|\btx?\.me/|\btelega\.|t?e?legra\.+ph|t?graph\.+(?:org|io)|rentry\.co|l\.?ink|\.bio|\btlgrm\.]]},
      {BodyMatch, where="urls", regexp="/s/"},
      {FromList, list="niece_exceptions_from", negative=true},
      {HeaderMatchList, list="niece_exceptions_to", header="To", negative=true},
      {UrlsList, list="niece_exceptions_urls", negative=true},
    },
    Actions={
      {DoSetInfo, info="{Track_14312a}"},
    },
  },
  {
    Id="Track_14312v",
    Conditions={
      {check.uniq_non_av_urls, min=1},
      "FROM_MAIL_FREE_HOSTING",
      {AttachmentHeaderMatch, header="Content-Disposition", regexp="telegram"},
    },
    Actions={
      {DoSetInfo, info="{Track_14312v}"},
    },
  },
  {
    Id="Track_E26695",
    Conditions={
      {check.uniq_non_av_urls, min=1},
      {Any,
      m1={"MAILER_MAILRU_WEB"},
      m2={{HeaderMatch, header="Message-ID", regexp=[[@[a-z]\d++\.i\.mail\.ru>]]}},
    },
      "FROM_MAIL_FREE_HOSTING",
      {BodyMatch, where="urls", regexp=[[\btelegram\.[a-z]++/s/|telesco\.pe|\bт\.click|\bt\.me/s/|https?://t\.me/[^/]++/\d++$|\btx\.me/s/|\btelega\.one/|www\.t\.me/|www\.tx\.me.|t?e?legra\.+ph|t?graph\.+(?:org|io)|rentry\.co|\.blogspot(?:\.[a-z]++){1,2}(?:$|/)|\btlgrm\.]]},
      {FromList, list="niece_exceptions_from", negative=true},
      {HeaderMatchList, list="niece_exceptions_to", header="To", negative=true},
      {UrlsList, list="niece_exceptions_urls", negative=true},
    },
    Actions={
      {DoSetInfo, info="{Track_E26695}"},
    },
  },
  {
    Id="Tracking_cit",
    Conditions={
      {HeaderMatch, header="To", regexp="(?i)^Cc:"},
    },
    Actions={
      {DoSetInfo, info="{Tracking_cit}"},
    },
  },
  {
    Id="Tracking_rsma",
    Conditions={
      {HeaderMatch, header="Received", regexp=[[helo=smtpclient\.apple\)\s++by]]},
    },
    Actions={
      {DoSetInfo, info="{Tracking_rsma}"},
    },
  },
  {
    Id="Tracking_nbf",
    Conditions={
      {check.text_size, max=15000},
      "FROM_MAIL_FREE_HOSTING",
      {BodyMatch, where="body", regexp=[[<span style="font-size:\s*+0(?:\.0\d++)?px\b]]},
    },
    Actions={
      {DoSetInfo, info="{Tracking_nbf}"},
    },
  },
  {
    Id="Tracking_zip_mon",
    Conditions={
      {AttachmentHeaderMatch, header="Content-Disposition", regexp="на сентябрь"},
      "ATTACHMENT_CONTENT_TYPE_ZIP",
    },
    Actions={
      {DoSetInfo, info="{Tracking_zip_mon}"},
    },
  },
  {
    Id="Tracking_lfr",
    Conditions={
      {HeaderMatch, header="From", regexp=".{100}"},
    },
    Actions={
      {DoSetInfo, info="{Tracking_lfr}"},
    },
  },
  {
    Id="Tracking_smfm",
    Conditions={
      {Any,
      fe={"FROM_EMOJI"},
      se={"SUBJECT_EMOJI"},
    },
    },
    Actions={
      {DoSetInfo, info="{Tracking_smfm}"},
    },
  },
  {
    Id="Tracking_btc_blackmail",
    Conditions={
      {check.body_size, max=500000, min=1000},
      {check.text_size, max=20000, min=500},
      {check.uniq_non_av_urls, max=4},
      {Any,
      cr1={{CategoryMatch, category="Content/Other/Bitcoin/Blackmail"}},
      cr2={{CategoryMatch, category="Test/Crypto/Intro"}},
      cr3={{CategoryMatch, category="Test/Crypto/Evidence"}},
      cr4={{CategoryMatch, category="Test/Crypto/Threat"}},
    },
      "TEXT_BTC_ADDRESS",
    },
    Actions={
      {DoSetInfo, info="{Tracking_btc_blackmail}"},
    },
  },
  {
    Id="Tracking_btc_obfus_one",
    Conditions={
      {check.body_size, max=500000, min=1000},
      {check.text_size, max=20000, min=500},
      {check.uniq_non_av_urls, max=4},
      "TEXT_BTC_OBFUSCATED",
    },
    Actions={
      {DoSetInfo, info="{Tracking_btc_obfus_one}"},
    },
  },
  {
    Id="Tracking_conflict_shurl",
    Conditions={
      {check.text_size, max=20000},
      {check.uniq_non_av_urls, max=4},
      {CategoryMatch, category="Content/Conflict/General"},
      "CATEGORY_URLS_SHORT_URLS_UNION",
    },
    Actions={
      {DoSetInfo, info="{Tracking_conflict_shurl}"},
    },
  },
  {
    Id="Tracking_cn_this_is",
    Conditions={
      {BodySize, max=200000},
      {TextSize, max=10000},
      {check.msg_urls, max=12},
      "FROM_MAIL_FREE_HOSTING",
      {BodyMatch, where="text", regexp=[[^.{0,20}(?:[Tt]his is|[Ii] am|[Ii]'m) (?:[A-Z][a-z]++\s+[A-Z][a-z]++|[A-Z][a-z]++|[a-z]++) from ]]},
      {BodyMatch, where="text", regexp="[Tt]his is really from", negative=true},
    },
    Actions={
      {DoSetInfo, info="{Tracking_cn_this_is}"},
    },
  },
  {
    Id="Tracking_nonpopular_shorts_hashed",
    Conditions={
      {check.body_size, max=50000, min=20},
      {check.text_size, max=5000, min=20},
      {check.msg_urls, max=5, min=1},
      {CheckUrlsCount, min=1, regexp=[=[^(?i)(?:www\.|https?://)[\w.-]++/[a-z\d]++[?#]]=]},
      "URLS_SHORT_URL_SERVICE",
      {Exception, header="From", regexp=[[(?i)[@.](?:pos\.gosuslugi\.ru|kaspersky\.com|mespas\.com|spamcop\.net|rumahweb\.com|uber\.com)>]]},
      {BodyMatch, where="urls", regexp=[[https://we\.tl|https://lnkd\.in/[A-Za-z\d]+$|https://fonts\.googleapis\.com/css\?]], negative=true},
    },
    Actions={
      {DoSetInfo, info="{Tracking_nonpopular_shorts_hashed}"},
    },
  },
  {
    Id="Tracking_img_host_and_shurl",
    Conditions={
      {check.body_size, max=400000, min=100},
      {check.uniq_non_av_urls, max=20, min=1},
      "CATEGORY_URLS_IMAGE_HOSTING",
      {Any,
      url0={"CATEGORY_URLS_SHORT_URLS_UNION"},
      url2={"CATEGORY_URLS_AVG_FREE_CLOUD_HOSTING"},
    },
      {Exception, header="From", regexp=[[(?i)[@.](?:1c\.kz|mlg\.ru|zoom\.us|uber\.com|oracle\.com|daraz\.com\.np|sorocaba\.sp\.gov\.br|beeline\.ru|gosuslugi\.ru|smart-consulting\.ru|tatneft\.)]]},
      {Exception, header="X-Mailer", regexp="Mailchimp Mailer"},
      {BodyMatch, where="urls", regexp=[[^https://(?:t\.me/|we\.tl/t|wa\.me/|[a-z\d]+\.fss\.ru/)]], negative=true},
    },
    Actions={
      {DoSetInfo, info="{Tracking_img_host_and_shurl}"},
    },
  },
  {
    Id="Tracking_Weird_From_and_Subj",
    Conditions={
      "FROM_AMSPAM_SYMBOLS",
      "SUBJECT_AMSPAM_SYMBOLS",
      {HeadersList, list="charset_jp", negative=true},
      {HeaderMatch, header="From", regexp=[=[[@.]jp[.>]|(?:mufg\.postub\.com|\.jp|\.lv|\.vn)>?\s*+$]=], negative=true},
    },
    Actions={
      {DoSetInfo, info="{Tracking_Weird_From_and_Subj}"},
    },
  },
  {
    Id="Tracking_suspicious_text_beginning_v2",
    Conditions={
      {check.body_size, max=500000, min=10},
      {BodyMatch, where="text", regexp=[[^(?i)\{(?:t++p++s*+:/+|[a-z\d-]++\.[a-z]++/[a-z]{2}=[a-z]{1,2}-)]]},
    },
    Actions={
      {DoSetInfo, info="{Tracking_suspicious_text_beginning_v2}"},
    },
  },
  {
    Id="Tracking_double_html",
    Conditions={
      {check.att_number, value=2},
      {AttachmentHeaderMatch, header="Content-Type", regexp=[[^(?i)\s*+text/html]], mime_part=1},
      {AttachmentHeaderMatch, header="Content-Type", regexp=[[^(?i)\s*+text/html]], mime_part=2},
      "BODY_AMSPAM_TEXT_ONLY_URLS",
    },
    Actions={
      {DoSetInfo, info="{Tracking_double_html}"},
    },
  },
  {
    Id="Tracking_Weird_TLD",
    Conditions={
      {check.body_size, max=200000},
      {check.text_size, max=20000},
      {BodyMatch, where="urls", regexp=[[^https?:/+(?:[A-Za-z\d-]++\.)+(?!\d++/|LOCAL|ONLINE|SERVER|DOMAIN|COMPANY|INTERNATIONAL)[A-Z\d]{6,}/]]},
    },
    Actions={
      {DoSetInfo, info="{Tracking_Weird_TLD}"},
    },
  },
  {
    Id="Tracking_weird_http",
    Conditions={
      {BodyMatch, where="urls", regexp="^http:/{3}/"},
    },
    Actions={
      {DoSetInfo, info="{Headers: Tracking_weird_http}"},
    },
  },
  {
    Id="Tracking_amspam_urls_three",
    Conditions={
      {check.text_size, max=5000},
      {check.msg_urls, max=10, min=3},
      "BODY_AMSPAM_TEXT_ONLY_URLS",
      {Any,
      imghost={"CATEGORY_URLS_IMAGE_HOSTING"},
      shorturl={"CATEGORY_URLS_SHORT_URLS_UNION"},
      weirdhost={"URLS_WEIRD_FREE_HOSTING"},
    },
    },
    Actions={
      {DoSetInfo, info="{Headers: Tracking_amspam_urls_three}"},
    },
  },
  {
    Id="Tracking_probscam_1",
    Conditions={
      {check.body_size, max=25000},
      {check.text_size, max=10000},
      {check.uniq_non_av_urls, max=6, min=1},
      {Any,
      bb1={{CategoryMatch, category="Tricks/Forms"}},
      bb2={{CategoryMatch, category="Tricks/Registration"}},
    },
      {Any,
      urls1={"URLS_WEIRD_FREE_HOSTING"},
      urls3={"CATEGORY_URLS_SHORT_URLS_UNION"},
    },
      {BodyMatch, where="urls", regexp=[[^https?://(?:lin\.ee/|t\.me/|wa\.me/|we\.tl/t|bit\.ly/(?:eandmoney|.*privacy|.*policy)|koronapay\.page\.link|reservations\.travelclick\.com|goo\.gl/maps/|maps\.app\.goo\.gl|www\.ahrensfelde\.de|www\.apollogulf\.com)|^www\.мультидом\.рф]], negative=true},
      {Exception, header="From", regexp=[[airtel\.com|ars\.able\.co\.jp|aitkenspencehotels\.com|bcrp\.gob\.pe|beta\.gouv\.fr|cloud\.huawei\.asia|contactcwt\.com|d360\.com|e-ticketbook\.com|hypernet\.co\.id|idg\.by|jisr\.net|\bkeka\.com|kpfu\.ru|lenovo\.com|level\.travel|multidom\.ru|questdiagnostics\.com|redcross\.or\.ke|solfi\.lu|trax\.pk|triland\.com]|unityhealth\.co\.za]]},
    },
    Actions={
      {DoSetInfo, info="{Tracking_probscam_1}"},
    },
  },
  {
    Id="Tracking_probscam_2",
    Conditions={
      {check.body_size, max=200000},
      {check.text_size, max=20000},
      {check.uniq_non_av_urls, max=6, min=1},
      {Any,
      bb1={{CategoryMatch, category="Content/Lottery"}},
      bb2={{CategoryMatch, category="Content/Casino/General"}},
      bb3={{CategoryMatch, category="Content/Other/GetMoney/General"}},
    },
      "CATEGORY_URLS_SHORT_URLS_UNION",
      {Exception, header="From", regexp=[[@tatte\.kz]]},
      {BodyMatch, where="urls", regexp=[[^https?://(?:lin\.ee/|go\.videojet\.com/|play\.google\.com/store/|smart-system\.aide\.ru/|t\.me/|wa\.me/|we\.tl/t|www\.360insights\.com)]], negative=true},
    },
    Actions={
      {DoSetInfo, info="{Tracking_probscam_2}"},
    },
  },
  {
    Id="Tracking_probscam_3",
    Conditions={
      {check.body_size, max=200000},
      {check.text_size, max=20000},
      {check.uniq_non_av_urls, max=6, min=1},
      {Any,
      bb1={{CategoryMatch, category="Content/Lottery"}},
      bb2={{CategoryMatch, category="Content/Casino/General"}},
      bb3={{CategoryMatch, category="Content/Other/GetMoney/General"}},
    },
      "CATEGORY_URLS_AVG_FREE_CLOUD_HOSTING",
    },
    Actions={
      {DoSetInfo, info="{Tracking_probscam_3}"},
    },
  },
  {
    Id="Tracking_probscam_4",
    Conditions={
      {check.body_size, max=200000},
      {check.text_size, max=10000},
      {check.uniq_non_av_urls, max=4, min=1},
      {Any,
      bb1={{CategoryMatch, category="Tricks/Forms"}},
      bb2={{CategoryMatch, category="Tricks/Registration"}},
    },
      {Any,
      bb1={{CategoryMatch, category="Content/Lottery"}},
      bb2={{CategoryMatch, category="Content/Casino/General"}},
      bb3={{CategoryMatch, category="Content/Other/GetMoney/General"}},
    },
      {Exception, header="From", regexp=[[@abuqirpet\.com|@akcept\.ru|@entelhelix-mail\.onbmc|[@.]kaspersky\.com|@keyence\.com\.sg|@tavrida\.ru|@travel-vip\.de|@stoloto\.ru|@rt\.ru|@unilever\.com|\.zendesk\.com|/etc/mailname]]},
      {BodyMatch, where="urls", regexp=[[(?i)https://(?:qonto\.com/r/|whatsapp\.com/channel/)]], negative=true},
    },
    Actions={
      {DoSetInfo, info="{Tracking_probscam_4}"},
    },
  },
  {
    Id="Tracking_probscam_5",
    Conditions={
      {check.body_size, max=15000, min=100},
      {check.text_size, max=5000, min=50},
      {check.uniq_non_av_urls, max=6, min=1},
      {check.att_number, max=2, min=1},
      "HEADERS_NOT_IN_REPLY",
      "CATEGORY_MONEY_AVG",
      {Any,
      reg={{CategoryMatch, category="Tricks/Registration"}},
      php1={"MISC_X_PHP_SCRIPT"},
      php2={"MAILER_PHP"},
      forms={{CategoryMatch, category="Tricks/Forms"}},
    },
      {Any,
      urls1={"URLS_WEIRD_FREE_HOSTING"},
      urls2={"CATEGORY_URLS_SHORT_URLS_UNION"},
      urls3={{BodyMatch, where="urls", regexp=[[https://forms\.gle/]]}},
    },
      {Exception, header="From", regexp=[[@mag2tegami\.com|@pravo\.ru|@sbershop\.ru|@tatte\.kz]]},
      {BodyMatch, where="urls", regexp=[[(?i)(?:lin\.ee/|t\.me/|wa\.me/|we\.tl/t)]], negative=true},
    },
    Actions={
      {DoSetInfo, info="{Headers: Tracking_probscam_5}"},
    },
  },
  {
    Id="Tracking_probscam_6",
    Conditions={
      {check.body_size, max=15000, min=100},
      {check.text_size, max=5000, min=50},
      {check.uniq_non_av_urls, max=5, min=1},
      {check.att_number, max=2, min=1},
      {Any,
      sub1={"SUBJECT_MONEY_ENG"},
      sub2={"SUBJECT_MONEY_RU"},
      sub3={"SUBJECT_MONEY_OR_NUMBER"},
    },
      {Any,
      urls1={"URLS_WEIRD_FREE_HOSTING"},
      urls2={"CATEGORY_URLS_SHORT_URLS_UNION"},
    },
      {Exception, header="From", regexp=[[atlassian\.com|@aimsio\.com|@dnevnik\.ru|@empacor\.com|@level\.travel|@sms\.ru|@speedlogicpty\.com]]},
      {BodyMatch, where="urls", regexp=[[(?i)https://t\.me/]], negative=true},
    },
    Actions={
      {DoSetInfo, info="{Headers: Tracking_probscam_6}"},
    },
  },
  {
    Id="Tracking_probscam_7",
    Conditions={
      {check.text_size, max=1500},
      {check.uniq_non_av_urls, max=4, min=1},
      {Any,
      bb={{CategoryMatch, category="Content/Casino/General"}},
      sub1={"SUBJECT_MONEY_ENG"},
      sub2={"SUBJECT_MONEY_RU"},
    },
      "ATTACHMENT_PDF_WITH_URL",
      {check.pdf_urls, count=true, value=1},
      {check.pdf_urls, regexp=[[(?i)(?:https?://|www\.)(?:[A-Za-z0-9-]{1,30}\.++){1,2}[a-z]{2,5}/{1,2}\??\w{1,11}/?$]]},
      {Exception, header="From", regexp=[[@alfabank\.ru|@beeline\.ru|@biz-uchet\.ru|@kontur\.ru|@nix\.ru|@reloadly\.com|@yoomoney\.ru]]},
    },
    Actions={
      {DoSetInfo, info="{Headers: Tracking_probscam_7}"},
    },
  },
  {
    Id="Tracking_probscam_8",
    Conditions={
      {check.body_size, max=1000000},
      {check.text_size, max=25000},
      {check.uniq_non_av_urls, max=4},
      {FromList, list="tinkoff_emails", negative=true},
      {Any,
      tin0={{HeaderMatch, header="from", regexp=[[(?:[ТтTt][ИиIiUu][НнHNn][Ььb]?[KkКк][ОоOo0][BВвФфFfVv]|[^A-Za-zА-Яа-я][ТтTt][\s.-]?[BbБб][AaАа][HhНн][KkКк])]]}},
      tin1={{HeaderMatch, header="subject", regexp=[[(?:ТтTt][ИиIiUu][НнHNn][Ььb]?[KkКк][ОоOo0][BВвФфFfVv]|ТтTt][\s.-]?[BbБб][AaАа][HhНн][KkКк])]]}},
      tin2={{HeaderMatch, header="reply-to", regexp=[[(?:[ТтTt][ИиIiUu][НнHNn][Ььb]?[KkКк][ОоOo0][BВвФфFfVv]|[^A-Za-zА-Яа-я][ТтTt][\s.-]?[BbБб][AaАа][HhНн][KkКк])]]}},
      tin3={{CategoryMatch, category="Test/Tinkoff"}},
    },
      {BodyMatch, where="urls", regexp=[[https://(?!www\.)(?:[a-z]+\d+){2,}[a-z]*\.[a-z\d-]++\.ru$]]},
      {BodyMatch, where="urls", regexp=[[(?i)tinkof|t-?bank\.ru]], negative=true},
      {Exception, header="From", regexp=[[beeline\.ru|invoicebox\.ru|jump\.finance|pcg-event\.com|s7\.ru|sudrf\.ru]]},
    },
    Actions={
      {DoSetInfo, info="{Headers: Tracking_probscam_8}"},
    },
  },
  {
    Id="Tracking_probscam_10",
    Conditions={
      {check.body_size, max=250000, min=100},
      {check.uniq_non_av_urls, max=6, min=1},
      "HEADERS_NOT_IN_REPLY",
      "HEADERS_NOT_LIST",
      {BodyMatch, where="urls", regexp=[[^www\.[a-z0-9-]+\.blogspot\.[a-z.]++$|^http://(?:[a-z\d-]++\.){2,4}xyz/[a-z\d-]++$|^http://(?:[a-z]++-){1,5}\d{3}(?:\.[a-z\d-]++){2}/[a-z\d-]++$]]},
    },
    Actions={
      {DoSetInfo, info="{Headers: Tracking_probscam_10}"},
    },
  },
  {
    Id="Tracking_probscam_11",
    Conditions={
      {check.body_size, max=1000000, min=10},
      {check.text_size, max=10000, min=10},
      {check.uniq_non_av_urls, max=10},
      {HeaderMatch, header="From", regexp=[[(?i)\b[^t]{1,3}inkoff\b|\bt[^i]{1,3}nkoff\b|\bti[^n]{1,3}koff\b|\btin[^k]{1,3}off\b|\btink[^o]{1,3}ff\b|\btinko[^f]{1,3}f\b|tinkof[^f]{1,3}\b]]},
    },
    Actions={
      {DoSetInfo, info="{Headers: Tracking_probscam_11}"},
    },
  },
  {
    Id="Tracking_probscam_12",
    Conditions={
      {check.body_size, max=1000000, min=10},
      {check.text_size, max=10000, min=10},
      {check.uniq_non_av_urls, max=10},
      {HeaderMatch, header="Subject", regexp=[[(?i)\b[^t]{1,3}inkoff\b|\bt[^i]{1,3}nkoff\b|\bti[^n]{1,3}koff\b|\btin[^k]{1,3}off\b|\btink[^o]{1,3}ff\b|\btinko[^f]{1,3}f\b|tinkof[^f]{1,3}\b]]},
    },
    Actions={
      {DoSetInfo, info="{Headers: Tracking_probscam_12}"},
    },
  },
  {
    Id="Tracking_probscam_13",
    Conditions={
      {check.body_size, max=250000},
      {check.text_size, max=25000},
      {check.uniq_non_av_urls, max=10},
      "FROM_HAS_MIXED_LETTERS",
      "SUBJECT_HAS_MIXED_LETTERS",
      {Exception, header="From", regexp=[[autoeuroexpress\.by|formspro\.microsoft\.com|healthytradingreport\.com|mchat\.booking\.com|@karon\.com\.tr|@mita\.by]]},
    },
    Actions={
      {DoSetInfo, info="{Headers: Tracking_probscam_13}"},
    },
  },
  {
    Id="Tracking_probscam_14",
    Conditions={
      {check.body_size, max=250000},
      {check.text_size, max=25000},
      {check.uniq_non_av_urls, max=10},
      "FROM_HAS_MIXED_LETTERS",
      {Any,
      forms={{CategoryMatch, category="Tricks/Forms"}},
      urls2={"URLS_POP_FREE_CLOUD_HOSTING"},
      urls4={"URLS_WEIRD_FREE_HOSTING"},
      urls5={"URLS_PROB_SHORT_URL"},
    },
      "TEXT_HAS_MIXED_LETTERS",
      {Exception, header="From", regexp=[[ariba\.com|bltforum\.ru|beeline\.ru|gcore\.com|goods\.ru|google\.com|digtp\.com|megamarket\.ru|mita\.by|mossobr\.ru|natalyotvet\.ru|sibgenco\.ru|sibur\.ru|taxcom\.ru]]},
    },
    Actions={
      {DoSetInfo, info="{Headers: Tracking_probscam_14}"},
    },
  },
  {
    Id="Tracking_probscam_15",
    Conditions={
      {check.body_size, max=5000},
      {check.uniq_non_av_urls, value=1},
      "MSGID_HEADER_MESSAGEID",
      "NO_DKIM",
      {Any,
      from={"SUBJECT_RUS_LETTER"},
      subj={"FROM_RUS_LETTER"},
    },
      {BodyMatch, where="urls", regexp="http://"},
      "URLS_FROM_DIF_DOMAIN",
    },
    Actions={
      {DoSetInfo, info="{Headers: Tracking_probscam_15}"},
    },
  },
  {
    Id="Tracking_probscam_16",
    Conditions={
      {check.body_size, max=200000},
      {check.uniq_non_av_urls, value=1},
      "CONTENT_TEXT_PLAIN_OR_HTML",
      "HEADERS_NOT_IN_REPLY",
      "HEADERS_NOT_LIST",
      "MAILER_MISSED",
      "MSGID_LOWCAPS_HEX_NOT_32_28_WITH_40",
      "SUBJECT_RUS_LETTER",
      {BodyMatch, where="urls", regexp="http://"},
      "URLS_SINGLE_OR_SAME",
      "URLS_FROM_DIF_DOMAIN",
      {Any,
      seq1={{check.mime_headers_sequence, value="message-id:from:to:subject:date:content-type:content-transfer-encoding:"}},
      seq2={{check.mime_headers_sequence, value="message-id:from:to:date:content-type:content-transfer-encoding:subject:"}},
      seq3={{check.mime_headers_sequence, value="subject:message-id:from:to:date:content-type:content-transfer-encoding:"}},
      seq4={{check.mime_headers_sequence, value="message-id:from:to:subject:date:content-type:content-transfer-encoding:subject:"}},
    },
    },
    Actions={
      {DoSetInfo, info="{Headers: Tracking_probscam_16}"},
    },
  },
  {
    Id="Tracking_probscam_17",
    Conditions={
      {check.body_size, max=40000, min=1000},
      {check.uniq_non_av_urls, max=8, min=1},
      "CONTENT_HTML_WITHOUT_SEMICOLON",
      "HEADERS_NOT_IN_REPLY",
      {BodyMatch, where="urls", regexp="http://www.+/[A-Z]/$"},
    },
    Actions={
      {DoSetInfo, info="{Headers: Tracking_probscam_17}"},
    },
  },
  {
    Id="Tracking_probscam_18",
    Conditions={
      {check.body_size, max=10000000},
      {check.uniq_non_av_urls, max=20, min=1},
      {FromList, list="tinkoff_emails", negative=true},
      {UrlsList, list="tinkoff_emails", negative=true},
      {Any,
      tin0={{HeaderMatch, header="from", regexp=[[(?:[ТтTt][ИиIiUu][НнHNn][Ььb]?[KkКк][ОоOo0][BВвФфFfVv]|ТтTt][\s.-]?[BbБб][AaАа][HhНн][KkКк])]]}},
      tin1={{HeaderMatch, header="subject", regexp=[[(?:[ТтTt][ИиIiUu][НнHNn][Ььb]?[KkКк][ОоOo0][BВвФфFfVv]|ТтTt][\s.-]?[BbБб][AaАа][HhНн][KkКк])]]}},
      tin2={{HeaderMatch, header="reply-to", regexp=[[(?:[ТтTt][ИиIiUu][НнHNn][Ььb]?[KkКк][ОоOo0][BВвФфFfVv]|ТтTt][\s.-]?[BbБб][AaАа][HhНн][KkКк])]]}},
      tin3={{CategoryMatch, category="Test/Tinkoff"}},
    },
      "HEADERS_NOT_IN_REPLY",
      {Any,
      f1={{HeaderMatch, header="From", regexp=[[(?i)[@.]justclick\.live\b]]}},
      f2={{HeaderMatch, header="From", regexp=[[(?i)[@.]getcourse\.ru\b]]}},
    },
    },
    Actions={
      {DoSetInfo, info="{Headers: Tracking_probscam_18}"},
    },
  },
  {
    Id="Tracking_probscam_18a",
    Conditions={
      {check.body_size, max=100000},
      {check.uniq_non_av_urls, max=5, min=1},
      {FromList, list="tinkoff_emails", negative=true},
      {UrlsList, list="tinkoff_emails", negative=true},
      {Any,
      tin0={{HeaderMatch, header="from", regexp=[[(?:[ТтTt][ИиIiUu][НнHNn][Ььb]?[KkКк][ОоOo0][BВвФфFfVv]|ТтTt][\s.-]?[BbБб][AaАа][HhНн][KkКк])]]}},
      tin1={{HeaderMatch, header="subject", regexp=[[(?:[ТтTt][ИиIiUu][НнHNn][Ььb]?[KkКк][ОоOo0][BВвФфFfVv]|ТтTt][\s.-]?[BbБб][AaАа][HhНн][KkКк])]]}},
      tin2={{HeaderMatch, header="reply-to", regexp=[[(?:[ТтTt][ИиIiUu][НнHNn][Ььb]?[KkКк][ОоOo0][BВвФфFfVv]|ТтTt][\s.-]?[BbБб][AaАа][HhНн][KkКк])]]}},
      tin3={{CategoryMatch, category="Test/Tinkoff"}},
    },
      {BodyMatch, where="urls", regexp=[[http://(?:[a-z\d-]++\.){2}[a-z]++/(?:[a-z]++(?:\?[a-z]++)+|[a-z]{4,10})$|https?://(?:i\.ibb\.co/|clip2net\.com/s/|(?:t?e?legra\.+ph|t?graph\.+(?:org|io))/)]]},
      {CheckUrlsCount, all=true, regexp=[[(?i)biz-uchet|mailto:|aka\.ms/o0ukef|www\.|/y?mail$]], negative=true},
      {Exception, header="From", regexp=[[@(ixcdesk\.ru|sibur\.ru)]]},
    },
    Actions={
      {DoSetInfo, info="{Headers: Tracking_probscam_18a}"},
    },
  },
  {
    Id="Tracking_probscam_18b",
    Conditions={
      {check.body_size, max=8000, min=40},
      {check.uniq_non_av_urls, value=1},
      "HEADERS_NOT_IN_REPLY",
      "URLS_FROM_DIF_DOMAIN",
      "NO_DKIM",
      {Any,
      from={"SUBJECT_RUS_LETTER"},
      subj={"FROM_RUS_LETTER"},
    },
      {BodyMatch, where="urls", regexp=[[https?://(?!www\.)(?:[a-z]{2,}\.)?[a-z\d-]++\.[a-z.]+/(?:[a-z]{2,12}|[a-z]++(?:\?[a-z]++){1,})$]]},
      {Exception, header="From", regexp=[[2035\.university|beeline\.ru|cic\.kz|cspnpk\.ru|corp\.mail\.ru|dnsgroup\.ru|fpc\.ru|\.gov\.ru|ids-borjomi\.ru|interfax\.ru|jet\.msk\.su|kamaz\.org|keprail\.com|kldp\.ru|mail\.ru|monopoly\.su|mspu\.edu\.ru|MVIDEO\.RU|paritetbank\.by|\d+\.pfr\.ru|proitr\.ru|raiffeisen-life\.ru|rosreestr\.ru|s7\.ru|sibur\.ru|transcapital\.ru|vertical\.ru]]},
      {CheckUrlsCount, all=true, regexp=[[https?://(t\.me/|vk\.com/)]], negative=true},
      {CheckUrlsCount, all=true, regexp=[[(?i)mailto:|aka\.ms/o0ukef|/(?:my-?)?account|/admin|/[a-z]*backup|/business|/cabinet|/catalog|/consumer|/contact|/docs|/download/|/employers/|/index\.php\?|/forgotpass\?|/home$|/images?/|/issues/|/learning|/login|/my/account|/y?mail|/pric(?:e|ing)|/privacy|/pro$|/profile|/ral$|/reset\b|/rus?$|/service|/signup/\?|/signing\?session|/task|/training|/unsubscribe/|/uploads/|/user(?:$|/)|/verify|/wp-admin/|/wp-content/|https?://portal|https?://.+\.kz/?$]], negative=true},
    },
    Actions={
      {DoSetInfo, info="{Headers: Tracking_probscam_18b}"},
    },
  },
  {
    Id="Tracking_probscam_19",
    Conditions={
      {check.body_size, max=200000, min=100},
      {check.uniq_non_av_urls, max=200, min=1},
      {BodyMatch, where="urls", regexp=[[(?i)(?:https?://w*\.?|www\.|&login=)(?!errclub\.|gebomsa\.|newfwsp\.|klbar\.)[a-z]{4,7}\.blogspot\.[a-z!.]+/?(?:$|%)]]},
    },
    Actions={
      {DoSetInfo, info="{Headers: Tracking_probscam_19}"},
    },
  },
  {
    Id="Tracking_probscam_20",
    Conditions={
      {check.body_size, max=20000, min=100},
      {check.uniq_non_av_urls, max=4, min=1},
      {Any,
      msg1={{HeaderMatch, header="Message-ID", regexp=[[<(?i)[a-z\d]++@www\.]]}},
      php1={"MISC_X_PHP_SCRIPT"},
      php2={"MAILER_PHP"},
      forms={{CategoryMatch, category="Tricks/Forms"}},
    },
      {BodyMatch, where="urls", regexp=[[^https://forms\.yandex\.[a-z]++/cloud/[a-z\d]++(?:/\?hs=|\?[a-z\d]+$)]]},
    },
    Actions={
      {DoSetInfo, info="{Headers: Tracking_probscam_20}"},
    },
  },
  {
    Id="Tracking_probscam_21",
    Conditions={
      {check.body_size, max=500000, min=100},
      {check.uniq_non_av_urls, min=1},
      "HEADERS_NOT_IN_REPLY",
      {HeaderMatch, header="From", regexp="[EeЕеЭэ][LlЛл][Ььb]?[ДдDd][ОоOo0][PpРрRr][АаAa][ДдDd][OoОо0]|[MmМм].?[ВвVv][ИиUu1Ii][ДдDd][ЕеEe][OoОо0]"},
      {HeaderMatch, header="From", regexp=[[@ELDORADO\.RU\b|@(?:SENDER\.)?MVIDEO\.RU\b|@(?:[a-z-]+\.)?(?:eldorado(?:furniture|gold|insiders)?|mvideo(?:-claim)?|mvideoeldorado)\.|@aeroclub\.ru|@aide\.ru|@asaas\.com|@amvideo-msk\.ru|@b2b-center\.ru|@berks\.ru|\.com\.br\b|@ccu\.sfcserv\.com|clumvideo[a-z\d-]*\.|@cursoemvideo\.com|@dosd3\.com|@f5administradora\.com|@fathom\.video|@festivaleldorado\.com|[@.]govdelivery|@gran-call\.ru|@gcertifica\.com\.br|@hp-callcenter\.ru|@mastersmag\.com|@mindbox-notifications\.ru|[@.]primevideo\.com|@rdm-video\.fr|\.rsgsv\.net|@skillaz\.ru|@sparkol\.com|@tt-terminal\.ru|@video-shoper\.ru|@videojet\.com|(?:@[a-z]+\.)?zoom\.us]], negative=true},
      {HeaderMatch, header="Message-ID", regexp=[[\.corp\.mvideo\.ru]], negative=true},
    },
    Actions={
      {DoSetInfo, info="{Headers: Tracking_probscam_21}"},
    },
  },
  {
    Id="Tracking_probscam_22",
    Conditions={
      {check.body_size, max=30000},
      {check.uniq_non_av_urls, max=10, min=1},
      {BodyMatch, where="urls", regexp=[[https?://[^/]++/.+/go\.+php\?(?:(?:e=)?[a-z0-9]{2,6}|e=\d++&d=\d++)$]]},
    },
    Actions={
      {DoSetInfo, info="{Headers: Tracking_probscam_22}"},
    },
  },
  {
    Id="Tracking_probscam_23",
    Conditions={
      {check.body_size, max=500000},
      {check.uniq_non_av_urls, min=1},
      {check.from_domain, regexp=[[(?:\b0[a-z]|[a-z]0[a-z]|akcia|aktiv|bilet|finans|priz|sber|ozon)]]},
      {check.from_domain, regexp="xn--|gosfinansy", negative=true},
      "FROM_THIRD_LEVEL_DOMAIN",
      "FROM_DOMAIN_WITH_HYPHEN",
      "HEADERS_NOT_IN_REPLY",
      {Any,
      ex={"MSGID_HEXADECIMAL_32_LOWCAPS"},
      round={"CONTENT_TYPE_BOUNDARY_HEX_32_WITH_EQ",{HeaderMatch, header="User-Agent", regexp=[[(?i)roundcube\s*webmail]]}},
    },
    },
    Actions={
      {DoSetInfo, info="{Headers: Tracking_probscam_23}"},
    },
  },
  {
    Id="Tracking_probscam_24",
    Conditions={
      {check.body_size, max=12000, min=80},
      {check.uniq_non_av_urls, max=10, min=1},
      {Any,
      bb1={{CategoryMatch, category="Content/Lottery/General"}},
      bb2={{CategoryMatch, category="Content/Other/GetMoney/General"}},
    },
      {Any,
      php1={"MISC_X_PHP_SCRIPT"},
      php2={"MAILER_PHP"},
      regs={{CategoryMatch, category="Tricks/Registration"}},
      same={"URLS_SINGLE_OR_SAME"},
      forms={{CategoryMatch, category="Tricks/Forms"}},
      mixed={"TEXT_HAS_MIXED_LETTERS"},
      msgid2={"MSGID_HEXADECIMAL_32_LOWCAPS"},
    },
      {BodyMatch, where="urls", regexp=[[^(?:https?://|www\.)tinyurl\.com/(?i)[a-z\d#]++$|^https?://(?:yandex\.ru/poll/enter/|[a-z]++-[a-z\d]++-\d++\.[^/]++/(?:[a-z]++\d++|[a-z\d]++\.[a-z.]++)$|[^/?]++\?[A-Za-z\d]+$)]]},
    },
    Actions={
      {DoSetInfo, info="{Headers: Tracking_probscam_24}"},
    },
  },
  {
    Id="Tracking_probscam_25",
    Conditions={
      {check.body_size, max=300000},
      {check.uniq_non_av_urls, max=20},
      {Any,
      ct={"CONTENT_TYPE_BOUNDARY_SWIFT"},
      ms={"HEADERS_FAKE_MS_MAILER"},
      bank={"FROM_BANK_IN_REAL_NAME"},
      mix1={"FROM_HAS_MIXED_LETTERS"},
      mix2={"SUBJECT_HAS_MIXED_LETTERS"},
    },
      "MSGID_LOWCAPS_HEX_40",
      {Any,
      rus1={"SUBJECT_RUS_LETTER"},
      rus2={"FROM_RUS_LETTER"},
    },
      {Any,
      f={{HeaderMatch, header="From", regexp=[=[[Мм]\.?[Вв][Ии][Дд][Ее][Оо]|[Ээ][Лл][Ьь][Дд][Оо][Рр][Аа][Дд][Оо]]=]}},
      s={{HeaderMatch, header="Subject", regexp=[=[[Мм]\.?[Вв][Ии][Дд][Ее][Оо]|[Ээ][Лл][Ьь][Дд][Оо][Рр][Аа][Дд][Оо]]=]}},
      bb={"CATEGORY_MONEY_AVG"},
      u1={{BodyMatch, where="urls", regexp=[[http://[^.]*(?:tink|ideo)[^.]*\.]]}},
      u2={{BodyMatch, where="urls", regexp=[[https?://i\.ibb\.co/]]}},
    },
    },
    Actions={
      {DoSetInfo, info="{Headers: Tracking_probscam_25}"},
    },
  },
  {
    Id="Tracking_probscam_26",
    Conditions={
      {check.body_size, max=100000, min=1000},
      {check.uniq_non_av_urls, max=10, min=1},
      {CategoryMatch, category="Content/Other/GetMoney/Cards"},
      {Any,
      reg={{CategoryMatch, category="Tricks/Registration"}},
      forms={{CategoryMatch, category="Tricks/Forms"}},
      from1={"FROM_BANKS_WO_CORRECT_DKIM"},
      from2={"FROM_BANKS_WO_CORRECT_FROM_DOMAIN"},
    },
      {Any,
      url1={"URLS_NO_SLASH_TLD"},
      url2={"CATEGORY_URLS_SHORT_URL_SERVICE"},
      url3={{CheckUrlsCount, all=true, regexp="^http://"}},
    },
    },
    Actions={
      {DoSetInfo, info="{Headers: Tracking_probscam_26}"},
    },
  },
  {
    Id="Tracking_probscam_27",
    Conditions={
      {check.body_size, max=100000},
      "HEADERS_NOT_IN_REPLY",
      "HEADERS_NOT_LIST",
      {Any,
      ct={"CONTENT_TEXT_PLAIN_OR_HTML"},
      rep={"HEADERS_DOMAIN_FROM_NOT_MATCHES_DOMAIN_REPLY_TO","REPLY_TO_FREE_HOSTING"},
    },
      {BodyMatch, where="urls", regexp=[[https://clck\.ru/3B[A-Za-z\d]{4}(?:\?[A-Za-z\d]++)?$|https://sites\.google\.com/view/\w++\?]]},
      {Any,
      url1={{check.uniq_non_av_urls, value=1}},
      url2={{check.uniq_non_av_urls, max=2},{CheckUrlsCount, all=true, regexp=[[clck\.ru/|^mailto:|sites\.google\.com]]}},
    },
      {Any,
      msgid1={"MSGID_HEADER_MESSAGEID"},
      msgid2={"MSGID_LOWCAPS_HEX_NOT_32_28_WITH_40"},
    },
    },
    Actions={
      {DoSetInfo, info="{Headers: Tracking_probscam_27}"},
    },
  },
  {
    Id="Tracking_probscam_28",
    Conditions={
      {check.body_size, max=8000, min=200},
      {check.uniq_non_av_urls, max=4, min=1},
      "HEADERS_NOT_IN_REPLY",
      {Any,
      php={"MISC_X_PHP_SCRIPT"},
      smtp={"HEADERS_DOMAIN_FROM_NOT_MATCHES_SMTP"},
    },
      {BodyMatch, where="urls", regexp=[[https://out\.carrotquest\.io/r\?hash]]},
    },
    Actions={
      {DoSetInfo, info="{Headers: Tracking_probscam_28}"},
    },
  },
  {
    Id="Tracking_probscam_29",
    Conditions={
      {check.body_size, max=500000, min=500},
      "MSGID_LOWCAPS_HEX_40",
      {BodyMatch, where="urls", regexp=[[http://(?!www\.)[a-z]++\.[a-z\d-]++\.ru/?$]]},
    },
    Actions={
      {DoSetInfo, info="{Headers: Tracking_probscam_29}"},
    },
  },
  {
    Id="Tracking_probscam_30",
    Conditions={
      {check.body_size, max=500000, min=100},
      {check.uniq_non_av_urls, max=25, min=1},
      "HEADERS_NOT_LIST",
      {BodyMatch, where="urls", regexp=[[https?://[^/]++(?:/[a-z]++){1,3}/(?!xmlrpc|mymenu|themes|upload)[a-z\d]{5,7}\.php\?(?!member$)[a-z\d]{2,}$]]},
      {Exception, header="From", regexp=[[\b(?:arb\.ru|vologda\.ru)\b]]},
    },
    Actions={
      {DoSetInfo, info="{Headers: Tracking_probscam_30}"},
    },
  },
  {
    Id="Tracking_probscam_31",
    Conditions={
      {check.body_size, max=40000, min=200},
      {check.text_size, max=4000, min=200},
      {check.uniq_non_av_urls, max=10, min=1},
      {CategoryMatch, category="Tricks/FalseNotifications"},
      "HEADERS_NOT_IN_REPLY",
      {CheckUrlsCount, min=1, regexp=[[https://t\.me/(?:s/[a-z]+\d++|\+[A-Za-z\d]++)$|https?://t?e?legra\.+ph|t?graph\.+(?:org|io)/]]},
      {BodyMatch, where="text", regexp="364 days"},
    },
    Actions={
      {DoSetInfo, info="{Headers: Tracking_probscam_31}"},
    },
  },
  {
    Id="Tracking_amspam_list_id",
    Conditions={
      {HeaderMatch, header="List-ID", regexp=[[^\s*+<\.\d++\.xt\.local>]]},
    },
    Actions={
      {DoSetInfo, info="{Tracking_amspam_list_id}"},
    },
  },
  {
    Id="Tracking_amspam_info",
    Conditions={
      {check.body_size, max=600000},
      {HeaderMatch, header="From", regexp="<(?i)info[._-]{2}"},
      {Exception, header="From", regexp=[[@magnit\.ru|@mail\.pcbltools\.ru|@vlogy\.app]]},
    },
    Actions={
      {DoSetInfo, info="{Tracking_amspam_info}"},
    },
  },
  {
    Id="Tracking_Planted",
    Conditions={
      {check.body_size, max=40000, min=50},
      {check.text_size, max=10000, min=25},
      {check.uniq_non_av_urls, max=4},
      {check.att_number, max=2, min=1},
      {CategoryMatch, category="Test/Bomb/Short"},
      {BodyMatch, where="text", regexp=[[(?:за|об|под)лож[а-я0-9\s,._-]{1,30}(?:бомб|взрыв|мин|тротил|фугас|снаряд)]]},
    },
    Actions={
      {DoSetInfo, info="{Tracking_Planted}"},
    },
  },
  {
    Id="Tracking_Stoloto",
    Conditions={
      {check.body_size, max=50000, min=100},
      {check.text_size, max=10000, min=100},
      {check.uniq_non_av_urls, max=3, min=1},
      {check.from_domain, value="stoloto.ru", negative=true},
      {check.from_domain, value="cyracom.com", negative=true},
      {check.from_domain, value="ctcmedia.ru", negative=true},
      {Any,
      bb={{CategoryMatch, category="Content/Lottery/General"}},
      sub={{HeaderMatch, header="Subject", regexp="(?:[CcСс][TtТт][0Oo][ЛлLl][0Oo])"}},
      from={{HeaderMatch, header="From", regexp="(?:[CcСс][TtТт][0Oo][ЛлLl][0Oo])"}},
    },
      "URLS_POP_DOC_SHARE_HOSTING",
    },
    Actions={
      {DoSetInfo, info="{Tracking_Stoloto}"},
    },
  },
  {
    Id="Tracking_tin_doc",
    Conditions={
      {check.body_size, max=100000, min=500},
      {check.text_size, max=10000, min=50},
      {check.uniq_non_av_urls, max=5},
      {Any,
      rus1={"SUBJECT_RUS_LETTER"},
      rus2={"FROM_RUS_LETTER"},
    },
      {Any,
      doc1={{AttachmentHeaderMatch, header="Content-Disposition", regexp=[[="?(?:[.,?!А-ЯЁа-яёaecop\s]|[A-F\d%]){6,}[.!]-(?![A-Z]++\.|[A-Z]?[a-z]++\.|[a-z\d]++\.)[A-Za-z\d]{6,}\.doc]]}},
      doc2={{AttachmentHeaderMatch, header="Content-Disposition", regexp=[[="?(?:[.,?!А-ЯЁа-яёaecop\s-]|[A-F\d%]){10,}\S[.!]?-(?![A-Z]++\.|[A-Z]?[a-z]++\.|[a-z\d]++\.)[A-Za-z\d]{18,}\.doc]]}},
    },
    },
    Actions={
      {DoSetInfo, info="{Tracking_tin_doc}"},
    },
  },
  {
    Id="Tracking_tin_from",
    Conditions={
      {check.body_size, max=1000000},
      {check.uniq_non_av_urls, max=20, min=1},
      {FromList, list="tinkoff_emails", negative=true},
      {FromList, list="mail_free_hosting", negative=true},
      {UrlsList, list="tinkoff_emails", negative=true},
      {Any,
      tin1={{HeaderMatch, header="from", regexp=[[(?:[ТтTt][ИиIiUu][НнHNn][Ььb]?[KkКк][ОоOo0][BВвФфFfVv]|ТтTt][\s.-]?[BbБб][AaАа][HhНн][KkКк])]]}},
      tin2={{HeaderMatch, header="reply-to", regexp=[[(?:[ТтTt][ИиIiUu][НнHNn][Ььb]?[KkКк][ОоOo0][BВвФфFfVv]|ТтTt][\s.-]?[BbБб][AaАа][HhНн][KkКк])]]}},
    },
      "HEADERS_NOT_IN_REPLY",
    },
    Actions={
      {DoSetInfo, info="{Tracking_tin_from}"},
    },
  },
  {
    Id="Tracking_tin_subj",
    Conditions={
      {check.body_size, max=1000000},
      {check.uniq_non_av_urls, max=20, min=1},
      {FromList, list="tinkoff_emails", negative=true},
      {FromList, list="mail_free_hosting", negative=true},
      {UrlsList, list="tinkoff_emails", negative=true},
      {HeaderMatch, header="subject", regexp=[[(?:[ТтTt][ИиIiUu][НнHNn][Ььb]?[KkКк][ОоOo0][BВвФфFfVv]|ТтTt][\s.-]?[BbБб][AaАа][HhНн][KkКк])]]},
      "HEADERS_NOT_IN_REPLY",
    },
    Actions={
      {DoSetInfo, info="{Tracking_tin_subj}"},
    },
  },
  {
    Id="Tracking_from_not_free_reply_free",
    Conditions={
      "CATEGORY_MONEY_AVG",
      "HEADERS_DOMAIN_FROM_NOT_MATCHES_DOMAIN_REPLY_TO",
      "REPLY_TO_FREE_HOSTING",
      {FromList, list="mail_free_hosting", negative=true},
      {Any,
      url1={"URLS_PROB_PHISHING_AVG"},
      url2={"CATEGORY_URLS_AVG_FREE_CLOUD_HOSTING"},
      url3={"URLS_POP_FREE_CLOUD_HOSTING"},
      url4={"CATEGORY_URLS_SHORT_URLS_UNION"},
    },
    },
    Actions={
      {DoSetInfo, info="{Headers: Tracking_from_not_free_reply_free}"},
    },
  },
  {
    Id="Track_M13239",
    Conditions={
      "HEADERS_DOMAIN_FROM_NOT_MATCHES_DOMAIN_REPLY_TO",
      {HeaderMatch, header="Reply-To", regexp=[=[[.@]getcourse\.ru>]=]},
    },
    Actions={
      {DoSetInfo, info="{Track_M13239}"},
    },
  },
  {
    Id="Tracking_lottery_free",
    Conditions={
      {check.msg_urls, value=0},
      {CategoryMatch, category="Content/Lottery/General"},
      "FROM_MAIL_FREE_HOSTING",
    },
    Actions={
      {DoSetInfo, info="{Tracking_lottery_free}"},
    },
  },
  {
    Id="Tracking_money_test",
    Conditions={
      {check.msg_urls, max=5},
      "HEADERS_NOT_LIST",
      {HeaderMatch, header="Subject", regexp=" поступ| вы[ий]гр| получ| заб(?:рать|ер|ир)| р(?:уб(?:лей)?)?| лотере| на [Вв]аш| [Вв]ам|[Вв]ыпла|[Кк]омпенс|[Пп]олож"},
    },
    Actions={
      {DoSetInfo, info="{Tracking_money_test}"},
    },
  },
  {
    Id="Tracking_marketer_tails",
    Conditions={
      {Any,
      urls={{BodyMatch, where="urls", regexp=[[directmarketingturkey|send360\.pl|john\.net\.pl|estismail\.com|emailsocket\.com|feegee\.com|warriorplus\.com]]}},
      headers={{BodyMatch, where="headers", regexp=[[directmarketingturkey|send360\.pl|john\.net\.pl|estismail\.com|emailsocket\.com|feegee\.com|warriorplus\.com]]}},
    },
    },
    Actions={
      {DoSetInfo, info="{Tracking_marketer_tails}"},
    },
  },
  {
    Id="Tracking_marketers",
    Conditions={
      {Any,
      one={{BodyMatch, where="headers", regexp=[=[[\r\n][Ll]ist-[Uu]nsub]=]}},
      two={{BodyMatch, where="headers", regexp=[=[[\r\n][Ll]ist-[^Uu]]=]}},
      three={{BodyMatch, where="headers", regexp=[=[[\r\n][Ss]ender]=]}},
    },
    },
    Actions={
      {DoSetInfo, info="{Tracking_marketers}"},
    },
  },
  {
    Id="Tracking_money_new",
    Conditions={
      {CategoryMatch, category="Content/Other/GetMoney/General/Strong"},
      "FROM_NEW_DOMAIN_AVERAGE",
    },
    Actions={
      {DoSetInfo, info="{Tracking_money_new}"},
    },
  },
  {
    Id="Tracking_money_new_urls",
    Conditions={
      "CATEGORY_MONEY_AVG",
      "FROM_NEW_DOMAIN_AVERAGE",
      "URLS_SINGLE_OR_SAME",
      "HEADERS_NOT_LIST",
      "NO_DKIM",
      {UrlAndFromSameDomain},
    },
    Actions={
      {DoSetInfo, info="{Tracking_money_new_urls}"},
    },
  },
  {
    Id="Tracking_seems_internal",
    Conditions={
      {check.smtp_from, substr=emlvalue.from_second_level_domain, caseless=true},
      {check.from_second_level_domain, value=emlvalue.to_second_level_domain},
      {FromList, list="mail_free_hosting", negative=true},
      {HasHeader, header="Cc", negative=true},
      {CategoryMatch, category="Content/Other/Bitcoin/Cryptocurrency", negative=true},
    },
    Actions={
      {DoSetInfo, info="{Tracking_seems_internal}"},
    },
  },
  {
    Id="Tracking_cnf_strong",
    Conditions={
      {check.body_size, max=1000000, min=100},
      {check.body_size, max=5000, min=100},
      {CategoryMatch, category="Content/ChinaFactory"},
      {CategoryMatch, category="Content/ChinaFactory/ChinaFactoryStrong", negative=true},
      {Any,
      bb={{CategoryMatch, category="Content/ChinaFactory/ImpersonalAppeal"}},
      url={"REPLY_TO_FREE_HOSTING",{HeaderMatchList, list="mail_free_hosting", header="From", negative=true}},
      from={{HeaderMatchList, list="mail_cn_pop_free_hosting", header="From"}},
      xmlr={{HeaderMatch, header="X-Mailer", regexp=[[(?i)DMD-MTA|Alimail-Mailagent|Coremail Webmail Server Version|Joinf MailSystem|NetEase Flash Mail|aspNetEmail ver|FumaSoft|Fox[Mm]ail.*\[cn|Email Sending System]]}},
      msgid={{HeaderMatch, header="message-id", regexp=[[<[A-Z\d]{12,14}\.[A-Z\d]{12,14}@DESKTOP]]}},
    },
      {HasHeader, header="List-Unsubscribe", negative=true},
      {HasHeader, header="List-Id", negative=true},
      {HasHeader, header="In-Reply-To", negative=true},
      {HasHeader, header="References", negative=true},
      {HeaderMatch, header="Thread-Index", regexp=[[^\s*+\S{33,}\s*+$]], negative=true},
      {HeaderMatch, header="Content-Type", regexp=[[(?i)reply-type="?original]], negative=true},
      {Exception, header="FROM", regexp=[[@naukri\.com>]]},
      {BodyMatch, where="text", regexp=[[(?i)Original Message|Forwarded message|From:|Sent:|@[^\r\n]++wrote:]], negative=true},
      {BodyMatch, where="text", regexp="Исходное сообщение|Пересылаемое сообщение", negative=true},
    },
    Actions={
      {DoSetInfo, info="{Tracking_cnf_strong}"},
    },
  },
  {
    Id="Tracking_dating_nourl",
    Conditions={
      {check.text_size, max=3000, min=20},
      {check.uniq_non_av_urls, value=0},
      {Any,
      bb1={{CategoryMatch, category="Content/PornoDating/Dating"}},
      bb2={{CategoryMatch, category="Content/PornoDating/Porno"}},
      bb3={{CategoryMatch, category="Content/PornoDating/DatingWeakWeak"}},
    },
      {Any,
      subj={"SUBJECT_GREETINGS_ANY_POSITION"},
      to_1={"TO_AND_CC_MISSED_OR_UNDISCLOSED"},
      to_2={"TO_CONTAINS_5_EMAILS"},
      reply1={"HEADERS_DOMAIN_FROM_NOT_MATCHES_DOMAIN_REPLY_TO"},
      reply2={"HEADERS_FAKE_REPLY_TO_USERNAME"},
    },
      "HEADERS_NOT_LIST",
    },
    Actions={
      {DoSetInfo, info="{Tracking_dating_nourl}"},
    },
  },
  {
    Id="Tracking_dating_url",
    Conditions={
      {check.text_size, max=3000, min=20},
      {check.uniq_non_av_urls, max=3, min=1},
      {Any,
      bb1={{CategoryMatch, category="Content/PornoDating/Dating"}},
      bb2={{CategoryMatch, category="Content/PornoDating/Porno"}},
      bb3={{CategoryMatch, category="Content/PornoDating/DatingWeakWeak"}},
    },
      "URLS_SINGLE_OR_SAME",
      {Any,
      subj={"SUBJECT_GREETINGS_ANY_POSITION"},
      to_1={"TO_AND_CC_MISSED_OR_UNDISCLOSED"},
      to_2={"TO_CONTAINS_5_EMAILS"},
      reply1={"HEADERS_DOMAIN_FROM_NOT_MATCHES_DOMAIN_REPLY_TO"},
      reply2={"HEADERS_FAKE_REPLY_TO_USERNAME"},
    },
      {Any,
      url1={"CATEGORY_URLS_AVG_FREE_CLOUD_HOSTING"},
      url2={"CATEGORY_URLS_SHORT_URLS_UNION"},
      url3={{Has2013LaterGenericTLD}},
    },
      "HEADERS_NOT_LIST",
    },
    Actions={
      {DoSetInfo, info="{Tracking_dating_url}"},
    },
  },
  {
    Id="Tracking_dating_reply",
    Conditions={
      {check.text_size, max=3500, min=20},
      {check.uniq_non_av_urls, value=0},
      {Any,
      bb1={{CategoryMatch, category="Content/PornoDating/Dating"}},
      bb2={{CategoryMatch, category="Content/PornoDating/Porno"}},
      bb3={{CategoryMatch, category="Content/PornoDating/DatingWeakWeak"}},
    },
      {Any,
      txtme={{CategoryMatch, category="Content/PornoDating/TxtMeAt"}},
      from_free={"FROM_MAIL_FREE_HOSTING"},
      mail_free={{CategoryMatch, category="Tricks/Mail/PopularMailHostings/Western"},{HeaderMatchList, list="mail_free_hosting", header="To", negative=true}},
      reply_free={"REPLY_TO_FREE_HOSTING"},
    },
      "HEADERS_NOT_LIST",
    },
    Actions={
      {DoSetInfo, info="{Tracking_dating_reply}"},
    },
  },
  {
    Id="Tracking_dating_forbb",
    Conditions={
      {check.text_size, max=3000},
      {check.uniq_non_av_urls, value=0},
      {CategoryMatch, category="Content/Other/my_name_is"},
      {CategoryMatch, category="Tricks/Mail/PopularMailHostings/Western"},
      {CategoryMatch, category="Content/Dating", negative=true},
      {CategoryMatch, category="Content/Nigerian", negative=true},
    },
    Actions={
      {DoSetInfo, info="{Tracking_dating_forbb}"},
    },
  },
  {
    Id="Track_M17517",
    Conditions={
      {check.body_size, max=14648, min=31},
      {check.text_size, max=9279, min=29},
      {check.uniq_non_av_urls, max=6, min=1},
      {Has2013LaterGenericTLD},
      {UrlsSameDomain},
      "FROM_MAIL_FREE_HOSTING",
      {BodyMatch, where="urls", regexp=[[https?://[a-z]{1,3}\.[\w-]{3}[\w-]++\.]]},
    },
    Actions={
      {DoSetInfo, info="{Track_M17517}"},
    },
  },
  {
    Id="Tracking_light_rus_phish",
    Conditions={
      "NO_DKIM",
      {HeaderMatch, header="Subject", regexp="[а-яА-Я]{4}"},
      "FROM_LIGHT_STD_REAL_NAME",
      {Any,
      url_misc={{UrlsSameDomain, negative=true}},
      from_free={"FROM_MAIL_FREE_HOSTING"},
      url_other={"URLS_SINGLE_OR_SAME",{UrlAndFromSameDomain, negative=true}},
    },
    },
    Actions={
      {DoSetInfo, info="{Tracking_light_rus_phish}"},
    },
  },
  {
    Id="Tracking_received_rus_phish",
    Conditions={
      "NO_DKIM",
      {HeaderMatch, header="Subject", regexp="[а-яА-Я]{4}"},
      {check.first_received, substr=emlvalue.from_second_level_domain, negative=true},
      {check.last_received, substr=emlvalue.from_second_level_domain, negative=true},
      {Any,
      url_misc={{UrlsSameDomain, negative=true}},
      from_free={"FROM_MAIL_FREE_HOSTING"},
      url_other={"URLS_SINGLE_OR_SAME",{UrlAndFromSameDomain, negative=true}},
    },
      {Any,
      new={{Has2013LaterGenericTLD}},
      free={"CATEGORY_URLS_FREE_HOSTING"},
      short={"CATEGORY_URLS_SHORT_URL_SERVICE"},
    },
    },
    Actions={
      {DoSetInfo, info="{Tracking_received_rus_phish}"},
    },
  },
  {
    Id="Tracking_internal1",
    Conditions={
      {HeaderMatch, header="From", regexp=[[@[\w-]++\.[\w.-]++>?\s*+$]]},
      {HeaderMatch, header="From", regexp=[=[[@.][\w-]{4}[\w-]*+\.[a-z]++>?\s*+$]=]},
      {BodyMatch, where="headers", regexp=[[\nReceived: from (?:[\w-]++\.)*([\w-]++\.[a-z]++)(?: .++)?\n(?:(?!Received:).++\n){0,50}From:[^\n@]++@\1]]},
      {check.from_second_level_domain, value=emlvalue.to_second_level_domain},
      {FromList, list="mail_free_hosting", negative=true},
    },
    Actions={
      {DoSetInfo, info="{Tracking_internal1}"},
    },
  },
  {
    Id="Tracking_internal2",
    Conditions={
      {HeaderMatch, header="From", regexp=[[@[\w-]++\.[\w.-]++>?\s*+$]]},
      {HeaderMatch, header="From", regexp=[=[[@.][\w-]{4}[\w-]*+\.[a-z]++>?\s*+$]=]},
      {BodyMatch, where="headers", regexp=[[^(?:(?!Received:).++\n){0,10}Received: from (?:[\w-]++\.)*([\w-]++\.[a-z]++)(?: .++)?\n(?:.++\n){0,100}From:[^\n@]++@\1]]},
      {BodyMatch, where="headers", regexp=[[\nReceived: from (?:[\w-]++\.)*([\w-]++\.[a-z]++)(?: .++)?\n(?:(?!Received:).++\n){0,50}From:[^\n@]++@\1]]},
      {FromList, list="mail_free_hosting", negative=true},
    },
    Actions={
      {DoSetInfo, info="{Tracking_internal2}"},
    },
  },
  {
    Id="Tracking_dating_bad_to",
    Conditions={
      {check.body_size, max=90000, min=500},
      {check.text_size, max=3000, min=50},
      {check.msg_urls, max=6, min=1},
      {CategoryMatch, category="Content/PornoDating"},
      "URLS_SINGLE_OR_SAME",
      "HEADERS_NOT_LIST",
      {HeaderMatch, header="To", regexp="@", negative=true},
      {HeaderMatch, header="Cc", regexp="@", negative=true},
    },
    Actions={
      {DoSetInfo, info="{Tracking_dating_bad_to}"},
    },
  },
  {
    Id="Std_backscatter_cats",
    Conditions={
      {check.body_size, min=300},
      {check.text_size, min=30},
      {check.att_number, min=2},
      {HeaderMatch, header="From", regexp="(?i)MAIL(ER)?-DAEMON|postmaster@|system@|null@"},
      {HeaderMatch, header="Subject", regexp=[[(?i)\bmail\b|delivery|failure notice|Undeliverable|message]]},
      {Any,
      atts={{AttachmentHeaderMatch, header="From", regexp=[[\w]]},{AttachmentHeaderMatch, header="Received", regexp=[[\w]]}},
      text={{BodyMatch, where="text", regexp=[[\n *+From:]]},{BodyMatch, where="text", regexp=[[\n *+Received:]]}},
    },
      {Any,
      category_drugs={"CATEGORY_DRUGS"},
      category_money={{CategoryMatch, category="Content/Other/GetMoney/General/Strong"}},
      category_porno={{CategoryMatch, category="Content/PornoDating/Porno"}},
      category_dating={{CategoryMatch, category="Content/PornoDating/Dating"}},
    },
      {UrlAndFromSameDomain, negative=true},
      {HasHeader, header="Received", negative=true},
    },
    Actions={
      {DoSetInfo, info="{Std_backscatter_cats}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="backscatter_spf_urls",
    Conditions={
      {check.body_size, min=300},
      {check.text_size, min=30},
      {check.uniq_non_av_urls, max=20, min=1},
      {HeaderMatch, header="From", regexp="(?i)MAIL(ER)?-DAEMON|postmaster@|system@|null@"},
      {HeaderMatch, header="Subject", regexp=[[(?i)\bmail\b|delivery|failure notice|Undeliverable|message]]},
      {Any,
      atts={{AttachmentHeaderMatch, header="From", regexp=[[\w]]},{AttachmentHeaderMatch, header="Received", regexp=[[\w]]}},
      text={{BodyMatch, where="text", regexp=[[\n *+From:]]},{BodyMatch, where="text", regexp=[[\n *+Received:]]}},
    },
      {AttachmentHeaderMatch, header="Received-SPF", regexp=[[(?i)^ fail|\s++not\s++designate\s++\S++\s++as\s++permitted]]},
      {AttachmentHeaderMatch, header="Received-SPF", regexp=[[(?i)bdomain of\s++\S++\s++designate]], negative=true},
      {AttachmentHeaderMatch, header="Authentication-Results-Original", regexp=[[(?i)\bdomain of\s++\S++\s++designate]], negative=true},
      {AttachmentHeaderMatch, header="Authentication-Results", regexp=[[(?i)\bdomain of\s++\S++\s++designate]], negative=true},
      {Any,
      few={{CheckUrlsCount, max=5, min=1, regexp="^http"}},
      same={{UrlsSameDomain}},
    },
      {Any,
      url_free={"CATEGORY_URLS_FREE_HOSTING"},
      url_new1={{CheckUrlsCount, max=5, min=1, regexp="^http"},{HasUnknownTLD}},
      url_new2={{Has2013LaterGenericTLD}},
      url_weird={"URLS_WEIRD_FREE_HOSTING"},
      url_short1={"CATEGORY_URLS_SHORT_URL_SERVICE"},
    },
      {HeaderMatch, header="From", regexp=[[(?i)\bmelco\.co\.jp\b]], negative=true},
    },
    Actions={
      {DoSetInfo, info="{Headers: backscatter_spf_urls}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="Tracking_backscatter_2",
    Conditions={
      {check.body_size, min=300},
      {check.text_size, min=30},
      {check.att_number, min=2},
      {HeaderMatch, header="From", regexp="(?i)MAIL(ER)?-DAEMON|postmaster@|system@|null@"},
      {HeaderMatch, header="Subject", regexp=[[(?i)\bmail\b|delivery|failure notice|Undeliverable|message]]},
      {AttachmentHeaderMatch, header="From", regexp=[[\w]]},
      {AttachmentHeaderMatch, header="Received", regexp=[[\w]]},
    },
    Actions={
      {DoSetInfo, info="{Headers: Tracking_backscatter_2}"},
    },
  },
  {
    Id="Track_S262",
    Conditions={
      {check.body_size, max=9047688, min=65668},
      {check.text_size, max=10000, min=20},
      {check.msg_urls, max=12, min=0},
      "CONTENT_MIXED",
      "FROM_RUS_LETTER",
      "SUBJECT_RUS_LETTER",
      "HEADERS_NOT_LIST",
      {HeaderMatch, header="To", regexp=[[(?i)\b(?:info|sales|admin|kontakt|resume|mail|office|recruitment|zakupki|support|pochta|No-?reply|webmaster)\d*+@]]},
      {HeaderMatch, header="To", regexp=[=[(?i)\.ru[,"> $]]=]},
      "FROM_MAIL_FREE_HOSTING",
      {Any,
      from={{HeaderMatch, header="From", regexp=[=[^ Академия дополнительного|[sc]eminar|[Сс]еминар|[" (][Уу]чебн|@(?:[a-z]{3,4})?(?:sro|edu|dpo)[.-]]=]}},
      category={{check.text_size, max=7500},{CategoryMatch, category="Content/DiplomasEducation/General"}},
      category2={{check.text_size, max=7500},{CategoryMatch, category="Content/Seminar"}},
    },
      {AttachmentHeaderMatch, header="Content-Type", regexp=[[(?i)\.(pdf|docx?)"]]},
    },
    Actions={
      {DoSetInfo, info="{Headers: Track_S262}"},
    },
  },
  {
    Id="content_loan1",
    Conditions={
      {check.body_size, max=15531, min=435},
      {check.text_size, max=2500, min=112},
      {check.uniq_non_av_urls, value=0},
      {CategoryMatch, category="Content/Loan"},
      {CategoryMatch, category="Content/Nigerian/ContactMe"},
      {CategoryMatch, category="Content/Nigerian/Greeting"},
      {CategoryMatch, category="Tricks/Mail/PopularMailHostings/Western"},
      {Exception, header="To", regexp=[[\bbopproperty\.com\b]]},
    },
    Actions={
      {DoSetInfo, info="{content_loan1}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="content_dating1",
    Conditions={
      {check.body_size, max=315000, min=100},
      {check.uniq_non_av_urls, value=0},
      {Any,
      size1={{check.text_size, max=3000, min=50}},
      size2={"CONTENT_ALTERNATIVE",{check.text_size, max=5000, min=50}},
    },
      {CategoryMatch, category="Content/Nigerian/ContactMe"},
      {Any,
      cat_gree={{CategoryMatch, category="Content/Nigerian/Greeting"}},
      cat_name={{CategoryMatch, category="Content/Other/my_name_is"}},
    },
      {Any,
      cat_d={{CategoryMatch, category="Content/PornoDating/Dating"}},
      cat_p={{CategoryMatch, category="Content/PornoDating/Porno"}},
    },
      {FromList, list="real_kaspersky_domains", negative=true},
      {check.from_domain, list="real_kaspersky_domains_new", negative=true},
      {Exception, header="To", regexp=[[\bbopproperty\.com\b]]},
      {Exception, header="To", regexp=[[\binfo@gornergrat\.com\b]]},
    },
    Actions={
      {DoSetInfo, info="{content_dating1}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="Tracking_amspam_for_Misha",
    Conditions={
      {check.body_size, max=300000, min=379},
      {check.uniq_non_av_urls, min=2},
      "NO_DKIM",
      {BodyMatch, where="text", regexp=[[^\s*+\{https?://[^}]++\}[^{]++(?:\{http[^}]++\}\s*+)++$]]},
    },
    Actions={
      {DoSetInfo, info="{Tracking_amspam_for_Misha}"},
    },
  },
  {
    Id="Tracking_amspam_for_Misha_3lev",
    Conditions={
      {check.body_size, max=300000, min=379},
      {check.uniq_non_av_urls, min=2},
      "NO_DKIM",
      "FROM_THIRD_LEVEL_DOMAIN",
      {BodyMatch, where="text", regexp=[[^\s*+\{https?://[^}]++\}[^{]++(?:\{http[^}]++\}\s*+)++$]]},
    },
    Actions={
      {DoSetInfo, info="{Tracking_amspam_for_Misha_3lev}"},
    },
  },
  {
    Id="Tracking_amspam_for_Misha_endurl",
    Conditions={
      {check.body_size, max=300000, min=379},
      {check.uniq_non_av_urls, min=2},
      "NO_DKIM",
      {BodyMatch, where="text", regexp=[[^\s*+\{https?://[^}]++\}[^{]++(?:\{http[^}]++\}\s*+)++$]]},
      "TEXT_ENDS_WITH_URL",
    },
    Actions={
      {DoSetInfo, info="{Tracking_amspam_for_Misha_endurl}"},
    },
  },
  {
    Id="Tracking_amspam_for_Misha_newdomain",
    Conditions={
      {check.body_size, max=300000, min=379},
      {check.uniq_non_av_urls, min=2},
      "NO_DKIM",
      {BodyMatch, where="text", regexp=[[^\s*+\{https?://[^}]++\}[^{]++(?:\{http[^}]++\}\s*+)++$]]},
      "FROM_NEW_DOMAIN",
    },
    Actions={
      {DoSetInfo, info="{Tracking_amspam_for_Misha_newdomain}"},
    },
  },
  {
    Id="Tracking_amspam_for_Misha_superweak",
    Conditions={
      {check.body_size, max=300000, min=379},
      {BodyMatch, where="text", regexp=[[^\s*+\{https?://[^}]++\}[^{]++(?:\{http[^}]++\}\s*+)++$]]},
    },
    Actions={
      {DoSetInfo, info="{Tracking_amspam_for_Misha_superweak}"},
    },
  },
  {
    Id="Tracking_amspam_for_Misha_old1",
    Conditions={
      {check.body_size, max=300000, min=379},
      {BodyMatch, where="text", regexp=[[(?i)^[\s\x{00A0}\x{2395}]*+(?:Trouble seeing this message\?)?\s*+(?:\{(?:\W?http[^}]++|/*+[a-z\d.-]++/[^}\s]++)\}[\s\x{00A0}]*+){1,2}(?:[^{]++\{[^h][^t][a-z\d\s-]++[^}]*+\})?[^{]*+(?:\{(?:\W?http[^}]++|/*+[a-z\d.-]++/[^}\s]++)\}[.\d\s\x{00A0}]*+){2,20}(?:[a-z]++\s*+){0,2}$|^[\s\x{00A0}]*+(?:\{(?:\W?http[^}]++|/*+[a-z\d.-]++\/[^}\s]++)\s*+\}[\s\x{00A0}]*+){2}(?:\{(?:\W?http[^}]++|/*+[a-z\d.-]++\/[^}\s]++\s*+)?\}[\s\x{00A0}]*+)*+\S*+[\s\x{00A0}]*+$|^[\s\x{00A0}]*+(?:\{(?:\W?http[^}]++|/*+[a-z\d.-]++/[^}\s]++)\}[\s\x{00A0}]*+){2,20}[^{]{1,100}(?:\{(?:\W?http[^}]++|/*+[a-z\d.-]++/[^}\s]++)\}[\s\x{00A0}]*+){1,2}(?:[a-z]++\s*+){1,2}$|^[\s\x{00A0}]*+[^{]{1,100}(?:\{(?:\W?http[^}]++|/*+[a-z\d.-]++/[^}\s]++)\}[\s\x{00A0}]*+){3,22}$]]},
    },
    Actions={
      {DoSetInfo, info="{Tracking_amspam_for_Misha_old1}"},
    },
  },
  {
    Id="Tracking_amspam_for_Misha_old2",
    Conditions={
      {check.body_size, max=300000, min=379},
      "FROM_NEW_DOMAIN",
      {BodyMatch, where="text", regexp=[[(?i)^[\s\xC2\xA0_-]*+\{https?://[^}]++\}(?:\s*+\{https?://[^}]++\})++[\s\d\xC2\xA0._-]*+$]]},
    },
    Actions={
      {DoSetInfo, info="{Tracking_amspam_for_Misha_old2}"},
    },
  },
  {
    Id="Tracking_amspam_for_Misha_27_01",
    Conditions={
      {check.body_size, max=5000, min=200},
      {check.uniq_non_av_urls, max=8, min=2},
      "FROM_CONSONANTS_IN_EMAIL",
      "MISC_X_PRIORITY_MISSED",
      "NO_DKIM",
      "URLS_SINGLE_OR_SAME",
      "BODY_AMSPAM_TEXT_ONLY_URLS",
      "TEXT_SINGLE_LINE_ALL_PARTS",
    },
    Actions={
      {DoSetInfo, info="{Tracking_amspam_for_Misha_27.01}"},
    },
  },
  {
    Id="Tracking_http_http",
    Conditions={
      {check.uniq_non_av_urls, max=20, min=1},
      {BodyMatch, where="urls", regexp="https?://https?:"},
    },
    Actions={
      {DoSetInfo, info="{Tracking_http_http}"},
    },
  },
  {
    Id="Tracking_urls_prob_phishing_avg_to_and_from",
    Conditions={
      {check.uniq_non_av_urls, value=1},
      "HEADERS_TO_DOMAIN_USED_AS_NAME_IN_REAL_FROM",
      "URLS_PROB_PHISHING_AVG",
    },
    Actions={
      {DoSetInfo, info="{Tracking_urls_prob_phishing_avg_to_and_from}"},
    },
  },
  {
    Id="Tracking_virus_file_hosting",
    Conditions={
      {check.body_size, max=300000},
      {check.uniq_non_av_urls, max=20, min=1},
      {Any,
      hst1={"URLS_FILE_HOSTING"},
      hst2={"URLS_POP_DOC_SHARE_HOSTING"},
    },
      {Any,
      bb1={{CategoryMatch, category="Content/ChinaFactory/ChinaFactoryStrong"}},
      bb2={{CategoryMatch, category="Content/ChinaFactory/WeAre/WeAreStrong"}},
      bb3={{CategoryMatch, category="Content/Other/B2b/B2bWeak/B2bStrong"}},
      bb4={{CategoryMatch, category="Content/ChinaFactory/Cargo"}},
      bb5={{CategoryMatch, category="Content/Other/B2b/Themes"}},
      bb6={{CategoryMatch, category="Content/AttachmentTypes/General/Invoice"}},
      bb7={{CategoryMatch, category="Content/ChinaFactory/ImpersonalAppeal"},{CategoryMatch, category="Content/ChinaFactory/Product"}},
      bb8={{CategoryMatch, category="Content/Nigerian/Greeting"},{CategoryMatch, category="Content/ChinaFactory/Product"}},
      bb9={{CategoryMatch, category="Content/AttachmentTypes/WeakWeak"},{CategoryMatch, category="Content/ChinaFactory/Product"}},
    },
      {Any,
      bb1={"CATEGORY_IF_YOU_INTERESTED"},
      bb2={{CategoryMatch, category="Content/Nigerian/ContactMe"}},
      bb3={{CategoryMatch, category="Content/Other/B2b/ContactToDiscuss"}},
    },
    },
    Actions={
      {DoSetInfo, info="{Tracking_virus_file_hosting}"},
    },
  },
  {
    Id="Tracking_virus_file_hosting_cf",
    Conditions={
      {check.body_size, max=300000},
      {check.uniq_non_av_urls, max=20, min=1},
      {Any,
      hst1={"URLS_FILE_HOSTING"},
      hst2={"URLS_POP_DOC_SHARE_HOSTING"},
    },
      {Any,
      bb1={{CategoryMatch, category="Content/ChinaFactory/ChinaFactoryStrong"}},
      bb2={{CategoryMatch, category="Content/ChinaFactory/WeAre/WeAreStrong"}},
      bb3={{CategoryMatch, category="Content/ChinaFactory/Cargo"}},
    },
      {Any,
      bb1={"CATEGORY_IF_YOU_INTERESTED"},
      bb2={{CategoryMatch, category="Content/Nigerian/ContactMe"}},
      bb3={{CategoryMatch, category="Content/Other/B2b/ContactToDiscuss"}},
      bb4={{CategoryMatch, category="Content/Massmail/Subscribe/Login_password"}},
      bb5={{CategoryMatch, category="Tricks/ReadAttachment"}},
      bb6={{CategoryMatch, category="Test/Prob_phish/Docs"}},
    },
    },
    Actions={
      {DoSetInfo, info="{Tracking_virus_file_hosting_cf}"},
    },
  },
  {
    Id="Tracking_utf_htm",
    Conditions={
      "HEADERS_FROM_MATCHES_TO",
      {Any,
      disp={{AttachmentHeaderMatch, header="Content-Disposition", regexp=[[(?i)\.[sx]?htm]]}},
      type={{AttachmentHeaderMatch, header="Content-Type", regexp=[[(?i)\.[sx]?htm]]}},
      disp2={{HeaderMatch, header="Content-Disposition", regexp=[[(?i)\.[sx]?htm]]}},
      type2={{HeaderMatch, header="Content-Type", regexp=[[(?i)\.[sx]?htm]]}},
    },
      {Any,
      disp={{AttachmentHeaderMatch, header="Content-Disposition", regexp=[[(?i)\bUTF-8\b]]}},
      type={{AttachmentHeaderMatch, header="Content-Type", regexp=[[(?i)\bUTF-8\b]]}},
      disp2={{HeaderMatch, header="Content-Disposition", regexp=[[(?i)\bUTF-8\b]]}},
      type2={{HeaderMatch, header="Content-Type", regexp=[[(?i)\bUTF-8\b]]}},
    },
    },
    Actions={
      {DoSetInfo, info="{Tracking_utf_htm}"},
    },
  },
  {
    Id="Tracking_attach_html_script",
    Conditions={
      {check.body_size, max=500000},
      "CONTENT_MULTIPART",
      "ATTACHMENT_HTML_WITH_SCRIPT",
    },
    Actions={
      {DoSetInfo, info="{Tracking_attach_html_script}"},
    },
  },
  {
    Id="Tracking_attach_html_js_obf",
    Conditions={
      {check.body_size, max=500000},
      "CONTENT_MULTIPART",
      "ATTACHMENT_HTML_WITH_SCRIPT",
      {BodyMatch, where="raw_content", regexp=[[var _0x|function\(_0x]]},
    },
    Actions={
      {DoSetInfo, info="{Tracking_attach_html_js_obf}"},
    },
  },
  {
    Id="Tracking_attach_html_ph_r",
    Conditions={
      {check.body_size, max=10000},
      "CONTENT_MULTIPART",
      "ATTACHMENT_HTML_WITH_SCRIPT",
      {Any,
      redir1={{BodyMatch, where="raw_content", regexp=[[(?i)\blocation\.href\s*+=\W++https?://[^/]++/[^@]++@]]}},
      redir2={{BodyMatch, where="body", regexp=[[(?i)\blocation\.href\s*+=\W++https?://[^/]++/[^@]++@]]}},
    },
    },
    Actions={
      {DoSetInfo, info="{Tracking_attach_html_ph_r}"},
    },
  },
  {
    Id="Tracking_prob_phish_ipfs",
    Conditions={
      {check.uniq_non_av_urls, max=20, min=1},
      {BodyMatch, where="urls", regexp="ipfs[^@]++@"},
    },
    Actions={
      {DoSetInfo, info="{Tracking_prob_phish_ipfs}"},
    },
  },
  {
    Id="Tracking_E27144",
    Conditions={
      "CONTENT_TYPE_BOUNDARY_HEX_32",
      "HEADERS_FAKE_MS_MAILER",
      "HEADERS_NOT_IN_REPLY",
      "HEADERS_NOT_LIST",
    },
    Actions={
      {DoSetInfo, info="{Tracking_E27144}"},
    },
  },
  {
    Id="Tracking_E27643_qb",
    Conditions={
      "MSGID_LOWHEX_8_4_4_4_12",
      {Any,
      seq1={{check.mime_headers_sequence, value="content-transfer-encoding:content-type:message-id:date:user-agent:to:from:subject:"}},
      seq2={{check.mime_headers_sequence, value="content-transfer-encoding:content-type:message-id:date:to:from:subject:"}},
    },
      {Exception, header="From", regexp=[[\breso\.ru\b]]},
      {Exception, header="From", regexp=[[\bac-rennes\.fr\b]]},
    },
    Actions={
      {DoSetInfo, info="{Tracking_E27643_qb}"},
    },
  },
  {
    Id="Tracking_susp_ms",
    Conditions={
      {Exception, header="From", regexp=[[\bkbsh\.rzd\b]]},
      {Any,
      xmlr1={{HeaderMatch, header="X-Mailer", regexp=[[\bMicrosoft Windows Live Mail 16\.4\.3528\.331\b]]}},
      xmlr2={{HeaderMatch, header="X-Mailer", regexp=[[\bMicrosoft Windows Live Mail 14\.0\.8117\.416\b]]}},
      xmlr3={{HeaderMatch, header="X-Mailer", regexp=[[\bMicrosoft Windows Live Mail 15\.4\.3538\.513\b]]}},
      xmlr4={{HeaderMatch, header="X-Mailer", regexp=[[\bMicrosoft Outlook Express 6\.00\.2900\.5931\b]]}},
    },
    },
    Actions={
      {DoSetInfo, info="{Tracking_susp_ms}"},
    },
  },
  {
    Id="Tracking_deleted_scaremail",
    Conditions={
      {check.body_size, max=1500},
      {check.text_size, max=500},
      "SUBJECT_DELETED_VIRUS",
      {BodyMatch, where="text", regexp=[[\bHEUR:Hoax\.Script\.Scaremail\.gen\b]]},
    },
    Actions={
      {DoSetInfo, info="{Tracking_deleted_scaremail}"},
    },
  },
  {
    Id="Tracking_black_eng_exceptions",
    Conditions={
      {Any,
      m={{HeaderMatch, header="Message-Id", regexp=[[<\d++\.\d++@]]},{HeaderMatch, header="Message-Id", regexp=[[mail\.ru>|bk\.ru>]]},"MAILER_MISSED",{HeaderMatch, header="From", regexp=[[@mail\.ru>|@bk\.ru>]]}},
      h1={{check.html_full_md5, value="097628acb021601703ab4154aae3a14a"}},
      h2={{check.html_full_md5, value="fef070a69e1528d0bae10e8d9324ec7b"}},
      h3={{check.html_full_md5, value="adad87f3c9fe4b8564c3c24e48e191f1"}},
      h4={{check.html_full_md5, value="b4c468afb040cf21713f87909d17cc1a"}},
      h5={{check.html_full_md5, value="acf0735cdd3f3ad93a77156eee527611"}},
      h6={{check.html_full_md5, value="a11ab623339a1f3220931a53c7570d1c"}},
      h7={{check.html_full_md5, value="91534c8d103b9a2f025270cb78f183a3"}},
      h8={{check.html_full_md5, value="70d1b4c5baf8a9a99d809d2c5278f8fe"}},
      h9={{check.html_full_md5, value="f3d9191ec88bdedf40bece2d39842168"}},
      m1={{HeaderMatch, header="Message-Id", regexp=[[<\d++\.\d++@]]},{HeaderMatch, header="Message-Id", regexp=[[mail\.ru>]]},"MAILER_MAILRU_WEB"},
      m2={{HeaderMatch, header="Message-Id", regexp=[[\.SCAN\.]]},{HeaderMatch, header="X-Mailer", regexp=[[\bNetwork Scanner System\b]]}},
      m3={{HeaderMatch, header="X-Mailer", regexp=[[\bKONICA MINOLTA\b]]}},
      m4={{HeaderMatch, header="Message-Id", regexp="@VHRNB>"},{check.from_domain, value="ewe.net"}},
      m5={{check.mime_headers_sequence, value="from:subject:to:content-type:date:"},{HasHeader, header="Message-Id", negative=true},{check.from_domain, value="ria.ru"}},
      m6={{HeaderMatch, header="X-Mailer", regexp=[[\b1C:Enterprise\b]]}},
      m7={{HeaderMatch, header="From", regexp=[[\bgazprom\.ru\b]]},"MSGID_ANOTHER_DATE"},
      m8={{check.from_domain, value="duma.gov.ru"},{HeaderMatch, header="X-Mailer", regexp=[[^\s*\QMicrosoft Windows Live Mail 15.4.3538.513\E\s*$]]}},
      m9={{HeaderMatch, header="Message-Id", regexp=[[@mrelay-bulk\d++\.hh\.ru>]]}},
      s1={{HeaderMatch, header="Message-Id", regexp=[[\bCanonTxNo\b]]},{HeaderMatch, header="Subject", regexp=[[\bAttached Image\b]]}},
      s2={{HeaderMatch, header="Message-Id", regexp=[[<\d++\.\d++@]]},{HeaderMatch, header="Subject", regexp=[[\bMessage meets Alert condition\b]]}},
      s3={{HeaderMatch, header="Subject", regexp=[[(?i)^\s*RE:\s*$|^\s*Fwd:\s*$]]}},
      s4={{check.subject_md5, value="5d0f04c61e5a02b2cb499779e0b556c0"}},
      s5={{check.subject_md5, value="2f4d3dda08bf4c5f0f598e1f0f271bbb"}},
      s6={{check.subject_md5, value="fcb94f64fa0d8afa3bd8b7947621a35d"}},
      s7={{check.subject_md5, value="203aeb544e828e768caf6eeb71f40425"}},
      s8={{check.subject_md5, value="58644dc224f593e640adb311d84fc28c"}},
      s9={{check.subject_md5, value="03505b4b4a5020d3f153e820b0e7b409"}},
      h10={{check.html_full_md5, value="90c113489e313f131da4c8778a3ab5e0"}},
      h11={{check.html_full_md5, value="43744c21c768c1c8121d7cd1cd2c8587"}},
      h12={{check.html_full_md5, value="b96912e178acb1db420e82a34fd1cba5"}},
      h13={{check.html_full_md5, value="03a5c8ab5757ba71f54fc9f43e9a9c15"}},
      h14={{check.html_full_md5, value="3c230f74133ff533ea057f25d5587d96"}},
      h15={{check.html_full_md5, value="5ac8e11bfe158bfc59b20f70ae71ba60"},{check.msgid_type, value="unknown"}},
      h16={{check.html_full_md5, value="34b127a0cc5cb7c5a259a4c47c0810ae"}},
      h17={{check.html_full_md5, value="dddc039d5483448b4f8b513d671cf1c0"}},
      m10={{HeaderMatch, header="Message-Id", regexp=[[<SAK\.[^@]++@a\.b\.c>]]}},
      old={{HeaderMatch, header="Date", regexp=[[\b20(?:[01]\d|2[0-5])\b]]}},
      s10={{check.subject_md5, value="8a9503adcbf9cb5c3d8f87e09f0b13fe"}},
      s11={{check.subject_md5, value="5ebd99d3a238fa951642bc61b64c4168"}},
      s12={{HeaderMatch, header="Subject", regexp=[[Manually Added (\d++ objects) \d++ Issues]]}},
      s13={{check.subject_md5, value="39cd7999cf6d37345436bfdae684024d"}},
      s14={{check.subject_md5, value="b7bb4e1e8bd1c78c5c611c76f27acdd7"}},
      sh1={{check.s_html_md5, value="e2232b4f40e934c463700e64d9f25f20"}},
      url={{BodyMatch, where="urls", regexp=[[\bwilliam-reed\.com\b|\bcom_joomlaupdate\b|https://mysaby\.page\.link/|https://sbis\.ru\b|https://online\.saby\.ru\b|https://sbis\.page\.link/|\baprsoft\.ru\b]]}},
      from={{HasHeader, header="From"},{FromList, list="black_eng_exceptions_from"}},
      url2={{BodyMatch, where="urls", regexp=[[навигатор\.дети|\bxn--80aafey1amqq.xn--d1acj3b\b|\bnavigator\.edu\d++\.ru\b|\bprestashop\.com\b|\bprestashop-project\.org\b]]}},
      url3={{BodyMatch, where="urls", regexp="[А-Яа-яЁё]"}},
      from2={{HasHeader, header="From"},{FromList, list="real_kaspersky_domains"}},
      from3={{check.smtp_from, list="real_kaspersky_domains"}},
      var46={{check.s_html_md5, value="2da5c3b470f4af6ec44e5aa5edbefc0f"},{HeaderMatch, header="X-Mailer", regexp=[[\bYamail\b]]}},
      var47={{check.boundary_info, regexp=[[^\d++,0,2,2,1$]]},{check.boundary_type, value="all_digits_boundary"},{HeaderMatch, header="From", regexp=[[\bshein\.com\b]]}},
      var48={{check.from_second_level_domain, regexp="roscongress"}},
      var49={{HeaderMatch, header="To", regexp=[[@testavp\.ru\b]]}},
      var50={{check.s_txt_md5, value="435336a8e9e818e667f9dd6671bf8ec9"}},
      var51={{BodyMatch, where="urls", regexp=[[\bintranet_invite_dialog\.php\b]]}},
      var52={{check.from_domain, value="gmail.com"},"MSGID_GOOGLE"},
      var53={{check.msgid_domain, value="devinosender.com"}},
      smtp_from={{check.smtp_from_domain, list="black_eng_exceptions_smtp_from"}},
    },
    },
    Actions={
      {DoSetInfo, info="{Tracking_black_eng_exceptions}"},
    },
  },
  {
    Id="Tracking_black_eng_hqd_from",
    Conditions={
      {HasHeader, header="From"},
      {FromList, list="black_eng_hqd_from"},
    },
    Actions={
      {DoSetInfo, info="{Tracking_black_eng_hqd_from}"},
    },
  },
  {
    Id="Tracking_bl_eng_cat",
    Conditions={
      {Any,
      c1={{CategoryMatch, category="Content/Other/Bitcoin/Cryptocurrency"}},
      c2={{CategoryMatch, category="Content/Other/Bitcoin/Blackmail"}},
      c3={{CategoryMatch, category="Content/PornoDating/ProbablePorno"}},
      c4={{CategoryMatch, category="Content/SEO/General"}},
      c5={{CategoryMatch, category="Content/Other/GetMoney/General"}},
      c6={{CategoryMatch, category="Content/Drugs/General"}},
      c7={{CategoryMatch, category="Content/PornoDating/Porno"}},
      c8={{CategoryMatch, category="Eastern/Content/Phishing/PhishingJp/BankAccount"}},
      c9={{CategoryMatch, category="Content/Seminar/SeminarStrong"}},
      c10={{CategoryMatch, category="Content/Other/Databases"}},
      c11={{CategoryMatch, category="Content/Other/GetMoney/General/Strong"}},
      c12={{CategoryMatch, category="Content/Bulk/BulkWeak"}},
      c13={{CategoryMatch, category="Content/Other/Databases/Spanish"}},
      c14={{CategoryMatch, category="Content/ChinaFactory/ChinaFactoryStrong"}},
      c15={{CategoryMatch, category="Content/PornoDating/DatingWeakWeak"}},
      c16={{CategoryMatch, category="Content/Bulk/General"}},
      c17={{CategoryMatch, category="Content/Drugs/Distorted"}},
      c18={{CategoryMatch, category="Content/Seminar"}},
      c19={{CategoryMatch, category="Content/ChinaFactory/Manufacture"}},
      c20={{CategoryMatch, category="Eastern/Content/Replica/GeneralReplica"}},
      c21={{CategoryMatch, category="Content/SEO/GreatSeo"}},
      c22={{CategoryMatch, category="Content/SEO/MyName"}},
      c23={{CategoryMatch, category="Content/Nigerian/Proposal"}},
      c24={{CategoryMatch, category="Content/SEO/BadSite"}},
      c25={{CategoryMatch, category="Content/Lottery/General"}},
      c26={{CategoryMatch, category="Content/Stufflikefishes/Lovers/Become"}},
      c28={{CategoryMatch, category="Content/Phishing/General/Email"}},
      c29={{CategoryMatch, category="Content/Nigerian/Funds"}},
      c30={{CategoryMatch, category="Content/Seminar/SeminarWeak"}},
      c31={{CategoryMatch, category="Content/Other/Deals/Russian"}},
      c32={{CategoryMatch, category="Content/Phishing_test/nigerian_nonstrict_2hits"}},
      c33={{CategoryMatch, category="Content/Other/Databases/Content"}},
      c34={{CategoryMatch, category="Content/Nigerian/CharacteristicWeak/General"}},
    },
    },
    Actions={
      {DoSetInfo, info="{Tracking_bl_eng_cat}"},
    },
  },
  {
    Id="Tracking_eq_sl_url",
    Conditions={
      {check.uniq_non_av_urls, max=20, min=1},
      {BodyMatch, where="urls", regexp="=//"},
    },
    Actions={
      {DoSetInfo, info="{Tracking_eq_sl_url}"},
    },
  },
  {
    Id="Tracking_quaran_from_sign",
    Conditions={
      {HeaderMatch, header="From", regexp=[=[[a-zE][\_\-]?S[Ii][Gg][Nn].*\<|(?i)\bdcsgn\b]=]},
      {HeaderMatch, header="From", regexp=[[@.*sign.*(?:>|\s*+$)]], negative=true},
      {HeaderMatch, header="From", regexp="(?i)design", negative=true},
      {HeaderMatch, header="From", regexp=[[@(?:[a-z0-9]+\.)?docusign\.(?:com|net)>]], negative=true},
      {HeaderMatch, header="From", regexp=[[@esignanywhere\.net>]], negative=true},
      {HeaderMatch, header="From", regexp=[[@globalsign\.com>]], negative=true},
      {HeaderMatch, header="From", regexp=[[@zapsign\.com\.br>]], negative=true},
      {HeaderMatch, header="From", regexp=[[@personio\.de>]], negative=true},
      {HeaderMatch, header="From", regexp=[[@mercedes-benz\.com>]], negative=true},
      {HeaderMatch, header="From", regexp=[[@esignatures\.io>]], negative=true},
      {HeaderMatch, header="From", regexp=[[@esign-app\.com>]], negative=true},
      {HeaderMatch, header="From", regexp=[[@assinar\.digital>]], negative=true},
      {HeaderMatch, header="From", regexp=[[@cloudsign\.jp>]], negative=true},
      {HeaderMatch, header="From", regexp=[[@onsign\.tv>]], negative=true},
      {HeaderMatch, header="From", regexp=[[@exelatech\.com>]], negative=true},
      {HeaderMatch, header="From", regexp=[[@simpsign\.com>]], negative=true},
      {HeaderMatch, header="From", regexp=[[@foxitsign\.com>]], negative=true},
      {HeaderMatch, header="From", regexp=[[@netrust\.net>]], negative=true},
      {HeaderMatch, header="From", regexp=[[@portaldeassinaturas\.com\.br>]], negative=true},
      {HeaderMatch, header="From", regexp=[[@mail\.SunSigns\.com>]], negative=true},
      {HeaderMatch, header="From", regexp=[[@bankfab\.com>]], negative=true},
      {HeaderMatch, header="From", regexp=[[@smallpdf\.com>]], negative=true},
      {HeaderMatch, header="From", regexp=[[@vandenbroele\.be>]], negative=true},
      {HeaderMatch, header="From", regexp=[[@eclipsoft\.com>]], negative=true},
      {HeaderMatch, header="From", regexp=[[@indecxmail\.com>]], negative=true},
      {HeaderMatch, header="From", regexp=[[\bsbcr\.jp>]], negative=true},
      {HeaderMatch, header="From", regexp=[[@shop\.rakuten\.co\.jp>]], negative=true},
      {HeaderMatch, header="From", regexp=[[\binfocert\.it>]], negative=true},
      {HeaderMatch, header="From", regexp=[[\borange\.com>]], negative=true},
      {HeaderMatch, header="From", regexp=[[\bdiba\.cat>]], negative=true},
      {HeaderMatch, header="From", regexp=[[\bemdha\.sa>]], negative=true},
      {HeaderMatch, header="From", regexp=[[\batlassian\.net>|\bdeepcloud\.swiss>|\bsefin\.it>|\bserpro\.gov\.br>]], negative=true},
      {HeaderMatch, header="From", regexp=[[\bkorona\.net>]], negative=true},
      {HeaderMatch, header="Message-Id", regexp=[[\bsimplesign\.io>|\bnotifications\.google\.com>]], negative=true},
      {BodyMatch, where="urls", regexp="/eSAWWebPublic/", negative=true},
      {HeaderMatch, header="From", regexp="(?i)lesignoli", negative=true},
    },
    Actions={
      {DoSetInfo, info="{Tracking_quaran_from_sign}"},
      {DoRateAdd, value=0},
      {DoQuarantineRecommend},
    },
  },
  {
    Id="Tracking_tink2",
    Conditions={
      {check.uniq_non_av_urls, max=2, min=1},
      {BodyMatch, where="urls", regexp=[[https://sites\.google\.com/view/\w++\?]]},
      {CheckUrlsCount, all=true, regexp=[[https://sites\.google\.com/view/\w++\?|mailto:]]},
    },
    Actions={
      {DoSetInfo, info="{Tracking_tink2}"},
      {DoRateAdd, value=0},
    },
  },
  {
    Id="Tracking_webmail_cloud_url",
    Conditions={
      {check.body_size, max=500000},
      {check.uniq_non_av_urls, max=5, min=1},
      {Any,
      w={{check.urls_uniq, list="weird_free_cloud_hosting", regexp=[[https?://[^/]*(?:cpanel|secure|roundcube|owa|mail|outlook|webaccess|update)[^/\.]*\.]]}},
      fd={{check.urls_uniq, list="free_dns_hosting", regexp=[[https?://[^/]*(?:cpanel|secure|roundcube|owa|mail|outlook|webaccess|update)[^/\.]*\.]]}},
      fh={{check.urls_uniq, list="free_hosting", regexp=[[https?://[^/]*(?:cpanel|secure|roundcube|owa|mail|outlook|webaccess|update)[^/\.]*\.]]}},
      pc={{check.urls_uniq, list="pop_cloud_hosting", regexp=[[https?://[^/]*(?:cpanel|secure|roundcube|owa|mail|outlook|webaccess|update)[^/\.]*\.]]}},
      pf={{check.urls_uniq, list="pop_free_hosting", regexp=[[https?://[^/]*(?:cpanel|secure|roundcube|owa|mail|outlook|webaccess|update)[^/\.]*\.]]}},
    },
      {BodyMatch, where="urls", regexp=[[https?://cloud\.mail\.ru\b|\bsafelinks\.protection\.outlook\.com\b|\bsecure-web\.cisco\.com\b|\.msk\.ru\b|\.amazonaws\.com\b|\bdatacloudmail\.ru\b|\bmailtasticcdn\.azureedge\.net\b|\bcloudfront\.net\b|\bmailfoogae\.appspot\.com\b|\bdisk\.yandex\.ru\b|\bsubstack\.com\b|\bmail\.onelink\.me\b|\bapi\.getemail\.io\b|\bmailimg\b|\bfilemailprod\b|\bumail-mail-open\b|\bemailtemplate\b|\bemailimg\b|\bemailsg\.monday\.com\b|\bmail365\.ru\b|\bm3652\.net\b]], negative=true},
    },
    Actions={
      {DoSetInfo, info="{Tracking_webmail_cloud_url}"},
    },
  },
  {
    Id="Tracking_susp_rec_mru",
    Conditions={
      {HeaderMatch, header="Received", regexp=[[\bfake_e_aj_host\b]]},
    },
    Actions={
      {DoSetInfo, info="{Tracking_susp_rec_mru}"},
    },
  },
  {
    Id="Tracking_urls_ZWNJ",
    Conditions={
      {check.uniq_non_av_urls, max=10, min=1},
      {Any,
      s1={{BodyMatch, where="urls", regexp=[=[[\x{200b}-\x{200d}\x{00ad}]]=]}},
      s2={{BodyMatch, where="urls", regexp="%E2%80%8B"}},
    },
    },
    Actions={
      {DoSetInfo, info="{Tracking_urls_ZWNJ}"},
    },
  },
  {
    Id="Tracking_in_reply_empty",
    Conditions={
      {HasHeader, header="In-Reply-To"},
      {HeaderMatch, header="In-Reply-To", regexp=[[^\s*$]]},
    },
    Actions={
      {DoSetInfo, info="{Tracking_in_reply_empty}"},
    },
  },
  {
    Id="Tracking_tags_c_exception",
    Conditions={
      {check.all_tags_count, max=3},
    },
    Actions={
      {DoSetInfo, info="{Tracking_tags_c_exception}"},
    },
  },
  {
    Id="Tracking_tags_br_only",
    Conditions={
      {check.unique_tags_sequence, value="br"},
    },
    Actions={
      {DoSetInfo, info="{Tracking_tags_br_only}"},
    },
  },
  {
    Id="Tracking_quaran_urls_secureserver",
    Conditions={
      {check.uniq_non_av_urls, max=30, min=1},
      {BodyMatch, where="urls", regexp=[[/\d++\.\d++\.\d++\.\d++\.host\.secureserver\.]]},
    },
    Actions={
      {DoSetInfo, info="{Tracking_quaran_urls_secureserver}"},
      {DoQuarantineRecommend},
    },
  },
  {
    Id="Tracking_alexus_mailer",
    Conditions={
      {HasHeader, header="X-PHP-Originating-Script"},
      {HeaderMatch, header="X-PHP-Originating-Script", regexp="alexusMailer"},
    },
    Actions={
      {DoSetInfo, info="{Tracking_alexus_mailer}"},
    },
  },
  {
    Id="Tracking_image_hosting",
    Conditions={
      {check.body_size, max=400000, min=100},
      "CATEGORY_URLS_IMAGE_HOSTING",
    },
    Actions={
      {DoSetInfo, info="{Tracking_image_hosting}"},
    },
  },
  {
    Id="Tracking_M19946",
    Conditions={
      {check.body_size, max=200000},
      {check.uniq_non_av_urls, min=3},
      {CategoryMatch, category="Content/SEO/General"},
      "FROM_MAIL_FREE_HOSTING",
      {CheckUrlsCount, min=3, regexp="https?://[^/]++/?$"},
    },
    Actions={
      {DoSetInfo, info="{Tracking_M19946}"},
    },
  },
  {
    Id="Tracking_M20411_vir",
    Conditions={
      {check.uniq_non_av_urls, min=1},
      {CategoryMatch, category="Internal-LGS/RL"},
      "CONTENT_TYPE_BOUNDARY_SWIFT",
      {HeaderMatch, header="Message-Id", regexp=[[<(?![a-z]++@|\d++@)[a-f\d]++@]]},
      "TEXT_SINGLE_LINE",
      {Any,
      body1={"BODY_FAKE_URLS"},
      body2={"BODY_HTTP_HTTPS_MISMATCH"},
      body3={"BODY_HTML_INVALID_TAGS_STRONG"},
    },
    },
    Actions={
      {DoSetInfo, info="{Tracking_M20411_vir}"},
    },
  },
  {
    Id="Tracking_xlam",
    Conditions={
      {Any,
      xll1={{AttachmentHeaderMatch, header="Content-Disposition", regexp=[[\.xll\b]]}},
      xll2={{AttachmentHeaderMatch, header="Content-Type", regexp=[[\.xll\b]]}},
      xll3={{AttachmentHeaderMatch, header="Content-Type", regexp="application/x-excel"},{AttachmentHeaderMatch, header="Content-Type", regexp=[[(?i)(?:application/(?:msword|msonenote|(?:x-)?msexcel|vnd\.ms-excel(?:\.[a-z\d]++){0,5}|vnd\.ms-word(?:\.[a-z\d]++){0,5}|vnd\.ms-powerpoint(?:\.[a-z\d]++){0,5}|vnd\.(?:[\w-]++\.)?opendocument\.text|vnd\.ms-access(?:\.[a-z\d]++){0,5}|msword doc|rtf|x-msword|vnd\.openxmlformats-officedocument(?:\.[a-z\d]++){0,5})[.;]|application/(?:octet-stream|xml);\s*name=\s*+"?(?:[^.]++\.)+?(?:(?:doc|xls)[xm]?|rtf|odt|one|ics|psw|xll)"?)]], negative=true}},
      c_disp={{AttachmentHeaderMatch, header="Content-Disposition", regexp=[[\.xlam?\b]]}},
      c_type={{AttachmentHeaderMatch, header="Content-Type", regexp=[[\.xlam?\b]]}},
    },
    },
    Actions={
      {DoSetInfo, info="{Tracking_xlam}"},
    },
  },
  {
    Id="Tracking_E27636",
    Conditions={
      {HeaderMatch, header="Message-ID", regexp="@localhost>"},
      {BodyMatch, where="urls", regexp=[[^http://www\.]]},
      {CheckUrlsCount, all=true, regexp=[[https?://www\.|\.(?:jpe?g|png|bmp|gif|svg)$]]},
    },
    Actions={
      {DoSetInfo, info="{Tracking_E27636}"},
    },
  },
  {
    Id="Tracking_url_with_dash",
    Conditions={
      {BodyMatch, where="urls", regexp=[[http://[^/]++/[A-Za-z]++-[A-Za-z]++/[\w@.-]++$]]},
      {BodyMatch, where="urls", regexp=[[http://[^/]++/[\w@.-]++/[A-Za-z]++-[A-Za-z]++$]]},
    },
    Actions={
      {DoSetInfo, info="{Tracking_url_with_dash}"},
    },
  },
  {
    Id="Tracking_BOUNDARY_HEX_32_WITH_EQ",
    Conditions={
      {Any,
      c_type1={"CONTENT_TYPE_BOUNDARY_HEX_32_WITH_EQ"},
      c_type2={"CONTENT_PLAIN",{HeaderMatch, header="User-Agent", regexp="Roundcube Webmail"}},
    },
      "MSGID_HEXADECIMAL_32_LOWCAPS",
      {HeaderMatch, header="From", regexp=[[(?i)[.@](?:stanfordproofreading\.com|ipdinstitute\.ch|sipatex\.co\.id|ppcastellon\.com|kinotuskanac\.hr|dostavazvuka\.hr)]], negative=true},
      {check.from_second_level_domain, regexp=[[\.(?:by|ru)\b]], negative=true},
      {CategoryMatch, category="Internal-LGS/RL", negative=true},
      {Any,
      type2={"TO_AND_CC_MISSED_OR_UNDISCLOSED"},
      type3={"MISC_X_PHP_SCRIPT"},
      type4={"HEADERS_FROM_MATCHES_TO"},
      type5={"FROM_KNOWN_COMPANIES_WO_CORRECT_DKIM"},
      type6={"FROM_KNOWN_COMPANIES_WO_KNOWN_DOMAIN"},
      type7={"FROM_BANKS_WO_CORRECT_DKIM"},
      type8={"FROM_BANKS_WO_CORRECT_FROM_DOMAIN"},
    },
    },
    Actions={
      {DoSetInfo, info="{Tracking_BOUNDARY_HEX_32_WITH_EQ}"},
    },
  },
  {
    Id="Tracking_url_zip_or_exe",
    Conditions={
      {check.uniq_non_av_urls, max=10},
      {FromList, list="real_kaspersky_domains", negative=true},
      {check.from_domain, list="real_kaspersky_domains_new", negative=true},
      {Any,
      doc_share={{check.urls_uniq, list="doc_share_hosting", regexp=[[(?i)https?://.+\.(?:cmd|pif|dat|exe|scr|bat|vhdx|iso|dot|nls|jar|bz2?|zip|rar|ace|lzh|tar|t?gz|7z|vbs|hta)(?:$|\?)]]}},
      other_url={{BodyMatch, where="urls", regexp=[[\bgithub\.com/.+\.(?:cmd|pif|dat|exe|scr|bat|vhdx|iso|dot|nls|jar|bz2?|zip|rar|ace|lzh|tar|t?gz|7z|vbs|hta|uue)(?:$|\?)]]}},
      pop_cloud={{check.urls_uniq, list="pop_cloud_hosting", regexp=[[(?i)https?://.+\.(?:cmd|pif|dat|exe|scr|bat|vhdx|iso|dot|nls|jar|bz2?|zip|rar|ace|lzh|tar|t?gz|7z|vbs|hta)(?:$|\?)]]}},
    },
      {BodyMatch, where="urls", regexp=[[amazonaws\.com|sharepoint\.com|(?:disk|forms)\.yandex\.ru|oraclecloud\.com|\bselcdn\.ru|\.box\.com/]], negative=true},
      {BodyMatch, where="urls", regexp=[[https?://(?:10|192|172)\.\d{1,3}\.\d{1,3}\.\d{1,3}/]], negative=true},
      {BodyMatch, where="urls", regexp=[[(?i)report|pdmweb\.exe\?|\bjira\b]], negative=true},
      {Exception, header="From", regexp=[[(?i)[@.](?:reestrdoma\.com|fortinet\.com|grupoins\.com|infosec\.ru|hp\.com|spiderfoot\.net|jotform\.com)\b]]},
    },
    Actions={
      {DoSetInfo, info="{Tracking_url_zip_or_exe}"},
    },
  },
  {
    Id="Tracking_url_zip_or_exe_2",
    Conditions={
      "HEADERS_NOT_IN_REPLY",
      {FromList, list="real_kaspersky_domains", negative=true},
      {check.from_domain, list="real_kaspersky_domains_new", negative=true},
      {BodyMatch, where="urls", regexp=[[(?i)https?://.+\.(?:cmd|pif|dat|exe|scr|bat|vhdx|iso|dot|nls|jar|bz2?|zip|rar|ace|lzh|tar|t?gz|7z|vbs|hta)(?:$|\?)]]},
      {HeaderMatch, header="From", regexp=[[(?i)[.@](?:nornik\.ru|volganet\.ru|gov67\.ru|beeline\.ru|gridcom-rt\.ru|slo-zeleznice\.si|sberbank\.ru|rosneft\.ru|roseltorg\.ru|tigo\.com\.co|linuxfoundation\.org|1c\.ru|shd\.gov\.co|adcock\.com|orenpay\.ru|wba\.com\.br|sharepointonline\.com)]], negative=true},
      {BodyMatch, where="urls", regexp=[[https?://(?:10|192|172)\.\d{1,3}\.\d{1,3}\.\d{1,3}/]], negative=true},
      {BodyMatch, where="urls", regexp=[[(?i)report|pdmweb\.exe\?]], negative=true},
    },
    Actions={
      {DoSetInfo, info="{Tracking_url_zip_or_exe_2}"},
    },
  },
  {
    Id="Tracking_doc_macro",
    Conditions={
      "FROM_MAIL_FREE_HOSTING",
      "HEADERS_NOT_IN_REPLY",
      {AttachmentHeaderMatch, header="Content-Type", regexp=[[(?i)(?:application/(?:msword|vnd\.ms-word(?:\.[a-z\d]++){0,5}|msword doc|x-msword|vnd\.openxmlformats-officedocument(?:\.[a-z\d]++){0,5})[.;]|application/(?:octet-stream|xml);\s*name=\s*+"?(?:[^.]++\.)+?(?:doc)[xm]?"?)]]},
      {check.filenames_from_archive, regexp=[[/vbaProject\.bin]]},
    },
    Actions={
      {DoSetInfo, info="{Tracking_doc_macro}"},
    },
  },
  {
    Id="Tracking_vir_bb_attach",
    Conditions={
      {CategoryMatch, category="Content/Other/B2b/ForChief", negative=true},
      {HeaderMatch, header="From", regexp=[[(?i)[.@](?:maersk\.com|steigenbergeraldau\.com|sibur\.ru)\b]], negative=true},
      {Any,
      bb1={{CategoryMatch, category="Content/AttachmentTypes/General/Invoice"}},
      bb2={{CategoryMatch, category="Tricks/ReadAttachment"}},
      bb3={{CategoryMatch, category="Tricks/FalseNotifications"}},
      bb4={{CategoryMatch, category="Test/WeAreInterested"}},
    },
      {Any,
      to1={"TO_AND_CC_MISSED_OR_UNDISCLOSED"},
      to2={"HEADERS_FROM_MATCHES_TO"},
      from1={"FROM_DIFFERENT_KNOWN"},
      from2={"FROM_KNOWN_COMPANIES_WO_CORRECT_DKIM"},
      from3={"FROM_BANKS_WO_CORRECT_DKIM"},
      from4={"FROM_MAIL_FREE_HOSTING"},
    },
      {Any,
      att1={"ATTACHMENT_ARCHIVED_EXECUTABLE_FILE"},
      att2={"ATTACHMENT_EXECUTABLE_FILE_IN_ARCHIVE"},
      att3={"ATTACHMENT_ARCHIVED_ZIP_FILE"},
      att4={"ATTACHMENT_MSDOS"},
      att5={"ATTACHMENT_WEIRD_MSDOS"},
    },
    },
    Actions={
      {DoSetInfo, info="{Tracking_vir_bb_attach}"},
    },
  },
  {
    Id="Tracking_E27619v_tink",
    Conditions={
      {AttachmentHeaderMatch, header="Content-Type", regexp=[[\.ics\b]]},
      {Any,
      att1={{AttachmentHeaderMatch, header="Content-Type", regexp=[=[[O0Оо][TТт][KКк][PРр](?:bl|Ы|ы)[TТт][bЬь][^.]++\.ics]=]}},
      att2={{BodyMatch, where="raw_content", regexp=[[URL:https://[^/]++/[\w-]++#\d++\b]]}},
    },
    },
    Actions={
      {DoSetInfo, info="{Tracking_E27619v_tink}"},
    },
  },
  {
    Id="Prob_quaran_E27884_ph",
    Conditions={
      {check.body_size, max=3000000},
      "CONTENT_MIXED_OR_RELATED",
      "CONTENT_TYPE_BOUNDARY_DIG",
      {check.mime_headers_sequence, value="content-type:from:to:subject:date:message-id:"},
      {HeaderMatch, header="Message-ID", regexp=[[<1[0-9]{11}\.\d++\.\d++@]]},
      {Exception, header="From", regexp=[[(?i)[.@](?:haluansistemintegrasi\.com|boxbattle\.ru)\b]]},
      {Exception, header="From", regexp=[=[[@.]vovlekay\.online\b]=]},
      {Any,
      date={"DATE_LOCAL"},
      attach={"ATTACHMENT_IMAGE_TYPE"},
    },
    },
    Actions={
      {DoSetInfo, info="{Prob_quaran_E27884_ph}"},
      {DoRateAdd, value=30},
      {DoQuarantineRecommend},
    },
  },
  {
    Id="Tracking_bound_dig_msgid_missed",
    Conditions={
      "CONTENT_TYPE_BOUNDARY_DIG",
      "MAILER_MISSED",
      "MSGID_MISSED",
      {HeaderMatch, header="Content-Type", regexp=[[boundary="===============\d{10}=="]]},
      {HeaderMatch, header="From", regexp=[[(?i)[.@](?:unicredit\.ru|labracon\.ru|garant\.ru|nashaigrushka\.ru|vologda\.ru|dvrcpod\.ru|dvec\.ru|energosbyt\.by|dp\.mosreg\.ru|trisa\.ch)]], negative=true},
      {Exception, header="From", regexp=[[\bremdizel\.com\b]]},
      {BodyMatch, where="urls", regexp=[[\blinx\.com\.br\b]], negative=true},
    },
    Actions={
      {DoSetInfo, info="{Tracking_bound_dig_msgid_missed}"},
    },
  },
  {
    Id="Tracking_werewolf_vir",
    Conditions={
      {Any,
      url1={{BodyMatch, where="urls", regexp=[[^https?://[\w.-]*(?:cloud|download|disc|disk|file|document|yandeks|box|storage|drive|attachment|drop|upload|media|share|transfer|doc)[\w.-]*+/[^/]+\.(?:pdf|docx?)$]]}},
      url2={{check.uniq_non_av_urls, max=3, min=1},"FROM_MAIL_FREE_HOSTING",{BodyMatch, where="urls", regexp=[[^https?://[\w.-]*(?:cloud|download|disc|disk|file|document|yandeks|storage|drive|attachment|drop|upload|doc|inbox)[\w.-]*+/(?:[^/]++/?|(?:[^/]++/){2,5}[\w-]*\d{15,30})$]]}},
      url3={{BodyMatch, where="urls", regexp=[[^https?://[\w.-]*(?:cloud|download|disc|disk|file|document|yandeks|box|storage|drive|attachment|drop|upload|media|share|transfer|doc)[\w.-]*+/(?:[^/]+/)?[^/]+\.(?:zip|rar|ace|lzh|tar|t?gz|7z)$]]}},
    },
      {Any,
      rus1={"SUBJECT_RUS_LETTER"},
      rus2={"FROM_RUS_LETTER"},
    },
      {UrlsList, list="pop_free_hosting", negative=true},
      {UrlsList, list="pop_cloud_hosting", negative=true},
      {UrlsList, list="doc_share_hosting", negative=true},
      {UrlsList, list="free_hosting", negative=true},
      {HeaderMatch, header="From", regexp=[[(?i)[.@](?:s7tr\.ru|split\.yandex\.ru|mediariver\.ru|megamarket\.ru|itms\.ru|iccdev\.ru|rushydro\.ru|docereprof\.ru)]], negative=true},
      {BodyMatch, where="urls", regexp=[[(?i)skillbox\.ru|sbercloud\.ru|p6toolbox\.ru|yandexcloud\.net|litebox\.ru|pdfdocscan\.page\.link|drive-avto\.shop|i2-doc\.abr\.ru|action-media\.ru|diadoc\.ru|doctor|resurs-media\.ru|alfadriver\.alfastrah\.ru|driveclickbank\.ru|samsungcloud\.com|boxberry\.ru|amediateka\.ru|drive\.(?:usercontent\.)?google\.com/|filereader\.page\.link|g-cloud\.by|share\.google|websdisk\.com|lmediagroup\.ru|\.mts\.(?:by|ru)\b|\bati\.st\b|comita\.ru|kitcrm\.ru|simplawyer\.com|discount|cddisk\.avtobus\.spb\.ru/|aerodisk\.ru/|files-center\.org/|selstorage\.(?:ru|dev)/|discord\.gg/|\.wb\.ru\b|psk-lik\.cloud|rftorgi\.ru|endocrincentr\.ru|cloudtips\.ru|\bfdoc\.ru\b|filec\.weinspection\.com\b|\bhrfile\.ru\b|ipsedocet\.it|dprofile\.ru|becloud\.by|zvyozdochkanasha\.ru|megafon\.cloud|msk-cloud\.pioneer\.ru|yandex\.cloud/|cloudfront\.net|cloudpayments\.ru|tander\.ru/]], negative=true},
      {BodyMatch, where="urls", regexp=[[https?://(?:files?|docs?|downloads?|cloud|profiles?|cdoc|kaiten|disk|storage|\b(?:file|web)?share|upload)\.]], negative=true},
    },
    Actions={
      {DoSetInfo, info="{Tracking_werewolf_vir}"},
      {DoQuarantineRecommend},
    },
  },
  {
    Id="Tracking_E27878a",
    Conditions={
      {check.uniq_non_av_urls, min=1},
      {Any,
      url={{BodyMatch, where="urls", regexp=[[/\d++_s?md(?:/\d++){5}|[/#](?:cl|un|op|oop)/\d++_s?md|#\?act=(?:cl|un|op|oop)&pid=\d++_md&]]}},
      from={{HeaderMatch, header="From", regexp="<[^_]++_-mail_[^@]++@"}},
      subj={{HeaderMatch, header="Subject", regexp=[[(?:#|-----)[^\s]++\s*+$]]}},
      from1={{HeaderMatch, header="From", regexp="(?:#|--)[^<]++<"}},
      msgid1={{HeaderMatch, header="Message-Id", regexp=[[<[a-z\d]{22}-[A-Za-z\d]{7}-[A-Za-z\d]{7}-[a-z\d]{4}-[a-z\d]{4}-[A-Za-z\d]{9}-[A-Za-z\d]{8}@|@ibm\.com>]]}},
      msgid2={{HeaderMatch, header="Message-Id", regexp=[[<[A-Za-z\d]{4}\.([A-Za-z\d]{8})([A-Za-z\d]{4})\.\1\2\.\1@]]}},
      msgid3={{HeaderMatch, header="Message-Id", regexp=[[<[^-]++-[^+]++\+-\*///@]]}},
    },
    },
    Actions={
      {DoSetInfo, info="{Tracking_E27878a}"},
    },
  },
  {
    Id="Tracking_localhost_vir",
    Conditions={
      "CONTENT_MIXED_OR_RELATED",
      {HeaderMatch, header="Message-Id", regexp=[[<\d++@localhost>|\.MAI@]]},
      {Exception, header="From", regexp=[[(?i)[@.](?:alamiria\.com|adriapa\.hr)\b]]},
      {Any,
      to1={"TO_AND_CC_MISSED_OR_UNDISCLOSED"},
      to2={"HEADERS_FROM_MATCHES_TO"},
    },
    },
    Actions={
      {DoSetInfo, info="{Tracking_localhost_vir}"},
    },
  },
  {
    Id="Tracking_qbot_url",
    Conditions={
      {Any,
      pdf_url={{check.pdf_urls, regexp=[[https?://(?:[^/]++/){2,4}\?\w++$]]}},
      body_url={{check.uniq_non_av_urls, value=1},{BodyMatch, where="urls", regexp=[[https?://(?:[^/]++/){2,4}\?\w++$]]}},
    },
      {BodyMatch, where="urls", regexp=[[(?i)\?unsubscribe|keiba\.cc|mail\.ru/compose/\?|mum\.by/|\btbank\.ru\b|febooti\.com|agt72\.ru|/track(?:ing)?/\?|\.jp/d/\?|\bintickets\.ru\b|\btechzd\.ru\b]], negative=true},
    },
    Actions={
      {DoSetInfo, info="{Tracking_qbot_url}"},
    },
  },
  {
    Id="Tracking_zimbra_javamail",
    Conditions={
      "CONTENT_TYPE_BOUNDARY_PART",
      "MAILER_ZIMBRA",
      "MSGID_JAVAMAIL",
      {HeaderMatch, header="From", regexp=[[(?i)[.@](?:grancanaria\.com|gobiernodecanarias\.org|nsu\.ru|aari\.ru|ntvpkedr\.ru)\b]], negative=true},
      {Any,
      to={"TO_AND_CC_MISSED_OR_UNDISCLOSED"},
      from={"FROM_NEW_DOMAIN"},
      from_to={"HEADERS_FROM_MATCHES_TO"},
    },
    },
    Actions={
      {DoSetInfo, info="{Tracking_zimbra_javamail}"},
    },
  },
  {
    Id="Tracking_M20860_vir",
    Conditions={
      "CONTENT_TEXT_PLAIN_OR_HTML",
      "CONTENT_TYPE_INCORRECT_BIT_FOR_C_TRANSFER_ENCODING",
      "CONTENT_TYPE_WITHOUT_C_TRANSFER_ENCODING",
      "MAILER_MISSED",
      {Any,
      hdr1={{check.mime_headers_sequence, value="to:subject:content-type:from:message-id:date:"}},
      hdr2={{check.mime_headers_sequence, value="to:subject:content-type:from:date:message-id:"}},
    },
      {Any,
      misc={"MISC_X_PHP_SCRIPT"},
      msgid={"MSGID_DATE_HEX32"},
    },
    },
    Actions={
      {DoSetInfo, info="{Tracking_M20860_vir}"},
    },
  },
  {
    Id="Tracking_date_pacific_rus",
    Conditions={
      "DATE_USA_PACIFIC",
      {Any,
      rus1={"SUBJECT_RUS_LETTER"},
      rus2={"FROM_RUS_LETTER"},
    },
      {Any,
      url={{BodyMatch, where="urls", regexp="https?://[^@]++@"}},
      att1={"ATTACHMENT_EXECUTABLE_FILE_IN_ARCHIVE"},
      att2={"ATTACHMENT_CONTENT_TYPE_ZIP"},
      from={"FROM_MAIL_TOP_NOTSPAM"},
      engine={"CONTENT_TYPE_BOUNDARY_MS","MSGID_HEXADECIMAL_32"},
    },
    },
    Actions={
      {DoSetInfo, info="{Tracking_date_pacific_rus}"},
    },
  },
  {
    Id="Tracking_amspam_news",
    Conditions={
      {check.from_domain, regexp=[[^[a-z\d]++\.[a-z-]*(?:retirement|invest|wallstreet|financ|rich|capital|insider|trad|crypt|bank|stock|market|benefit|asset|profit|money|wealth)[^.]*+\.[a-z]++$]]},
      {Any,
      marketer1={"MSGID_LOWHEX_8_4_4_4_12",{HeaderMatch, header="List-Unsubscribe", regexp=[[/subscription_center\.aspx\?]]}},
      marketer2={{HeaderMatch, header="Message-id", regexp=[[<[a-z]{6}\d++@]]},{CheckUrlsCount, min=1, regexp=[[\.mailsrv-e\.com/click]]}},
      marketer3={{HeaderMatch, header="List-Unsubscribe", regexp=[[\.eomail\d*+\.com/unsubscribe\?]]}},
    },
    },
    Actions={
      {DoSetInfo, info="{Tracking_amspam_news}"},
    },
  },
  {
    Id="Tracking_list_urls_amspam",
    Conditions={
      {check.uniq_non_av_urls, min=1},
      {UrlsList, list="urls_amspam"},
      {HeaderMatch, header="From", regexp=[[(?i)[.@](?:buk\.cl|mosreg\.ru|jp|kra\.go\.ke|airarabia\.com)\b]], negative=true},
      {BodyMatch, where="urls", regexp=[[\bkenya-revenue-authority\b]], negative=true},
    },
    Actions={
      {DoSetInfo, info="{Tracking_list_urls_amspam}"},
    },
  },
  {
    Id="Tracking_amspam_page_link",
    Conditions={
      {check.uniq_non_av_urls, min=1},
      "FROM_NEW_DOMAIN",
      {BodyMatch, where="urls", regexp=[[\.page\.link/]]},
      {BodyMatch, where="urls", regexp=[[blogger\.googleusercontent\.com/]]},
    },
    Actions={
      {DoSetInfo, info="{Tracking_amspam_page_link}"},
    },
  },
  {
    Id="Tracking_M20944_vir",
    Conditions={
      "HEADERS_NOT_LIST",
      "MAILER_MISSED",
      "SUBJECT_RUS_LETTER",
      {check.mime_headers_sequence, value="date:from:organization:to:message-id:subject:content-type:"},
      {HeaderMatch, header="Message-ID", regexp=[[<\d++\.\d{14}@]]},
      {HeaderMatch, header="Content-Type", regexp=[[boundary="-{10}[A-F\d]{17}"]]},
      {HeaderMatch, header="From", regexp=[[(?i)[.@](?:anixtd\.ru|gomelenergo\.by|abrasives\.ru|gastronom18\.ru|rsnet\.ru|nevainstrument\.ru|argumenti\.ru|tppsamara\.ru|bellesexport\.by|sonnekreis\.com|gomel\.by|tehpharm\.ru|rnpcmt\.by|steklosouz\.ru)\b]], negative=true},
      {Any,
      att0={"ATTACHMENT_MSWORD"},
      att1={"ATTACHMENT_ARCHIVED_EXECUTABLE_FILE"},
      att2={"ATTACHMENT_EXECUTABLE_FILE_IN_ARCHIVE"},
      att3={"ATTACHMENT_ARCHIVED_ZIP_FILE"},
      att4={"ATTACHMENT_MSDOS"},
      att5={"ATTACHMENT_WEIRD_MSDOS"},
    },
    },
    Actions={
      {DoSetInfo, info="{Tracking_M20944_vir}"},
    },
  },
  {
    Id="Tracking_HEX_NOT_32_28",
    Conditions={
      "CONTENT_TYPE_BOUNDARY_HEX_NOT_32_28",
      "MSGID_LOWCAPS_HEX_NOT_32_28_WITH_40",
      {Exception, header="From", regexp=[=[[@.]ac-forum\.ru\b]=]},
      {Exception, header="From", regexp=[=[[@.]cta-news\.ru\b]=]},
      {Exception, header="From", regexp=[=[[@.]primevents\.ru\b]=]},
      {Exception, header="From", regexp=[=[[@.]softlinedirect\.ru\b]=]},
      {Exception, header="From", regexp=[=[[@.]gardatech\.ru\b]=]},
      {Exception, header="From", regexp=[=[[@.]mvk\.ru\b]=]},
      {Exception, header="From", regexp=[=[[@.]sodis\.ru\b]=]},
      {Exception, header="From", regexp=[=[[@.]labteh\.com\b]=]},
      {Exception, header="from", regexp=[[\.kz\b]]},
      {Exception, header="from", regexp=[[\.uz\b]]},
    },
    Actions={
      {DoSetInfo, info="{Tracking_HEX_NOT_32_28}"},
    },
  },
  {
    Id="Tracking_rus_pass_vir",
    Conditions={
      {CategoryMatch, category="Content/Other/Password"},
      "ATTACHMENT_CONTENT_TYPE_ZIP",
      {Any,
      rus1={"SUBJECT_RUS_LETTER"},
      rus2={"FROM_RUS_LETTER"},
    },
      {Any,
      att1={{check.filenames_from_archive, regexp=[[(?i)\.\s*+pdf\s*+\.]]}},
      att2={{AttachmentHeaderMatch, header="Content-Type", regexp=[[(?i)\.\s*+pdf\s*+\.]]}},
    },
    },
    Actions={
      {DoSetInfo, info="{Tracking_rus_pass_vir}"},
    },
  },
  {
    Id="Tracking_b1_hex32_low",
    Conditions={
      "CONTENT_TYPE_BOUNDARY_B1",
      "MAILER_MISSED",
      "MSGID_HEXADECIMAL_32_LOWCAPS",
      {check.mime_headers_sequence, value="to:subject:date:from:message-id:content-type:content-transfer-encoding:"},
      {BodyMatch, where="urls", regexp=[[(?i)\btadviser\.ru\b]], negative=true},
      {check.pdf_urls, regexp=[[tcpdf\.org]], negative=true},
      {Exception, header="From", regexp=[[(?i)[.@]curs\.kz\b]]},
      {Exception, header="From", regexp=[[(?i)[.@]responsa\.kz\b]]},
    },
    Actions={
      {DoSetInfo, info="{Tracking_b1_hex32_low}"},
    },
  },
  {
    Id="Tracking_Multipart",
    Conditions={
      "CONTENT_MIXED",
      {AttachmentHeaderMatch, header="Content-Type", regexp="Multipart/alternative"},
      {Any,
      txt={"TEXT_EMPTY"},
      smtp={"HEADERS_DOMAIN_FROM_NOT_MATCHES_SMTP"},
    },
      {HeaderMatch, header="From", regexp=[[(?i)[.@](?:dalli-service\.com)\b]], negative=true},
    },
    Actions={
      {DoSetInfo, info="{Tracking_Multipart}"},
    },
  },
  {
    Id="Tracking_sensi_https",
    Conditions={
      {BodyMatch, where="urls", regexp="^(?!https?:|HTTPS?:|Https?:)[Hh][Tt][Tt][Pp][Ss]?://"},
    },
    Actions={
      {DoSetInfo, info="{Tracking_sensi_https}"},
    },
  },
  {
    Id="Tracking_quaran_msgid_14_16",
    Conditions={
      "MAILER_MISSED",
      "MSGID_DATE_HEX32",
      {HeaderMatch, header="Message-ID", regexp=[[<\d{14}\.[A-F\d]{16}@]]},
      {Exception, header="From", regexp=[=[[@.]api\.de\b]=]},
      {Exception, header="From", regexp=[=[[@.]italcambio\.com\b]=]},
      {Exception, header="From", regexp=[=[[@.]newsletter\.cityline\.com\b]=]},
      {Exception, header="From", regexp=[=[[@.]jumaalcapitalsllc\.com\b]=]},
      {Any,
      seq1={{check.mime_headers_sequence, value="from:to:subject:date:message-id:content-type:content-transfer-encoding:"}},
      seq2={{check.mime_headers_sequence, value="from:to:date:message-id:content-type:content-transfer-encoding:"}},
      seq3={{check.mime_headers_sequence, value="from:to:date:message-id:content-type:content-transfer-encoding:subject:"}},
      seq4={{check.mime_headers_sequence, value="from:to:subject:date:message-id:list-unsubscribe:content-type:content-transfer-encoding:"}},
    },
    },
    Actions={
      {DoSetInfo, info="{Tracking_quaran_msgid_14_16}"},
      {DoQuarantineRecommend},
    },
  },
  {
    Id="Tracking_partner_vir",
    Conditions={
      "CONTENT_TYPE_BOUNDARY_EQ_LOW_LINE",
      "MSGID_E1",
      {HasHeader, header="Organization"},
      {HeaderMatch, header="Message-ID", regexp=[[\.mail\.hosting\.nic\.ru\b]]},
    },
    Actions={
      {DoSetInfo, info="{Tracking_partner_vir}"},
    },
  },
  {
    Id="Tracking_backscatter_exe",
    Conditions={
      {check.body_size, min=300},
      {check.text_size, min=30},
      "CONTENT_MULTIPART",
      {AttachmentHeaderMatch, header="Content-Type", regexp="(?i)message/rfc"},
      {Any,
      att1={"ATTACHMENT_EXECUTABLE_FILE_IN_ARCHIVE"},
      att2={"ATTACHMENT_ARCHIVED_ZIP_FILE"},
      att3={"ATTACHMENT_MSDOS"},
      att4={"ATTACHMENT_WEIRD_MSDOS"},
      att5={"ATTACHMENT_ARCHIVED_EXECUTABLE_FILE"},
    },
    },
    Actions={
      {DoSetInfo, info="{Tracking_backscatter_exe}"},
    },
  },
  {
    Id="Tracking_E28722",
    Conditions={
      {check.uniq_non_av_urls, min=1},
      "FROM_MAIL_FREE_HOSTING",
      "URLS_IMAGE_HOSTING",
      {BodyMatch, where="urls", regexp=[[(?i)\b(?:nalog\.ru|check\.yandex\.ru|platformaofd\.ru|taxi\.yandex\.net)\b]], negative=true},
      {Any,
      engine={{check.from_domain, value="gmail.com"},"MSGID_MISSED_OR_DATE_HEX32"},
      url_inc={"URLS_INCORRECT_AT"},
      one_word={"TEXT_BODY_HAS_SINGLE_WORD"},
    },
    },
    Actions={
      {DoSetInfo, info="{Tracking_E28722}"},
    },
  },
  {
    Id="Tracking_dating_host",
    Conditions={
      {check.uniq_non_av_urls, min=1},
      "CATEGORY_DATING",
      {Any,
      u1={"URLS_PROB_PHISHING_AVG"},
      u2={"URLS_POP_FREE_CLOUD_HOSTING"},
      u3={"URLS_SHORT_URLS_UNION"},
      u4={"URLS_CLOUD_STORAGE"},
      u5={"URLS_IMAGE_HOSTING"},
    },
    },
    Actions={
      {DoSetInfo, info="{Tracking_dating_host}"},
    },
  },
  {
    Id="Tracking_dating_text_input_url",
    Conditions={
      {check.body_size, max=10000},
      {check.uniq_non_av_urls, max=5},
      {FromList, list="mail_top_notspam", negative=true},
      {Any,
      b1={{BodyMatch, where="text", regexp=[[(?i)\{http[^}]+?\}{1,2}\s*+(?:peep|(?:follow|hit|get at|find) me|(?:take a )?look at|reach out|check (?:this )?out|(?:\w++\W*+){0,3}(?:profile|match|compatibility))]]},{check.second_level_domains, value=emlvalue.from_second_level_domain, negative=true}},
      b2={{BodyMatch, where="text", regexp=[[(?i)(?:peep|(?:follow|hit|get at|find) (?:me|fastl?y?|quickl?y?)|look at|reach out|compatibility|profile|match|what do you)(?:\W*+\w++)?\W*+http]]}},
    },
      {Exception, header="From", regexp=[[\btaxnet\.ru\b]]},
      {Exception, header="From", regexp=[[\bfriendwork\.ru\b]]},
    },
    Actions={
      {DoSetInfo, info="{Tracking_dating_text_input_url}"},
    },
  },
  {
    Id="Tracking_arrow_http",
    Conditions={
      {check.body_size, max=5000},
      {check.uniq_non_av_urls, min=1},
      {Any,
      subj={{HeaderMatch, header="subject", regexp=[[>>\s*+\{?https?://]]}},
      text={{BodyMatch, where="text", regexp=[[>>\s*+\{?https?://]]}},
    },
    },
    Actions={
      {DoSetInfo, info="{Tracking_arrow_http}"},
    },
  },
  {
    Id="Tracking_ChinaFactory_sales",
    Conditions={
      {check.uniq_non_av_urls, max=10},
      {FromList, list="mail_top_notspam", negative=true},
      {CategoryMatch, category="Content/ChinaFactory"},
      {Any,
      from={{HeaderMatch, header="From", regexp=[[(?i)\s<?(?:sales?|(?:over)?seas?)[_-]*+\d*+@]]}},
      reply={{HeaderMatch, header="Reply-To", regexp=[[(?i)\s<?(?:sales?|(?:over)?seas?)[_-]*+\d*+@]]}},
      sender={{HeaderMatch, header="Sender", regexp=[[(?i)\s<?(?:sales?|(?:over)?seas?)[_-]*+\d*+@]]}},
    },
    },
    Actions={
      {DoSetInfo, info="{Tracking_ChinaFactory_sales}"},
    },
  },
  {
    Id="Tracking_cert_header",
    Conditions={
      {Any,
      from={{HeaderMatch, header="From", regexp="[СсCc][ЕеEe][РрPp][ТтT][ИиUu][Фф]"}},
      reply_to={{HeaderMatch, header="Reply-To", regexp="[СсCc][ЕеEe][РрPp][ТтT][ИиUu][Фф]"}},
    },
    },
    Actions={
      {DoSetInfo, info="{Tracking_cert_header}"},
    },
  },
  {
    Id="Tracking_URLS_PHARMACY",
    Conditions={
      {check.uniq_non_av_urls, min=1},
      "URLS_PHARMACY",
    },
    Actions={
      {DoSetInfo, info="{Tracking_URLS_PHARMACY}"},
    },
  },
  {
    Id="Tracking_ptk",
    Conditions={
      {check.text_size, max=6000},
      "HEADERS_NOT_IN_REPLY",
      "HEADERS_NOT_LIST",
      "MAILER_MISSED",
      {check.boundary_info, value="26,0,1,0,3"},
      {check.boundary_type, value="unknown"},
      {check.msgid_type, value="unknown"},
      {BodyMatch, where="text", regexp=[[PTMark\[]]},
    },
    Actions={
      {DoSetInfo, info="{Tracking_ptk}"},
    },
  },
  {
    Id="Tracking_E28173_vir",
    Conditions={
      "CONTENT_TYPE_BOUNDARY_MASH_WITH_DASH",
      "SUBJECT_RUS_LETTER",
      "MSGID_LOWHEX_8_4_4_4_12",
      "MAILER_THUNDERBIRD",
      {Any,
      fr={{CategoryMatch, category="Content/Other/Password"},"FROM_NEW_DOMAIN_AVERAGE"},
      to={{CategoryMatch, category="Content/Other/Password"},"TO_AND_CC_MISSED_OR_UNDISCLOSED"},
      var2={{check.uniq_non_av_urls, max=3, min=1},{BodyMatch, where="urls", regexp=[[^https?://[^/]++/(?:\w++/){1,2}\?(?:\w++=|:)\w++$]]}},
    },
    },
    Actions={
      {DoSetInfo, info="{Tracking_E28173_vir}"},
    },
  },
  {
    Id="Tracking_cab_ru",
    Conditions={
      {Any,
      from_rl={"FROM_RUS_LETTER"},
      subj_rl={"SUBJECT_RUS_LETTER"},
    },
      {Any,
      cab1={{check.filenames_from_archive, regexp=[[(?i)\.cab\b]]}},
      cab2={{AttachmentHeaderMatch, header="Content-Type", regexp=[[(?i)\.cab]]}},
    },
    },
    Actions={
      {DoSetInfo, info="{Tracking_cab_ru}"},
    },
  },
  {
    Id="Tracking_M21562",
    Conditions={
      {check.uniq_non_av_urls, min=1},
      "HEADERS_NOT_IN_REPLY",
      "HEADERS_NOT_LIST",
      {Any,
      php1={"MAILER_PHP"},
      php2={"MISC_X_PHP_SCRIPT"},
    },
      {Any,
      cat={"CATEGORY_DATING"},
      url1={{BodyMatch, where="urls", regexp=[[(?:porno?|fucking|hairypussy|dating|home?sexru|drocher|slitoe|jp-dolls|trax-nemeckoe\d|rukoeb\d|milfland|sex-dolls?|instasexyblog|android-sex|tits-sex|dudeporno?69|tubered69|topxxx69|eroticheski[eyi]|japanxxx-video\d|titsamateur|porno?hub|swingers?|cumshot|sex+y?clip|konchalka|ottrahal|big-boobs|bigchlen|seksvideo)]]}},
      urls2={"URLS_SUSP_TLD"},
    },
    },
    Actions={
      {DoSetInfo, info="{Tracking_M21562}"},
    },
  },
  {
    Id="Prob_quaran_svg_anomaly",
    Conditions={
      {Exception, header="From", regexp=[=[[@\.](?:coupahost\.com|msmetrology\.ru)\b]=]},
      {Any,
      att={{AttachmentHeaderMatch, header="Content-Disposition", regexp=[[(?i)\.svg\b]]},{AttachmentHeaderMatch, header="Content-Type", regexp=[[(?i)\bsvg\b]], negative=true}},
      hdr1={{HeaderMatch, header="Content-Disposition", regexp=[[(?i)\.svg\b]]}},
      hdr2={{HeaderMatch, header="Content-Type", regexp=[[(?i)\.svg\b]]}},
    },
    },
    Actions={
      {DoSetInfo, info="{Prob_quaran_svg_anomaly}"},
      {DoRateAdd, value=40},
      {DoQuarantineRecommend},
    },
  },
  {
    Id="Tracking_E28796",
    Conditions={
      {check.uniq_non_av_urls, max=10, min=1},
      {FromList, list="mail_top_notspam", negative=true},
      "CONTENT_TEXT_PLAIN_OR_HTML",
      "HEADERS_NOT_IN_REPLY",
      "NO_DKIM",
      {BodyMatch, where="urls", regexp=[[^https?://[^\.]++\.[a-z]++/\w{4,5}$]]},
      {BodyMatch, where="urls", regexp=[[^https?://[^\.]++\.[a-z]++/[A-Za-z]{4,5}$|\bvk\.com/|\bya\.cc/|\bt\.me/|\bdropmefiles\.com/|\btransfiles\.ru/|\bdzen\.ru\b|\balfa\.lease/]], negative=true},
      "URLS_PROB_SHORT_URL",
      "URLS_FROM_DIF_DOMAIN",
      {Exception, header="From", regexp=[[\binterfax\.ru\b|\bkamaz\.org\b|\bgvc\.rzd\b|\blenta\.ru\b|\befir-net\.ru\b|\befir-net\.ru\b|\bcredinform\.ru\b|\bsystemgroup\.net\b]]},
    },
    Actions={
      {DoSetInfo, info="{Tracking_E28796}"},
    },
  },
  {
    Id="Tracking_probscam_32",
    Conditions={
      {check.body_size, max=10000, min=100},
      {check.text_size, max=5000, min=100},
      {check.uniq_non_av_urls, max=2, min=1},
      {Any,
      ru={{HeaderMatch, header="from", regexp=[[(?:\s[Оо][Зз][Оо][Нн]\s|[Вв][АаЕе][ИиЙй]?[Лл][Ьь]?[Дд]?[Бб][Ее][Рр]+[Ии]|\sВБ\s|[Мм][Аа][Рр][Кк][Ее][Тт].?[Пп][Лл][Ее][ИиЙй][Сс])]]}},
      eng={{HeaderMatch, header="from", regexp=[[(?i)(?:OZON.+WB\s|\sWB.+OZON|\sWB\s<|\sOZON\s<|\sWILDBER+IES\s<)[^@]++@]]}},
    },
      "FROM_MAIL_FREE_HOSTING",
      {Any,
      url1={"CATEGORY_URLS_SHORT_URLS_UNION"},
      url2={{BodyMatch, where="urls", regexp=[[https?://(?:t?e?legra\.+ph|t?graph\.+(?:org|io))/(?:[A-Za-z\d]++-){3}]]}},
    },
    },
    Actions={
      {DoSetInfo, info="{Tracking_probscam_32}"},
    },
  },
  {
    Id="Tracking_joke",
    Conditions={
      {check.uniq_non_av_urls, value=0},
      {check.att_number, value=1},
      "CONTENT_HTML",
      "FROM_RUS_LETTER",
      "SUBJECT_RUS_LETTER",
      {HeaderMatch, header="From", regexp=[[@yandex\.[a-z]++>]]},
      {HeaderMatch, header="Message-ID", regexp=[[<\d++@mail\.yandex\.ru>]]},
      {BodyMatch, where="text", regexp=[[^[А-ЯЁа-яё\s.,?!-]++[^А-ЯЁа-яё\w\s.,?!-]{3}]]},
      {BodyMatch, where="text", regexp=[[\?\s*+$]]},
      {BodyMatch, where="body", regexp=[[^\s*+<div><div>(?:[^<]++<br />){2}]]},
      "TEXT_SINGLE_LINE_ALL_PARTS",
    },
    Actions={
      {DoSetInfo, info="{Tracking_joke}"},
    },
  },
  {
    Id="Tracking_zavod_vir",
    Conditions={
      "CONTENT_TYPE_BOUNDARY_HEX_32_WITH_EQ",
      "MSGID_HEXADECIMAL_32_LOWCAPS",
      "SUBJECT_RUS_LETTER",
      "NO_DKIM",
      {check.mime_headers_sequence, regexp="^content-type:content-transfer-encoding:date:from:to:subject:message-id:(?:organization:)?$"},
      {HeaderMatch, header="Received", regexp=[[\bbeget\.(?:ru|com)\b]]},
      "ATTACHMENT_MSWORD",
    },
    Actions={
      {DoSetInfo, info="{Tracking_zavod_vir}"},
    },
  },
  {
    Id="Tracking_gmr",
    Conditions={
      {HeaderMatch, header="From", regexp=[[\bgov\.ru@mail\.ru\b]]},
    },
    Actions={
      {DoSetInfo, info="{Tracking_gmr}"},
    },
  },
  {
    Id="Tracking_att_js",
    Conditions={
      {Any,
      c_disp={{AttachmentHeaderMatch, header="Content-Disposition", regexp=[[\.js\b]]}},
      c_type={{AttachmentHeaderMatch, header="Content-Type", regexp=[[text/javascript|\.js\b]]}},
    },
    },
    Actions={
      {DoSetInfo, info="{Tracking_att_js}"},
    },
  },
  {
    Id="Tracking_WB_1",
    Conditions={
      {check.body_size, max=500000},
      {check.uniq_non_av_urls, max=10, min=1},
      {Any,
      from1={{HeaderMatch, header="From", regexp=[[(?i)wild?.?ber+[ie]|\swb\s[^<]++<]]}},
      from2={{HeaderMatch, header="from", regexp="[Вв][АаЕе][ИиЙй]?[Лл][Ьь]?[Дд]?[Бб][Ее][Рр]+[Ии]"}},
    },
      {Exception, header="From", regexp=[=[[@.](?:wb\.[a-z]++|wildberries\.[a-z]++|teams\.mail\.microsoft)(?:>|\s*$)]=]},
      {BodyMatch, where="urls", regexp=[[(?i)[/.](?:wb|wildberries)\.ru(?:/|$)]], negative=true},
    },
    Actions={
      {DoSetInfo, info="{Tracking_WB_1}"},
    },
  },
  {
    Id="Tracking_DNS_1",
    Conditions={
      {check.body_size, max=500000},
      {check.uniq_non_av_urls, max=2, min=1},
      {Any,
      dns1={{HeaderMatch, header="From", regexp="ДНС"}},
      dns2={{BodyMatch, where="text", regexp="ДНС Ритейл"}},
    },
      {HeaderMatch, header="From", regexp=[=[[@.]dns-shop\.ru(?:>|\s*$)]=], negative=true},
      {BodyMatch, where="urls", regexp=[[(?i)[/.]dns-shop\.ru(?:/|$)]], negative=true},
    },
    Actions={
      {DoSetInfo, info="{Tracking_DNS_1}"},
    },
  },
  {
    Id="Tracking_TB_1",
    Conditions={
      {check.body_size, max=100000, min=100},
      {check.uniq_non_av_urls, max=10, min=1},
      {FromList, list="tinkoff_emails", negative=true},
      "HEADERS_NOT_IN_REPLY",
      {Any,
      tin1={"FROM_TINK"},
      tin2={"REPLY_TO_TINK"},
    },
      {UrlsList, list="tinkoff_emails", negative=true},
      {Exception, header="From", regexp=[=[[@.](?:cft\.ru|hnb\.lk|realistbank\.ru|sinara-finance\.ru|targetbank\.com\.br|ziraatbank\.com\.tr)]=]},
    },
    Actions={
      {DoSetInfo, info="{Tracking_TB_1}"},
    },
  },
  {
    Id="Tracking_quaran_hr_oneurl",
    Conditions={
      {check.uniq_non_av_urls, value=1},
      {CategoryMatch, category="Test/HR"},
      "HEADERS_NOT_IN_REPLY",
      "HEADERS_NOT_LIST",
      "MAILER_MISSED",
      "MSGID_LOWHEX_8_4_4_4_12",
      {check.second_level_domains, value=emlvalue.from_second_level_domain, negative=true},
      {BodyMatch, where="urls", regexp=[[^mailto:|\.(?:jpe?g|png|bmp|gif|svg)$]], negative=true},
      {BodyMatch, where="urls", regexp="^http"},
      {Any,
      text={"TEXT_INPUT_URL"},
      tofr={"HEADERS_NEW_TO_DOMAIN_USED_IN_REAL_FROM"},
      url1={"URLS_WEIRD_FREE_HOSTING"},
      url2={"URLS_PROB_PHISHING_AVG"},
      url3={"URLS_HACKED_SITE_AVERAGE"},
    },
      {Exception, header="From", regexp=[[\browad-app\.com\b]]},
      {Exception, header="From", regexp=[[\bmts-egy\.com\b|\bispringlearn\.ru\b]]},
      {BodyMatch, where="urls", regexp="(?i)http://sharepoint/Sites/", negative=true},
    },
    Actions={
      {DoSetInfo, info="{Tracking_quaran_hr_oneurl}"},
      {DoQuarantineRecommend},
    },
  },
  {
    Id="Tracking_E15892",
    Conditions={
      "CONTENT_ALTERNATIVE",
      "MAILER_MISSED",
      "MSGID_HEXADECIMAL_32_LOWCAPS",
      "FROM_DOCTOR",
      {Any,
      bound1={"CONTENT_TYPE_BOUNDARY_SWIFT"},
      bound2={"CONTENT_TYPE_BOUNDARY_B1"},
    },
      {HasHeader, header="List-Unsubscribe"},
    },
    Actions={
      {DoSetInfo, info="{Tracking_E15892}"},
    },
  },
  {
    Id="Tracking_orgdb_temp",
    Conditions={
      {check.from_domain, list="temp_piece_of_orgdb"},
    },
    Actions={
      {DoSetInfo, info="{Tracking_orgdb_temp}"},
    },
  },
  {
    Id="Tracking_smtp_orgdb_temp",
    Conditions={
      {check.smtp_from_domain, list="temp_piece_of_orgdb"},
      {BodyMatch, where="urls", regexp=[[\.cfd/[^?]++\?[^=]++=\w++$]], negative=true},
    },
    Actions={
      {DoSetInfo, info="{Tracking_smtp_orgdb_temp}"},
    },
  },
  {
    Id="Tracking_from_domain_doesnt_match_to",
    Conditions={
      {HasHeader, header="From"},
      {HasHeader, header="To"},
      {check.from_second_level_domain, value=emlvalue.to_second_level_domain, negative=true},
    },
    Actions={
      {DoSetInfo, info="{Tracking_from_domain_doesnt_match_to}"},
    },
  },
  {
    Id="Prob_jp_short",
    Conditions={
      {check.body_size, max=300},
      {check.att_number, value=1},
      {check.uniq_non_av_urls, min=1},
      "CONTENT_TEXT_PLAIN_OR_HTML",
      "DATE_JAPAN",
      "TEXT_SINGLE_LINE",
      "HEADERS_CHARSET_JP",
    },
    Actions={
      {DoSetInfo, info="{Prob_jp_short}"},
      {DoRateAdd, value=30},
    },
  },
  {
    Id="Tracking_mailer_heirloom",
    Conditions={
      {HasHeader, header="User-Agent"},
      {HeaderMatch, header="User-Agent", regexp=[[^\s*+Heirloom mailx ]]},
    },
    Actions={
      {DoSetInfo, info="{Tracking_mailer_heirloom}"},
    },
  },
  {
    Id="Tracking_susp_attach_format",
    Conditions={
      "ATTACHMENT_OCTET_STREAM",
      {AttachmentHeaderMatch, header="Content-Type", regexp=[[(?i)name="?[^.\s]++\.(?!7z|bzip2|b1|pk2|js|vbs|bat|scr|wsf|jar|exe|com|cmd|pif|ace|cab|docm|g?zip|rar|tar(?:-gz)|ace|arj|img|jpe?g|png|bmp|gif|svg|pdf|cmd|pif|dat|(?:doc|xls)[xm]?|x?html?|xml|txt|eml|msg|bin|cbr|deb|gz|one|pak|ppt|rpm|sit|spl|tgz|xar|zipx|css|key|dll|vcf|r\d\d|ics|xps|iso|mime|rtf|p7s|sign?|sgn|csv|emz)[A-Za-z\d]++"?\s*+$]]},
    },
    Actions={
      {DoSetInfo, info="{Tracking_susp_attach_format}"},
    },
  },
  {
    Id="Prob_amspam_text",
    Conditions={
      {check.body_size, min=100},
      {check.msg_urls, min=2},
      {HeaderMatch, header="Content-Type", regexp="(?i)multipart/report", negative=true},
      {AttachmentHeaderMatch, header="Content-Type", regexp="(?i)message/rfc", negative=true},
      "BODY_AMSPAM_TEXT_ONLY_URLS",
      {Exception, header="From", regexp=[[\bmos\.ru\b]]},
      {Any,
      big={{check.body_size, min=500000}},
      usual={{check.body_size, max=500000}},
    },
    },
    Actions={
      {DoSetInfo, info="{Prob_amspam_text}"},
      {DoRateAdd, value=20},
    },
  },
  {
    Id="Prob_amspam_text_bound_from",
    Conditions={
      {check.body_size, min=100},
      {check.msg_urls, min=2},
      "CONTENT_TYPE_BOUNDARY_HEX_32_WITH_EQ",
      "HEADERS_DOMAIN_FROM_NOT_MATCHES_DOMAIN_REPLY_TO",
      "BODY_AMSPAM_TEXT_ONLY_URLS",
    },
    Actions={
      {DoSetInfo, info="{Prob_amspam_text_bound_from}"},
      {DoRateAdd, value=20},
    },
  },
  {
    Id="Tracking_interpol",
    Conditions={
      {Any,
      from={"FROM_INTERPOL"},
      subj={"SUBJECT_INTERPOL"},
      reply={"REPLY_TO_INTERPOL"},
      attach={"ATTACHMENT_INTERPOL"},
    },
    },
    Actions={
      {DoSetInfo, info="{Tracking_interpol}"},
    },
  },
  {
    Id="Tracking_bound_part_000",
    Conditions={
      "CONTENT_TYPE_BOUNDARY_PART",
      "MAILER_MISSED",
      "MSGID_0_0_0",
    },
    Actions={
      {DoSetInfo, info="{Tracking_bound_part_000}"},
    },
  },
  {
    Id="Tracking_pdf_with_urls",
    Conditions={
      {check.body_size, max=500000},
      {check.uniq_non_av_urls, value=0},
      "CONTENT_MIXED",
      "NO_DKIM",
      "ATTACHMENT_PDF",
      {check.pdf_urls, regexp="https?://"},
    },
    Actions={
      {DoSetInfo, info="{Tracking_pdf_with_urls}"},
    },
  },
  {
    Id="Tracking_pdf_urls_rus",
    Conditions={
      {check.uniq_non_av_urls, value=0},
      "CONTENT_MIXED_OR_RELATED",
      "FROM_RUS_LETTER",
      "HEADERS_DOMAIN_FROM_NOT_MATCHES_DOMAIN_REPLY_TO",
      "HEADERS_NOT_IN_REPLY",
      "HEADERS_NOT_LIST",
      "NO_DKIM",
      "ATTACHMENT_PDF_WITH_URL",
    },
    Actions={
      {DoSetInfo, info="{Tracking_pdf_urls_rus}"},
    },
  },
  {
    Id="Std_not_28_not_32_cat",
    Conditions={
      {Any,
      bb1={{CategoryMatch, category="Content/Lottery/General"}},
      bb2={{CategoryMatch, category="Content/Casino/General"}},
      bb3={"CATEGORY_MONEY_AVG"},
      bb4={"CATEGORY_EMAIL_NOTIFICATION"},
      bb5={{CategoryMatch, category="Content/PornoDating/Dating"}},
      from={"FROM_MAIL_FREE_HOSTING"},
    },
      "CONTENT_TYPE_BOUNDARY_HEX_NOT_32_28",
      "FROM_RUS_LETTER",
      "MSGID_LOWCAPS_HEX_NOT_32_28",
      {Exception, header="From", regexp=[[(?i)[.@]mvk\.ru\b]]},
    },
    Actions={
      {DoSetInfo, info="{Std_not_28_not_32_cat}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="Tracking_diff_known_subj",
    Conditions={
      {FromList, list="known_companies"},
      {check.from_second_level_domain, list="known_companies", negative=true},
      {HeaderMatchList, list="known_companies", header="Subject"},
      {FromRealNameInSubject, negative=true},
    },
    Actions={
      {DoSetInfo, info="{Tracking_diff_known_subj}"},
    },
  },
  {
    Id="Tracking_replyin_kas",
    Conditions={
      {HeaderMatch, header="In-Reply-To", regexp=[[<\w++@kaspersky\.com>]]},
      "IS_EUGENE",
    },
    Actions={
      {DoSetInfo, info="{Tracking_replyin_kas}"},
    },
  },
  {
    Id="Prob_known_sendgrid",
    Conditions={
      "FROM_DIFFERENT_KNOWN",
      "TEMPLATE_SENDGRID_EMAIL_SERVICE_PATTERN",
    },
    Actions={
      {DoSetInfo, info="{Prob_known_sendgrid}"},
      {DoRateAdd, value=10},
    },
  },
  {
    Id="Tracking_phish_url_sendgrid",
    Conditions={
      "TEMPLATE_SENDGRID_EMAIL_SERVICE_PATTERN",
      "URLS_PROB_PHISHING_AVG",
      "URLS_FROM_DIF_DOMAIN",
    },
    Actions={
      {DoSetInfo, info="{Tracking_phish_url_sendgrid}"},
    },
  },
  {
    Id="Tracking_facebook",
    Conditions={
      {check.body_size, max=150000},
      "MAILER_ZUCKMAIL",
      {HeaderMatch, header="DKIM-Signature", regexp=[[d=(?:[\w-]++\.)?(?:facebookmail|instagram)\.com;]]},
      {HeaderMatch, header="X-Auto-Response-Suppress", regexp=[[^\s*+All\s*+$]]},
      {HeaderMatch, header="Message-ID", regexp=[[<[a-f\d]{32}(?:-[a-f\d]{6,8})?@(?:[a-f\d]{64}|(?:[\w-]++\.)?(?:facebookmail|instagram)\.com)>]]},
      {HeaderMatch, header="Received", regexp=[[^\s*+from (?:mx-out\.)?facebook\.com|^\s*+from [\d-]++\.mail-[a-z]++\.facebook\.com ]], full_received=true},
      {CheckUrlsCount, all=true, regexp=[[(?:/|\.)(?:fbcdn\.{1,2}net|facebook\.{1,2}com|instagram\.com)|^\s*+www\.[\w-]++@|mailto]]},
      {AttachmentHeaderMatch, header="Content-Type", regexp="(?i)name=", negative=true},
      {HasHeader, header="X-FACEBOOK-PRIORITY"},
    },
    Actions={
      {DoSetInfo, info="{Tracking_facebook}"},
    },
  },
  {
    Id="Tracking_netflix",
    Conditions={
      {check.body_size, max=150000, min=3000},
      {check.text_size, max=40000, min=1000},
      {check.att_number, value=2},
      "ATTRIBUTE_WITH_URLS",
      "CONTENT_TYPE_BOUNDARY_PART",
      "FROM_FORMAL_NAME_IN_EMAIL",
      "MAILER_MISSED",
      {UrlAndFromSameDomain},
      {check.from, value="info@mailer.netflix.com"},
      {HeaderMatch, header="DKIM-Signature", regexp=[[d=netflix\.com]]},
      {HeaderMatch, header="List-Unsubscribe", regexp=[[@unsubscribe\.netflix\.com>]]},
      {HeaderMatch, header="Received", regexp=[[^\s*+from [a-z]\d++-\d++\.smtp-out\.(?:us-west-\d++\.)?amazonses\.com]]},
      {CheckUrlsCount, all=true, regexp=[[^https?://(?:beacon\.|www\.|help\.)?netflix\.++com|\.(?:jpe?g|png|bmp|gif|svg)]]},
    },
    Actions={
      {DoSetInfo, info="{Tracking_netflix}"},
    },
  },
  {
    Id="Tracking_gmail_msgid",
    Conditions={
      {HeaderMatch, header="Message-ID", regexp=[[<\d++\.\d++@gmail\.com>]]},
    },
    Actions={
      {DoSetInfo, info="{Tracking_gmail_msgid}"},
    },
  },
  {
    Id="Tracking_spf_facebook",
    Conditions={
      {check.body_size, max=150000},
      "CONTENT_ALTERNATIVE",
      "CONTENT_TYPE_BOUNDARY_B1",
      "MAILER_ZUCKMAIL",
      {HeaderMatch, header="DKIM-Signature", regexp=[[d=facebookmail\.com;]]},
      {HeaderMatch, header="X-Auto-Response-Suppress", regexp=[[^\s*+All\s*+$]]},
      {HeaderMatch, header="Message-ID", regexp=[[<[a-f\d]{32}[@-](?:[a-f\d]{6,8}@)?[a-f\d]{64}>]]},
      {HeaderMatch, header="Received-SPF", regexp=[[domain of mx-out\.facebook\.com designates [\w.-]++ as permitted sender]]},
      {CheckUrlsCount, all=true, regexp=[[(?:/|\.)(?:fbcdn\.{1,2}net|facebook\.{1,2}com)|www\.mela@|mailto]]},
      {AttachmentHeaderMatch, header="Content-Type", regexp="(?i)name=", negative=true},
    },
    Actions={
      {DoSetInfo, info="{Tracking_spf_facebook}"},
    },
  },
  {
    Id="Tracking_yahoo",
    Conditions={
      {check.body_size, max=15000},
      {check.text_size, max=2000},
      {check.msg_urls, max=8, min=2},
      "CONTENT_HTML",
      "FROM_FORMAL_NAME_IN_EMAIL",
      "HEADERS_REAL_FROM_IN_SUBJ",
      "MAILER_MISSED",
      {check.from, value="no-reply@cc.yahoo-inc.com"},
      {check.reply_to, value="no-reply@cc.yahoo-inc.com"},
      {HeaderMatch, header="Message-ID", regexp=[[yahoo\.com>]]},
      {HeaderMatch, header="DKIM-Signature", regexp=[[d=cc\.yahoo-inc\.com]]},
      {CheckUrlsCount, all=true, regexp=[[yahoo\.com|yimg\.com]]},
      {AttachmentHeaderMatch, header="Content-Type", regexp=".", negative=true},
    },
    Actions={
      {DoSetInfo, info="{Tracking_yahoo}"},
    },
  },
  {
    Id="Tracking_two_diff_mailers",
    Conditions={
      {BodyMatch, where="headers", regexp=[=[[\r\n]X-Mailer:\s*+([^\r\n]++)[\r\n]++(?:[^\r\n]++[\r\n]++)*X-Mailer:\s*+(?!\1)[^\r\n]++[\r\n]]=]},
      {Exception, header="X-MAILER", regexp="(?i)PHPMailer"},
    },
    Actions={
      {DoSetInfo, info="{Tracking_two_diff_mailers}"},
    },
  },
  {
    Id="Tracking_autoreply",
    Conditions={
      {check.msg_urls, value=0},
      {Any,
      gen={{HeaderMatch, header="AutoGen", regexp="yes"},{HeaderMatch, header="From", regexp="(?i)Auto-Reply"}},
      sub={{HeaderMatch, header="Auto-Submitted", regexp="(?i)auto-replied"}},
      prec={{HeaderMatch, header="Precedence", regexp="(?i)auto[_-]reply"},{HasHeader, header="X-Autorespond"}},
      xauto={{HeaderMatch, header="X-Autoreply", regexp="yes"}},
      postmaster={{HeaderMatch, header="From", regexp="postmaster@"},{HeaderMatch, header="Content-Type", regexp="(?i)report-type"},{HeaderMatch, header="Subject", regexp="(?i)Delivery Notification"}},
    },
      {AttachmentHeaderMatch, header="Content-Type", regexp="name=", negative=true},
    },
    Actions={
      {DoSetInfo, info="{Tracking_autoreply}"},
    },
  },
  {
    Id="Tracking_email_hashed",
    Conditions={
      {check.body_size, max=100000},
      {check.uniq_non_av_urls, max=10, min=1},
      {BodyMatch, where="urls", regexp=[[/\?email=(?!(?:[A-Z\d]++|[a-z\d]++)=*$)[A-Za-z\d]{15,}=*$]]},
    },
    Actions={
      {DoSetInfo, info="{Tracking_email_hashed}"},
    },
  },
  {
    Id="Tracking_from_dig",
    Conditions={
      {HeaderMatch, header="From", regexp=[[^\s*+\"\+(?:\d++\(\d++\))?(?:\d++-?)++" *+<]]},
    },
    Actions={
      {DoSetInfo, info="{Tracking_from_dig}"},
    },
  },
  {
    Id="Tracking_letter_dig_boundary",
    Conditions={
      "CONTENT_MULTIPART",
      {HeaderMatch, header="Content-Type", regexp=[[boundary="[A-Z]_\d++_\d++"]]},
    },
    Actions={
      {DoSetInfo, info="{Tracking_letter_dig_boundary}"},
    },
  },
  {
    Id="Tracking_urls_prob_phishing_linkprotector",
    Conditions={
      {Any,
      url1={{BodyMatch, where="urls", regexp=[[^(https?://(?:[A-Za-z\d-]++\.)*([A-Za-z\d-]+)(?:\.[a-z]++|(?:[a-z]{2,3}){1,2})/.+=https?://(?:[A-Za-z\d-]++\.)*(?!\2\.)[A-Za-z\d-]+(?:\.[a-z]++|(?:[a-z]{2,3}){1,2})/.+\.(?:html?|php)(?:[^?#=]*+[?#=]){1,2}[A-Za-z\d._-]++@[A-Za-z\d.-]++(?:$|[^A-Za-z\d./-]))]]}},
      url2={{BodyMatch, where="urls", regexp=[[(?i)^(https?://(?:[A-Za-z\d-]++\.)*([A-Za-z\d-]+)(?:\.[a-z]++|(?:[a-z]{2,3}){1,2})/.+=https?://(?:[A-Za-z\d-]++\.)*(?!\2\.)[A-Za-z\d-]+(?:\.[a-z]++|(?:[a-z]{2,3}){1,2})/.*#[a-z\d._-]++@[a-z\d-]++(?:\.[a-z]++){1,2}(?:$|[^A-Za-z\d./-]))]]}},
      url3={{BodyMatch, where="urls", regexp=[[(?i)^(https?://(?:[A-Za-z\d-]++\.)*([A-Za-z\d-]+)(?:\.[a-z]++|(?:[a-z]{2,3}){1,2})/.+=https?://(?:[A-Za-z\d-]++\.)*(?!\2\.)[A-Za-z\d-]+(?:\.[a-z]++|(?:[a-z]{2,3}){1,2})/[A-Za-z\d-]++/\?[A-Za-z\d]=[A-Za-z\d]\&[A-Za-z\d]=[A-Za-z\d._-]++@[A-Za-z\d.-]++(?:$|[^A-Za-z\d./-]))]]}},
    },
      {BodyMatch, where="urls", regexp=[[/(?:register|(?:un)subscribe|activation|compose)\.(html?|php)]], negative=true},
    },
    Actions={
      {DoSetInfo, info="{Tracking_urls_prob_phishing_linkprotector}"},
    },
  },
  {
    Id="Tracking_bank_mailer_php",
    Conditions={
      "FROM_BANK_IN_REAL_NAME",
      "MAILER_PHP",
      "MSGID_HEXADECIMAL_32_LOWCAPS",
      "MSGID_SIMPLE",
    },
    Actions={
      {DoSetInfo, info="{Tracking_bank_mailer_php}"},
    },
  },
  {
    Id="Tracking_pdf_doc_cloud_url",
    Conditions={
      {HeaderMatch, header="Subject", regexp=[[\.(?:doc|xls|ppt)x?\.pdf]]},
      "URLS_POP_FREE_CLOUD_HOSTING",
    },
    Actions={
      {DoSetInfo, info="{Tracking_pdf_doc_cloud_url}"},
    },
  },
  {
    Id="Tracking_text_input_Url_ip_only",
    Conditions={
      {check.text_size, max=10000},
      "URLS_SINGLE_OR_SAME",
      "URLS_IP",
      "TEXT_INPUT_URL",
    },
    Actions={
      {DoSetInfo, info="{Tracking_text_input_Url_ip_only}"},
    },
  },
  {
    Id="Tracking_word_joiner_symbol",
    Conditions={
      {check.text_size, max=150000},
      {BodyMatch, where="text", regexp=[[^\s*+[^\x{2060}]++\x{2060}]]},
      {Exception, header="FROM", regexp=[[@(?:[\w-]++\.)?dsv\.com>?\s*+$]]},
      {Exception, header="FROM", regexp=[[@(?:[a-z]++\.)?redhat\.com>]]},
    },
    Actions={
      {DoSetInfo, info="{Tracking_word_joiner_symbol}"},
    },
  },
  {
    Id="Tracking_ip_in_mailer",
    Conditions={
      {CategoryMatch, category="Content/LGS/Fr", negative=true},
      {CategoryMatch, category="Content/LGS/Es", negative=true},
      {HeaderMatch, header="X-Mailer", regexp=[[^\s*+(?:\d{1,3}\.){3}\d{1,3}\s*+$]]},
    },
    Actions={
      {DoSetInfo, info="{Tracking_ip_in_mailer}"},
    },
  },
  {
    Id="Tracking_weird_mailer_jp",
    Conditions={
      {Any,
      mail1={{HeaderMatch, header="X-Mailer", regexp=[[\b(?![A-Z]++\b|\d++\b)[A-Z\d]{10,}\b]]}},
      mail2={{HeaderMatch, header="User-Agent", regexp=[[\b(?![A-Z]++\b|\d++\b)[A-Z\d]{10,}\b]]}},
    },
      {Any,
      date_japan={"DATE_JAPAN"},
      body_headers_japan={"BODY_OR_HEADERS_JP"},
    },
    },
    Actions={
      {DoSetInfo, info="{Tracking_weird_mailer_jp}"},
    },
  },
  {
    Id="Tracking_free_hosting_urls_amspam_text",
    Conditions={
      {UrlsSameDomain},
      "CATEGORY_URLS_FREE_HOSTING",
      "BODY_AMSPAM_TEXT_ONLY_URLS",
    },
    Actions={
      {DoSetInfo, info="{Tracking_free_hosting_urls_amspam_text}"},
    },
  },
  {
    Id="Tracking_CONTENT_TYPE_BOUNDARY_MASH_WITH_DASH",
    Conditions={
      "CONTENT_MULTIPART",
      {HeaderMatch, header="Content-Type", regexp=[[boundary="?-++(?!(?:[a-z\d]++|[A-Z\d]++|[A-Fa-f\d]++|[A-Za-z\d]{10})(?:"|\s*+$))[A-Za-z\d]{5}[A-Za-z\d]*+(?:"|\s*+$)]]},
    },
    Actions={
      {DoSetInfo, info="{Tracking_CONTENT_TYPE_BOUNDARY_MASH_WITH_DASH}"},
    },
  },
  {
    Id="Tracking_msgid_thunderbird_wo_mailer_amspam",
    Conditions={
      "MSGID_LOWHEX_8_4_4_4_12",
      "MAILER_MISSED",
      {Any,
      bb={{CategoryMatch, category="Content/Amspam"}},
      from={"FROM_AMSPAM_SYMBOLS"},
      subj={"SUBJECT_WEIRD_SYMBOLS"},
      long_hex={"BODY_LONG_TEXT_IN_STYLE_TAG"},
      amspam_text_only_urls={"BODY_AMSPAM_TEXT_ONLY_URLS"},
    },
    },
    Actions={
      {DoSetInfo, info="{Tracking_msgid_thunderbird_wo_mailer_amspam}"},
    },
  },
  {
    Id="Tracking_boundary_alternative_dig",
    Conditions={
      "CONTENT_MULTIPART",
      {HeaderMatch, header="Content-Type", regexp=[[boundary="-{2,}=_Alternative(?:_\d++){3}\.\d++"]]},
    },
    Actions={
      {DoSetInfo, info="{Tracking_boundary_alternative_dig}"},
    },
  },
  {
    Id="Tracking_CR_Symbol_in_headers",
    Conditions={
      "CONTENT_TYPE_CHARSET_UTF_8",
      {Any,
      from={{HeaderMatch, header="From", regexp=[[\r]]}},
      subj={{HeaderMatch, header="Subject", regexp=[[\r]]}},
    },
    },
    Actions={
      {DoSetInfo, info="{Tracking_CR_Symbol_in_headers}"},
    },
  },
  {
    Id="Tracking_url_in_mailer",
    Conditions={
      {check.body_size, max=100000},
      {HeaderMatch, header="X-Mailer", regexp=[[^\s*+(?:[\w-]++\.)++[a-z]++\s++(?:\d\.)++\d\s*+$]]},
    },
    Actions={
      {DoSetInfo, info="{Tracking_url_in_mailer}"},
    },
  },
  {
    Id="Tracking_Combining_symbols",
    Conditions={
      {check.body_size, max=1000000},
      "HEADERS_NOT_LIST",
      {HeaderMatch, header="DKIM-Signature", regexp=[[d=(?:facebookmail\.com|twitter\.com);]], negative=true},
      {HeaderMatch, header="Subject", regexp=[[\b(?:[A-Za-z][\x{0300}-\x{036F}]++){2,} ]]},
    },
    Actions={
      {DoSetInfo, info="{Tracking_Combining_symbols}"},
    },
  },
  {
    Id="Tracking_attach_html_pdf",
    Conditions={
      {AttachmentHeaderMatch, header="Content-Disposition", regexp=[[(?i)\.pdf[\da-z ]*+\.html?"?\s*+$]]},
    },
    Actions={
      {DoSetInfo, info="{Tracking_attach_html_pdf}"},
    },
  },
  {
    Id="Tracking_attach_html_pdf_weak",
    Conditions={
      {AttachmentHeaderMatch, header="Content-Disposition", regexp=[[(?i)[^A-Za-z\d]pdf[a-z\d -]*+\.html?"?\s*+$]]},
    },
    Actions={
      {DoSetInfo, info="{Tracking_attach_html_pdf_weak}"},
    },
  },
  {
    Id="Tracking_german_job",
    Conditions={
      {check.body_size, max=4000},
      "CONTENT_TEXT_PLAIN_OR_HTML",
      "HEADERS_FROM_NOT_MATCHES_REPLY_TO",
      "MAILER_MISSED",
      "REPLY_TO_FREE_HOSTING",
      {HeaderMatch, header="From", regexp=[[(?:LTD|KG|(?:Personal)?[Dd]ienstleistungen|(?:Vermittlungs)?[Aa]gentur|GmbH|AG|Gbr\.|Vermittlung)[^<]++<[^@]++@]]},
      "TEXT_EMAIL_IN_BODY",
    },
    Actions={
      {DoSetInfo, info="{Tracking_german_job}"},
    },
  },
  {
    Id="Track_M12287",
    Conditions={
      {check.body_size, max=200000},
      {check.text_size, max=5000, min=303},
      {check.msg_urls, max=15, min=0},
      {CategoryMatch, category="Content/Other/B2b/B2bWeak"},
      {CategoryMatch, category="Content/Massmail/Unsub_hard_eng"},
      {CategoryMatch, category="Content/Nigerian/ContactMe"},
      {HeaderMatch, header="Precedence", regexp="list", negative=true},
      {HasHeader, header="List-Archive", negative=true},
      "FROM_NEW_DOMAIN_AVERAGE",
      "HEADERS_NOT_LIST",
      {HasHeader, header="CC", negative=true},
    },
    Actions={
      {DoSetInfo, info="{Track_M12287}"},
    },
  },
  {
    Id="Track_M12285",
    Conditions={
      {check.body_size, max=174645, min=170},
      {check.text_size, max=5000, min=168},
      {check.att_number, max=2, min=1},
      {CategoryMatch, category="Content/ChinaFactory/Geography"},
      {CategoryMatch, category="Content/ChinaFactory/Product"},
      {Any,
      cat1={{CategoryMatch, category="Content/ChinaFactory/IfYouInterested"}},
      cat2={{CategoryMatch, category="Content/Nigerian/ContactMe"}},
    },
      "MAILER_MISSED",
      "HEADERS_FROM_NOT_MATCHES_REPLY_TO",
      "HEADERS_NOT_LIST",
      {HasHeader, header="CC", negative=true},
    },
    Actions={
      {DoSetInfo, info="{Track_M12285}"},
    },
  },
  {
    Id="Track_M12284",
    Conditions={
      {check.body_size, max=21545, min=59},
      {check.text_size, max=3063, min=52},
      {check.att_number, max=2, min=1},
      {CategoryMatch, category="Content/SEO/General"},
      {CategoryMatch, category="Content/Nigerian/ContactMe"},
      "HEADERS_FROM_NOT_MATCHES_REPLY_TO",
      "REPLY_TO_FREE_HOSTING",
      "HEADERS_NOT_LIST",
      {HasHeader, header="CC", negative=true},
      {FromList, list="mail_free_hosting", negative=true},
    },
    Actions={
      {DoSetInfo, info="{Track_M12284}"},
    },
  },
  {
    Id="Track_M12263",
    Conditions={
      {check.body_size, max=35000, min=400},
      {check.text_size, max=12000, min=300},
      "FROM_NEW_DOMAIN",
      "FROM_THIRD_LEVEL_DOMAIN",
      "TO_NO_REAL",
      "CATEGORY_URLS_SHORT_URLS_UNION",
      {HeaderMatch, header="From", regexp="<.{30}"},
      {HasHeader, header="CC", negative=true},
      {Any,
      same={"URLS_SINGLE_OR_SAME"},
      percent={{BodyMatch, where="urls", regexp=[[^https?://[\w.-]*+%]]}},
    },
    },
    Actions={
      {DoSetInfo, info="{Track_M12263}"},
    },
  },
  {
    Id="Tracking_weird_headers",
    Conditions={
      {BodyMatch, where="headers", regexp=[[^\s*+[\w-]++:|<\?xml]], negative=true},
    },
    Actions={
      {DoSetInfo, info="{Tracking_weird_headers}"},
    },
  },
  {
    Id="Tracking_xlsx_docx",
    Conditions={
      {Any,
      docx={{AttachmentHeaderMatch, header="Content-Type", regexp=[[(?i)name=\s*+"?(?:[^.]++\.)+?(?:docx|docm|doct)]]}},
      xlsx={{AttachmentHeaderMatch, header="Content-Type", regexp=[[(?i)name=\s*+"?(?:[^.]++\.)+?(?:xlsx|xlsm|xlst)]]}},
      docx_w={{AttachmentHeaderMatch, header="Content-Type", regexp="name=", negative=true},{AttachmentHeaderMatch, header="Content-Disposition", regexp=[[^\s*+attachment;\s*+filename="?[^.]++\.(?:docx|docm|doct)"?(?:\s*+$|;)]]}},
      xlsx_w={{AttachmentHeaderMatch, header="Content-Type", regexp="name=", negative=true},{AttachmentHeaderMatch, header="Content-Disposition", regexp=[[^\s*+attachment;\s*+filename="?[^.]++\.(?:xlsx|xlsm|xlst)"?(?:\s*+$|;)]]}},
    },
    },
    Actions={
      {DoSetInfo, info="{Tracking_xlsx_docx}"},
    },
  },
  {
    Id="Tracking_re_wo_inreply",
    Conditions={
      "SUBJECT_WITH_FWD_OR_RE",
      {HeaderMatch, header="Subject", regexp=[=[(?i)^\s*+(?:\[[^\]]++\]\s*+)?(?:Re|Fwd):]=]},
      "HEADERS_NOT_IN_REPLY",
      {Any,
      text1={{BodyMatch, where="text", regexp=[[(?i)-{5}\s*+Original( Message)?\s*+-++\s*+From]]}},
      text2={{BodyMatch, where="text", regexp=[[-{5}\s*+\s*+Пересылаемое сообщение\s*+-++\s*+От:]]}},
    },
    },
    Actions={
      {DoSetInfo, info="{Tracking_re_wo_inreply}"},
    },
  },
  {
    Id="Tracking_probscam_34",
    Conditions={
      {check.body_size, max=50000, min=500},
      {check.text_size, max=5000, min=100},
      {check.uniq_non_av_urls, max=10, min=1},
      {HeaderMatch, header="From", regexp="[MmМм][EeЕе][TtТт][AaАа].?[MmМм][AaАа][SsСс][KkКк]"},
      {HeaderMatch, header="From", regexp=[[@metamask\.io>]], negative=true},
      {Any,
      bb1={{CategoryMatch, category="Tricks/FalseNotifications"}},
      php1={"MISC_X_PHP_SCRIPT"},
      php2={"MAILER_PHP"},
      url0={{check.uniq_non_av_urls, max=2, min=1}},
      url1={{BodyMatch, where="urls", regexp=[[/MetaMask_Fox\.[a-z]++$]]}},
      reply={"HEADERS_DOMAIN_FROM_NOT_MATCHES_DOMAIN_REPLY_TO"},
    },
    },
    Actions={
      {DoSetInfo, info="{Tracking_probscam_34}"},
    },
  },
  {
    Id="Tracking_Mailgun_engine",
    Conditions={
      {HasHeader, header="X-Mailgun-Sid"},
    },
    Actions={
      {DoSetInfo, info="{Tracking_Mailgun_engine}"},
    },
  },
  {
    Id="Tracking_weird_latin_letters",
    Conditions={
      {check.uniq_non_av_urls, max=15, min=1},
      {BodyMatch, where="urls", regexp=[=[[\x{24D0}-\x{24D9}\x{24DA}-\x{24DF}\x{24E0}-\x{24E9}\x{24B6}\x{24B7}\x{24B9}\x{24BA}-\x{24BF}\x{24C0}-\x{24C9}\x{24CA}-\x{24CF}\x{1F130}-\x{1F139}\x{1F13A}-\x{1F13F}\x{1F140}-\x{1F149}\x{1F14A}-\x{1F14F}]{2}]=]},
    },
    Actions={
      {DoSetInfo, info="{Tracking_weird_latin_letters}"},
    },
  },
  {
    Id="Tracking_adnoc",
    Conditions={
      {HeaderMatch, header="Subject", regexp=[[(?i)\badnoc\b]]},
      {check.from_domain, regexp=[[\badnoc[\w-]*+\.ae\b]], negative=true},
      {BodyMatch, where="urls", regexp=[[\badnoc[\w-]*+\.ae\b]], negative=true},
    },
    Actions={
      {DoSetInfo, info="{Tracking_adnoc}"},
    },
  },
  {
    Id="Tracking_spam_in_reply_from_matches_to",
    Conditions={
      {HasHeader, header="From"},
      {HasHeader, header="To"},
      {HasHeader, header="In-Reply-To"},
      {HeaderMatch, header="In-Reply-To", regexp=[[^\s*$]], negative=true},
      {check.msgid_second_level_domain, value=emlvalue.from_second_level_domain},
      "HEADERS_FROM_MATCHES_TO",
      "HEADERS_DOMAIN_FROM_NOT_MATCHES_DOMAIN_REPLY_TO",
      {FromList, list="mail_free_hosting", negative=true},
      {Any,
      seq1={{BodyMatch, where="headers", regexp=[=[[\r\n]From:[^@]++@([\w.-]++)(?:[^\r\n]*+[\r\n]++)*In-Reply-To:[^@]++@\1]=]}},
      seq2={{BodyMatch, where="headers", regexp=[=[[\r\n]In-Reply-To:[^@]++@([\w.-]++)(?:[^\r\n]*+[\r\n]++)*From:[^@]++@\1]=]}},
    },
    },
    Actions={
      {DoSetInfo, info="{Tracking_spam_in_reply_from_matches_to}"},
    },
  },
  {
    Id="Tracking_Sogomail",
    Conditions={
      {HeaderMatch, header="User-Agent", regexp="SOGoMail"},
    },
    Actions={
      {DoSetInfo, info="{Tracking_Sogomail}"},
    },
  },
  {
    Id="Tracking_seo_mailing_list_google",
    Conditions={
      {check.body_size, max=50000, min=100},
      {HasHeader, header="Mailing-list"},
      {HeaderMatch, header="Message-Id", regexp=[[@(?:mail\.gmail|google)\.com>]]},
      {BodyMatch, where="headers", regexp=[[(?i)[\r\n]To:\s*+([^@]++@[\w.-]++)(?:[^\r\n]*+[\r\n]++)*Mailing-list: list\s*+\1]]},
      {Any,
      bb={{CategoryMatch, category="Content/SEO"}},
      list_name={{HeaderMatch, header="Mailing-list", regexp=[[(?i)(?:\bseo\b|\b(?:web[._-]?)?site\b|\bsite[._-]?web\b|\bmarketing\b|\bdigital\b|\bdatabases?\b|\bleads?\b)]]}},
    },
    },
    Actions={
    },
  },
  {
    Id="Tracking_smtpfrom",
    Conditions={
      {Any,
      var1={{check.helo, value="autorus.ru"}},
      var2={{check.helo_second_level_domain, value="autorus.ru"}},
      var3={{check.helo, value="prilogenie-a"}},
      var4={{check.helo, value="web191.grunwald.ru"}},
      var5={{check.helo_second_level_domain, value="grunwald.ru"}},
    },
    },
    Actions={
      {DoSetInfo, info="{Tracking_smtpfrom}"},
    },
  },
  {
    Id="Tracking_one_pdf_weird",
    Conditions={
      {check.pdf_urls, count=true, value=1},
      "URLS_PDF_WEIRD_FREE_HOSTING",
    },
    Actions={
      {DoSetInfo, info="{Tracking_one_pdf_weird}"},
    },
  },
  {
    Id="Tracking_one_pdf_free",
    Conditions={
      {check.pdf_urls, count=true, value=1},
      "URLS_PDF_AVG_FREE_CLOUD_HOSTING",
    },
    Actions={
      {DoSetInfo, info="{Tracking_one_pdf_free}"},
    },
  },
  {
    Id="Tracking_one_pdf_new",
    Conditions={
      {check.pdf_urls, count=true, value=1},
      "URLS_PDF_SUSP_TLD",
    },
    Actions={
      {DoSetInfo, info="{Tracking_one_pdf_new}"},
    },
  },
  {
    Id="Tracking_one_pdf_wp",
    Conditions={
      {check.pdf_urls, count=true, value=1},
      "URLS_PDF_WP_CONTENT",
    },
    Actions={
      {DoSetInfo, info="{Tracking_one_pdf_wp}"},
    },
  },
  {
    Id="Tracking_one_pdf_msdos",
    Conditions={
      {check.pdf_urls, count=true, value=1},
      "URLS_PDF_END_MSDOS",
    },
    Actions={
      {DoSetInfo, info="{Tracking_one_pdf_msdos}"},
    },
  },
  {
    Id="Tracking_one_pdf_short",
    Conditions={
      {check.pdf_urls, count=true, value=1},
      "URLS_PDF_SHORT_URLS_UNION",
    },
    Actions={
      {DoSetInfo, info="{Tracking_one_pdf_short}"},
    },
  },
  {
    Id="Tracking_one_pdf_phish",
    Conditions={
      {check.pdf_urls, count=true, value=1},
      "URLS_PDF_PROB_PHISHING_AVG",
    },
    Actions={
      {DoSetInfo, info="{Tracking_one_pdf_phish}"},
    },
  },
  {
    Id="Tracking_one_pdf_free_dom",
    Conditions={
      {check.pdf_urls, count=true, value=1},
      "URLS_PDF_FREE_DOMAIN_URL",
    },
    Actions={
      {DoSetInfo, info="{Tracking_one_pdf_free_dom}"},
    },
  },
  {
    Id="Tracking_one_pdf_zip",
    Conditions={
      {check.pdf_urls, count=true, value=1},
      "URLS_PDF_ZIP",
    },
    Actions={
      {DoSetInfo, info="{Tracking_one_pdf_zip}"},
    },
  },
  {
    Id="Tracking_one_pdf_ip",
    Conditions={
      {check.pdf_urls, count=true, value=1},
      "URLS_PDF_IP",
    },
    Actions={
      {DoSetInfo, info="{Tracking_one_pdf_ip}"},
    },
  },
  {
    Id="Tracking_logo_in_picture",
    Conditions={
      {check.uniq_non_av_urls, min=2},
      {CheckUrlsCount, value=1, regexp=[[(?:i\.postimg\.cc|ibb\.co|logos-download\.com|logolynx\.com|imgur\.com|logo-logos\.com|logodix\.com|1000logos\.net|zupimages\.net|logos-download\.com|logo-marque\.com|image\.prntscr\.com|logodownload\.org|upload\.wikimedia\.org/wikipedia/[a-z]++/thumb|logosurfer\.com|seeklogo\.com|(?i)\blogo\b|https://www\.arsys\.es/resource/image/)]]},
      {CheckUrlsCount, min=1, regexp=[[(?i)\.(?:jpe?g|png|bmp|gif|svg|webp)(?:\?[A-Za-z\d=]++)?$]]},
      {CheckUrlsCount, all=true, regexp=[[(?i)\.(?:jpe?g|png|bmp|gif|svg|webp)(?:\?[A-Za-z\d=]++)?$]], negative=true},
    },
    Actions={
      {DoSetInfo, info="{Tracking_logo_in_picture}"},
    },
  },
  {
    Id="Tracking_phishing_with_logo_known_company",
    Conditions={
      {check.uniq_non_av_urls, max=8, min=2},
      {CheckUrlsCount, min=1, regexp=[[(?:i\.postimg\.cc|ibb\.co|logos-download\.com|logolynx\.com|imgur\.com|logo-logos\.com|logodix\.com|1000logos\.net|zupimages\.net|logos-download\.com|logo-marque\.com|image\.prntscr\.com|logodownload\.org|upload\.wikimedia\.org/wikipedia/[a-z]++/thumb|logosurfer\.com|seeklogo\.com|(?i)\blogo\b|https://www\.arsys\.es/resource/image/)]]},
      {CheckUrlsCount, min=1, regexp=[[(?i)\.(?:jpe?g|png|bmp|gif|svg|webp)(?:\?[A-Za-z\d=]++)?$]]},
      {CheckUrlsCount, all=true, regexp=[[(?i)\.(?:jpe?g|png|bmp|gif|svg|webp)(?:\?[A-Za-z\d=]++)?$]], negative=true},
      {CategoryMatch, category="Test/ML_phishing_log_reg_clf"},
      "HEADERS_NOT_IN_REPLY",
      "URLS_FROM_DIF_DOMAIN",
      {Any,
      var1={"HEADERS_DOMAIN_FROM_NOT_MATCHES_SMTP"},
      var2={{CategoryMatch, category="Tricks/FalseNotifications"}},
      var3={"FROM_DIFFERENT_KNOWN"},
    },
      {AttachmentHeaderMatch, header="Content-Type", regexp=[[(?i)(?:application/pdf(?:;|$)|\Wname=\s*+"?.+\.pdf"?(?:;|$))]], negative=true},
      {AttachmentHeaderMatch, header="Content-Type", regexp=[[(?i)application/(?:x\-(?:g?zip|rar|tar|jar|ace|7z|arj|lzh|lzip|gz)(?:\-compressed)?|zip|rar)|(?:application/(?:x-)?(?:(?:ms)?download|octet-stream|jar|java-archive)|(?#temp)text/plain|application/x-compress(?:ed)?|multipart/x-g?zip);(?:\s*+boundary=[^;]++;)?\s*name=\s*+"?[^"]+\.(?:ar[cijk]|[bgc]?zip2?|cb[arz]|[7gdbltxz]z2?|hki|j|jar|ace|r\d{2}|lzh|rar5?|ta[rz](?:\.[xg]z2?|zst)?|t[glb]z|x[xz]?|z|yz?|zl?|zipx|lzh)"?(?:\s*$|;)|name=\s*+"?[^"]+\.(?:ar[cijk]|[bgc]?zip2?|cb[arz]|[7gdbltxz]z2?|hki|j|jar|ace|r\d{2}|lzh|rar5?|ta[rz](?:\.[xg]z2?|zst)?|t[glb]z|x[xz]?|z|yz?|zl?|zipx|lzh)"?(?:\s*$|;)]], negative=true},
      {AttachmentHeaderMatch, header="Content-Type", regexp=[[(?i)application/x-ms-?dos-(?:program|executable);|(?:application/(?:octet-stream|x-unknown|x-shockwave-flash|x-iso\d++-image|x-dosexec)|audio/x-wavx?);\s*name= ?"?[\w .,;!?()\$&#@=~-]+\.{1,2}(?:com|cmd|pif|dat|exe|scr|bat|iso|vhdx|img|dot|nls|hta)"?(?:;|\s*+$)]], negative=true},
      {AttachmentHeaderMatch, header="Content-Type", regexp=[[(?i)(?:application/(?:msword|msonenote|(?:x-)?msexcel|vnd\.ms-excel(?:\.[a-z\d]++){0,5}|vnd\.ms-word(?:\.[a-z\d]++){0,5}|vnd\.ms-powerpoint(?:\.[a-z\d]++){0,5}|vnd\.(?:[\w-]++\.)?opendocument\.text|vnd\.ms-access(?:\.[a-z\d]++){0,5}|msword doc|rtf|x-msword|vnd\.openxmlformats-officedocument(?:\.[a-z\d]++){0,5})[.;]|application/(?:octet-stream|xml);\s*name=\s*+"?(?:[^.]++\.)+?(?:(?:doc|xls)[xm]?|rtf|odt|one|ics|psw|xll)"?)]], negative=true},
      {check.second_level_domains, value="pandorafms.com", negative=true},
    },
    Actions={
      {DoSetInfo, info="{Tracking_phishing_with_logo_known_company}"},
    },
  },
  {
    Id="Tracking_phishing_with_logo_known_company_small",
    Conditions={
      {check.uniq_non_av_urls, max=8, min=2},
      {CheckUrlsCount, min=1, regexp=[[(?:i\.postimg\.cc|ibb\.co|logos-download\.com|logolynx\.com|imgur\.com|logo-logos\.com|logodix\.com|1000logos\.net|zupimages\.net|logos-download\.com|logo-marque\.com|image\.|github\.io|logodownload\.org|upload\.wikimedia\.org/wikipedia/[a-z]++/thumb|logosurfer\.com|assets\.nflxext\.com|seeklogo\.com|(?i)logo|https://www\.arsys\.es/resource/image/)|[Ii]mages|assets/images|(?i)loggo]]},
      {CheckUrlsCount, min=1, regexp=[[(?i)\.(?:jpe?g|png|bmp|gif|svg|webp)]]},
      {CheckUrlsCount, all=true, regexp=[[(?i)\.(?:jpe?g|png|bmp|gif|svg|webp)]], negative=true},
      {CategoryMatch, category="Test/ML_phishing_log_reg_clf"},
      "HEADERS_NOT_IN_REPLY",
      "URLS_FROM_DIF_DOMAIN",
      {Any,
      var1={"HEADERS_DOMAIN_FROM_NOT_MATCHES_SMTP",{Any,
      k1={"FROM_LIGHT_STD_REAL_NAME"},
      k2={"SUBJECT_MONEY_OR_NUMBER","SUBJECT_WEIRD_SYMBOLS"},
      k3={"FROM_LETTERS_MIXED_DIGHTS"},
    },{Any,
      h1={"TEXT_HAS_EXTENDED_LATIN_LETTERS"},
      h2={"SUBJECT_SINGLE_WORD","TEXT_SINGLE_LINE"},
    }},
      var2={"CATEGORY_EMAIL_NOTIFICATION",{Any,
      p1={"TEXT_HAS_EXTENDED_LATIN_LETTERS"},
      p2={"SUBJECT_SINGLE_WORD","TEXT_SINGLE_LINE"},
    },{Any,
      p1={{CategoryMatch, category="Content/Other/Password"}},
      p2={{CategoryMatch, category="Content/Phishing/Known_Companies_Names_weak"}},
    }},
      var3={{Any,
      l1={"FROM_DIFFERENT_KNOWN"},
      l2={"FROM_KNOWN_COMPANIES","SUBJECT_MONEY_OR_NUMBER"},
    },"NO_DKIM",{Any,
      k1={"REPLY_TO_NO_REAL","FROM_LIGHT_STD_REAL_NAME"},
      k2={"REPLY_TO_MISSED","FROM_KNOWN_COMPANIES"},
    }},
      var4={{CategoryMatch, category="Tricks/Urls_lists/Urls_free_hosting/Urls_DNS_hosting"},{CategoryMatch, category="Content/Other/Password"}},
      var5={"MISC_X_PRIORITY_HIGH","REPLY_TO_NO_REAL","HEADERS_DOMAIN_FROM_NOT_MATCHES_DOMAIN_REPLY_TO",{CategoryMatch, category="Content/Phishing/Known_Companies_Names_weak"}},
      var6={"FROM_LETTERS_MIXED_DIGHTS","NO_DKIM","REPLY_TO_MISSED",{Any,
      p1={"TEXT_HAS_EXTENDED_LATIN_LETTERS"},
      p2={"SUBJECT_SINGLE_WORD","TEXT_SINGLE_LINE"},
    },"FROM_BANK_IN_REAL_NAME"},
      var7={"REPLY_TO_MISSED","NO_DKIM","MAILER_PROB_PHISH_ENGINES",{Any,
      p1={"TEXT_HAS_EXTENDED_LATIN_LETTERS"},
      p2={"SUBJECT_SINGLE_WORD","TEXT_SINGLE_LINE"},
    }},
      var8={"DATE_JAPAN","SUBJECT_SINGLE_WORD",{Any,
      p1={"REPLY_TO_MISSED"},
      p2={"REPLY_TO_NO_REAL"},
    },{Any,
      p1={"FROM_FORMAL_NAME_IN_EMAIL"},
      p2={"FROM_NO_REAL"},
    }},
      var9={{CategoryMatch, category="Content/Phishing/Known_Companies_Names_weak"},"URLS_PROB_SHORT_URL",{Any,
      p1={"REPLY_TO_MISSED","NO_DKIM","FROM_FORMAL_NAME_IN_EMAIL"},
      p2={"URLS_PROB_DDNS_OR_CLOUD"},
    }},
      var10={"MAILER_PROB_PHISH_ENGINES","REPLY_TO_MISSED","FROM_WEIRD_SYMBOLS"},
      var11={"CATEGORY_EMAIL_NOTIFICATION","REPLY_TO_MISSED","TO_AND_CC_MISSED_OR_UNDISCLOSED","URLS_POP_FREE_CLOUD_HOSTING"},
      var12={"CONTENT_TYPE_BOUNDARY_WITHOUT_QUOT","REPLY_TO_NO_REAL","URLS_PROB_DDNS_OR_CLOUD"},
      var13={{CategoryMatch, category="Content/Phishing/Known_Companies_Names_weak"},"REPLY_TO_MISSED","TEXT_HAS_EXTENDED_LATIN_LETTERS","TEXT_ZWNJ_SYMBOLS","URLS_PROB_PHISHING"},
      var14={"NO_DKIM","REPLY_TO_MISSED","BODY_FAKE_URLS","TEXT_HAS_EXTENDED_LATIN_LETTERS","URLS_PROB_SHORT_URL"},
    },
      {HeaderMatch, header="From", regexp=[[(?i)bancocci\.hn]], negative=true},
      {HeaderMatch, header="From", regexp=[[(?i)davibank\.cr]], negative=true},
      {HeaderMatch, header="From", regexp=[[(?i)digital-agro\.com]], negative=true},
      {HeaderMatch, header="From", regexp=[[(?i)dagangnet\.com]], negative=true},
      {HeaderMatch, header="From", regexp=[[(?i)amazon\.com]], negative=true},
      {HeaderMatch, header="From", regexp=[[(?i)lunchgate\.com]], negative=true},
      {HeaderMatch, header="From", regexp=[[(?i)shared1\.ccsend\.com]], negative=true},
      {BodyMatch, where="urls", regexp=[[^https://fonts\.googleapis\.com/]], negative=true},
      {AttachmentHeaderMatch, header="Content-Type", regexp=[[(?i)(?:application/pdf(?:;|$)|\Wname=\s*+"?.+\.pdf"?(?:;|$))]], negative=true},
      {AttachmentHeaderMatch, header="Content-Type", regexp=[[(?i)application/(?:x\-(?:g?zip|rar|tar|jar|ace|7z|arj|lzh|lzip|gz)(?:\-compressed)?|zip|rar)|(?:application/(?:x-)?(?:(?:ms)?download|octet-stream|jar|java-archive)|(?#temp)text/plain|application/x-compress(?:ed)?|multipart/x-g?zip);(?:\s*+boundary=[^;]++;)?\s*name=\s*+"?[^"]+\.(?:ar[cijk]|[bgc]?zip2?|cb[arz]|[7gdbltxz]z2?|hki|j|jar|ace|r\d{2}|lzh|rar5?|ta[rz](?:\.[xg]z2?|zst)?|t[glb]z|x[xz]?|z|yz?|zl?|zipx|lzh)"?(?:\s*$|;)|name=\s*+"?[^"]+\.(?:ar[cijk]|[bgc]?zip2?|cb[arz]|[7gdbltxz]z2?|hki|j|jar|ace|r\d{2}|lzh|rar5?|ta[rz](?:\.[xg]z2?|zst)?|t[glb]z|x[xz]?|z|yz?|zl?|zipx|lzh)"?(?:\s*$|;)]], negative=true},
      {AttachmentHeaderMatch, header="Content-Type", regexp=[[(?i)application/x-ms-?dos-(?:program|executable);|(?:application/(?:octet-stream|x-unknown|x-shockwave-flash|x-iso\d++-image|x-dosexec)|audio/x-wavx?);\s*name= ?"?[\w .,;!?()\$&#@=~-]+\.{1,2}(?:com|cmd|pif|dat|exe|scr|bat|iso|vhdx|img|dot|nls|hta)"?(?:;|\s*+$)]], negative=true},
      {AttachmentHeaderMatch, header="Content-Type", regexp=[[(?i)(?:application/(?:msword|msonenote|(?:x-)?msexcel|vnd\.ms-excel(?:\.[a-z\d]++){0,5}|vnd\.ms-word(?:\.[a-z\d]++){0,5}|vnd\.ms-powerpoint(?:\.[a-z\d]++){0,5}|vnd\.(?:[\w-]++\.)?opendocument\.text|vnd\.ms-access(?:\.[a-z\d]++){0,5}|msword doc|rtf|x-msword|vnd\.openxmlformats-officedocument(?:\.[a-z\d]++){0,5})[.;]|application/(?:octet-stream|xml);\s*name=\s*+"?(?:[^.]++\.)+?(?:(?:doc|xls)[xm]?|rtf|odt|one|ics|psw|xll)"?)]], negative=true},
      {BodyMatch, where="urls", regexp=[[https?://.+/\?IM_NOTIFY\=Y]], negative=true},
      {BodyMatch, where="urls", regexp="https://tienda.icontec.org", negative=true},
      {BodyMatch, where="urls", regexp="https://pandorafms.com/company/contact/", negative=true},
    },
    Actions={
      {DoSetInfo, info="{Tracking_phishing_with_logo_known_company_small}"},
    },
  },
  {
    Id="Tracking_phishing_with_logo_known_company_from_rules_1",
    Conditions={
      {check.uniq_non_av_urls, max=4, min=2},
      {CheckUrlsCount, min=1, regexp=[[(?:i\.postimg\.cc|ibb\.co|logos-download\.com|logolynx\.com|imgur\.com|logo-logos\.com|logodix\.com|1000logos\.net|zupimages\.net|logos-download\.com|logo-marque\.com|image\.|github\.io|logodownload\.org|upload\.wikimedia\.org/wikipedia/[a-z]++/thumb|logosurfer\.com|assets\.nflxext\.com|seeklogo\.com|(?i)logo|https://www\.arsys\.es/resource/image/)|[Ii]mages|assets/images|(?i)loggo]]},
      {CheckUrlsCount, min=1, regexp=[[(?i)\.(?:jpe?g|png|bmp|gif|svg|webp)]]},
      {CheckUrlsCount, all=true, regexp=[[(?i)\.(?:jpe?g|png|bmp|gif|svg|webp)]], negative=true},
      {UrlsSameDomain, negative=true},
      {CheckUrlsCount, all=true, regexp="^http"},
      {BodyMatch, where="urls", regexp=[[^https://fonts\.googleapis\.com/]], negative=true},
      {Any,
      ur2={{check.uniq_non_av_urls, min=2},{check.second_level_domains, value=emlvalue.from_second_level_domain, negative=true},{BodyMatch, where="urls", regexp=[[(?i)\.(?:jpe?g|png|bmp|gif|svg)(?:\?[A-Za-z\d]++)?$]]},{BodyMatch, where="urls", regexp=[[\.html?\??(?![A-F\d]++\s*+$)[A-Z\d]*+\s*+$]]},{HeaderMatch, header="Content-Type", regexp=[[(?i)^\s*text/plain]], negative=true},{HeaderMatch, header="Content-Type", regexp=[[(?i)charset="UTF-8"]], negative=true}},
      ur3={{HeaderMatch, header="Content-Type", regexp=[[(?i)^\s*text/plain]], negative=true},{HeaderMatch, header="Content-Type", regexp=[[(?i)charset="UTF-8"]], negative=true},"FROM_DIFFERENT_KNOWN"},
      ur4={"CATEGORY_EMAIL_NOTIFICATION","HEADERS_NOT_IN_REPLY","REPLY_TO_MISSED",{Any,
      mac1={"TEMPLATE_SENDGRID_EMAIL_SERVICE_PATTERN"},
      mac2={"URLS_PROB_PHISHING_AVG"},
      mac3={"BODY_EMPTY_TITLE_TAG","NO_DKIM"},
      mac4={"CONTENT_TYPE_WITHOUT_SOME_COMMON_HEADERS"},
    },{CategoryMatch, category="Content/Phishing_test/personal_data"}},
      ur5={"FROM_LIGHT_STD_REAL_NAME","HEADERS_NOT_IN_REPLY",{Any,
      mac1={"MAILER_UNUSUAL_USER_AGENT"},
      mac2={{CategoryMatch, category="Content/Other/Password"},"CATEGORY_EMAIL_NOTIFICATION"},
    },"REPLY_TO_MISSED","URLS_POP_FREE_CLOUD_HOSTING","URLS_FROM_DIF_DOMAIN"},
      ur6={"FROM_DIFFERENT_KNOWN","HEADERS_NOT_IN_REPLY","MAILER_OTHER","REPLY_TO_MISSED",{Any,
      mac1={"TEXT_HAS_EXTENDED_LATIN_LETTERS"},
      mac2={"HEADERS_CHARSET_JP"},
    },"URLS_FROM_DIF_DOMAIN"},
      ur7={{CategoryMatch, category="Content/Phishing_test/personal_data"},"HEADERS_NOT_IN_REPLY","MAILER_PROB_PHISH_ENGINES","REPLY_TO_MISSED","URLS_LETTERS_MIXED_DIGHTS","URLS_FROM_DIF_DOMAIN"},
      ur8={"HEADERS_NOT_IN_REPLY","URLS_FROM_DIF_DOMAIN",{CategoryMatch, category="Tricks/Registration"},"HEADERS_DOMAIN_FROM_NOT_MATCHES_SMTP",{Any,
      p1={"TEXT_HAS_EXTENDED_LATIN_LETTERS"},
      p2={"SUBJECT_SINGLE_WORD","TEXT_SINGLE_LINE"},
    }},
      ur9={"HEADERS_NOT_IN_REPLY","NO_DKIM","REPLY_TO_MISSED","URLS_FROM_DIF_DOMAIN",{Any,
      var1={"DATE_JAPAN"},
      var2={"HEADERS_CHARSET_JP"},
    },"FROM_SENSI_LETTERS"},
      ur10={"HEADERS_NOT_IN_REPLY","NO_DKIM","REPLY_TO_MISSED","URLS_FROM_DIF_DOMAIN","CONTENT_TYPE_BOUNDARY_HEX_32_WITH_EQ","TO_AND_CC_MISSED_OR_UNDISCLOSED"},
      ur11={"FROM_FORMAL_NAME_IN_EMAIL","HEADERS_NOT_IN_REPLY","REPLY_TO_MISSED",{Any,
      var1={"URLS_WP_CONTENT"},
      var2={"URLS_SUSP_TLD"},
      var3={"URLS_PROB_DDNS_OR_CLOUD","URLS_PROB_SHORT_URL"},
    },{Any,
      p1={"TEXT_HAS_EXTENDED_LATIN_LETTERS"},
      p2={"SUBJECT_SINGLE_WORD","TEXT_SINGLE_LINE"},
    }},
      ur12={"FROM_DIFFERENT_KNOWN","HEADERS_NOT_IN_REPLY","REPLY_TO_MISSED","TEXT_HAS_EXTENDED_LATIN_LETTERS","NO_DKIM"},
      ur13={"CATEGORY_EMAIL_NOTIFICATION","FROM_DIFFERENT_KNOWN","FROM_KNOWN_COMPANIES","REPLY_TO_MISSED","TEXT_HAS_EXTENDED_LATIN_LETTERS"},
      ur14={"HEADERS_DOMAIN_FROM_NOT_MATCHES_DOMAIN_REPLY_TO","HEADERS_NOT_IN_REPLY","NO_DKIM","URLS_PROB_PHISHING"},
      ur15={{CategoryMatch, category="Content/Phishing_test/known_companies_spoofed"},"HEADERS_NOT_IN_REPLY","HEADERS_TO_IN_SUBJ","REPLY_TO_MISSED","TEXT_HAS_EXTENDED_LATIN_LETTERS","URLS_FROM_DIF_DOMAIN"},
    },
      {HeaderMatch, header="From", regexp=[[(?i)trizy\.com\.br]], negative=true},
      {HeaderMatch, header="From", regexp=[[(?i)loginfo\.com\.br]], negative=true},
      {HeaderMatch, header="From", regexp=[[(?i)mg\.socium\.link]], negative=true},
      {HeaderMatch, header="From", regexp=[[(?i)ma\.services]], negative=true},
      {HeaderMatch, header="From", regexp=[[(?i)docsapp\.com\.br]], negative=true},
      {HeaderMatch, header="From", regexp=[[(?i)notifications\.cor\.works]], negative=true},
      {HeaderMatch, header="From", regexp=[[(?i)casadedios\.org]], negative=true},
      {HeaderMatch, header="From", regexp=[[(?i)ddtt-mos\.ru]], negative=true},
      {HeaderMatch, header="From", regexp=[[(?i)interfax\.ru]], negative=true},
      {HeaderMatch, header="From", regexp=[[(?i)teisa\.com\.py]], negative=true},
      {HeaderMatch, header="From", regexp=[[(?i)nadra\.gov\.pk]], negative=true},
      {HeaderMatch, header="From", regexp=[[(?i)e-i\.com]], negative=true},
      {HeaderMatch, header="From", regexp=[[(?i)audifarma\.com\.co]], negative=true},
      {HeaderMatch, header="From", regexp=[[(?i)mc3\.fr]], negative=true},
      {HeaderMatch, header="From", regexp=[[(?i)scotiabankcolpatria\.com]], negative=true},
      {HeaderMatch, header="From", regexp=[[(?i)obi\.io]], negative=true},
      {HeaderMatch, header="From", regexp=[[(?i)eurostarslucentum\.com]], negative=true},
      {HeaderMatch, header="From", regexp=[[(?i)famicapital\.com\.br]], negative=true},
      {BodyMatch, where="urls", regexp=[[^https://fonts\.googleapis\.com/]], negative=true},
      {BodyMatch, where="urls", regexp=[[^https?://втб\.лидпортал\.рф]], negative=true},
      {BodyMatch, where="urls", regexp=[[\bjpmorgan(?:chase)?\.com]], negative=true},
      {BodyMatch, where="urls", regexp=[[\bciti(?:bank|direct)\.com]], negative=true},
      {BodyMatch, where="urls", regexp=[[https://linkshield\.synaq\.com/]], negative=true},
      {BodyMatch, where="urls", regexp=[[^https://duplicator\.com/knowledge-base]], negative=true},
      {AttachmentHeaderMatch, header="Content-Type", regexp=[[(?i)(?:application/pdf(?:;|$)|\Wname=\s*+"?.+\.pdf"?(?:;|$))]], negative=true},
      {AttachmentHeaderMatch, header="Content-Type", regexp=[[(?i)application/(?:x\-(?:g?zip|rar|tar|jar|ace|7z|arj|lzh|lzip|gz)(?:\-compressed)?|zip|rar)|(?:application/(?:x-)?(?:(?:ms)?download|octet-stream|jar|java-archive)|(?#temp)text/plain|application/x-compress(?:ed)?|multipart/x-g?zip);(?:\s*+boundary=[^;]++;)?\s*name=\s*+"?[^"]+\.(?:ar[cijk]|[bgc]?zip2?|cb[arz]|[7gdbltxz]z2?|hki|j|jar|ace|r\d{2}|lzh|rar5?|ta[rz](?:\.[xg]z2?|zst)?|t[glb]z|x[xz]?|z|yz?|zl?|zipx|lzh)"?(?:\s*$|;)|name=\s*+"?[^"]+\.(?:ar[cijk]|[bgc]?zip2?|cb[arz]|[7gdbltxz]z2?|hki|j|jar|ace|r\d{2}|lzh|rar5?|ta[rz](?:\.[xg]z2?|zst)?|t[glb]z|x[xz]?|z|yz?|zl?|zipx|lzh)"?(?:\s*$|;)]], negative=true},
      {AttachmentHeaderMatch, header="Content-Type", regexp=[[(?i)application/x-ms-?dos-(?:program|executable);|(?:application/(?:octet-stream|x-unknown|x-shockwave-flash|x-iso\d++-image|x-dosexec)|audio/x-wavx?);\s*name= ?"?[\w .,;!?()\$&#@=~-]+\.{1,2}(?:com|cmd|pif|dat|exe|scr|bat|iso|vhdx|img|dot|nls|hta)"?(?:;|\s*+$)]], negative=true},
      {AttachmentHeaderMatch, header="Content-Type", regexp=[[(?i)(?:application/(?:msword|msonenote|(?:x-)?msexcel|vnd\.ms-excel(?:\.[a-z\d]++){0,5}|vnd\.ms-word(?:\.[a-z\d]++){0,5}|vnd\.ms-powerpoint(?:\.[a-z\d]++){0,5}|vnd\.(?:[\w-]++\.)?opendocument\.text|vnd\.ms-access(?:\.[a-z\d]++){0,5}|msword doc|rtf|x-msword|vnd\.openxmlformats-officedocument(?:\.[a-z\d]++){0,5})[.;]|application/(?:octet-stream|xml);\s*name=\s*+"?(?:[^.]++\.)+?(?:(?:doc|xls)[xm]?|rtf|odt|one|ics|psw|xll)"?)]], negative=true},
      {BodyMatch, where="urls", regexp=[[https?://.+/\?IM_NOTIFY\=Y]], negative=true},
    },
    Actions={
      {DoSetInfo, info="{Tracking_phishing_with_logo_known_company_from_rules_1}"},
    },
  },
  {
    Id="Tracking_phishing_with_logo_known_company_from_rules_2",
    Conditions={
      {check.uniq_non_av_urls, max=10, min=2},
      {Any,
      var1={{CategoryMatch, category="Content/Other/Password"}},
      var2={{CategoryMatch, category="Content/Phishing/Known_Companies_Names_weak"}},
    },
      "HEADERS_NOT_IN_REPLY",
      "REPLY_TO_NO_REAL",
      "URLS_PROB_SHORT_URL",
    },
    Actions={
      {DoSetInfo, info="{Tracking_phishing_with_logo_known_company_from_rules_2}"},
    },
  },
  {
    Id="Tracking_wrong_tb",
    Conditions={
      {check.useragent_type, value="thunderbird"},
      {HeaderMatch, header="User-Agent", regexp="Mozilla"},
      {HeaderMatch, header="User-Agent", regexp="(?i)Thunderbird", negative=true},
    },
    Actions={
      {DoSetInfo, info="{Tracking_wrong_tb}"},
    },
  },
  {
    Id="Tracking_TLD_rus",
    Conditions={
      {check.body_size, max=200000, min=100},
      {check.uniq_non_av_urls, max=3, min=1},
      {Any,
      wb1={{HeaderMatch, header="From", regexp=[[(?i)wild?.?ber+[ie]|\swb\s[^<]++<]]}},
      wb2={{HeaderMatch, header="From", regexp="[Вв][АаЕе][ИиЙй]?[Лл][Ьь]?[Дд]?[Бб][Ее][Рр]+[Ии]"}},
      wb3={{HeaderMatch, header="Subject", regexp=[[(?i)wild?.?ber+[ie]|\swb\s[^<]++<]]}},
      wb4={{HeaderMatch, header="Subject", regexp="[Вв][АаЕе][ИиЙй]?[Лл][Ьь]?[Дд]?[Бб][Ее][Рр]+[Ии]"}},
      dns1={{HeaderMatch, header="From", regexp="ДНС|DNS[^<]++<"}},
      dns2={{HeaderMatch, header="Subject", regexp="ДНС"}},
      dns3={{BodyMatch, where="text", regexp="ДНС"}},
      tin1={"FROM_TINK"},
      tin2={"REPLY_TO_TINK"},
      tin3={{CategoryMatch, category="Test/Tinkoff"}},
    },
      {FromList, list="tinkoff_emails", negative=true},
      {UrlsList, list="tinkoff_emails", negative=true},
      {Exception, header="From", regexp=[=[[@.]dns-shop\.ru(?:>|\s*$)]=]},
      {Exception, header="From", regexp=[=[[@.](?:wb\.[a-z]++|wildberries\.[a-z]++)(?:>|\s*$)]=]},
      {BodyMatch, where="urls", regexp=[[(?i)[/.](?:wb|wildberries)\.ru(?:/|$)]], negative=true},
      {BodyMatch, where="urls", regexp=[[(?i)[/.]dns-shop\.ru(?:/|$)]], negative=true},
      "URLS_SUSP_TLD",
    },
    Actions={
      {DoSetInfo, info="{Tracking_TLD_rus}"},
    },
  },
  {
    Id="Tracking_urls_fake_kaspersky",
    Conditions={
      {check.second_level_domains, regexp="(?i)kaspersky"},
      {check.second_level_domains, list="real_kaspersky_domains_new", negative=true},
      {check.from_domain, list="real_kaspersky_domains_new", negative=true},
      {HeaderMatch, header="From", regexp=[=[[@.](?:kasperskypartners\.com|ariba\.com|successfactors\.com|kaspersky-labs\.com|kasperskylab\.freshdesk\.com|salesforce\.com|avp\.ru|k-asap\.com)]=], negative=true},
      {check.urls_uniq, regexp=[[\b(?:kasperskypartners\.com|ariba\.com|successfactors\.com|kaspersky-labs\.com|kasperskylab\.freshdesk\.com|salesforce\.com|avp\.ru|k-asap\.com)\b]], negative=true},
    },
    Actions={
      {DoSetInfo, info="{Tracking_urls_fake_kaspersky}"},
    },
  },
  {
    Id="Tracking_from_fake_kaspersky_new",
    Conditions={
      {HeaderMatch, header="From", regexp="(?i)kaspersky"},
      {check.from_domain, list="real_kaspersky_domains_new", negative=true},
      {HeaderMatch, header="From", regexp=[=[[@.](?:kasperskypartners\.com|ariba\.com|successfactors\.com|kaspersky-labs\.com|kasperskylab\.freshdesk\.com|salesforce\.com|avp\.ru|k-asap\.com|bnesim\.com\b|\bkaspersky-events\.com\b|kaspersky\.marketing-copilot\.com)]=], negative=true},
    },
    Actions={
      {DoSetInfo, info="{Tracking_from_fake_kaspersky_new}"},
    },
  },
  {
    Id="Tracking_urls3x",
    Conditions={
      {check.uniq_non_av_urls, min=1},
      {BodyMatch, where="urls", regexp="^https?://.+https?://.+https?://"},
    },
    Actions={
      {DoSetInfo, info="{Tracking_urls3x}"},
    },
  },
  {
    Id="Tracking_M13802",
    Conditions={
      {HasHeader, header="Sender"},
      {HeaderMatch, header="List-Unsubscribe", regexp=[[^\s*+<https?://[^/]++/ga/unsubscribe]]},
      {HeaderMatch, header="Message-ID", regexp=[[^\s*+<mid-[a-f0-9]{32}-\d++@]]},
      {HeaderMatch, header="X-Mailer-Info", regexp=[[^\s*+\d{1,2}\.\w{3,8}\.\w++\.\w{15}\w*+(?:\.\w++){1,2}(?:[\s.]*+|[\s.]++\w++[\s.]++)$]]},
      {CheckUrlsCount, min=3, regexp="https?://[^/]++/ga/"},
      {CheckUrlsCount, all=true, regexp=[[https?://[^/]++/ga/|\.(?:jpe?g|png|bmp|gif)$|^https://fonts.googleapis.com/css|https?://aka\.ms/]]},
    },
    Actions={
      {DoSetInfo, info="{Tracking_M13802}"},
    },
  },
  {
    Id="Tracking_known_fake_kaspersky_domains",
    Conditions={
      {Any,
      url={{check.urls_uniq, list="fake_kaspersky_domains"}},
      from={{check.from_domain, list="fake_kaspersky_domains"}},
    },
    },
    Actions={
      {DoSetInfo, info="{Tracking_known_fake_kaspersky_domains}"},
    },
  },
  {
    Id="Tracking_From_ws",
    Conditions={
      {HeaderMatch, header="From", regexp=[=[[\|`\*\+\\/\^—=━~¬=▬~─·].*\<]=]},
      {Any,
      from1={{HeaderMatch, header="From", regexp=[[\|.*\<]]}},
      from2={{HeaderMatch, header="From", regexp=[[`.*\<]]}},
      from3={{HeaderMatch, header="From", regexp=[[\*.*\<]]}},
      from4={{HeaderMatch, header="From", regexp=[[\+.*\<]]}},
      from5={{HeaderMatch, header="From", regexp=[[\\.*\<]]}},
      from6={{HeaderMatch, header="From", regexp=[[/.*\<]]}},
      from7={{HeaderMatch, header="From", regexp=[[\^.*\<]]}},
      from8={{HeaderMatch, header="From", regexp=[[=.*\<]]}},
      from9={{HeaderMatch, header="From", regexp=[[━.*\<]]}},
      from10={{HeaderMatch, header="From", regexp=[[~.*\<]]}},
      from11={{HeaderMatch, header="From", regexp=[[·.*\<]]}},
    },
    },
    Actions={
      {DoSetInfo, info="{Tracking_From_ws}"},
    },
  },
  {
    Id="Tracking_M21743",
    Conditions={
      {check.body_size, max=1000000},
      {check.uniq_non_av_urls, max=10, min=1},
      "CONTENT_TYPE_BOUNDARY_HEX_28",
      "MAILER_MISSED",
      "MSGID_GOOGLE",
      {Any,
      inreply1={"HEADERS_NOT_IN_REPLY"},
      inreply2={"IN_REPLY_TO_OWN_MESSAGE"},
    },
      {Any,
      to1={"TO_CONTAINS_5_EMAILS"},
      to2={"TO_AND_CC_MISSED_OR_UNDISCLOSED"},
      from1={"FROM_DIGITAL"},
      from2={{check.from_domain, regexp=[[\.(?:ac|edu)\.]]}},
      subj1={"SUBJECT_EMPTY"},
      subj2={"SUBJECT_MISSED"},
    },
      {CheckUrlsCount, all=true, regexp="^mailto:", negative=true},
      {Any,
      bb1={"CATEGORY_DATING"},
      bb2={{CategoryMatch, category="Content/PornoDating/DatingWeakWeak"}},
      bb3={{CategoryMatch, category="Content/PornoDating/ProbablePorno"}},
      url1={{BodyMatch, where="urls", regexp=[[(?i)(?:\bsex|sexy?date|dating|horny|profile|friend|milf|single|flirt|\bgirl|fuck|pussy|nude|dick)]]}},
      url2={{BodyMatch, where="urls", regexp=[[https?://(?:sites|docs)\.google\.com/(?:view|forms)/]]}},
      url3={"URLS_SHORT_URLS_UNION"},
    },
    },
    Actions={
    },
  },
  {
    Id="Tracking_E29647",
    Conditions={
      {check.body_size, max=20000},
      {check.text_size, max=3000},
      {check.uniq_non_av_urls, max=3},
      {Any,
      var1={"MISC_X_PHP_SCRIPT"},
      var2={"MAILER_PHP"},
    },
      {BodyMatch, where="text", regexp=[[(?i)\byandex\.com/poll/]]},
    },
    Actions={
    },
  },
  {
    Id="Tracking_Hostinger_sender",
    Conditions={
      {HasHeader, header="From"},
      {BodyMatch, where="headers", regexp=[[\nReceived: from [^\.]++\.hostinger\.io\s]]},
    },
    Actions={
    },
  },
  {
    Id="Tracking_klint",
    Conditions={
      {Any,
      to={{HeaderMatch, header="To", regexp=[[@kaspersky\.[a-z]{2,3}\b]]}},
      rcp={{check.rcpts_to_second_level_domains, hash="6f0c9e8027ef9720f9caedaef4e200b5"}},
      rec={{check.received_for_second_level_domains, hash="6f0c9e8027ef9720f9caedaef4e200b5"}},
    },
      {BodyMatch, where="urls", regexp=[[https://companyaccount\.kaspersky\.com/|https://my\.kaspersky\.com/|https://box\.kaspersky\.com/|https://cloud\.kaspersky\.com/|https://www\.facebook\.com/SBKRecycle/|http://docloctech\.avp\.ru/|https://support\.kaspersky[a-z\.]++/|https://cafe\.naver\.com/|www\.kaspersky\.com/blog|https://(?:www\.)?blog\.kaspersky\.com/|https://opentip\.kaspersky\.com/|https://account\.eu\.uis\.kaspersky\.com/|www\.kaspersky-member\.com\.tw|www\.kaspersky\.com\.cn|https://my\.kaspersky\.com/|https://www\.instagram\.com/|http://www\.secutec\.be/|https:/shop\.kaspersky\.fr/|https://careers\.kaspersky\.ru/|http://partners\.kaspersky\.com/|https://servicedesk\.kaspersky\.com\b|http://www\.kaspersky\.co\.kr/|\bkaspersky\.com/home-security|https://kasperskylabs\.jp/|http://www.kaspersky\.com\.br/|https://sp-tracking\.nexway\.com/|http://www\.kaspersky\.de/blog|https://www\.kaspersky\.com\.hk/downloads/|https://www\.kaspersky\.com\.vn/|https://partners\.kaspersky\.com/|https://shop\.kaspersky\.fr/|https://account\.hq\.uis\.kaspersky\.com/|https://media.kaspersky.com/]], negative=true},
      {HeaderMatch, header="From", regexp=[[@(?:kaspersky\.com|avp\.ru|kldp\.ru|kaspersky\.ru|russianpost\.ru|crm\.kaspersky\.com|kommersant\.ru|icinga2-s\.kaspersky-labs\.com|icinga2-m\.kaspersky-labs\.com|eurenet\.com|kaspersky-labs\.com|linkedin\.com|email\.brighttalk\.com|hh\.ru|mail\.timepad\.ru|taxi\.yandex\.ru|taxcom\.ru|ximilab\.atlassian\.net|runnerbd\.com|teams\.mail\.microsoft|em\.brighttalk\.com|accounts\.google\.com|amazon\.com|nexway\.com|event\.groteck\.ru|hr\.kaspersky\.com|myoffice\.team|kontur\.ru|kassir\.ru|service\.myoffice\.ru|tsummit\.ru|email\.apple\.com|nexway\.build|ai-marche\.fr|arcadia-t\.biz|hgschaid\.de|groteck\.ru|skai\.io|email\.meta\.com|mindbox-notifications\.ru|za\.kaspersky\.com|kaspersky-events\.com|ntglobal\.ltd\b)(?:>|\s*+$)]], negative=true},
      {HeaderMatch, header="Message-ID", regexp=[[@relay\d*+\.kaspersky-labs\.com]], negative=true},
      {CheckUrlsCount, all=true, regexp=[[^mailto:|https://aka\.ms/]], negative=true},
    },
    Actions={
      {DoSetInfo, info="{Tracking_klint}"},
    },
  },
  {
    Id="Tracking_phishing_wp_url_1",
    Conditions={
      "HEADERS_NOT_IN_REPLY",
      "URLS_WP_CONTENT",
      "URLS_FROM_DIF_DOMAIN",
      {CheckUrlsCount, all=true, regexp=[[(?i)\.(?:jpe?g|png|bmp|gif|svg|webp)(?:\?[A-Za-z\d=]++)?$]], negative=true},
      {check.urls_uniq, list="wp_urls", regexp=[[^(?!.*\.(?:png|pdf|jpe?g|bmp|gif|svg|webp)$)]]},
      {Any,
      va6={{check.uniq_non_av_urls, max=4, min=1},"TEXT_HAS_EXTENDED_LATIN_LETTERS","FROM_LETTERS_MIXED_DIGHTS"},
      va10={{check.uniq_non_av_urls, max=4, min=1},"REPLY_TO_MISSED","URLS_INFO_URLS"},
      var1={{check.uniq_non_av_urls, max=4, min=1},{Any,
      p1={{CategoryMatch, category="Content/Phishing/BanksWeak/DearCustomer"}},
      p2={{CategoryMatch, category="Content/Phishing/Known_Companies_Names_weak"}},
    },{Any,
      v1={"TEXT_HAS_EXTENDED_LATIN_LETTERS"},
      v2={"SUBJECT_SINGLE_WORD","TEXT_SINGLE_LINE"},
      v3={"CATEGORY_EMAIL_NOTIFICATION"},
    },"REPLY_TO_MISSED"},
      var2={{check.uniq_non_av_urls, max=4, min=1},"NO_DKIM","REPLY_TO_MISSED",{Any,
      v1={"FROM_WEIRD_SYMBOLS"},
      v2={"FROM_HAS_CYR_LETTERS_IN_LATIN"},
      v3={"MAILER_PROB_PHISH_ENGINES"},
    }},
      var3={{check.uniq_non_av_urls, max=4, min=1},"REPLY_TO_MISSED",{Any,
      v1={"FROM_SENSI_LETTERS"},
      v2={"FROM_LETTERS_MIXED_DIGHTS"},
      v3={"URLS_SUSP_TLD"},
      v4={"FROM_DIGITAL"},
      v5={"HEADERS_FAKE_MS_MAILER"},
      v6={"SUBJECT_TIME"},
      v7={"CATEGORY_EMAIL_NOTIFICATION",{CategoryMatch, category="Test/Prob_phish/Urgent"}},
      v8={"DATE_JAPAN"},
    }},
      var4={{check.uniq_non_av_urls, max=4, min=1},{Any,
      v1={"MAILER_TRASH_MAILERS"},
      v2={"REPLY_TO_MISSED"},
    },"NO_DKIM","SUBJECT_DATE"},
      var5={{check.uniq_non_av_urls, max=4, min=1},"REPLY_TO_MISSED","TEXT_SINGLE_LINE","URLS_CID"},
      var7={{check.uniq_non_av_urls, max=4, min=1},"NO_DKIM","REPLY_TO_NO_REAL",{Any,
      v1={"TEXT_SPOOF_TEXT"},
      v2={"MISC_X_PHP_SCRIPT"},
    }},
      var8={{check.uniq_non_av_urls, max=14, min=1},{CategoryMatch, category="Content/Phishing/Known_Companies_Names_weak"},"REPLY_TO_MISSED","SUBJECT_MISSED"},
      var9={{check.uniq_non_av_urls, max=4, min=1},"HEADERS_DOMAIN_FROM_NOT_MATCHES_DOMAIN_REPLY_TO","URLS_HASH_HEX_32"},
      var11={{check.uniq_non_av_urls, max=8, min=1},"NO_DKIM","URLS_PROB_PHISHING",{CategoryMatch, category="Content/Phishing_test/known_companies_spoofed"}},
    },
      {HeaderMatch, header="From", regexp=[[(?i)fullstep\.com]], negative=true},
      {HeaderMatch, header="From", regexp=[[(?i)mail\.covantis\.net]], negative=true},
    },
    Actions={
      {DoSetInfo, info="{Tracking_phishing_wp_url_1}"},
    },
  },
  {
    Id="Tracking_vishing_logo_1",
    Conditions={
      {check.uniq_non_av_urls, max=8, min=1},
      {check.from_domain, regexp=[[gosuslugi\.ru>|digital\.gov\.ru>]], negative=true},
      {Any,
      var1={{CheckUrlsCount, min=1, regexp=[[(?:i\.postimg\.cc|ibb\.co|logos-download\.com|logolynx\.com|imgur\.com|logo-logos\.com|logodix\.com|1000logos\.net|zupimages\.net|logos-download\.com|logo-marque\.com|image\.|github\.io|logodownload\.org|upload\.wikimedia\.org/wikipedia/[a-z]++/thumb|logosurfer\.com|seeklogo\.com|(?i)logo|https://www\.arsys\.es/resource/image/)]]},{CheckUrlsCount, all=true, regexp=[[(?i)\.(?:jpe?g|png|bmp|gif|svg|webp)(?:\?[A-Za-z\d=]++)?$]], negative=true},{Any,
      to={"TO_AND_CC_MISSED_OR_UNDISCLOSED"},
      from1={"FROM_MAIL_FREE_HOSTING"},
      from2={"FROM_DIFFERENT_KNOWN"},
      from3={"FROM_HAS_MIXED_LETTERS"},
      from4={{HeaderMatch, header="From", regexp="(?:[^А-Яа-я][MМм][Фф][Цц][^А-Яа-я]|[GgГг][ОоOo0][5SsСсCc]|[UuУуy][5SsСсCc][LlЛл][YyUuУу][GgГг][ИиUuIi]|[MМм][ИиUuIi][HНн][Цц][ИиUuIi][Фф][PpРр])[^@]++@"}},
      subj1={"SUBJECT_KNOWN_COMPANIES_WO_CORRECT_DKIM"},
    },{Any,
      url1={{CategoryMatch, category="Content/Phishing/Vishing"}},
      url2={"HEADERS_DOMAIN_FROM_NOT_MATCHES_DOMAIN_REPLY_TO","NO_DKIM","URLS_FROM_DIF_DOMAIN"},
      url3={"HEADERS_DOMAIN_FROM_NOT_MATCHES_DOMAIN_REPLY_TO"},
      url4={"HEADERS_FAKE_REPLY_TO_USERNAME"},
    }},
      var2={{CheckUrlsCount, min=1, regexp=[[(?i)\.(?:jpe?g|png|bmp|gif|svg|webp)(?:\?[A-Za-z\d=]++)?$]]},{CheckUrlsCount, all=true, regexp=[[(?i)\.(?:jpe?g|png|bmp|gif|svg|webp)(?:\?[A-Za-z\d=]++)?$]], negative=true},{Any,
      p1={"REPLY_TO_MISSED","URLS_HASH_HEX_32","TEXT_SPOOF_TEXT",{CategoryMatch, category="Content/Other/Deals/Russian/Discount"}},
      p2={"REPLY_TO_MISSED","BODY_EMPTY_TITLE_TAG","URLS_PROB_PHISHING","URLS_POP_FREE_CLOUD_HOSTING"},
    }},
    },
      "HEADERS_NOT_IN_REPLY",
      "MAILER_MISSED",
    },
    Actions={
      {DoSetInfo, info="{Tracking_vishing_logo_1}"},
    },
  },
  {
    Id="Tracking_E29791",
    Conditions={
      {check.text_size, max=3000, min=100},
      {check.uniq_non_av_urls, value=0},
      "HEADERS_NOT_LIST",
      {BodyMatch, where="text", regexp=[[\n[a-z]{3,15}\s[a-z]{3,15}[\r\n]*+mail\.[^:]++:(?:\d++:){1,4}\d{1,3}(?:\.\d{1,3}){3}:\d++:[a-z]++\d++:\d++\s*+$]]},
    },
    Actions={
    },
  },
  {
    Id="Tracking_database_text",
    Conditions={
      {check.body_size, max=15000},
      {check.text_size, max=4000, min=50},
      {Any,
      var1={{BodyMatch, where="text", regexp=[[(?i)\b(?:(?:interested|open|want|would like|explor[a-z]++ a?ways?) (?:in|to|for)\s*+(?:\S*+\s*+){1,5}(?:receiv[ie]|acquir[ie]|get|connect|reach))]]}},
      var2={{BodyMatch, where="text", regexp=[[(?i)\b(?:(?:interested|open|want|would like|explor[a-z]++ a?ways?) (?:in|to|for) (?:receiv[ie]|acquir[ie]|get|connect|reach))]]}},
    },
      {Any,
      var1={{BodyMatch, where="text", regexp=[[(?i)\b(?:users of|companies(?: that|which)? us(?:e|ing)\b|(?:\battendee|\buser|\bcontact)\S*+ (?:list|database))]]}},
      var2={{BodyMatch, where="text", regexp=[[(?i)\b(?:demand\s*+gen(?:eration)?\b|leads? generation)]]}},
    },
      {Any,
      var1={{BodyMatch, where="text", regexp=[[(?i)\b(?:boost|maximiz|improv|enhanc|connect)\S*+\s*+(?:\S*+\s*+){1,5}(?:outreach|conversion|campaign|leads?\b|decision.?maker)]]}},
      var2={{BodyMatch, where="text", regexp=[[(?i)\b(?:mapped out|compiled)\s*+(?:\S*+\s*+){1,5}(?:list|contact|database|user|companies|using)]]}},
    },
    },
    Actions={
    },
  },
  {
    Id="Tracking_vishing_logo_2",
    Conditions={
      {check.uniq_non_av_urls, max=8, min=1},
      {check.from_domain, regexp=[[gosuslugi\.ru>|digital\.gov\.ru>]], negative=true},
      "HEADERS_NOT_IN_REPLY",
      "CATEGORY_URLS_AVG_FREE_CLOUD_HOSTING",
      "HEADERS_DOMAIN_FROM_NOT_MATCHES_DOMAIN_REPLY_TO",
      "REPLY_TO_NO_REAL",
      "TEXT_HAS_EXTENDED_LATIN_LETTERS",
      "URLS_FROM_DIF_DOMAIN",
    },
    Actions={
      {DoSetInfo, info="{Tracking_vishing_logo_2}"},
    },
  },
  {
    Id="Tracking_shorturl_and_img",
    Conditions={
      {check.body_size, max=50000, min=20},
      {check.text_size, max=3500},
      {check.msg_urls, max=10, min=2},
      {CheckUrlsCount, all=true, regexp=[[\b(?:imgur\.com|t\.co/|is\.gd/)]], negative=true},
      "URLS_SHORT_URLS_UNION",
      "URLS_IMAGE_HOSTING",
    },
    Actions={
    },
  },
  {
    Id="Tracking_zwnjt",
    Conditions={
      {check.uniq_non_av_urls, min=1},
      {BodyMatch, where="urls", regexp="^http"},
      {BodyMatch, where="text", regexp=[[(?:&zwnj[A-Za-z\s]{1,5}){5}]]},
    },
    Actions={
      {DoSetInfo, info="{Tracking_zwnjt}"},
    },
  },
  {
    Id="Tracking_E28796_new",
    Conditions={
      {check.uniq_non_av_urls, max=20, min=2},
      "CONTENT_HTML",
      {BodyMatch, where="urls", regexp=[[^https?://[^\.]++\.[a-z]++/\w{4}$]]},
      {BodyMatch, where="urls", regexp=[[(?i)\b(?:jpg|jpeg|png|gif|webp)\b|/avatars\.mds\.yandex\.net/i\?id=(?:[^-]++-){2}images-thumbs&ref=]]},
      "URLS_FROM_DIF_DOMAIN",
      {Any,
      dat={"CATEGORY_DATING"},
      urls={{CheckUrlsCount, all=true, regexp=[[https?://[^\.]++\.[a-z]++/\w{4}$|\b(?:jpg|jpeg|png|gif|webp)\b|/avatars\.mds\.yandex\.net/]]}},
    },
    },
    Actions={
    },
  },
  {
    Id="Tracking_M23478",
    Conditions={
      {check.body_size, max=15000, min=50},
      {check.text_size, max=4000, min=30},
      {FromList, list="mail_free_hosting", negative=true},
      {FromList, list="real_kaspersky_domains", negative=true},
      {check.from_domain, list="real_kaspersky_domains_new", negative=true},
      {FromList, list="mail_top_notspam", negative=true},
      {HeaderMatch, header="Message-Id", regexp=[[(?i)\b(?:Atlassian\.JIRA)\b]], negative=true},
      {Any,
      seo1={{CategoryMatch, category="Content/SEO/VisitingSite"},{BodyMatch, where="text", regexp=[[(?i)\b(?:rank(?:s|ings?)?\b|visibility|performance|digital presence|review|audit\b|search)]]}},
      seo2={{BodyMatch, where="text", regexp=[[(?i)\b(?:send|shar[ei]|provid[ei]|show|email)\S*+\s*+(?:\S*+\s*+){1,6}(?:report|error|screenshot|audit|issue|pric(?:e|ing)|(?:tailored )?proposal|requirement)]]},{BodyMatch, where="text", regexp=[[\b(?:[Yy]our (?:[Ww]eb)?[Ss]ite|SEO\b|Word[Pp]ress\b|[Ww]e design|(?:[Mm]obile|Shopify) app)]]}},
      seo3={{HeaderMatch, header="Subject", regexp=[[\b(?:Trustpilot\b|\bYelp\b|[Aa]pps?\b|(?:[Rr]e.?)?[Dd]esign|[Ww]eb\b)]]},{BodyMatch, where="text", regexp=[[(?i)\b(?:reviews\b|(?:web)?site\b|SEO\b|reputation|your (?:web)?site\b|your brand\b|[Ww]eb\s*+(?:develop|design|solution|app))]]}},
    },
    },
    Actions={
    },
  },
  {
    Id="Tracking_bound_dig_weird_attach",
    Conditions={
      "CONTENT_TYPE_BOUNDARY_DIG",
      "MSGID_MISSED",
      {HeaderMatch, header="Message-Id", regexp=[[<20[012]\d(?:[01]\d[0-3]\d|[0-3]\d[01]\d)[0-2]\d[0-5]\d[0-5]\d\.[A-F\d]++@]], negative=true},
      {HeaderMatch, header="From", regexp=[[(?i)[@.](?:cde\.vtb\.ru|cinedigital\.ru|inplat\.ru|ckassa\.ru|uniqtech\.ru|a-3\.ru|magnit\.ru|editus\.hr|zspd-sep\.elpts\.ru|capome\.coop)\b]], negative=true},
      {Any,
      att1={"ATTACHMENT_WEIRD_ZIP"},
      att2={"ATTACHMENT_WEIRD_MSDOS"},
    },
    },
    Actions={
      {DoSetInfo, info="{Tracking_bound_dig_weird_attach}"},
    },
  },
  {
    Id="Tracking_bound_dig_weird_attach_uag",
    Conditions={
      "CONTENT_TYPE_BOUNDARY_DIG",
      {HeaderMatch, header="X-Mailer", regexp="Linux Traffic Control Mail|k-report|Ansible mail module|MSUMS", negative=true},
      {Exception, header="From", regexp=[[(?i)[@.](?:unirusgroup\.ru|vinttop\.ru|genotek\.health|yandex\.ru|billingonline\.ru|centralfilm\.tv|davtech\.ru|cinedigital\.ru|technoscore\.ru)\b]]},
      {Any,
      msg={"MSGID_START_DATE",{HeaderMatch, header="Message-ID", regexp=[[<\d++.\w++@[a-z\d]{8}-(?:[a-z\d]{4}-){3}[a-z\d]{12}>]]}},
      xm1={{HasHeader, header="X-Mailer"}},
      uag1={{HasHeader, header="User-Agent"}},
      uag2={{HasHeader, header="X-User-Agent"}},
    },
      {Any,
      att1={"ATTACHMENT_WEIRD_ZIP"},
      att2={"ATTACHMENT_WEIRD_MSDOS"},
    },
    },
    Actions={
      {DoSetInfo, info="{Tracking_bound_dig_weird_attach_uag}"},
    },
  },
  {
    Id="Tracking_quaran_klint_exec_att",
    Conditions={
      {Any,
      to1={{check.any_to_email, hash="6f0c9e8027ef9720f9caedaef4e200b5"}},
      to2={{check.rcpts_to_second_level_domains, hash="6f0c9e8027ef9720f9caedaef4e200b5"}},
      to3={{HeaderMatch, header="To", regexp=[[@kaspersky\.[a-z]{2,3}\b]]}},
      rec1={{check.received_for_second_level_domains, hash="6f0c9e8027ef9720f9caedaef4e200b5"}},
    },
      {HeaderMatch, header="To", regexp=[[\bnewvirus@kaspersky\.com\b]], negative=true},
      {AttachmentHeaderMatch, header="Content-Type", regexp=[[\.(?:js|docm|com|cmd|ace|scr|pif|vbs|bat|jar|lnk|wsf|exe|cab)"]]},
      {check.from, value=emlvalue.to, negative=true},
      {Exception, header="From", regexp=[[(?i)[@.]kaspersky\.[a-z]{2,3}\b]]},
      {Exception, header="From", regexp=[[(?i)[@.]avp\.ru\b]]},
      {Exception, header="From", regexp=[[(?i)[@.]company\.com\b]]},
    },
    Actions={
      {DoSetInfo, info="{Tracking_quaran_klint_exec_att}"},
      {DoQuarantineRecommend},
    },
  },
  {
    Id="Tracking_quaran_klint_vir_in_archive",
    Conditions={
      {Any,
      to1={{check.any_to_email, hash="6f0c9e8027ef9720f9caedaef4e200b5"}},
      to2={{check.rcpts_to_second_level_domains, hash="6f0c9e8027ef9720f9caedaef4e200b5"}},
      to3={{HeaderMatch, header="To", regexp=[[@kaspersky\.[a-z]{2,3}\b]]}},
      rec1={{check.received_for_second_level_domains, hash="6f0c9e8027ef9720f9caedaef4e200b5"}},
    },
      {HeaderMatch, header="To", regexp=[[\bnewvirus@kaspersky\.com\b]], negative=true},
      {check.from, value=emlvalue.to, negative=true},
      {Exception, header="From", regexp=[[(?i)[@.]kaspersky\.[a-z]{2,3}\b]]},
      {Exception, header="From", regexp=[[(?i)[@.]avp\.ru\b]]},
      {Exception, header="From", regexp=[[(?i)@company\.com\b]]},
      {Any,
      zip1={"ATTACHMENT_CONTENT_TYPE_ZIP"},
      zip2={"ATTACHMENT_WEIRD_ZIP"},
    },
      {Any,
      double_ext={{check.filenames_from_archive, regexp=[[(?i)\.[a-z\d]{3,4}\.++(?:js\b|vbs|scr|wsf|lnk|bat|jar|exe|com|cmd|pif|ace|cab|docm)\s*+$]]}},
      file_in_archive={{check.files_from_archive_count, value=1},{check.filenames_from_archive, regexp=[[(?i)\.(?:js\b|vbs|scr|wsf|lnk|bat|jar|exe|com\s*+$|cmd|pif|ace|cab|docm)\s*+$]]}},
    },
    },
    Actions={
      {DoSetInfo, info="{Tracking_quaran_klint_vir_in_archive}"},
      {DoQuarantineRecommend},
    },
  },
  {
    Id="Tracking_capst",
    Conditions={
      {BodyMatch, where="text", regexp=[[(?:[A-ZА-ЯЁ]\s*+){500}]]},
    },
    Actions={
      {DoSetInfo, info="{Tracking_capst}"},
    },
  },
  {
    Id="Tracking_macro_enabled_document",
    Conditions={
      {Any,
      bb1={{CategoryMatch, category="Content/AttachmentTypes/General/Invoice"}},
      bb2={{CategoryMatch, category="Tricks/ReadAttachment"}},
      bb3={"CATEGORY_EMAIL_NOTIFICATION"},
      bb4={{CategoryMatch, category="Test/WeAreInterested"}},
      bb5={{CategoryMatch, category="Content/Phishing_test/Shipping"}},
      to1={"TO_AND_CC_MISSED_OR_UNDISCLOSED"},
      to2={"HEADERS_FROM_MATCHES_TO"},
      from1={"FROM_DIFFERENT_KNOWN"},
      from2={"FROM_KNOWN_COMPANIES_WO_CORRECT_DKIM"},
      from3={"FROM_BANKS_WO_CORRECT_DKIM"},
    },
      "HEADERS_NOT_IN_REPLY",
      {check.filenames_from_archive, regexp=[[\_rels/.rels|word/\_rels/document\.xml\.rels|word/document\.xml|word/vbaProject\.bin|word/\_rels/vbaProject\.bin\.rels|word/theme/theme1\.xml|word/vbaData\.xml|word/settings\.xml|docProps/app\.xml]]},
      {Any,
      att1={{AttachmentHeaderMatch, header="Content-Type", regexp=[[(?i)\.(?:docm|dotm|xlsm|xltm|pptm|potm)\b]]}},
      att2={{AttachmentHeaderMatch, header="Content-Type", regexp=[[(?i)\.(?:docx|xlsx|pptx)\b]]}},
      att3={{AttachmentHeaderMatch, header="Content-Type", regexp=[[(?i)\.(?:dotx|xltx|potx)\b]]}},
      att4={{AttachmentHeaderMatch, header="Content-Type", regexp=[[(?i)\.xlam\b]]}},
    },
    },
    Actions={
      {DoSetInfo, info="{Tracking_macro_enabled_document}"},
    },
  },
  {
    Id="Tracking_Emelia_marketer",
    Conditions={
      {HasHeader, header="From"},
      {Any,
      url={{BodyMatch, where="urls", regexp=[[https?://emelia\.link/]]}},
      list_unsub={{HeaderMatch, header="List-Unsubscribe", regexp=[[https?://emelia\.link/]]}},
    },
    },
    Actions={
    },
  },
  {
    Id="Tracking_quaran_seq_tn",
    Conditions={
      {check.boundary_info, value="0,0,0,0,0"},
      {check.boundary_type, value="no_boundary"},
      {check.from_domain, regexp=[[\.ru$|\.click$]]},
      {Any,
      var1={{check.mime_headers_sequence, regexp="^subject:content-type:content-transfer-encoding:from:to:date:message-id:"}},
      var2={{check.mime_headers_sequence, regexp="^content-type:content-transfer-encoding:from:to:date:message-id:"}},
    },
      {Any,
      var1={{CategoryMatch, category="Content/Other/Deals/Stores/Discount"}},
      var2={"CATEGORY_MONEY_AVG"},
    },
    },
    Actions={
      {DoSetInfo, info="{Tracking_quaran_seq_tn}"},
      {DoQuarantineRecommend},
    },
  },
  {
    Id="Tracking_pass_in_att_name",
    Conditions={
      "CONTENT_MULTIPART",
      {Any,
      exe={"ATTACHMENT_EXECUTABLE_FILE_IN_ARCHIVE"},
      pdf={"ATTACHMENT_PDF"},
      zip={"ATTACHMENT_CONTENT_TYPE_ZIP"},
      weird={"ATTACHMENT_WEIRD_ZIP"},
    },
      {Any,
      c_disp1={{AttachmentHeaderMatch, header="Content-Disposition", regexp="(?i)access[^a-z]*code|clave|contrase|dateikennwort|dostup|geslo|kod|lozinka|mot[^a-z]*de[^a-z]*passe|parol|pass[^a-z]*code|pass[^a-z]*word|senha"}},
      c_disp2={{AttachmentHeaderMatch, header="Content-Disposition", regexp="[Cc]ontraseña|[Ff]ájljelszó|[Кк][Лл][Юю][Чч]|[Кк][Оо][Дд]|[Пп][Аа][Рр][Оо][Лл](?:[Ьь]|[Ее][Мм])"}},
      c_type1={{AttachmentHeaderMatch, header="Content-Type", regexp="(?i)access[^a-z]*code|clave|contrase|dateikennwort|dostup|geslo|kod|lozinka|mot[^a-z]*de[^a-z]*passe|parol|pass[^a-z]*code|pass[^a-z]*word|senha"}},
      c_type2={{AttachmentHeaderMatch, header="Content-Type", regexp="[Cc]ontraseña|[Ff]ájljelszó|[Кк][Лл][Юю][Чч]|[Кк][Оо][Дд]|[Пп][Аа][Рр][Оо][Лл](?:[Ьь]|[Ее][Мм])"}},
    },
    },
    Actions={
      {DoSetInfo, info="{Tracking_pass_in_att_name}"},
    },
  },
  {
    Id="Tracking_exec_ext",
    Conditions={
      {check.body_size, min=1000},
      {check.uniq_non_av_urls, max=20},
      "CONTENT_MULTIPART",
      {Any,
      exe={"ATTACHMENT_EXECUTABLE_FILE_IN_ARCHIVE"},
      zip={"ATTACHMENT_CONTENT_TYPE_ZIP"},
      weird={"ATTACHMENT_WEIRD_ZIP"},
    },
      {Any,
      ext1={{check.filenames_from_archive, regexp=[[(?i)\.js"?\s*+$]]}},
      ext2={{check.filenames_from_archive, regexp=[[(?i)\.vbs"?\s*+$]]}},
      ext3={{check.filenames_from_archive, regexp=[[(?i)\.vbe"?\s*+$]]}},
      ext4={{check.filenames_from_archive, regexp=[[(?i)\.bat"?\s*+$]]}},
      ext5={{check.filenames_from_archive, regexp=[[(?i)\.scr"?\s*+$]]}},
      ext6={{check.filenames_from_archive, regexp=[[(?i)\.wsf"?\s*+$]]}},
      ext7={{check.filenames_from_archive, regexp=[[(?i)\.jar"?\s*+$]]}},
      ext8={{check.filenames_from_archive, regexp=[[(?i)\.exe"?\s*+$]]}},
      ext9={{check.filenames_from_archive, regexp=[[(?i)\.com"?\s*+$]]}},
      ext10={{check.filenames_from_archive, regexp=[[(?i)\.cmd"?\s*+$]]}},
      ext11={{check.filenames_from_archive, regexp=[[(?i)\.pif"?\s*+$]]}},
      ext12={{check.filenames_from_archive, regexp=[[(?i)\.cab"?\s*+$]]}},
      ext13={{check.filenames_from_archive, regexp=[[(?i)\.nls"?\s*+$]]}},
      ext14={{check.filenames_from_archive, regexp=[[(?i)\.hta"?\s*+$]]}},
      ext15={{check.filenames_from_archive, regexp=[[(?i)\.iso"?\s*+$]]}},
      ext16={{check.filenames_from_archive, regexp=[[(?i)\.vhdx"?\s*+$]]}},
      ext17={{check.filenames_from_archive, regexp=[[(?i)\.img"?\s*+$]]}},
      ext18={{check.filenames_from_archive, regexp=[[(?i)\.(?:pdf|docx?|xlsx?|pptx?)\.[a-z\d]+"?\s*+$]]}},
      ext19={{check.filenames_from_archive, regexp=[[(?i)\.lnk"?\s*+$]]}},
      ext20={{check.filenames_from_archive, regexp=[[(?i)\.msi"?\s*+$]]}},
    },
    },
    Actions={
      {DoSetInfo, info="{Tracking_exec_ext}"},
    },
  },
  {
    Id="Tracking_emoji_body",
    Conditions={
      {HeaderMatch, header="Content-Type", regexp=[[(?i)^\s*multipart/report]], negative=true},
      {BodyMatch, where="text", regexp=[[(?:[\x{203C}\x{2300}-\x{23FF}\x{25A0}-\x{27BF}\x{2B00}-\x{2BFF}\x{1F170}-\x{1F1AC}\x{1F300}-\x{1F480}\x{1F482}-\x{1F5FF}\x{1F600}-\x{1F6FF}\x{1F900}-\x{1F9FF}]\s*+){20}]]},
    },
    Actions={
      {DoSetInfo, info="{Tracking_emoji_body}"},
    },
  },
  {
    Id="Tracking_attach_vid",
    Conditions={
      {AttachmentHeaderMatch, header="Content-Type", regexp=[[(?i)name="?[^.\s]++\.(?:webp|webp|mp4|m4p|m4v|mov|avi|mpg|mpeg|mp2|mpe|mkv|flv|gifv|3gp)"?\s*+$]]},
    },
    Actions={
      {DoSetInfo, info="{Tracking_attach_vid}"},
    },
  },
  {
    Id="Tracking_hurl",
    Conditions={
      {check.uniq_non_av_urls, min=1},
      {BodyMatch, where="urls", regexp=[[\.html?$]]},
    },
    Actions={
      {DoSetInfo, info="{Tracking_hurl}"},
    },
  },
  {
    Id="Tracking_koi_ascii_test",
    Conditions={
      {check.text_size, max=1500},
      {check.uniq_non_av_urls, max=2, min=1},
      "FROM_MAIL_FREE_HOSTING",
      {Any,
      var1={{HeaderMatch, header="Content-type", regexp=[[(?i)text/plain;\s++charset="koi8-r"]]}},
      var2={"CONTENT_MULTIPART_WITH_SINGLE_PART",{AttachmentHeaderMatch, header="Content-Type", regexp=[[(?i)text/plain;\s++charset="koi8-r"]]}},
    },
      {BodyMatch, where="urls", regexp=[[//t\.me/]]},
      {BodyMatch, where="text", regexp="[А-Яа-яЁё]", negative=true},
    },
    Actions={
    },
  },
  {
    Id="Tracking_quaran_asap_support_free",
    Conditions={
      "FROM_MAIL_FREE_HOSTING",
      {Any,
      var1={{check.any_to_email, value="asap-support-africa@kaspersky.com"}},
      var2={{check.any_to_email, value="asap-support-anz@kaspersky.com"}},
      var3={{check.any_to_email, value="asap-support-bnl@kaspersky.com"}},
      var4={{check.any_to_email, value="asap-support-china@kaspersky.com"}},
      var5={{check.any_to_email, value="asap-support-dach@kaspersky.com"}},
      var6={{check.any_to_email, value="asap-support-ee@kaspersky.com"}},
      var7={{check.any_to_email, value="asap-support-france@kaspersky.com"}},
      var8={{check.any_to_email, value="asap-support-iberia@kaspersky.com"}},
      var9={{check.any_to_email, value="asap-support-israel@kaspersky.com"}},
      var10={{check.any_to_email, value="asap-support-italy@kaspersky.com"}},
      var11={{check.any_to_email, value="asap-support-japan@kaspersky.com"}},
      var12={{check.any_to_email, value="asap-support-korea@kaspersky.com"}},
      var13={{check.any_to_email, value="asap-support-latam-pt@kaspersky.com"}},
      var14={{check.any_to_email, value="asap-support-me@kaspersky.com"}},
      var15={{check.any_to_email, value="asap-support-nordics@kaspersky.com"}},
      var16={{check.any_to_email, value="asap-support-ru@kaspersky.com"}},
      var17={{check.any_to_email, value="asap-support-sa@kaspersky.com"}},
      var18={{check.any_to_email, value="asap-support-sea@kaspersky.com"}},
      var19={{check.any_to_email, value="asap-support-turkey@kaspersky.com"}},
      var20={{check.any_to_email, value="asap-support-uk@kaspersky.com"}},
      var21={{check.received_for_email, value="asap-support-africa@kaspersky.com"}},
      var22={{check.received_for_email, value="asap-support-anz@kaspersky.com"}},
      var23={{check.received_for_email, value="asap-support-bnl@kaspersky.com"}},
      var24={{check.received_for_email, value="asap-support-china@kaspersky.com"}},
      var25={{check.received_for_email, value="asap-support-dach@kaspersky.com"}},
      var26={{check.received_for_email, value="asap-support-ee@kaspersky.com"}},
      var27={{check.received_for_email, value="asap-support-france@kaspersky.com"}},
      var28={{check.received_for_email, value="asap-support-iberia@kaspersky.com"}},
      var29={{check.received_for_email, value="asap-support-israel@kaspersky.com"}},
      var30={{check.received_for_email, value="asap-support-italy@kaspersky.com"}},
      var31={{check.received_for_email, value="asap-support-japan@kaspersky.com"}},
      var32={{check.received_for_email, value="asap-support-korea@kaspersky.com"}},
      var33={{check.received_for_email, value="asap-support-latam-pt@kaspersky.com"}},
      var34={{check.received_for_email, value="asap-support-me@kaspersky.com"}},
      var35={{check.received_for_email, value="asap-support-nordics@kaspersky.com"}},
      var36={{check.received_for_email, value="asap-support-ru@kaspersky.com"}},
      var37={{check.received_for_email, value="asap-support-sa@kaspersky.com"}},
      var38={{check.received_for_email, value="asap-support-sea@kaspersky.com"}},
      var39={{check.received_for_email, value="asap-support-turkey@kaspersky.com"}},
      var40={{check.received_for_email, value="asap-support-uk@kaspersky.com"}},
      var41={{HeaderMatch, header="To", regexp=[[(?i)\basap-support-\w++@kaspersky\.com\b]]}},
    },
    },
    Actions={
      {DoSetInfo, info="{Tracking_quaran_asap_support_free}"},
      {DoQuarantineRecommend},
    },
  },
  {
    Id="Tracking_quaran_kl_tme_free",
    Conditions={
      {check.uniq_non_av_urls, max=2, min=1},
      "FROM_MAIL_FREE_HOSTING",
      {Any,
      var1={{check.received_for_second_level_domains, hash="6f0c9e8027ef9720f9caedaef4e200b5"}},
      var2={{check.rcpts_to_second_level_domains, hash="6f0c9e8027ef9720f9caedaef4e200b5"}},
      var3={{check.received_by_second_level_domains, hash="6f0c9e8027ef9720f9caedaef4e200b5"}},
      var4={{HeaderMatch, header="To", regexp="(?i)@kaspersky"}},
    },
      {BodyMatch, where="urls", regexp=[[//t\.me/]]},
    },
    Actions={
      {DoSetInfo, info="{Tracking_quaran_kl_tme_free}"},
      {DoQuarantineRecommend},
    },
  },
  {
    Id="Tracking_to_several_emails_not_space",
    Conditions={
      "TO_CONTAINS_5_EMAILS",
      {HeaderMatch, header="To", regexp=[[>,\S[^@]++@[^>]++>,\S]]},
    },
    Actions={
      {DoSetInfo, info="{Tracking_to_several_emails_not_space}"},
    },
  },
  {
    Id="Tracking_free_ek_q",
    Conditions={
      {check.from_second_level_domain, value="gmail.com"},
      "IS_EUGENE",
      "WHITE_FOR_EK",
      {check.second_level_domains, value="alpha-parenting.ru", negative=true},
      {check.second_level_domains, value="flickr.com", negative=true},
    },
    Actions={
      {DoSetInfo, info="{Tracking_free_ek_q}"},
      {DoQuarantineRecommend},
    },
  },
  {
    Id="Tracking_smtp_none",
    Conditions={
      {check.smtp_from_domain, regexp=[[\S]], negative=true},
    },
    Actions={
      {DoSetInfo, info="{Tracking_smtp_none}"},
    },
  },
  {
    Id="Tracking_sg_phish",
    Conditions={
      "TEMPLATE_SENDGRID_EMAIL_SERVICE_PATTERN",
      {Any,
      bb3={"CATEGORY_EMAIL_NOTIFICATION"},
      to1={"TO_AND_CC_MISSED_OR_UNDISCLOSED"},
      to2={"HEADERS_FROM_MATCHES_TO"},
      from1={"FROM_DIFFERENT_KNOWN"},
    },
    },
    Actions={
      {DoSetInfo, info="{Tracking_sg_phish}"},
    },
  },
  {
    Id="Tracking_pdf_url_zip_or_exe",
    Conditions={
      {check.pdf_urls, max=2, min=1, count=true},
      {FromList, list="real_kaspersky_domains", negative=true},
      {check.from_domain, list="real_kaspersky_domains_new", negative=true},
      {check.pdf_urls, regexp=[[(?i)https?://.+\.(?:cmd|pif|dat|exe|scr|bat|vhdx|iso|dot|nls|jar|bz2?|zip|rar|ace|lzh|tar|t?gz|7z|vbs|hta|msi)(?:$|\?)]]},
      {Exception, header="From", regexp=[[(?i)[@.](?:alfastrah\.ru|s7\.ru)\b]]},
      {check.pdf_urls, regexp=[[(?i)\bs7\.ru.+\.dot\b|\bmultitran\.ru/|\bnbs\.rs/|\bpolicia\.es/]], negative=true},
    },
    Actions={
      {DoSetInfo, info="{Tracking_pdf_url_zip_or_exe}"},
    },
  },
  {
    Id="Tracking_horde",
    Conditions={
      {Any,
      h1={{HeaderMatch, header="Message-ID", regexp=[[\.Horde\.[^@]++@]]}},
      h2={{HeaderMatch, header="User-Agent", regexp="Horde Application Framework"}},
    },
      {Any,
      to1={"HEADERS_FROM_MATCHES_TO"},
      to2={"TO_AND_CC_MISSED_OR_UNDISCLOSED"},
      to3={{check.from_second_level_domain, value=emlvalue.to_second_level_domain}},
    },
    },
    Actions={
      {DoSetInfo, info="{Tracking_horde}"},
    },
  },
  {
    Id="Tracking_googlegroups",
    Conditions={
      {HasHeader, header="X-Google-Group-Id"},
      {HasHeader, header="List-ID"},
      {HeaderMatch, header="List-Help", regexp=[[<https://support\.google\.com/]]},
      {HeaderMatch, header="List-Archive", regexp=[[<https://groups\.google\.com/]]},
    },
    Actions={
      {DoSetInfo, info="{Tracking_googlegroups}"},
    },
  },
  {
    Id="Tracking_mailing_list_google_new",
    Conditions={
      {check.body_size, max=50000, min=100},
      {HasHeader, header="Mailing-list"},
      {Any,
      from1={"FROM_MAIL_FREE_HOSTING"},
      from2={"HEADERS_FROM_MATCHES_TO"},
    },
      {HeaderMatch, header="Message-Id", regexp=[[@(?:mail\.gmail|google)\.com>]]},
      {BodyMatch, where="headers", regexp=[[(?i)[\r\n]To:\s*+([^@]++@[\w.-]++)(?:[^\r\n]*+[\r\n]++)*Mailing-list: list\s*+\1]]},
    },
    Actions={
    },
  },
  {
    Id="Tracking_ggroup_autorep",
    Conditions={
      {HasHeader, header="From"},
      {HasHeader, header="X-Google-Group-Id"},
      {HasHeader, header="List-ID"},
      {HeaderMatch, header="List-ID", regexp=[[(?i)\bgooglegroups\.com\b]], negative=true},
      {Any,
      l_s={{BodyMatch, where="headers", regexp=[=[[\r\n]List-ID:(?:[^.]++\.)([\w.-]++)(?:[^\r\n]*+[\r\n]++)*X-Original-Sender:[^@]++@(?!\1)]=]}},
      s_l={{BodyMatch, where="headers", regexp=[=[[\r\n]X-Original-Sender:[^@]++@([\w.-]++)(?:[^\r\n]*+[\r\n]++)*List-ID:(?:[^.]++\.)(?!\1)]=]}},
      fr_l={{BodyMatch, where="headers", regexp=[=[[\r\n]From:[^@]++@([\w.-]++)(?:[^\r\n]*+[\r\n]++)*List-ID:(?:[^.]++\.)(?!\1)]=]}},
      l_fr={{BodyMatch, where="headers", regexp=[=[[\r\n]List-ID:(?:[^.]++\.)([\w.-]++)(?:[^\r\n]*+[\r\n]++)*From:[^@]++@(?!\1)]=]}},
    },
    },
    Actions={
      {DoSetInfo, info="{Tracking_ggroup_autorep}"},
    },
  },
  {
    Id="Tracking_dj",
    Conditions={
      {check.uniq_non_av_urls, min=1},
      {Any,
      url1={{check.uniq_non_av_urls, value=1}},
      url2={{check.uniq_non_av_urls, min=2},{UrlsSameDomain, negative=true}},
    },
      "DATE_JAPAN",
      "URLS_FROM_DIF_DOMAIN",
      {HeadersList, list="charset_kr", negative=true},
      {HeaderMatch, header="From", regexp="[а-яёА-ЯЁ]", negative=true},
      {HeadersList, list="from_charset_ru", negative=true},
      {CheckUrlsCount, all=true, regexp=[[aka\.ms|^mailto:|\.(?:jpe?g|png|bmp|gif|svg)$|\bmicrosoft\.com\b]], negative=true},
      {HeaderMatch, header="From", regexp=[=[[\x{AC00}-\x{D7FF}\x{1100}-\x{11FF}\x{3130}-\x{318F}\x{A960}-\x{A97F}]]=], negative=true},
      {HeaderMatch, header="Subject", regexp=[=[[\x{AC00}-\x{D7FF}\x{1100}-\x{11FF}\x{3130}-\x{318F}\x{A960}-\x{A97F}]]=], negative=true},
      {BodyMatch, where="text", regexp=[=[[\x{AC00}-\x{D7FF}\x{1100}-\x{11FF}\x{3130}-\x{318F}\x{A960}-\x{A97F}]]=], negative=true},
      {FromList, list="mail_free_hosting", negative=true},
      {BodyMatch, where="urls", regexp=[[https://timerex\.net/]], negative=true},
      {HeaderMatch, header="X-Mailer", regexp="Mailplug|Yamail|1C:Enterprise|Kerio Outlook", negative=true},
    },
    Actions={
      {DoSetInfo, info="{Tracking_dj}"},
    },
  },
  {
    Id="Tracking_wml",
    Conditions={
      {check.uniq_non_av_urls, min=2},
      {AttachmentHeaderMatch, header="Content-Type", regexp="text/plain", negative=true},
      {BodyMatch, where="urls", regexp=[[(?i)https://upload\.wikimedia\.org/wikipedia/.+logo]]},
      {CheckUrlsCount, all=true, regexp=[[\.(?:jpe?g|png|bmp|gif|svg)|^mailto:|https://fonts\.googleapis\.com/]], negative=true},
      {Any,
      var1={"URLS_FROM_DIF_DOMAIN"},
      var2={"FROM_KNOWN_COMPANIES_WO_CORRECT_DKIM"},
      var3={"DATE_JAPAN"},
    },
    },
    Actions={
      {DoSetInfo, info="{Tracking_wml}"},
    },
  },
  {
    Id="Tracking_list_id_ggroups",
    Conditions={
      {HasHeader, header="From"},
      {HasHeader, header="X-Google-Group-Id"},
      {HasHeader, header="List-ID"},
      {HeaderMatch, header="List-ID", regexp=[[(?i)\bgooglegroups\.com\b]]},
    },
    Actions={
      {DoSetInfo, info="{Tracking_list_id_ggroups}"},
    },
  },
  {
    Id="Tracking_C20959",
    Conditions={
      {check.body_size, max=100000},
      "CONTENT_TEXT_PLAIN_OR_HTML",
      "DATE_JAPAN",
      "HEADERS_NOT_IN_REPLY",
      "HEADERS_NOT_LIST",
      {check.mime_headers_sequence, regexp="from:to:(?:subject:|date:){1,2}(?:message-id:)?(?:x-mailer:)?content-type:content-transfer-encoding:"},
      "BODY_OR_HEADERS_JP",
      {Any,
      m1={"MAILER_OTHER"},
      m2={"HEADERS_FAKE_MS_MAILER"},
      m3={"MAILER_THE_BAT"},
      m4={"MAILER_TRASH_MAILERS"},
      urls={"URLS_FROM_DIF_DOMAIN"},
    },
    },
    Actions={
    },
  },
  {
    Id="Tracking_AMSG1",
    Conditions={
      {HeaderMatch, header="Message-ID", regexp=[[<[A-F\d]{8}(?:-[A-F\d]{4}){3}-[A-F\d]{12}\.1@]]},
    },
    Actions={
      {DoSetInfo, info="{Tracking_AMSG1}"},
    },
  },
  {
    Id="Tracking_E29507b",
    Conditions={
      {check.body_size, max=150000, min=2000},
      {check.uniq_non_av_urls, value=1},
      "CONTENT_ALTERNATIVE",
      "HEADERS_NOT_IN_REPLY",
      "HEADERS_NOT_LIST",
      "MAILER_MISSED",
      "REPLY_TO_NO_REAL",
      {check.boundary_type, value="unknown"},
      {check.second_level_domains, value=emlvalue.from_second_level_domain, caseless=true},
      {HeaderMatch, header="Message-ID", regexp=[[<[a-z\d_.-]++@]]},
      {Any,
      msgid1={"MSGID_SENSI_LETTERS_STRONG"},
      msgid2={{check.msgid_type, value="unknown"}},
      msgid3={{check.msgid_type, value="msgid_start_date"}},
      msgid4={{check.msgid_type, value="msgid_non_hex_low"}},
      msgid5={{check.msgid_type, value="msgid_end_date"}},
      msgid6={{check.msgid_type, value="non_date_digits_long"}},
    },
      {Any,
      var1={{BodyMatch, where="urls", regexp=[[^https?://www\.[^/]++(?:/[a-z]{2,15}){1,10}(?:\.[a-z]++)?\?[a-z]++=[\w-]{5,30}(?:$|&m=|&src=|&ch=|&via)]]}},
      var2={{BodyMatch, where="urls", regexp=[[^https?://www\.[^/]++(?:/[a-z\d_-]{2,40}){1,10}(?:\.jsp|html?|php)?$]]}},
      var3={{BodyMatch, where="urls", regexp=[[^https?://www\.[^/]++(?:/[a-z]{2,25}){1,10}\?[a-z]{10,30}$]]}},
      var4={{BodyMatch, where="urls", regexp=[[^https?://www\.[^/]++/[\w-]{2,15}$]]}},
    },
    },
    Actions={
      {DoSetInfo, info="{Tracking_E29507b}"},
    },
  },
  {
    Id="Tracking_msg19",
    Conditions={
      {HeaderMatch, header="Message-ID", regexp=[[<\d{19}\.[a-f\d]{12}@]]},
    },
    Actions={
      {DoSetInfo, info="{Tracking_msg19}"},
    },
  },
  {
    Id="Tracking_att_exec_ext_wo_arch",
    Conditions={
      {Any,
      c_disp={{AttachmentHeaderMatch, header="Content-Disposition", regexp=[[(?i)\.(?:js|vbs|vbe|bat|scr|wsf|jar|exe|com|cmd|pif|cab|nls|hta|iso|vhdx|img|msi)"?\s*+$]]}},
      c_type={{AttachmentHeaderMatch, header="Content-Type", regexp=[[(?i)\.(?:js|vbs|vbe|bat|scr|wsf|jar|exe|com|cmd|pif|cab|nls|hta|iso|vhdx|img|msi)"?\s*+$]]}},
    },
    },
    Actions={
      {DoSetInfo, info="{Tracking_att_exec_ext_wo_arch}"},
    },
  },
  {
    Id="Tracking_sensiurl",
    Conditions={
      {check.uniq_non_av_urls, min=1},
      {BodyMatch, where="urls", regexp=[[\/(?:(?!(?:[A-Z\d]++|[a-z\d]++)\/)[A-Za-z\d]{10,}\/){3}]]},
    },
    Actions={
      {DoSetInfo, info="{Tracking_sensiurl}"},
    },
  },
  {
    Id="Tracking_M13720",
    Conditions={
      {check.uniq_non_av_urls, min=1},
      {CategoryMatch, category="Content/LGS/De"},
      {CategoryMatch, category="Content/Phishing/Known_Companies_Names_weak"},
      "MSGID_MISSED_OR_DATE_HEX32",
      "TO_AND_CC_MISSED_OR_UNDISCLOSED",
      "URLS_FROM_DIF_DOMAIN",
      {HeaderMatch, header="From", regexp=[[(?:^\s*+|<)[А-ЯЁа-яё\w.-]++@[А-ЯЁа-яё\w.-]++>?\s*+$]]},
      {Exception, header="From", regexp=[[\binvestinvisions\.com\b]]},
    },
    Actions={
      {DoSetInfo, info="{Tracking_M13720}"},
    },
  },
  {
    Id="Tracking_E27584b",
    Conditions={
      {check.uniq_non_av_urls, max=17, min=1},
      {check.from_domain, regexp=[[^[A-Z]?[a-z-]++[A-Z]+[A-Za-z]*+\.]]},
      {BodyMatch, where="urls", regexp=[[(?i)\.{3}HTM\b|_{5}8_5G\.|/webmdservice/]]},
      {Any,
      eng1={{HeaderMatch, header="X-Mailer", regexp=[[iCloud MailClientcurrent|YahooMailWebService|WebService/\d++\.\d++\.\d++ (?:YMailNorrin|aolwebmail)]]}},
      eng2={"CONTENT_TYPE_BOUNDARY_HEX_28","MAILER_MISSED"},
    },
    },
    Actions={
      {DoSetInfo, info="{Tracking_E27584b}"},
    },
  },
  {
    Id="Tracking_rq_w_att",
    Conditions={
      {Any,
      c_type1={"CONTENT_TYPE_BOUNDARY_HEX_32_WITH_EQ"},
      c_type2={"CONTENT_PLAIN",{HeaderMatch, header="User-Agent", regexp="Roundcube Webmail"}},
    },
      "MSGID_HEXADECIMAL_32_LOWCAPS",
      {HeaderMatch, header="From", regexp=[[(?i)[.@](?:stanfordproofreading\.com|ipdinstitute\.ch|sipatex\.co\.id|ppcastellon\.com|kinotuskanac\.hr|dostavazvuka\.hr)]], negative=true},
      {Any,
      type2={"TO_AND_CC_MISSED_OR_UNDISCLOSED"},
      type3={"MISC_X_PHP_SCRIPT"},
      type4={"HEADERS_FROM_MATCHES_TO"},
      type5={"FROM_KNOWN_COMPANIES_WO_CORRECT_DKIM"},
      type6={"FROM_KNOWN_COMPANIES_WO_KNOWN_DOMAIN"},
      type7={"FROM_BANKS_WO_CORRECT_DKIM"},
      type8={"FROM_BANKS_WO_CORRECT_FROM_DOMAIN"},
      type9={"HEADERS_CN_CHARSET_OR_SYMBOLS"},
    },
      {Any,
      a1={"ATTACHMENT_MSWORD"},
      a2={"ATTACHMENT_MSDOS"},
      a3={"ATTACHMENT_CONTENT_TYPE_ZIP"},
      a4={"ATTACHMENT_ARCHIVED_EXECUTABLE_FILE"},
      a5={"ATTACHMENT_EXECUTABLE_FILE_IN_ARCHIVE"},
      a6={"ATTACHMENT_EXECUTABLE_FILE_WO_ARCHIVE"},
      a7={"ATTACHMENT_DELETED_VIRUS"},
      a8={"ATTACHMENT_WEIRD_MSWORD"},
      a9={"ATTACHMENT_WEIRD_ZIP"},
      u1={{BodyMatch, where="urls", regexp=[[(?i)https://cdn\.discordapp\.com/attachments/|https://www\.mediafire\.com/file(?:_premium)?/|https?://(?:[^.]++\.)?zoho(?:public|external)\.[a-z]++/public/(?:[^/]++/)?download/|https?://files\.fm/|\bspacebar\.chat/|\bcloudup\.com/|\bfilecloudtrial\.com/|https://drive\.usercontent\.google\.com/download\?id=|https://www\.dropbox\.com/scl/fi/]]}},
      u2={{BodyMatch, where="urls", regexp=[[\.(?:scr|exe|7z|zip|cmd|js|rar|pif|vbs|vbe|bat|wsf|jar|cab|dat|vhdx|iso|dot|nls|bz2?|ace|lzh|tar|t?gz|hta|msi)$]]}},
      u3={{BodyMatch, where="urls", regexp=[[\.pages\.dev/]]}},
      u4={{check.pdf_urls, regexp=[[\.(?:scr|exe|7z|zip|cmd|js|rar|pif|vbs|vbe|bat|wsf|jar|cab|com|dat|vhdx|iso|dot|nls|bz2?|ace|lzh|tar|t?gz|hta|msi)$]]}},
      u5={"URLS_PDF_IP"},
      u6={"CATEGORY_URLS_AVG_FREE_CLOUD_HOSTING"},
      u7={"URLS_POP_FREE_CLOUD_HOSTING"},
      a10={"ATTACHMENT_HTML_FILE"},
      a11={"ATTACHMENT_ARCHIVED_ZIP_FILE"},
      a12={"ATTACHMENT_MACRO_DOC"},
    },
    },
    Actions={
      {DoSetInfo, info="{Tracking_rq_w_att}"},
    },
  },
  {
    Id="Tracking_cch50",
    Conditions={
      {HasHeader, header="Cc"},
      {HeaderMatch, header="Cc", regexp="(?:[^@]+@){50}"},
      {HeaderMatch, header="Cc", regexp="(?:[^@]+@){100}", negative=true},
    },
    Actions={
      {DoSetInfo, info="{Tracking_cch50}"},
    },
  },
  {
    Id="Tracking__cch100",
    Conditions={
      {HasHeader, header="Cc"},
      {HeaderMatch, header="Cc", regexp="(?:[^@]+@){100}"},
    },
    Actions={
      {DoSetInfo, info="{Tracking__cch100}"},
    },
  },
  {
    Id="Tracking_in_SF",
    Conditions={
      {check.from_domain, regexp="(?i)[BCDFGHJKLMNPQRSTVWXYZ]{3}"},
      {BodyMatch, where="text", regexp=[=[[\x{0900}-\x{097F}]\s*[\x{0900}-\x{097F}]\s*[\x{0900}-\x{097F}]]=]},
      {BodyMatch, where="text", regexp=[[(?i)\bTax\b]]},
    },
    Actions={
      {DoSetInfo, info="{Tracking_in_SF}"},
    },
  },
  {
    Id="Tracking_dpf",
    Conditions={
      {HeaderMatch, header="From", regexp="®|™|©"},
    },
    Actions={
      {DoSetInfo, info="{Tracking_dpf}"},
    },
  },
  {
    Id="Tracking_Registration_Shorturl",
    Conditions={
      {check.body_size, max=100000, min=100},
      {check.uniq_non_av_urls, max=10, min=1},
      "HEADERS_NOT_LIST",
      {CategoryMatch, category="Tricks/Registration"},
      {BodyMatch, where="urls", regexp=[[(?:tinyurl\.com|goo\.su)/(?i)[a-z\d!#]{4,16}$]]},
      {Any,
      rus1={{CategoryMatch, category="Internal-LGS/RL"}},
      rus2={{BodyMatch, where="text", regexp="[А-ЯЁа-яё]{4}"}},
    },
    },
    Actions={
      {DoSetInfo, info="{Tracking_Registration_Shorturl}"},
    },
  },
  {
    Id="Tracking_llm_seo_from_free",
    Conditions={
      {check.body_size, max=1000000},
      {CategoryMatch, category="Test/LLM/SEO"},
      {CategoryMatch, category="Content/SEO", negative=true},
      {CategoryMatch, category="Content/Other/Databases", negative=true},
      {Any,
      not_in_reply={"HEADERS_NOT_IN_REPLY"},
      sapm_in_reply={"IN_REPLY_TO_OWN_MESSAGE"},
    },
      {Any,
      var1={"HEADERS_NOT_LIST"},
      var2={{HasHeader, header="X-Google-Group-Id"},{HasHeader, header="List-ID"},{BodyMatch, where="headers", regexp=[[(?i)[\r\n]To:\s*+([^@]++@[\w.-]++)(?:[^\r\n]*+[\r\n]++)*Mailing-list: list\s*+\1]]}},
    },
      "FROM_MAIL_FREE_HOSTING",
      {Any,
      bb1={{CategoryMatch, category="Content/Other/B2b/Themes"}},
      bb2={{CategoryMatch, category="Content/Other/B2b/B2bWeak"}},
      to1={"TO_AND_CC_MISSED_OR_UNDISCLOSED"},
      to2={"HEADERS_FROM_MATCHES_TO"},
      greet={"TEXT_GREETINGS_AT_BEGINNING","TEXT_SINGLE_LINE"},
      weare={{CategoryMatch, category="Content/ChinaFactory/WeAre"}},
      contact1={{CategoryMatch, category="Content/Other/B2b/ContactToDiscuss"}},
      contact2={{CategoryMatch, category="Content/Nigerian/ContactMe"}},
      interest={"CATEGORY_IF_YOU_INTERESTED"},
      specialize={{CategoryMatch, category="Content/ChinaFactory/Specialize"}},
    },
    },
    Actions={
    },
  },
  {
    Id="Tracking_quaran_kl_tme_fr1",
    Conditions={
      "FROM_MAIL_FREE_HOSTING",
      {Any,
      var1={{check.received_for_second_level_domains, hash="6f0c9e8027ef9720f9caedaef4e200b5"}},
      var2={{check.rcpts_to_second_level_domains, hash="6f0c9e8027ef9720f9caedaef4e200b5"}},
      var3={{check.received_by_second_level_domains, hash="6f0c9e8027ef9720f9caedaef4e200b5"}},
      var4={{HeaderMatch, header="To", regexp="(?i)@kaspersky"}},
    },
      {BodyMatch, where="urls", regexp=[[//t\.me/]]},
      {BodyMatch, where="urls", regexp=[[https?://(?:t\.me/(?:kasperskylab_ru|ecosborka|kl_support_en)|twitter\.com/Kaspersky)]], negative=true},
      {HasHeader, header="References"},
      {check.second_level_domains, value="stripe.com", negative=true},
      {check.from_second_level_domain, value="gmail.com"},
    },
    Actions={
      {DoSetInfo, info="{Tracking_quaran_kl_tme_fr1}"},
      {DoQuarantineRecommend},
    },
  },
  {
    Id="Tracking_llm_seo",
    Conditions={
      {check.body_size, max=2000000},
      {CategoryMatch, category="Test/LLM/SEO"},
      {CategoryMatch, category="Content/SEO", negative=true},
      {CategoryMatch, category="Content/Other/Databases", negative=true},
      {Any,
      not_in_reply={"HEADERS_NOT_IN_REPLY"},
      sapm_in_reply={"IN_REPLY_TO_OWN_MESSAGE"},
    },
      "HEADERS_NOT_LIST",
      {FromList, list="mail_free_hosting", negative=true},
      {Any,
      bb1={{CategoryMatch, category="Content/Other/B2b/Themes"}},
      bb2={{CategoryMatch, category="Content/Other/B2b/B2bWeak"}},
      bb3={{CategoryMatch, category="Content/ChinaFactory/WeAre"}},
      bb4={{CategoryMatch, category="Content/ChinaFactory/Specialize"}},
      bb5={{CategoryMatch, category="Content/Other/B2b/General"}},
      bb6={{CategoryMatch, category="Content/Other/my_name_is"}},
      to1={"TO_AND_CC_MISSED_OR_UNDISCLOSED"},
      to2={"HEADERS_FROM_MATCHES_TO"},
      subj={"SUBJECT_WITH_FWD_OR_RE","HEADERS_NOT_IN_REPLY"},
      marketer={"TEMPLATE_PROB_GRAY_MARKETERS"},
      reply_to={"HEADERS_FROM_NOT_MATCHES_REPLY_TO"},
    },
      {Any,
      text={"TEXT_SINGLE_LINE"},
      greet={"TEXT_GREETINGS_AT_BEGINNING"},
      contact1={{CategoryMatch, category="Content/Other/B2b/ContactToDiscuss"}},
      contact2={{CategoryMatch, category="Content/Nigerian/ContactMe"}},
      interest={"CATEGORY_IF_YOU_INTERESTED"},
    },
    },
    Actions={
    },
  },
  {
    Id="Tracking_llm_databases_from_free",
    Conditions={
      {check.body_size, max=1000000},
      {CategoryMatch, category="Test/LLM/Databases"},
      {CategoryMatch, category="Content/SEO", negative=true},
      {CategoryMatch, category="Content/Other/Databases", negative=true},
      {Any,
      not_in_reply={"HEADERS_NOT_IN_REPLY"},
      sapm_in_reply={"IN_REPLY_TO_OWN_MESSAGE"},
    },
      "HEADERS_NOT_LIST",
      "FROM_MAIL_FREE_HOSTING",
      {Any,
      bb1={{CategoryMatch, category="Content/Other/B2b/Themes"}},
      bb2={{CategoryMatch, category="Content/Other/B2b/B2bWeak"}},
      to1={"TO_AND_CC_MISSED_OR_UNDISCLOSED"},
      to2={"HEADERS_FROM_MATCHES_TO"},
      greet={"TEXT_GREETINGS_AT_BEGINNING","TEXT_SINGLE_LINE"},
      weare={{CategoryMatch, category="Content/ChinaFactory/WeAre"}},
      contact1={{CategoryMatch, category="Content/Other/B2b/ContactToDiscuss"}},
      contact2={{CategoryMatch, category="Content/Nigerian/ContactMe"}},
      interest={"CATEGORY_IF_YOU_INTERESTED"},
      specialize={{CategoryMatch, category="Content/ChinaFactory/Specialize"}},
    },
    },
    Actions={
    },
  },
  {
    Id="Tracking_llm_databases",
    Conditions={
      {check.body_size, max=2000000},
      {CategoryMatch, category="Test/LLM/Databases"},
      {CategoryMatch, category="Content/SEO", negative=true},
      {CategoryMatch, category="Content/Other/Databases", negative=true},
      {Any,
      not_in_reply={"HEADERS_NOT_IN_REPLY"},
      sapm_in_reply={"IN_REPLY_TO_OWN_MESSAGE"},
    },
      "HEADERS_NOT_LIST",
      {FromList, list="mail_free_hosting", negative=true},
      {Any,
      bb1={{CategoryMatch, category="Content/Other/B2b/Themes"}},
      bb2={{CategoryMatch, category="Content/Other/B2b/B2bWeak"}},
      bb3={{CategoryMatch, category="Content/ChinaFactory/WeAre"}},
      bb4={{CategoryMatch, category="Content/ChinaFactory/Specialize"}},
      bb5={{CategoryMatch, category="Content/Other/B2b/General"}},
      bb6={{CategoryMatch, category="Content/Other/my_name_is"}},
      to1={"TO_AND_CC_MISSED_OR_UNDISCLOSED"},
      to2={"HEADERS_FROM_MATCHES_TO"},
      subj={"SUBJECT_WITH_FWD_OR_RE","HEADERS_NOT_IN_REPLY"},
      marketer={"TEMPLATE_PROB_GRAY_MARKETERS"},
      reply_to={"HEADERS_FROM_NOT_MATCHES_REPLY_TO"},
    },
      {Any,
      text={"TEXT_SINGLE_LINE"},
      greet={"TEXT_GREETINGS_AT_BEGINNING"},
      contact1={{CategoryMatch, category="Content/Other/B2b/ContactToDiscuss"}},
      contact2={{CategoryMatch, category="Content/Nigerian/ContactMe"}},
      interest={"CATEGORY_IF_YOU_INTERESTED"},
    },
    },
    Actions={
    },
  },
  {
    Id="Tracking_weird_urls",
    Conditions={
      {check.uniq_non_av_urls, min=1},
      {UrlsList, list="weird_urls"},
      {check.second_level_domains, value="sberbusiness.live", negative=true},
    },
    Actions={
      {DoSetInfo, info="{Tracking_weird_urls}"},
      {DoQuarantineRecommend},
    },
  },
  {
    Id="Tracking_amazonaws_long_url",
    Conditions={
      {check.body_size, max=500000, min=100},
      {check.uniq_non_av_urls, max=5},
      {BodyMatch, where="urls", regexp=[[(?i)^https?://[a-z\d.-]+amazonaws.com/[a-z/-]{150,}\.(?:html|php)]]},
    },
    Actions={
      {DoSetInfo, info="{Tracking_amazonaws_long_url}"},
    },
  },
  {
    Id="Tracking_msg8412",
    Conditions={
      {HeaderMatch, header="Message-ID", regexp=[=[[a-f\d]{8}(?:-[a-f\d]{4}){3}-[a-f\d]{12}\.]=]},
    },
    Actions={
      {DoSetInfo, info="{Tracking_msg8412}"},
    },
  },
  {
    Id="Tracking_hr",
    Conditions={
      {Any,
      cat={{CategoryMatch, category="Test/HR"}},
      from={{HeaderMatch, header="From", regexp="(?i)HR|human resources"}},
    },
      {Exception, header="From", regexp=[[\.hr(?:>|\s*+$)]]},
      {Exception, header="From", regexp=[[@hr-link\.ru(?:>|\s*+$)]]},
      {Exception, header="From", regexp=[[@hh\.ru(?:>|\s*+$)]]},
      {Exception, header="From", regexp=[[@mts-link\.ru(?:>|\s*+$)]]},
      {Exception, header="From", regexp=[=[[@\.]kaspersky\.com(?:>|\s*+$)]=]},
      {Exception, header="From", regexp=[[@rabota\.ru(?:>|\s*+$)]]},
      {Exception, header="From", regexp=[[@profkadrovik\.ru(?:>|\s*+$)]]},
      {Exception, header="From", regexp=[[@successfactors.[a-z]++(?:>|\s*+$)]]},
      {Exception, header="From", regexp=[[@kaspersky\.com\b]]},
    },
    Actions={
      {DoSetInfo, info="{Tracking_hr}"},
    },
  },
  {
    Id="Tracking_wetr_htm",
    Conditions={
      {check.from_domain, value="wetransfer.com"},
      "TEMPLATE_SENDGRID_EMAIL_SERVICE_PATTERN",
      {BodyMatch, where="urls", regexp=[[https://wetransfer\.com/downloads/]]},
      {BodyMatch, where="text", regexp=[[item\s*\n*[\w\s-.]+\​.htm]]},
    },
    Actions={
      {DoSetInfo, info="{Tracking_wetr_htm}"},
    },
  },
  {
    Id="Tracking_hr_oneurl",
    Conditions={
      {check.uniq_non_av_urls, value=1},
      {CategoryMatch, category="Test/HR"},
      "HEADERS_NOT_IN_REPLY",
      "HEADERS_NOT_LIST",
      "MAILER_MISSED",
      "MSGID_LOWHEX_8_4_4_4_12",
      {check.second_level_domains, value=emlvalue.from_second_level_domain, negative=true},
      {BodyMatch, where="urls", regexp=[[^mailto:|\.(?:jpe?g|png|bmp|gif|svg)$]], negative=true},
      {BodyMatch, where="urls", regexp="^http"},
      {Any,
      cat={"CATEGORY_EMAIL_NOTIFICATION"},
      eng={"MAILER_PROB_PHISH_ENGINES"},
      url={"URLS_PROB_PHISHING_AVG"},
      url2={"URLS_HACKED_SITE_AVERAGE"},
    },
      {Exception, header="From", regexp=[[\browad-app\.com\b]]},
    },
    Actions={
      {DoSetInfo, info="{Tracking_hr_oneurl}"},
    },
  },
  {
    Id="Tracking_rq_w_att_wo_ru",
    Conditions={
      {Any,
      c_type1={"CONTENT_TYPE_BOUNDARY_HEX_32_WITH_EQ"},
      c_type2={"CONTENT_PLAIN",{HeaderMatch, header="User-Agent", regexp="Roundcube Webmail"}},
    },
      "MSGID_HEXADECIMAL_32_LOWCAPS",
      {check.from_second_level_domain, regexp=[[\.(?:by|ru)\b]], negative=true},
      {CategoryMatch, category="Internal-LGS/RL", negative=true},
      {HeaderMatch, header="From", regexp=[[(?i)[.@](?:stanfordproofreading\.com|ipdinstitute\.ch|sipatex\.co\.id|ppcastellon\.com|kinotuskanac\.hr|dostavazvuka\.hr)]], negative=true},
      {Any,
      type2={"TO_AND_CC_MISSED_OR_UNDISCLOSED"},
      type3={"MISC_X_PHP_SCRIPT"},
      type4={"HEADERS_FROM_MATCHES_TO"},
      type5={"FROM_KNOWN_COMPANIES_WO_CORRECT_DKIM"},
      type6={"FROM_KNOWN_COMPANIES_WO_KNOWN_DOMAIN"},
      type7={"FROM_BANKS_WO_CORRECT_DKIM"},
      type8={"FROM_BANKS_WO_CORRECT_FROM_DOMAIN"},
      type9={"HEADERS_CN_CHARSET_OR_SYMBOLS"},
    },
      {Any,
      a1={"ATTACHMENT_MSWORD"},
      a2={"ATTACHMENT_MSDOS"},
      a3={"ATTACHMENT_CONTENT_TYPE_ZIP"},
      a4={"ATTACHMENT_ARCHIVED_EXECUTABLE_FILE"},
      a5={"ATTACHMENT_EXECUTABLE_FILE_IN_ARCHIVE"},
      a6={"ATTACHMENT_EXECUTABLE_FILE_WO_ARCHIVE"},
      a7={"ATTACHMENT_DELETED_VIRUS"},
      a8={"ATTACHMENT_WEIRD_MSWORD"},
      a9={"ATTACHMENT_WEIRD_ZIP"},
      u1={{BodyMatch, where="urls", regexp=[[(?i)https://cdn\.discordapp\.com/attachments/|https://www\.mediafire\.com/file(?:_premium)?/|https?://(?:[^.]++\.)?zoho(?:public|external)\.[a-z]++/public/(?:[^/]++/)?download/|https?://files\.fm/|\bspacebar\.chat/|\bcloudup\.com/|\bfilecloudtrial\.com/|https://drive\.usercontent\.google\.com/download\?id=|https://www\.dropbox\.com/scl/fi/]]}},
      u2={{BodyMatch, where="urls", regexp=[[\.(?:scr|exe|7z|zip|cmd|js|rar|pif|vbs|vbe|bat|wsf|jar|cab|dat|vhdx|iso|dot|nls|bz2?|ace|lzh|tar|t?gz|hta|msi)$]]}},
      u3={{BodyMatch, where="urls", regexp=[[\.pages\.dev/]]}},
      u4={{check.pdf_urls, regexp=[[\.(?:scr|exe|7z|zip|cmd|js|rar|pif|vbs|vbe|bat|wsf|jar|cab|com|dat|vhdx|iso|dot|nls|bz2?|ace|lzh|tar|t?gz|hta|msi)$]]}},
      u5={"URLS_PDF_IP"},
      a10={"ATTACHMENT_HTML_FILE"},
      a11={"ATTACHMENT_ARCHIVED_ZIP_FILE"},
      a12={"ATTACHMENT_MACRO_DOC"},
    },
    },
    Actions={
      {DoSetInfo, info="{Tracking_rq_w_att_wo_ru}"},
    },
  },
  {
    Id="Tracking_quaran_msonline_phish_url",
    Conditions={
      {check.uniq_non_av_urls, max=50, min=1},
      "HEADERS_NOT_LIST",
      {BodyMatch, where="urls", regexp=[[https://login\.microsoftonline\.com/common/oauth\d++/v\d++\.\d++/authorize\?]]},
      {Exception, header="From", regexp=[[\bmarket\.yandex\.ru\b]]},
    },
    Actions={
      {DoQuarantineRecommend},
    },
  },
  {
    Id="Tracking_ppavg_url",
    Conditions={
      {check.msg_urls, min=1},
      {BodyMatch, where="urls", regexp=[[\.(?:html?|php)(?:[^?#=]*+[?#=]){1,2}\s?[A-Za-z\d._-]++@[A-Za-z\d.-]++&[A-Za-z\d_=-]++$]]},
    },
    Actions={
      {DoSetInfo, info="{Tracking_ppavg_url}"},
    },
  },
  {
    Id="Tracking_fake_complaints",
    Conditions={
      {check.text_size, max=15000, min=100},
      "HEADERS_NOT_LIST",
      "FROM_MAIL_FREE_HOSTING",
      {Any,
      var1={"HEADERS_NOT_IN_REPLY"},
      var2={"IN_REPLY_TO_OWN_MESSAGE"},
    },
      {Any,
      appeal={{CategoryMatch, category="Test/Fake_complaints/Appeal"}},
      threat={{CategoryMatch, category="Test/Fake_complaints/Threat"}},
      contact={{CategoryMatch, category="Test/Fake_complaints/Contact"}},
    },
      {Any,
      subj={{HeaderMatch, header="Subject", regexp=[[(?i)\b(?:report|request|label|urgent|escalation|сообщени[а-я]++ об?)\b]]}},
      burst={{check.burstiness, max=12, min=1},{check.perelman_burstiness, max=0.1}},
      action={{CategoryMatch, category="Test/Fake_complaints/Action"}},
      casino={{CategoryMatch, category="Content/Casino/General"}},
      contact={{CategoryMatch, category="Test/Fake_complaints/Content"}},
    },
    },
    Actions={
    },
  },
  {
    Id="Tracking_free_jpg_txt",
    Conditions={
      "ATTACHMENT_FAKE_NAMED_JPG",
      "FROM_MAIL_FREE_HOSTING",
      "TEXT_EMOJI",
    },
    Actions={
      {DoSetInfo, info="{Tracking_free_jpg_txt}"},
    },
  },
  {
    Id="Tracking_edu",
    Conditions={
      {check.from_domain, regexp=[[\bedu\b]]},
    },
    Actions={
      {DoSetInfo, info="{Tracking_edu}"},
    },
  },
  {
    Id="Tracking_010",
    Conditions={
      {BodyMatch, where="text", regexp=[[^\s*+(?:[01]{4,}\s*+)++$]]},
    },
    Actions={
      {DoSetInfo, info="{Tracking_010}"},
    },
  },
  {
    Id="Tracking_scrcon",
    Conditions={
      {BodyMatch, where="urls", regexp=[[/Bin/ScreenConnect\.ClientSetup\.(?:msi|exe)\?e=Access&y=Guest]]},
    },
    Actions={
      {DoSetInfo, info="{Tracking_scrcon}"},
    },
  },
  {
    Id="Tracking_in_SF_3",
    Conditions={
      {Any,
      f={{HeaderMatch, header="From", regexp=[[\bITR\b]]}},
      u={{check.urls_uniq, list="wp_urls", regexp=[[\.in/[^.]++\.htm]]}},
    },
      {BodyMatch, where="text", regexp="(?i)Tax"},
    },
    Actions={
      {DoSetInfo, info="{Tracking_in_SF_3}"},
    },
  },
  {
    Id="Tracking_quaran_in_SF_2",
    Conditions={
      "TEMPLATE_SENDGRID_EMAIL_SERVICE_PATTERN",
      {check.from_domain, regexp=[[\.gov\.]], negative=true},
      {Exception, header="From", regexp=[[(?i)[@.]xilnex\.com\b]]},
      {Any,
      var1={{BodyMatch, where="text", regexp=[[(?i)\bTax\b]]},{check.from_domain, regexp="(?i)[BCDFGHJKLMNPQRSTVWXYZ]{3}"},{BodyMatch, where="text", regexp=[=[[\x{0900}-\x{097F}]\s*[\x{0900}-\x{097F}]\s*[\x{0900}-\x{097F}]]=]}},
      var2={{BodyMatch, where="text", regexp=[[\b(?:hasil\.gov\.my|incometax\.gov\.in)\b]]}},
      var3={{HeaderMatch, header="From", regexp=[[\.gov\.[^@]++@]]}},
      var4={{HeaderMatch, header="From", regexp=[=[[\x{0900}-\x{097F}]\s*[\x{0900}-\x{097F}]\s*[\x{0900}-\x{097F}]]=]}},
      var5={{HeaderMatch, header="From", regexp="Rakuraku Meisai"}},
      var6={{BodyMatch, where="text", regexp=[[\bRakuraku Meisai\b]]}},
    },
    },
    Actions={
      {DoSetInfo, info="{Tracking_quaran_in_SF_2}"},
      {DoQuarantineRecommend},
    },
  },
  {
    Id="Tracking_M12262",
    Conditions={
      {check.body_size, max=32460, min=149},
      {check.text_size, max=14893, min=142},
      {Any,
      cat1={{CategoryMatch, category="Content/Massmail/Unsubscribe"}},
      cat2={{CategoryMatch, category="Content/Massmail/Unsub_hard_eng"}},
    },
      "HEADERS_NOT_LIST",
      {Any,
      reply={"REPLY_TO_FREE_HOSTING","HEADERS_FROM_NOT_MATCHES_REPLY_TO"},
      from_new={"FROM_NEW_DOMAIN"},
    },
      {HasHeader, header="CC", negative=true},
    },
    Actions={
      {DoSetInfo, info="{Tracking_M12262}"},
    },
  },
  {
    Id="Sent_by_EMarketing_Suite_gray_engine_",
    Conditions={
      {BodySize, max=900000},
      "TEMPLATE_EMARKETING_SUITE",
      {UrlsList, list="mass_mail_exceptions_urls", negative=true},
      {CategoryMatch, category="Content/Massmail/Subscribe/Login_password", negative=true},
      {FromList, list="mass_mail_exceptions_from", negative=true},
      {HeaderMatchList, list="mass_mail_exceptions_subj", header="Subject", negative=true},
    },
    Actions={
      {DoSetInfo, info="{Sent by EMarketing Suite [gray engine]}"},
      {DoSetMassMail},
    },
  },
  {
    Id="Mass_mail_categories_newsletters_",
    Conditions={
      {BodySize, max=1772133, min=1095},
      "ATTRIBUTE_WITH_URLS",
      {CategoryMatch, category="Content/Massmail/Newsletters"},
      {CategoryMatch, category="Content/Massmail/Unsubscribe"},
      {HeaderMatch, header="Subject", regexp=[[(?i)(?:^\s*|\] ?)(Re:|Fwd?:)]], negative=true},
      {FromList, list="mass_mail_exceptions_from", negative=true},
      {HeaderMatchList, list="mass_mail_exceptions_subj", header="Subject", negative=true},
      {UrlsList, list="mass_mail_exceptions_urls", negative=true},
    },
    Actions={
      {DoSetInfo, info="{Mass mail categories [newsletters]}"},
      {DoSetMassMail},
    },
  },
  {
    Id="Mass_mail_categories_events_",
    Conditions={
      {BodySize, max=2755508, min=499},
      "ATTRIBUTE_WITH_URLS",
      {CategoryMatch, category="Content/Massmail/EventsDetails"},
      {CategoryMatch, category="Content/Massmail/Unsubscribe"},
      {HeaderMatch, header="Subject", regexp=[[(?i)(?:^\s*|\] ?)(Re:|Fwd?:)]], negative=true},
      {FromList, list="mass_mail_exceptions_from", negative=true},
      {HeaderMatchList, list="mass_mail_exceptions_subj", header="Subject", negative=true},
      {UrlsList, list="mass_mail_exceptions_urls", negative=true},
    },
    Actions={
      {DoSetInfo, info="{Mass mail categories [events]}"},
      {DoSetMassMail},
    },
  },
  {
    Id="Known_newsletters_mass_mail_",
    Conditions={
      {BodySize, max=500000, min=1500},
      {Any,
      rec={{HeaderMatch, header="Received", regexp=[[(?i)from gepdp-smeds\d{2}-\d\.systems\.dc\.gdi]]}},
      from={{HeaderMatch, header="From", regexp=[[info@blablacar\.ru|Tangoe <communications@tangoe\.com>|veteranshealth@messages\.va\.gov|subscriptions\.[a-z]++\.gov]]}},
    },
      {UrlsList, list="mass_mail_exceptions_urls", negative=true},
    },
    Actions={
      {DoSetInfo, info="{Known newsletters [mass mail]}"},
      {DoSetMassMail},
    },
  },
  {
    Id="Mass_mail_senders_discount_coupons_",
    Conditions={
      {BodySize, max=2500000},
      {HasHeader, header="List-Unsubscribe"},
      "FROM_COUPONS",
      {UrlsList, list="mass_mail_exceptions_urls", negative=true},
    },
    Actions={
      {DoSetInfo, info="{Mass mail senders [discount coupons]}"},
      {DoSetMassMail},
    },
  },
  {
    Id="Mass_mail_senders_internet_shops_",
    Conditions={
      {BodySize, max=2500000},
      {HasHeader, header="List-Unsubscribe"},
      "FROM_SHOPS",
      {UrlsList, list="mass_mail_exceptions_urls", negative=true},
    },
    Actions={
      {DoSetInfo, info="{Mass mail senders [internet shops]}"},
      {DoSetMassMail},
    },
  },
  {
    Id="Mass_mail_senders_entertainment_",
    Conditions={
      {BodySize, max=2500000},
      {HasHeader, header="List-Unsubscribe"},
      "FROM_ENTERTAINMENT",
      {UrlsList, list="mass_mail_exceptions_urls", negative=true},
    },
    Actions={
      {DoSetInfo, info="{Mass mail senders [entertainment]}"},
      {DoSetMassMail},
    },
  },
  {
    Id="Mass_mail_senders_media_",
    Conditions={
      {BodySize, max=2500000},
      {HasHeader, header="List-Unsubscribe"},
      "FROM_MEDIA",
      {UrlsList, list="mass_mail_exceptions_urls", negative=true},
    },
    Actions={
      {DoSetInfo, info="{Mass mail senders [media]}"},
      {DoSetMassMail},
    },
  },
  {
    Id="Mass_mail_senders_travel_",
    Conditions={
      {BodySize, max=2500000},
      {HasHeader, header="List-Unsubscribe"},
      "FROM_TRAVEL",
      {UrlsList, list="mass_mail_exceptions_urls", negative=true},
    },
    Actions={
      {DoSetInfo, info="{Mass mail senders [travel]}"},
      {DoSetMassMail},
    },
  },
  {
    Id="Tracking_distorted_phone",
    Conditions={
      {BodySize, max=1000},
      "SUBJECT_RUS_LETTER",
      {CategoryMatch, category="Tricks/PhoneICQ/DistortedPhone"},
    },
    Actions={
      {DoSetInfo, info="{Tracking_distorted_phone}"},
      {DoRateAdd, value=20},
    },
  },
  {
    Id="Mass_mail_senders_seminar_",
    Conditions={
      {BodySize, max=2500000},
      {CategoryMatch, category="Content/Seminar/SeminarStrong"},
      {HasHeader, header="List-Unsubscribe"},
      {FromList, list="mass_mail_exceptions_from", negative=true},
      {HeaderMatchList, list="mass_mail_exceptions_subj", header="Subject", negative=true},
      {UrlsList, list="mass_mail_exceptions_urls", negative=true},
    },
    Actions={
      {DoSetInfo, info="{Mass mail senders [seminar]}"},
      {DoSetMassMail},
    },
  },
  {
    Id="Has_list_unsubscribe_header_mass_mail_new",
    Conditions={
      {BodySize, max=1500000, min=500},
      {HasHeader, header="List-Unsubscribe"},
      {HasHeader, header="In-Reply-To", negative=true},
      {HasHeader, header="X-GitLab-Project", negative=true},
      {Exception, header="LIST-UNSUBSCRIBE", regexp=[[^\s*+https://twitter\.com/i/u\?\w++=\w++&listunsub=]]},
      {Exception, header="LIST-UNSUBSCRIBE", regexp=[[mailto:list-unsubscribe@linkedin.com\?subject=unsubscribe]]},
      {Exception, header="LIST-UNSUBSCRIBE", regexp=[[(?i)(?:JISCMAIL\.AC\.UK|listas\.cesga\.es|listas\.csic\.es|mailman\.egi\.eu|pegaso\.ific\.uv\.es|virusbtn\.com|amtso\.org|LISTS\.ENISA\.EUROPA\.EU)]]},
      {Exception, header="LIST-UNSUBSCRIBE", regexp=[[unsubscribe@gh\.opho\.jp]]},
      {Exception, header="LIST-UNSUBSCRIBE", regexp=[[@bounce\.covertchannel\.blackhat\.com]]},
      {Exception, header="LIST-UNSUBSCRIBE", regexp=[=[[@.]weforum\.org>?\s*+$]=]},
      {Exception, header="LIST-UNSUBSCRIBE", regexp=[[mailto:feedback_msn@elogia\.net\?subject=]]},
      {Exception, header="LIST-ID", regexp=[[(?i)members\.amtso\.|iotair\.imag\.fr]]},
      {Exception, header="LIST-OWNER", regexp=[[(?i)LISTS\.ENISA\.EUROPA\.EU|\.IEEE\.ORG]]},
      {Exception, header="Precedence", regexp=[[^\s*+list\s*+$]]},
      {Exception, header="LIST-UNSUBSCRIBE", regexp=[[@marriott-res\.com]]},
      {Exception, header="SenderName", regexp="Securitas Direct"},
      {Exception, header="List-Id", regexp=[[\bra\.opho\.jp]]},
      {Exception, header="List-Id", regexp=[[\bautomatic_tests]]},
      {check.from_second_level_domain, value=emlvalue.to_second_level_domain, negative=true},
      {UrlsList, list="mass_mail_exceptions_urls", negative=true},
      {FromList, list="mass_mail_exceptions_from", negative=true},
      {HeaderMatchList, list="mass_mail_exceptions_subj", header="Subject", negative=true},
      {CategoryMatch, category="Content/AttachmentTypes/General/Invoice", negative=true},
    },
    Actions={
      {DoSetInfo, info="{Has list-unsubscribe header [mass mail]}"},
      {DoSetMassMail},
    },
  },
  {
    Id="Mass_mail_act",
    Conditions={
      {HeaderMatch, header="Message-Id", regexp=[[\.actionmedia>]]},
      {Any,
      url={{BodyMatch, where="urls", regexp=[[\baction-media\.ru/]]}},
      reply={{HeaderMatch, header="Reply-To", regexp=[[@action\b|@gd\.ru>|\.gba-news\.ru>|@m-press\.ru>]]}},
    },
      {Exception, header="To", regexp=[[ORyzhkova@htbr\.ru]]},
      {Exception, header="To", regexp=[[usvobodina@htbr\.ru]]},
    },
    Actions={
      {DoSetInfo, info="{Mass_mail_act}"},
      {DoSetMassMail},
    },
  },
  {
    Id="Mass_mail_senders_seminar_topics_",
    Conditions={
      {BodySize, max=2500000},
      {CategoryMatch, category="Content/Seminar/SeminarTopics"},
      {HasHeader, header="List-Unsubscribe"},
      {FromList, list="mass_mail_exceptions_from", negative=true},
      {UrlsList, list="mass_mail_exceptions_urls", negative=true},
    },
    Actions={
      {DoSetInfo, info="{Mass mail senders [seminar topics]}"},
      {DoSetMassMail},
    },
  },
  {
    Id="C3d",
    Conditions={
      {BodySize, max=50000, min=100},
      {CategoryMatch, category="Content/Nigerian/Greeting"},
      {CategoryMatch, category="Content/Nigerian/MoneyAmount"},
      {CategoryMatch, category="Content/Nigerian/Reason"},
      {Exception, header="FROM", regexp=[[<googlealerts-noreply@google\.com>]]},
      {FromList, list="real_kaspersky_domains", negative=true},
      {check.from_domain, list="real_kaspersky_domains_new", negative=true},
    },
    Actions={
      {DoSetInfo, info="{Headers: C3d}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="C1080f",
    Conditions={
      {MessageSize, max=60000},
      {TextSize, max=27000, min=100},
      {CategoryMatch, category="Content/Nigerian/MoneyAmount"},
      {CategoryMatch, category="Content/Nigerian/Geography"},
      {CategoryMatch, category="Content/Nigerian/CharacteristicWeak"},
      {AttributeRange, max=3, min=0, attribute="msg_urls"},
      {Exception, header="FROM", regexp=[[<googlealerts-noreply@google\.com>]]},
      {Exception, header="FROM", regexp="<meteorite-list@meteoritecentral.com>"},
      {Exception, header="From", regexp=[=[[@.]interfax\.ru\b]=]},
      {Exception, header="From", regexp=[=[[@.]bloomberg\.(?:net|com)\b]=]},
      {Exception, header="From", regexp=[=[[@.]amazon\.com\b]=]},
      "HEADERS_NOT_LIST",
    },
    Actions={
      {DoSetInfo, info="{Headers: C1080f}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="C1080g",
    Conditions={
      {MessageSize, max=50000},
      {TextSize, max=19000, min=100},
      {AttributeRange, max=4, min=0, attribute="msg_urls"},
      {CategoryMatch, category="Content/Nigerian/Greeting"},
      {CategoryMatch, category="Content/Nigerian/MoneyAmount"},
      {CategoryMatch, category="Content/Nigerian/CharacteristicWeak"},
      {Exception, header="FROM", regexp=[[<googlealerts-noreply@google\.com>]]},
      {Exception, header="RECEIVED", regexp=[[payoneer\.com]]},
      {Exception, header="From", regexp=[[amazon\.com]]},
    },
    Actions={
      {DoSetInfo, info="{Headers: C1080g}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="C1080i",
    Conditions={
      {MessageSize, max=50000},
      {TextSize, max=19000},
      {AttributeRange, max=3, attribute="msg_urls"},
      {CategoryMatch, category="Content/Nigerian/MoneyAmount"},
      {CategoryMatch, category="Content/Nigerian/ContactMe"},
      {CategoryMatch, category="Content/Nigerian/CharacteristicWeak"},
      {Any,
      from_free={"FROM_MAIL_FREE_HOSTING"},
      from_regex_dom={{HeaderMatch, header="from", regexp=[[@cne\.gob\.ve|@live\.ch|\.edu\.hk]]}},
      from_regex_case={{HeaderMatch, header="from", regexp=[[(?i)\bmrs?[\s.][^<]++<|barrister | barr\.| lottery| donation| fund]]}},
    },
      {Exception, header="FROM", regexp=[[<googlealerts-noreply@google\.com>]]},
      {Exception, header="FROM", regexp=[[<anne\.rossinen@mail\.ru>]]},
      {Exception, header="FROM", regexp=[[<john@johnwlyons\.com>]]},
      {Exception, header="FROM", regexp="shalnan@msn.com"},
      {Exception, header="FROM", regexp=[[@euromillions-lotto\.net]]},
      {Exception, header="FROM", regexp=[[@da-desk\.com>]]},
      {Exception, header="MESSAGE-ID", regexp=[[donstream\.com\.ua>]]},
      {Exception, header="MESSAGE-ID", regexp=[[cryohost\.net>]]},
      {Exception, header="MESSAGE-ID", regexp=[[kotak\.com>]]},
      {Exception, header="MESSAGE-ID", regexp=[[ariba\.com>]]},
      {Exception, header="MESSAGE-ID", regexp=[[@gtbank\.com>]]},
      {Exception, header="MESSAGE-ID", regexp=[=[[@.]gov\.[a-z]++>]=]},
      {Exception, header="MESSAGE-ID", regexp=[=[[@.]wellsfargo\.com>]=]},
      {Exception, header="REFERENCES", regexp=[[@paypal\.com]]},
      {Exception, header="RECEIVED", regexp=[[payoneer\.com]]},
      {Exception, header="RECEIVED", regexp=[[startapp\.com]]},
      {Exception, header="RECEIVED", regexp=[[from \S+\.amazon\.com]]},
      {Exception, header="FROM", regexp="opensuse"},
      {Exception, header="FROM", regexp=[[\blaurr\.janee@icloud\.com\b]]},
      {BodyMatch, where="urls", regexp=[[\bbopproperty\.com\b]], negative=true},
      "HEADERS_NOT_LIST",
    },
    Actions={
      {DoSetInfo, info="{Headers: C1080i}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="C1080h",
    Conditions={
      {MessageSize, max=50000},
      {TextSize, max=19000},
      {AttributeRange, max=5, min=0, attribute="msg_urls"},
      {CategoryMatch, category="Content/Nigerian/YourShare"},
      {CategoryMatch, category="Content/Nigerian/ContactMe"},
      {CategoryMatch, category="Content/Nigerian/CharacteristicWeak"},
      {Exception, header="FROM", regexp=[[<googlealerts-noreply@google\.com>]]},
      {Exception, header="FROM", regexp=[[<anne\.rossinen@mail\.ru>]]},
      {Exception, header="FROM", regexp=[[<cherka09@mail\.ru>]]},
    },
    Actions={
      {DoSetInfo, info="{Headers: C1080h}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="C1080j",
    Conditions={
      {MessageSize, max=50000},
      {TextSize, max=15000, min=100},
      {AttributeRange, max=3, attribute="msg_urls"},
      {CategoryMatch, category="Content/Nigerian/CharacteristicWeak/Characteristic"},
      {CategoryMatch, category="Content/Nigerian/ContactMe"},
      {CategoryMatch, category="Content/Nigerian/Geography"},
      {Any,
      from_gov={{HeaderMatch, header="From", regexp=[[@\w++\.gov\.[a-z]++(?:>|\s*+$)]]}},
      from_new={"FROM_NEW_DOMAIN_AVERAGE"},
      from_free={"FROM_MAIL_FREE_HOSTING"},
    },
      {Exception, header="Message-ID", regexp=[[emea\.fedex\.com>]]},
      {Exception, header="FROM", regexp=[[<googlealerts-noreply@google\.com>]]},
      {Exception, header="FROM", regexp=[[<rustam-madiev@mail\.ru>]]},
      {Exception, header="FROM", regexp=[[@emarine\.ae]]},
      {Exception, header="FROM", regexp=[[<dr\.k-tech@iol\.it>]]},
      {Exception, header="LIST-ID", regexp=[[^\s*<rt\.rtlist\.net>\s*$]]},
      {Exception, header="FROM", regexp=[[<lassikova@mail\.ru]]},
      {Exception, header="FROM", regexp=[[@korektel\.com>]]},
      {Exception, header="TO", regexp=[[@korektel\.com>]]},
      {Exception, header="FROM", regexp=[[@qatarfund\.org\.qa>]]},
      {Exception, header="FROM", regexp=[[@pha\.gov\.sa>]]},
      "HEADERS_NOT_LIST",
    },
    Actions={
      {DoSetInfo, info="{Headers: C1080j}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="C1080k",
    Conditions={
      {MessageSize, max=25000},
      {TextSize, max=19000, min=100},
      {AttributeRange, max=3, min=0, attribute="msg_urls"},
      {CategoryMatch, category="Content/Nigerian/MoneyAmount"},
      {CategoryMatch, category="Content/Nigerian/ContactMe"},
      {CategoryMatch, category="Content/Nigerian/Geography"},
      {CategoryMatch, category="Content/Nigerian/Reason"},
      "HEADERS_NOT_LIST",
      {Exception, header="FROM", regexp=[[<googlealerts-noreply@google\.com>]]},
    },
    Actions={
      {DoSetInfo, info="{Headers: C1080k}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="C1080p",
    Conditions={
      {MessageSize, max=25000},
      {TextSize, max=19000, min=100},
      {AttributeRange, max=3, min=0, attribute="msg_urls"},
      {CategoryMatch, category="Content/Nigerian/MoneyAmount"},
      {CategoryMatch, category="Content/Nigerian/ContactMe"},
      {CategoryMatch, category="Content/Nigerian/Geography"},
      {CategoryMatch, category="Content/Nigerian/Proposal"},
      {Exception, header="FROM", regexp=[[<googlealerts-noreply@google\.com>]]},
    },
    Actions={
      {DoSetInfo, info="{Headers: C1080p}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="C1080q",
    Conditions={
      {MessageSize, max=30000},
      {TextSize, max=6000, min=100},
      {AttributeRange, max=3, attribute="msg_urls"},
      {CategoryMatch, category="Content/Loan/LowRates"},
      {CategoryMatch, category="Content/Loan/General/LoanStrong"},
      {Any,
      bb1={"CATEGORY_IF_YOU_INTERESTED"},
      bb2={{CategoryMatch, category="Content/Nigerian/ContactMe"}},
      bb3={{CategoryMatch, category="Content/Other/B2b/ContactToDiscuss"}},
    },
      {Exception, header="FROM", regexp=[[<googlealerts-noreply@google\.com>]]},
    },
    Actions={
      {DoSetInfo, info="{Headers: C1080q}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="C1080l",
    Conditions={
      {MessageSize, max=25000},
      {TextSize, max=12000, min=100},
      {AttributeRange, max=3, min=0, attribute="msg_urls"},
      {CategoryMatch, category="Content/Lottery/General"},
      {CategoryMatch, category="Content/Nigerian/MoneyAmount"},
      {CategoryMatch, category="Content/Nigerian/ContactMe"},
      {Exception, header="FROM", regexp=[[<googlealerts-noreply@google\.com>]]},
      {Exception, header="FROM", regexp=[[@euromillions-lotto\.net]]},
      {Exception, header="FROM", regexp=[[(?i)[@.]TAX\.GOV\.AE\b]]},
    },
    Actions={
      {DoSetInfo, info="{Headers: C1080l}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="C1080m",
    Conditions={
      {MessageSize, max=25000},
      {TextSize, max=12000, min=100},
      {AttributeRange, max=3, min=0, attribute="msg_urls"},
      {CategoryMatch, category="Content/Casino"},
      {CategoryMatch, category="Content/Nigerian/MoneyAmount"},
      {CategoryMatch, category="Content/Nigerian/ContactMe"},
      {Exception, header="FROM", regexp=[[<googlealerts-noreply@google\.com>]]},
      {Exception, header="RECEIVED", regexp="(?i)pokerstars"},
      {Exception, header="FROM", regexp=[[(?:@|\.)lindenlab\.com>]]},
      {Exception, header="FROM", regexp=[[(?:@|\.)@ific\.uv\.es]]},
    },
    Actions={
      {DoSetInfo, info="{Headers: C1080m}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="C1080n",
    Conditions={
      {BodySize, max=50000, min=100},
      {check.text_size, max=3500, min=350},
      {check.uniq_non_av_urls, max=1},
      {CategoryMatch, category="Content/Nigerian/Proposal"},
      {CategoryMatch, category="Content/Nigerian/Reason"},
      {Any,
      share={{CategoryMatch, category="Content/Nigerian/YourShare"}},
      amount={{CategoryMatch, category="Content/Nigerian/MoneyAmount"}},
    },
      {Any,
      host={{CategoryMatch, category="Tricks/Mail/PopularMailHostings/Western"}},
      contact={{CategoryMatch, category="Content/Nigerian/ContactMe"}},
    },
      {Any,
      mailto={"URLS_MAILTO"},
      no_url={{check.uniq_non_av_urls, value=0}},
      reply_undis={"TO_AND_CC_MISSED_OR_UNDISCLOSED","HEADERS_DOMAIN_FROM_NOT_MATCHES_DOMAIN_REPLY_TO"},
    },
    },
    Actions={
      {DoSetInfo, info="{Headers: C1080n}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="C1080o",
    Conditions={
      {BodySize, max=50000, min=100},
      {check.text_size, max=3500, min=350},
      {check.uniq_non_av_urls, value=0},
      {CategoryMatch, category="Content/ChinaFactory/ImpersonalAppeal"},
      {CategoryMatch, category="Content/Investment/General"},
      {CategoryMatch, category="Content/Nigerian/Reason"},
      {Any,
      share={{CategoryMatch, category="Content/Nigerian/ContactMe"}},
      amount={{CategoryMatch, category="Tricks/Mail/PopularMailHostings/Western"}},
    },
    },
    Actions={
      {DoSetInfo, info="{Headers: C1080o}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="C1080s",
    Conditions={
      {BodySize, max=1500000, min=100},
      {check.text_size, max=5000, min=350},
      {check.uniq_non_av_urls, value=0},
      {CategoryMatch, category="Content/LGS/En"},
      {CategoryMatch, category="Content/Loan/General"},
      {CategoryMatch, category="Content/Loan/LowRates"},
      {Any,
      reason={{CategoryMatch, category="Content/Nigerian/Reason"}},
      proprsal={{CategoryMatch, category="Content/Nigerian/Proposal"}},
    },
      {Any,
      host={{CategoryMatch, category="Tricks/Mail/PopularMailHostings/Western"}},
      contact={{CategoryMatch, category="Content/Nigerian/ContactMe"}},
    },
    },
    Actions={
      {DoSetInfo, info="{Headers: C1080s}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="C1080t",
    Conditions={
      {BodySize, max=500000, min=10},
      {check.text_size, max=1000},
      {check.uniq_non_av_urls, max=1},
      {Any,
      reason={{CategoryMatch, category="Content/Nigerian/Reason"}},
      lottery={{CategoryMatch, category="Content/Lottery/General"}},
      donation={{CategoryMatch, category="Content/Nigerian/Donation"}},
      proposal={{CategoryMatch, category="Content/Nigerian/Proposal"}},
    },
      {Any,
      cont={{CategoryMatch, category="Content/Nigerian/ContactMe"}},
      gret={{CategoryMatch, category="Content/Nigerian/Greeting"}},
      money={{CategoryMatch, category="Content/Nigerian/MoneyAmount"}},
      short={{CategoryMatch, category="Tricks/ShortMessage"}},
    },
      {Any,
      urls_no={{check.uniq_non_av_urls, value=0}},
      urls_mailto={{check.uniq_non_av_urls, value=1},"URLS_MAILTO"},
    },
      {Any,
      to1={"TO_AND_CC_MISSED_OR_UNDISCLOSED"},
      to2={"TO_FORMAL"},
      from1={"FROM_MAIL_FREE_HOSTING"},
      from2={{HeaderMatch, header="From", regexp=[[\d@]]},"HEADERS_DOMAIN_FROM_NOT_MATCHES_DOMAIN_REPLY_TO"},
      reply1={{FromList, list="mail_free_hosting", negative=true},"REPLY_TO_FREE_HOSTING"},
    },
      {Exception, header="From", regexp=[[@rivegauche\.ru>]]},
      {FromList, list="real_kaspersky_domains", negative=true},
      {check.from_domain, list="real_kaspersky_domains_new", negative=true},
      {Exception, header="To", regexp=[[@ztyle\.ch>]]},
    },
    Actions={
      {DoSetInfo, info="{Headers: C1080t}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="C1080u",
    Conditions={
      {BodySize, max=3000000, min=100},
      {check.text_size, max=15000, min=100},
      {CategoryMatch, category="Content/Nigerian/Greeting"},
      {CategoryMatch, category="Content/Nigerian/ContactMe"},
      {Any,
      loan={{CategoryMatch, category="Content/Loan/General"}},
      share={{CategoryMatch, category="Content/Nigerian/YourShare"}},
      amount={{CategoryMatch, category="Content/Nigerian/MoneyAmount"}},
    },
      {Any,
      atm={{CategoryMatch, category="Content/Nigerian/ATMCard"}},
      fund={{CategoryMatch, category="Content/Nigerian/Funds"}},
      sick={{CategoryMatch, category="Content/Nigerian/SickAndLate"}},
      text1={{BodyMatch, where="text", regexp=[[(?i)the\s+f[a-z]+l\s+Trade\s+Com+is+ion]]}},
      invest={{CategoryMatch, category="Content/Investment/General"}},
      reason={{CategoryMatch, category="Content/Nigerian/Reason"}},
      country={{CategoryMatch, category="Content/Nigerian/YourCountry"}},
      proprsal={{CategoryMatch, category="Content/Nigerian/Proposal"}},
    },
      {Any,
      urls_no={{check.uniq_non_av_urls, value=0}},
      urls_same={{check.uniq_non_av_urls, max=15, min=1},{CheckUrlsCount, all=true, regexp=[[(?i)(^mailto:|^www\.[a-z\d@.-]++$|^https?://[^/]++/?[a-z]*$|^http://ad\.doubleclick\.net/|^https?://[a-z\d]++\.ct\.sendgrid|^http://gorillabulkemail\.com/|^https?://(?:www\.)?africanews\.com/|^https?://www\.un\.org/news/|^https?://(?:www\.)?telegraph\.co\.uk/news/|^https?://(?:www\.|news\.)?(?:bbc|thesun)\.co[a-z.]++/|^https?://(?:www\.)?dailymotion\.com/|^https://www\.forbes\.com/|^https://www\.celebritynetworth\.com/|^https?://(?:www\.)?\.theguardian\.com/|^https://pressinformant\.com/|^https://[a-z\d.-]+\.gov/|^https://www\.jeuneafrique\.com/|^https://www\.youtube\.com/|^https://docs\.+google\.+com/forms|^https?://(?:www|mail|support)\.google\.com|^https://[a-z\d]++\.googleusercontent.com/|^https://go\.microsoft\.com/fwlink|^https://mail\.aol\.com/IM/|https://linkedin\.com/|^https?://email\.|^https?://cdn\.|^https://www\.cfr\.org/|^https://aka\.ms/[a-z\d]++$|^https?://(?:spamassassin|wiki)\.apache\.org/|^https?://www\.nospammer\.net|^https://www\.spamcop\.net/|^https://[a-z]++\.wiki[mp]edia\.org/wiki|^https://[a-z\d]++\.avast\.com|^https://[a-z\d-]++\.+gstatic\.+com/(?:docs|image))]]}},
      reply_free={{FromList, list="mail_free_hosting", negative=true},"REPLY_TO_FREE_HOSTING"},
      reply_undis={"TO_AND_CC_MISSED_OR_UNDISCLOSED","HEADERS_DOMAIN_FROM_NOT_MATCHES_DOMAIN_REPLY_TO"},
    },
      {Exception, header="From", regexp=[[(?i)[.@](?:etisalat\.ae|fedex\.com\b|goldapple\.com|gnmtc\.com\b)]]},
      {Exception, header="To", regexp=[[(?i)[.@](?:attijariwafa\.com\.eg|bopproperty\.com|gnmtc\.com)\b]]},
    },
    Actions={
      {DoSetInfo, info="{Headers: C1080u}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="C1080r",
    Conditions={
      {BodySize, max=50000, min=100},
      {check.text_size, max=1000, min=250},
      {check.uniq_non_av_urls, value=0},
      {CategoryMatch, category="Content/Nigerian/Reason"},
      {CategoryMatch, category="Content/Nigerian/Proposal"},
      {Any,
      mailt={{CategoryMatch, category="Tricks/Mail/PopularMailHostings/Western"}},
      contact={{CategoryMatch, category="Content/Nigerian/ContactMe"}},
    },
    },
    Actions={
      {DoSetInfo, info="{Headers: C1080r}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="C1080v",
    Conditions={
      {check.body_size, max=15000, min=100},
      {Any,
      size1={{check.text_size, max=3000, min=50}},
      size2={"CONTENT_ALTERNATIVE",{check.text_size, max=5000, min=50}},
    },
      {CategoryMatch, category="Content/Nigerian/CharacteristicWeak/Characteristic"},
      {CategoryMatch, category="Content/Nigerian/ContactMe"},
      {CategoryMatch, category="Content/Nigerian/Geography"},
      {Any,
      url_0={{check.uniq_non_av_urls, value=0}},
      cat_gr={{check.uniq_non_av_urls, max=3, min=1},{CategoryMatch, category="Content/Nigerian/Greeting"}},
    },
      {Any,
      cat_fu={{CategoryMatch, category="Content/Nigerian/Funds"}},
      cat_ma={{CategoryMatch, category="Content/Nigerian/MoneyAmount"}},
      cat_lottery={{CategoryMatch, category="Content/Lottery"}},
    },
      {Exception, header="From", regexp=[[emarine\.ae\b]]},
    },
    Actions={
      {DoSetInfo, info="{Headers: C1080v}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="C1080w",
    Conditions={
      {check.body_size, max=15000, min=100},
      {check.text_size, max=3000, min=50},
      {check.uniq_non_av_urls, value=0},
      {CategoryMatch, category="Content/Nigerian/Greeting"},
      {CategoryMatch, category="Content/Nigerian/CharacteristicWeak/Characteristic"},
      {CategoryMatch, category="Content/Nigerian/ContactMe"},
      "CONTENT_TEXT_PLAIN_OR_HTML",
      {FromList, list="mail_top_notspam", negative=true},
      {Exception, header="From", regexp=[[burulas\.com\.tr]]},
      {Exception, header="From", regexp=[[target-llc\.com]]},
      {Exception, header="From", regexp=[[hsbc\.com\.lk]]},
      {Exception, header="From", regexp=[[\bdonna\.j\.jimenez@gmail\.com\b]]},
      {Exception, header="From", regexp=[[\bkiril\.momchev@abv\.bg\b]]},
      {Exception, header="From", regexp=[=[[@.]goldapple\.com\b]=]},
    },
    Actions={
      {DoSetInfo, info="{Headers: C1080w}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="C1080x",
    Conditions={
      {BodySize, max=5000, min=100},
      {check.text_size, max=600, min=40},
      {CategoryMatch, category="Content/Nigerian/Greeting"},
      {CategoryMatch, category="Content/Nigerian/ContactMe"},
      "HEADERS_NOT_IN_REPLY",
      {Any,
      reason={{CategoryMatch, category="Content/Nigerian/Reason"}},
      proposal={{CategoryMatch, category="Content/Nigerian/Proposal"}},
    },
      {Any,
      bb={{CategoryMatch, category="Tricks/Mail/PopularMailHostings/Western"}},
      fr={{HeaderMatch, header="From", regexp=[[(?:\.go[bv](?:\.[a-z]++){1,3}|\.ac\.th)(?:>|$)]]}},
      rep={"HEADERS_DOMAIN_FROM_NOT_MATCHES_DOMAIN_REPLY_TO"},
    },
      {Any,
      url_0={{check.uniq_non_av_urls, value=0}},
      not_url={{CheckUrlsCount, all=true, regexp=[[\.wikipedia\.org|^mailto:]]}},
    },
    },
    Actions={
      {DoSetInfo, info="{Headers: C1080x}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="C1080y",
    Conditions={
      {BodySize, max=2000000, min=100},
      {check.text_size, max=7000, min=150},
      {CategoryMatch, category="Content/Nigerian/Greeting"},
      {CategoryMatch, category="Content/Nigerian/Reason"},
      {CategoryMatch, category="Content/Nigerian/Proposal"},
      {CategoryMatch, category="Content/Nigerian/ContactMe"},
      {Any,
      urls_no={{check.uniq_non_av_urls, max=1}},
      urls_same={{check.uniq_non_av_urls, max=15, min=2},{CheckUrlsCount, all=true, regexp=[[(?i)(^mailto:|^www\.[a-z\d@.-]++$|^https?://[^/]++/?[a-z]*$|^http://ad\.doubleclick\.net/|^https?://[a-z\d]++\.ct\.sendgrid|^http://gorillabulkemail\.com/|^https?://(?:www\.)?africanews\.com/|^https?://www\.un\.org/news/|^https?://(?:www\.)?telegraph\.co\.uk/news/|^https?://(?:www\.|news\.)?(?:bbc|thesun)\.co[a-z.]++/|^https?://(?:www\.)?dailymotion\.com/|^https://www\.forbes\.com/|^https://www\.celebritynetworth\.com/|^https?://(?:www\.)?\.theguardian\.com/|^https://pressinformant\.com/|^https://www\.jeuneafrique\.com/|^https://www\.youtube\.com/|^https://docs\.+google\.+com/forms|^https?://(?:www|mail|support)\.google\.com|^https://[a-z\d]++\.googleusercontent.com/|^https://go\.microsoft\.com/fwlink|^https://mail\.aol\.com/IM/|^https://www\.cfr\.org/|^https://aka\.ms/[a-z\d]++$|^https?://(?:spamassassin|wiki)\.apache\.org/|^https?://www\.nospammer\.net|^https://www\.spamcop\.net/|^https://[a-z]++\.wikipedia\.org/wiki/|^https://[a-z\d]++\.avast\.com|^https://[a-z\d-]++\.+gstatic\.+com/(?:docs|image))]]}},
      reply_free={{FromList, list="mail_free_hosting", negative=true},"REPLY_TO_FREE_HOSTING"},
      reply_undis={"TO_AND_CC_MISSED_OR_UNDISCLOSED","HEADERS_DOMAIN_FROM_NOT_MATCHES_DOMAIN_REPLY_TO"},
    },
    },
    Actions={
      {DoSetInfo, info="{Headers: C1080y}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="C1080z",
    Conditions={
      {BodySize, max=1500000, min=100},
      {check.text_size, max=50000, min=250},
      {CategoryMatch, category="Content/Nigerian/Greeting"},
      {CategoryMatch, category="Content/Nigerian/Funds"},
      {CategoryMatch, category="Content/Nigerian/ATMCard"},
      {Any,
      cont1={{CategoryMatch, category="Content/Nigerian/ContactMe"}},
      cont2={{CategoryMatch, category="Tricks/Mail/PopularMailHostings/Western"}},
    },
      {Any,
      urls_no={{check.uniq_non_av_urls, value=0}},
      urls_same={{check.uniq_non_av_urls, max=15, min=1},{CheckUrlsCount, all=true, regexp=[[(?i)(^mailto:|^www\.[a-z\d@.-]++$|^https?://[^/]++/?[a-z]*$|^http://ad\.doubleclick\.net/|^https?://[a-z\d]++\.ct\.sendgrid|^http://gorillabulkemail\.com/|^https?://(?:www\.)?africanews\.com/|^https?://www\.un\.org/news/|^https?://(?:www\.)?telegraph\.co\.uk/news/|^https?://(?:www\.|news\.)?(?:bbc|thesun)\.co[a-z.]++/|^https?://(?:www\.)?dailymotion\.com/|^https://www\.forbes\.com/|^https://www\.celebritynetworth\.com/|^https?://(?:www\.)?\.theguardian\.com/|^https://pressinformant\.com/|^https://www\.jeuneafrique\.com/|^https://www\.youtube\.com/|^https://docs\.+google\.+com/forms|^https?://(?:www|mail|support)\.google\.com|^https://[a-z\d]++\.googleusercontent.com/|^https://go\.microsoft\.com/fwlink|^https://mail\.aol\.com/IM/|^https://www\.cfr\.org/|^https://aka\.ms/[a-z\d]++$|^https?://(?:spamassassin|wiki)\.apache\.org/|^https?://www\.nospammer\.net|^https://www\.spamcop\.net/|^https://[a-z]++\.wikipedia\.org/wiki/|^https://[a-z\d]++\.avast\.com|^https://[a-z\d-]++\.+gstatic\.+com/(?:docs|image))]]}},
      reply_free={{FromList, list="mail_free_hosting", negative=true},"REPLY_TO_FREE_HOSTING"},
      reply_undis={"TO_AND_CC_MISSED_OR_UNDISCLOSED","HEADERS_DOMAIN_FROM_NOT_MATCHES_DOMAIN_REPLY_TO"},
    },
    },
    Actions={
      {DoSetInfo, info="{Headers: C1080z}"},
    },
  },
  {
    Id="C1081a",
    Conditions={
      {BodySize, max=1500000, min=100},
      {check.text_size, max=25000, min=250},
      {Any,
      atm={{CategoryMatch, category="Content/Nigerian/ATMCard"}},
      sick={{CategoryMatch, category="Content/Nigerian/SickAndLate"}},
      covid={{CategoryMatch, category="Content/Infections/Covid"}},
      amount={{CategoryMatch, category="Content/Nigerian/MoneyAmount"}},
      reason={{CategoryMatch, category="Content/Nigerian/Reason"}},
      charity={{CategoryMatch, category="Content/Nigerian/Donation"}},
      proposal={{CategoryMatch, category="Content/Nigerian/Proposal"}},
      investment={{CategoryMatch, category="Content/Investment/General"}},
    },
      {CategoryMatch, category="Content/Nigerian/Funds"},
      {CategoryMatch, category="Content/Nigerian/YourCountry"},
      {CategoryMatch, category="Content/Nigerian/ContactMe"},
      {Any,
      urls_no={{check.uniq_non_av_urls, value=0}},
      urls_same={{check.uniq_non_av_urls, max=15, min=1},{CheckUrlsCount, all=true, regexp=[[(?i)(^mailto:|^www\.[a-z\d@.-]++$|^https?://[^/]++/?[a-z]*$|^http://ad\.doubleclick\.net/|^https?://[a-z\d]++\.ct\.sendgrid|^http://gorillabulkemail\.com/|^https?://(?:www\.)?africanews\.com/|^https?://www\.un\.org/news/|^https?://(?:www\.)?telegraph\.co\.uk/news/|^https?://(?:www\.|news\.)?(?:bbc|thesun)\.co[a-z.]++/|^https?://(?:www\.)?dailymotion\.com/|^https://www\.forbes\.com/|^https://www\.celebritynetworth\.com/|^https?://(?:www\.)?\.theguardian\.com/|^https://pressinformant\.com/|^https://www\.jeuneafrique\.com/|^https://www\.youtube\.com/|^https://docs\.+google\.+com/forms|^https?://(?:www|mail|support)\.google\.com|^https://[a-z\d]++\.googleusercontent.com/|^https://go\.microsoft\.com/fwlink|^https://mail\.aol\.com/IM/|^https://www\.cfr\.org/|^https://aka\.ms/[a-z\d]++$|^https?://(?:spamassassin|wiki)\.apache\.org/|^https?://www\.nospammer\.net|^https://www\.spamcop\.net/|^https://[a-z]++\.wikipedia\.org/wiki/|^https://[a-z\d]++\.avast\.com|^https://[a-z\d-]++\.+gstatic\.+com/(?:docs|image))]]}},
      reply_free={{FromList, list="mail_free_hosting", negative=true},"REPLY_TO_FREE_HOSTING"},
      reply_undis={"TO_AND_CC_MISSED_OR_UNDISCLOSED","HEADERS_DOMAIN_FROM_NOT_MATCHES_DOMAIN_REPLY_TO"},
    },
    },
    Actions={
      {DoSetInfo, info="{Headers: C1081a}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="C1081b",
    Conditions={
      {BodySize, max=1500000, min=100},
      {check.text_size, max=25000, min=250},
      {CategoryMatch, category="Content/Nigerian/Greeting"},
      {CategoryMatch, category="Content/Nigerian/ContactMe"},
      {CategoryMatch, category="Content/Investment/General"},
      {Any,
      bb2={{CategoryMatch, category="Content/Nigerian/Funds"}},
      bb3={{CategoryMatch, category="Content/Nigerian/YourCountry"}},
    },
      {Any,
      urls_no={{check.uniq_non_av_urls, value=0}},
      urls_same={{check.uniq_non_av_urls, max=15, min=1},{CheckUrlsCount, all=true, regexp=[[(?i)(^mailto:|^www\.[a-z\d@.-]++$|^https?://[^/]++/?[a-z]*$|^http://ad\.doubleclick\.net/|^https?://[a-z\d]++\.ct\.sendgrid|^http://gorillabulkemail\.com/|^https?://(?:www\.)?africanews\.com/|^https?://www\.un\.org/news/|^https?://(?:www\.)?telegraph\.co\.uk/news/|^https?://(?:www\.|news\.)?(?:bbc|thesun)\.co[a-z.]++/|^https?://(?:www\.)?dailymotion\.com/|^https://www\.forbes\.com/|^https://www\.celebritynetworth\.com/|^https?://(?:www\.)?\.theguardian\.com/|^https://pressinformant\.com/|^https://www\.jeuneafrique\.com/|^https://www\.youtube\.com/|^https://docs\.+google\.+com/forms|^https?://(?:www|mail|support)\.google\.com|^https://[a-z\d]++\.googleusercontent.com/|^https://go\.microsoft\.com/fwlink|^https://mail\.aol\.com/IM/|^https://www\.cfr\.org/|^https://aka\.ms/[a-z\d]++$|^https?://(?:spamassassin|wiki)\.apache\.org/|^https?://www\.nospammer\.net|^https://www\.spamcop\.net/|^https://[a-z]++\.wikipedia\.org/wiki/|^https://[a-z\d]++\.avast\.com|^https://[a-z\d-]++\.+gstatic\.+com/(?:docs|image))]]}},
      reply_free={{FromList, list="mail_free_hosting", negative=true},"REPLY_TO_FREE_HOSTING"},
      from_free_1={"FROM_MAIL_FREE_HOSTING","TO_AND_CC_MISSED_OR_UNDISCLOSED"},
      from_free_2={"FROM_MAIL_FREE_HOSTING","HEADERS_DOMAIN_FROM_NOT_MATCHES_DOMAIN_REPLY_TO"},
      reply_undis={"TO_AND_CC_MISSED_OR_UNDISCLOSED","HEADERS_DOMAIN_FROM_NOT_MATCHES_DOMAIN_REPLY_TO"},
    },
    },
    Actions={
      {DoSetInfo, info="{Headers: C1081b}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="C1081c",
    Conditions={
      {BodySize, max=10000, min=100},
      {check.text_size, max=2000, min=100},
      {check.uniq_non_av_urls, value=1},
      {Any,
      fund={{CategoryMatch, category="Content/Nigerian/Funds"}},
      reason={{CategoryMatch, category="Content/Nigerian/Reason"}},
      proprsal={{CategoryMatch, category="Content/Nigerian/Proposal"}},
    },
      {CategoryMatch, category="Content/Nigerian/ContactMe"},
      {CategoryMatch, category="Content/Nigerian/MoneyAmount"},
      {Any,
      mailto={{CheckUrlsCount, all=true, regexp="mailto:"}},
      no_url={{check.uniq_non_av_urls, value=0}},
    },
    },
    Actions={
      {DoSetInfo, info="{Headers: C1081c}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="C1081d",
    Conditions={
      {BodySize, max=5000, min=100},
      {check.text_size, max=2000, min=300},
      {check.uniq_non_av_urls, value=0},
      {CategoryMatch, category="Content/Infections/Covid"},
      {CategoryMatch, category="Content/Nigerian/ContactMe"},
      {BodyMatch, where="text", regexp=[[(?i)the\s+f[a-z]+l\s+Trade\s+Com+is+ion]]},
    },
    Actions={
      {DoSetInfo, info="{Headers: C1081d}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="C1081e",
    Conditions={
      {BodySize, max=1500000, min=100},
      {check.text_size, max=50000, min=250},
      {check.uniq_non_av_urls, max=8},
      {HeaderMatch, header="from", regexp=[[imf\.]], negative=true},
      {Any,
      fund={{CategoryMatch, category="Content/Nigerian/Funds"}},
      sick={{CategoryMatch, category="Content/Nigerian/SickAndLate/Late"}},
      amount={{CategoryMatch, category="Content/Nigerian/MoneyAmount"}},
      charity={{CategoryMatch, category="Content/Nigerian/Donation"}},
    },
      {CategoryMatch, category="Content/Nigerian/ContactMe"},
      {Any,
      eng={{BodyMatch, where="text", regexp=[[(?i)next[\s-]*+of[\s-]*+kin|International[\s-]*Monetary[\s-]*Fund]]}},
      rus={{BodyMatch, where="text", regexp="МЕЖДУНАРОДН[А-Я]+ ВАЛЮТН[А-Я]+ ФОНД|Международн[а-я]+ Валютн[а-я]+ Фонд"}},
    },
      {Any,
      undis={"TO_AND_CC_MISSED_OR_UNDISCLOSED"},
      urls_no={{check.uniq_non_av_urls, value=0}},
      urls_same={{check.uniq_non_av_urls, max=8, min=1},{CheckUrlsCount, all=true, regexp=[[(?i)(^mailto:|^www\.[a-z\d@.-]++$|^https?://[^/]++/?[a-z]*$|^http://ad\.doubleclick\.net/|^https?://[a-z\d]++\.ct\.sendgrid|^http://gorillabulkemail\.com/|^https?://(?:www\.)?africanews\.com/|^https?://www\.un\.org/news/|^https?://(?:www\.)?telegraph\.co\.uk/news/|^https?://(?:www\.|news\.)?(?:bbc|thesun)\.co[a-z.]++/|^https?://(?:www\.)?dailymotion\.com/|^https://uncc\.ch/|^https://www\.forbes\.com/|^https://www\.celebritynetworth\.com/|^https?://(?:www\.)?\.theguardian\.com/|^https://pressinformant\.com/|^https://www\.jeuneafrique\.com/|^https://www\.youtube\.com/|^https://docs\.+google\.+com/forms|^https?://(?:www|mail|support)\.google\.com|^https://[a-z\d]++\.googleusercontent.com/|^https://go\.microsoft\.com/fwlink|^https://mail\.aol\.com/IM/|^https://www\.cfr\.org/|^https://aka\.ms/[a-z\d]++$|^https?://(?:spamassassin|wiki)\.apache\.org/|^https?://www\.nospammer\.net|^https://www\.spamcop\.net/|^https://[a-z]++\.wikipedia\.org/wiki/|^https://[a-z\d]++\.avast\.com|^https://[a-z\d-]++\.+gstatic\.+com/(?:docs|image))]]}},
      reply_free={{FromList, list="mail_free_hosting", negative=true},"REPLY_TO_FREE_HOSTING"},
    },
    },
    Actions={
      {DoSetInfo, info="{Headers: C1081e}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="C1081f",
    Conditions={
      {BodySize, max=1500000, min=100},
      {check.text_size, max=15000, min=200},
      {CategoryMatch, category="Content/Nigerian/Greeting"},
      {CategoryMatch, category="Content/Nigerian/ContactMe"},
      {CategoryMatch, category="Content/Nigerian/Donation"},
      {Any,
      lot={{CategoryMatch, category="Content/Lottery/General"}},
      fund={{CategoryMatch, category="Content/Nigerian/Funds"}},
      sick={{CategoryMatch, category="Content/Nigerian/SickAndLate"}},
      amount={{CategoryMatch, category="Content/Nigerian/MoneyAmount"}},
      reason={{CategoryMatch, category="Content/Nigerian/Reason"}},
      country={{CategoryMatch, category="Content/Nigerian/YourCountry"}},
    },
      {Any,
      from_to={"HEADERS_FROM_MATCHES_TO","HEADERS_DOMAIN_FROM_NOT_MATCHES_DOMAIN_REPLY_TO"},
      urls_one={{check.uniq_non_av_urls, max=1}},
      from_fake={"HEADERS_DOMAIN_FROM_NOT_MATCHES_DOMAIN_REPLY_TO","HEADERS_FAKE_REPLY_TO_USERNAME"},
      urls_same={{check.uniq_non_av_urls, max=15, min=1},{CheckUrlsCount, all=true, regexp=[[(?i)(^mailto:|^www\.[a-z\d@.-]++$|^https?://[^/]++/?[a-z]*$|^http://ad\.doubleclick\.net/|^https?://[a-z\d]++\.ct\.sendgrid|^http://gorillabulkemail\.com/|^https?://(?:www\.)?africanews\.com/|^https?://www\.un\.org/news/|^https?://(?:www\.)?telegraph\.co\.uk/news/|^https?://(?:www\.|news\.)?(?:bbc|thesun)\.co[a-z.]++/|^https?://(?:www\.)?dailymotion\.com/|^(?:https://)?www\.forbes\.com/|^https://www\.celebritynetworth\.com/|^https?://(?:www\.)?\.theguardian\.com/|^https://pressinformant\.com/|^https://www\.jeuneafrique\.com/|^https://www\.+youtube\.+com/|^https://docs\.+google\.+com/forms|^https?://(?:www|mail|support)\.google\.com|^https://[a-z\d]++\.googleusercontent.com/|^https://go\.microsoft\.com/fwlink|^https://mail\.aol\.com/IM/|^https://www\.cfr\.org/|^https://aka\.ms/[a-z\d]++$|^https?://(?:spamassassin|wiki)\.apache\.org/|^https?://www\.nospammer\.net|^https://www\.spamcop\.net/|^https://[a-z]++\.wikipedia\.org/wiki/|^https://[a-z\d]++\.avast\.com|^https://[a-z\d-]++\.+gstatic\.+com/(?:docs|image))]]}},
      reply_free={{FromList, list="mail_free_hosting", negative=true},"REPLY_TO_FREE_HOSTING"},
      reply_undis={"TO_AND_CC_MISSED_OR_UNDISCLOSED","HEADERS_DOMAIN_FROM_NOT_MATCHES_DOMAIN_REPLY_TO"},
    },
    },
    Actions={
      {DoSetInfo, info="{Headers: C1081f}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="C1081g",
    Conditions={
      {BodySize, max=1500000, min=100},
      {check.text_size, max=5000, min=250},
      {Any,
      atm={{CategoryMatch, category="Content/Nigerian/ATMCard"}},
      fund={{CategoryMatch, category="Content/Nigerian/Funds"}},
    },
      {CategoryMatch, category="Content/Nigerian/Donation"},
      {CategoryMatch, category="Content/Nigerian/MoneyAmount"},
      {Any,
      urls_no={{check.uniq_non_av_urls, value=0}},
      urls_same={{check.uniq_non_av_urls, max=15, min=1},{CheckUrlsCount, all=true, regexp=[[(?i)(^mailto:|^www\.[a-z\d@.-]++$|^https?://[^/]++/?$|^http://ad\.doubleclick\.net/|^https?://[a-z\d]++\.ct\.sendgrid|^http://gorillabulkemail\.com/|^https?://(?:www\.)?africanews\.com/|^https?://www\.un\.org/news/|^https?://(?:www\.)?telegraph\.co\.uk/news/|^https?://(?:www\.|news\.)?(?:bbc|thesun)\.co[a-z.]++/|^https?://(?:www\.)?dailymotion\.com/|^https://www\.forbes\.com/|^https://www\.celebritynetworth\.com/|^https?://(?:www\.)?\.theguardian\.com/|^https://pressinformant\.com/|^https://www\.jeuneafrique\.com/|^https://docs\.+google\.+com/forms|^https?://(?:www|mail|support)\.google\.com|^https://(?:[a-z\d]++\.)?(?:google|mc)usercontent\.com/|^https://go\.microsoft\.com/fwlink|^https://mail\.aol\.com/IM/|^https://www\.cfr\.org/|^https://aka\.ms/[a-z\d]++$|^https?://(?:spamassassin|wiki)\.apache\.org/|^https?://www\.nospammer\.net|^https://www\.spamcop\.net/|^https://[a-z]++\.wikipedia\.org/wiki/|^https://[a-z\d]++\.avast\.com|^https://[a-z\d-]++\.+gstatic\.+com/(?:docs|image|ui))]]}},
      reply_free={{FromList, list="mail_free_hosting", negative=true},"REPLY_TO_FREE_HOSTING"},
      reply_undis={"TO_AND_CC_MISSED_OR_UNDISCLOSED","HEADERS_DOMAIN_FROM_NOT_MATCHES_DOMAIN_REPLY_TO"},
    },
    },
    Actions={
      {DoSetInfo, info="{Headers: C1081g}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="C1081h",
    Conditions={
      {BodySize, max=1500000, min=100},
      {check.text_size, max=15000, min=250},
      {check.uniq_non_av_urls, max=5},
      {CategoryMatch, category="Content/Nigerian/Funds"},
      {CategoryMatch, category="Content/Nigerian/Proposal"},
      {CategoryMatch, category="Content/Nigerian/YourShare"},
      {CategoryMatch, category="Content/Nigerian/MoneyAmount"},
      {Any,
      greet={{CategoryMatch, category="Content/Nigerian/Greeting"}},
      contact={{CategoryMatch, category="Content/Nigerian/ContactMe"}},
    },
    },
    Actions={
      {DoSetInfo, info="{Headers: C1081h}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="C1081i",
    Conditions={
      {BodySize, max=1500000, min=100},
      {check.text_size, max=25000, min=250},
      {CategoryMatch, category="Content/Lottery"},
      {CategoryMatch, category="Content/Nigerian/Donation"},
      {CategoryMatch, category="Content/Nigerian/ContactMe"},
      {Any,
      char={{CategoryMatch, category="Content/Nigerian/CharacteristicWeak/Characteristic/Auto3"}},
      amount={{CategoryMatch, category="Content/Nigerian/MoneyAmount"}},
    },
      {Any,
      urls_no={{check.uniq_non_av_urls, value=0}},
      urls_same={{check.uniq_non_av_urls, max=15, min=1},{CheckUrlsCount, all=true, regexp=[[(?i)(^mailto:|^www\.[a-z\d@.-]++$|^https?://[^/]++/?$|^http://ad\.doubleclick\.net/|^https?://[a-z\d]++\.ct\.sendgrid|^http://gorillabulkemail\.com/|^https?://(?:www\.)?africanews\.com/|^https?://www\.un\.org/news/|^https?://(?:www\.)?telegraph\.co\.uk/news/|^https?://(?:www\.|news\.)?(?:bbc|thesun)\.co[a-z.]++/|^https?://(?:www\.)?dailymotion\.com/|^https://www\.forbes\.com/|^https://www\.celebritynetworth\.com/|^https?://(?:www\.)?\.theguardian\.com/|^https://pressinformant\.com/|^https://www\.jeuneafrique\.com/|^https://docs\.+google\.+com/forms|^https?://(?:www|mail|support)\.google\.com|^https://(?:[a-z\d]++\.)?(?:google|mc)usercontent\.com/|^https://go\.microsoft\.com/fwlink|^https://mail\.aol\.com/IM/|^https://www\.cfr\.org/|^https://aka\.ms/[a-z\d]++$|^https?://(?:spamassassin|wiki)\.apache\.org/|^https?://www\.nospammer\.net|^https://www\.spamcop\.net/|^https://[a-z]++\.wikipedia\.org/wiki/|^https://[a-z\d]++\.avast\.com|^https://[a-z\d-]++\.+gstatic\.+com/(?:docs|image|ui))]]}},
      reply_free={{FromList, list="mail_free_hosting", negative=true},"REPLY_TO_FREE_HOSTING"},
      reply_undis={"TO_AND_CC_MISSED_OR_UNDISCLOSED","HEADERS_DOMAIN_FROM_NOT_MATCHES_DOMAIN_REPLY_TO"},
    },
    },
    Actions={
      {DoSetInfo, info="{Headers: C1081i}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="C1081j",
    Conditions={
      {check.body_size, max=1000000, min=100},
      {check.text_size, max=10000, min=100},
      {check.uniq_non_av_urls, max=8},
      {Any,
      don={{CategoryMatch, category="Content/Nigerian/Donation"}},
      fun={{CategoryMatch, category="Content/Nigerian/Funds"}},
      reason={{CategoryMatch, category="Content/Nigerian/Reason"}},
      proposal={{CategoryMatch, category="Content/Nigerian/Proposal"}},
    },
      {CategoryMatch, category="Content/Nigerian/MoneyAmount"},
      {CategoryMatch, category="Content/Nigerian/ContactMe"},
      {Any,
      from1={{HeaderMatch, header="From", regexp="(?i)(?:kristal(?:ina)?.{0,3}georgieva|scott.{0,3}mackenzie|nigel.{0,3}hi[gh]+ins)"}},
      from2={{HeaderMatch, header="From", regexp="(?i)(?:georgieva.{0,3}kristal(?:ina)?|mackenzie.{0,3}scott)"}},
      text1={{BodyMatch, where="text", regexp="(?i)kristal(?:ina)?.{0,4}(?:ivanovn?a.?)?.?georgieva|scott.?mackenzie|nigel.?hi[gh]+ins"}},
      text2={{BodyMatch, where="text", regexp="[Кк]р[ыиi]стал(?:[иiі]на)?(?:.?[IИиi]вановн?а)? [Гг]еорг[иiі]ева|[Сс]кот+ [Мм]а[Кк]+ензи"}},
    },
    },
    Actions={
      {DoSetInfo, info="{Headers: C1081j}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="C1081k",
    Conditions={
      {BodySize, max=1500000, min=100},
      {check.text_size, max=15000, min=250},
      {check.uniq_non_av_urls, max=5},
      {CategoryMatch, category="Content/Nigerian/MoneyAmount"},
      {CategoryMatch, category="Content/Nigerian/ContactMe"},
      {CategoryMatch, category="Content/Nigerian/Funds"},
      {Any,
      reason={{CategoryMatch, category="Content/Nigerian/Reason"}},
      proposal={{CategoryMatch, category="Content/Nigerian/Proposal"}},
    },
      {Any,
      urls_no={{check.uniq_non_av_urls, value=0}},
      urls_same={{check.uniq_non_av_urls, max=15, min=1},{CheckUrlsCount, all=true, regexp=[[(?i)(^mailto:|^www\.[a-z\d@.-]++$|^https?://[^/]++/?$|^http://ad\.doubleclick\.net/|^https?://[a-z\d]++\.ct\.sendgrid|^http://gorillabulkemail\.com/|^https?://(?:www\.)?africanews\.com/|^https?://www\.un\.org/news/|^https?://(?:www\.)?telegraph\.co\.uk/news/|^https?://(?:www\.|news\.)?(?:bbc|thesun)\.co[a-z.]++/|^https?://(?:www\.)?dailymotion\.com/|^https://www\.forbes\.com/|^https://www\.celebritynetworth\.com/|^https?://(?:www\.)?\.theguardian\.com/|^https://pressinformant\.com/|^https://www\.jeuneafrique\.com/|^https://docs\.+google\.+com/forms|^https?://(?:www|mail|support)\.google\.com|^https://(?:[a-z\d]++\.)?(?:google|mc)usercontent\.com/|^https://go\.microsoft\.com/fwlink|^https://mail\.aol\.com/IM/|^https://www\.cfr\.org/|^https://aka\.ms/[a-z\d]++$|^https?://(?:spamassassin|wiki)\.apache\.org/|^https?://www\.nospammer\.net|^https://www\.spamcop\.net/|^https://[a-z]++\.wikipedia\.org/wiki/|^https://[a-z\d]++\.avast\.com|^https://[a-z\d-]++\.+gstatic\.+com/(?:docs|image|ui))]]}},
    },
    },
    Actions={
      {DoSetInfo, info="{Headers: C1081k}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="C1081l",
    Conditions={
      {BodySize, max=500000, min=100},
      {check.text_size, max=15000, min=150},
      {check.uniq_non_av_urls, max=3},
      {CategoryMatch, category="Content/Nigerian/SickAndLate"},
      {Any,
      reason={{CategoryMatch, category="Content/Nigerian/Reason"}},
      donation={{CategoryMatch, category="Content/Nigerian/Donation"}},
      proprsal={{CategoryMatch, category="Content/Nigerian/Proposal"}},
    },
      {Any,
      greet={{CategoryMatch, category="Content/Nigerian/Greeting"}},
      contact={{CategoryMatch, category="Content/Nigerian/ContactMe"}},
    },
      {Any,
      em1={"SUBJECT_EMOJI"},
      em2={"TEXT_EMOJI"},
      rep2={"HEADERS_DOMAIN_FROM_NOT_MATCHES_DOMAIN_REPLY_TO"},
      tocc={"TO_AND_CC_MISSED_OR_UNDISCLOSED"},
    },
      {Exception, header="From", regexp=[[(?i)[.@]inkandco\.co\.za\b]]},
    },
    Actions={
      {DoSetInfo, info="{Headers: C1081l}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="C1081m",
    Conditions={
      {check.body_size, max=10000000, min=200},
      {check.text_size, max=15000, min=100},
      {check.uniq_non_av_urls, max=5},
      {Any,
      atm={{CategoryMatch, category="Content/Nigerian/ATMCard"}},
      fund={{CategoryMatch, category="Content/Nigerian/Funds"}},
      sick={{CategoryMatch, category="Content/Nigerian/SickAndLate"}},
      invest={{CategoryMatch, category="Content/Investment/General"}},
      reason={{CategoryMatch, category="Content/Nigerian/Reason"}},
      charity={{CategoryMatch, category="Content/Nigerian/Donation"}},
      country={{CategoryMatch, category="Content/Nigerian/YourCountry"}},
      proprsal={{CategoryMatch, category="Content/Nigerian/Proposal"}},
    },
      {HeaderMatch, header="User-Agent", regexp="SquirrelMail"},
      {FromList, list="mail_free_hosting", negative=true},
      "REPLY_TO_FREE_HOSTING",
    },
    Actions={
      {DoSetInfo, info="{Headers: C1081m}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="C1081n",
    Conditions={
      {BodySize, max=1500000, min=100},
      {check.text_size, max=25000, min=250},
      {CategoryMatch, category="Content/Nigerian/Donation"},
      {Any,
      char={{CategoryMatch, category="Content/Nigerian/Proposal"}},
      amount={{CategoryMatch, category="Content/Nigerian/Reason"}},
    },
      {Any,
      char={{CategoryMatch, category="Content/Nigerian/YourShare"}},
      amount={{CategoryMatch, category="Content/Nigerian/MoneyAmount"}},
    },
      {Any,
      urls_no={{check.uniq_non_av_urls, value=0}},
      urls_same={{check.uniq_non_av_urls, max=15, min=1},{CheckUrlsCount, all=true, regexp=[[(?i)(^mailto:|^www\.[a-z\d@.-]++$|^https?://[^/]++/?$|^http://ad\.doubleclick\.net/|^https?://[a-z\d]++\.ct\.sendgrid|^http://gorillabulkemail\.com/|^https?://(?:www\.)?africanews\.com/|^https?://www\.un\.org/news/|^https?://(?:www\.)?telegraph\.co\.uk/news/|^https?://(?:www\.|news\.)?(?:bbc|thesun)\.co[a-z.]++/|^https?://(?:www\.)?dailymotion\.com/|^https://www\.forbes\.com/|^https://www\.celebritynetworth\.com/|^https?://(?:www\.)?\.theguardian\.com/|^https://pressinformant\.com/|^https://www\.jeuneafrique\.com/|^https://docs\.+google\.+com/forms|^https?://(?:www|mail|support)\.google\.com|^https://(?:[a-z\d]++\.)?(?:google|mc)usercontent\.com/|^https://go\.microsoft\.com/fwlink|^https://mail\.aol\.com/IM/|^https://www\.cfr\.org/|^https://aka\.ms/[a-z\d]++$|^https?://(?:spamassassin|wiki)\.apache\.org/|^https?://www\.nospammer\.net|^https://www\.spamcop\.net/|^https://[a-z]++\.wikipedia\.org/wiki/|^https://[a-z\d]++\.avast\.com|^https://[a-z\d-]++\.+gstatic\.+com/(?:docs|image|ui))]]}},
      reply_free={{FromList, list="mail_free_hosting", negative=true},"REPLY_TO_FREE_HOSTING"},
      reply_undis={"TO_AND_CC_MISSED_OR_UNDISCLOSED","HEADERS_DOMAIN_FROM_NOT_MATCHES_DOMAIN_REPLY_TO"},
    },
    },
    Actions={
      {DoSetInfo, info="{C1081n}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="C1081o",
    Conditions={
      {check.body_size, max=5000, min=500},
      {check.text_size, max=2000, min=200},
      {check.uniq_non_av_urls, value=0},
      {check.att_number, max=3},
      {CategoryMatch, category="Content/Nigerian/Greeting"},
      {CategoryMatch, category="Content/Nigerian/Funds"},
      {CategoryMatch, category="Content/Nigerian/Reason"},
      {CategoryMatch, category="Content/Nigerian/ContactMe"},
      "FROM_MAIL_FREE_HOSTING",
    },
    Actions={
      {DoSetInfo, info="{C1081o}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="C1081p",
    Conditions={
      {check.body_size, max=200000, min=5000},
      {check.text_size, max=20000, min=1000},
      {check.uniq_non_av_urls, max=5, min=1},
      {CategoryMatch, category="Content/Nigerian/Greeting"},
      {CategoryMatch, category="Content/Nigerian/ContactMe"},
      {Any,
      fund={{CategoryMatch, category="Content/Nigerian/Funds"}},
      prop={{CategoryMatch, category="Content/Nigerian/Proposal"}},
      reas={{CategoryMatch, category="Content/Nigerian/Reason"}},
      casino={{CategoryMatch, category="Content/Casino/General"}},
      charity={{CategoryMatch, category="Content/Nigerian/Donation"}},
      lottery={{CategoryMatch, category="Content/Lottery/General"}},
    },
      "FROM_MAIL_FREE_HOSTING",
      {BodyMatch, where="urls", regexp=[[(?i)https://u\d++\.[a-z]{2}\.sendgrid\.net/]]},
      {CheckUrlsCount, all=true, regexp=[[^(?i)mailto|https://u\d++\.[a-z]{2}\.sendgrid\.net/|https://fonts\.googleapis\.com/]]},
    },
    Actions={
      {DoSetInfo, info="{Headers: M22285}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="C1082b",
    Conditions={
      {BodySize, max=1000000, min=500},
      {check.text_size, max=25000, min=250},
      {CategoryMatch, category="Content/Lottery/General"},
      {CategoryMatch, category="Content/Nigerian/Donation"},
      {CategoryMatch, category="Content/Nigerian/MoneyAmount"},
      {Any,
      prop={{CategoryMatch, category="Content/Nigerian/Proposal"}},
      reas={{CategoryMatch, category="Content/Nigerian/Reason"}},
      your={{CategoryMatch, category="Content/Nigerian/YourCountry"}},
    },
      {Any,
      urls_no={{check.uniq_non_av_urls, value=0}},
      urls_same={{check.uniq_non_av_urls, max=15, min=1},{CheckUrlsCount, all=true, regexp=[[(?i)(^mailto:|^www\.[a-z\d@.-]++$|^https?://[^/]++/?$|^http://ad\.doubleclick\.net/|^https?://[a-z\d]++\.ct\.sendgrid|^http://gorillabulkemail\.com/|^https?://(?:www\.)?africanews\.com/|^https?://www\.un\.org/news/|^https?://(?:www\.)?telegraph\.co\.uk/news/|^https?://(?:www\.|news\.)?(?:bbc|thesun)\.|^https?://(?:www\.)?dailymotion\.com/|^https://www\.forbes\.com/|^https://www\.celebritynetworth\.com/|^https?://(?:www\.)?\.theguardian\.com/|^https://pressinformant\.com/|^https://www\.jeuneafrique\.com/|^https://docs\.+google\.+com/forms|^https?://(?:www|mail|support)\.google\.com|^https://(?:[a-z\d]++\.)?(?:google|mc)usercontent\.com/|^https://go\.microsoft\.com/fwlink|^https://mail\.aol\.com/IM/|^https://www\.cfr\.org/|^https://aka\.ms/[a-z\d]++$|^https?://(?:spamassassin|wiki)\.apache\.org/|^https?://www\.nospammer\.net|^https://www\.spamcop\.net/|^https://[a-z]++\.wikipedia\.org/wiki/|^https://[a-z\d]++\.avast\.com|^https://[a-z\d-]++\.+gstatic\.+com/(?:docs|image|ui))]]}},
      reply_free={{FromList, list="mail_free_hosting", negative=true},"REPLY_TO_FREE_HOSTING"},
      reply_undis={"TO_AND_CC_MISSED_OR_UNDISCLOSED","HEADERS_DOMAIN_FROM_NOT_MATCHES_DOMAIN_REPLY_TO"},
    },
    },
    Actions={
      {DoSetInfo, info="{C1082b}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="C1082c",
    Conditions={
      {BodySize, max=1000000, min=500},
      {check.text_size, max=25000, min=250},
      {CategoryMatch, category="Content/Nigerian/Greeting"},
      {Any,
      bb1={{CategoryMatch, category="Content/Nigerian/Funds"}},
      bb2={{CategoryMatch, category="Content/Nigerian/YourCountry"}},
      bb3={{CategoryMatch, category="Content/Nigerian/Donation"}},
    },
      {CategoryMatch, category="Content/Nigerian/Reason"},
      {Any,
      urls_no={{check.uniq_non_av_urls, value=0}},
      urls_same={{check.uniq_non_av_urls, max=15, min=1},{CheckUrlsCount, all=true, regexp=[[(?i)(^mailto:|^www\.[a-z\d@.-]++$|^https?://[^/]++/?$|^http://ad\.doubleclick\.net/|^https?://[a-z\d]++\.ct\.sendgrid|^http://gorillabulkemail\.com/|^https?://(?:www\.)?africanews\.com/|^https?://www\.un\.org/news/|^https?://(?:www\.)?telegraph\.co\.uk/news/|^https?://(?:www\.|news\.)?(?:bbc|thesun)\.|^https?://(?:www\.)?dailymotion\.com/|^https://www\.forbes\.com/|^https://www\.celebritynetworth\.com/|^https?://(?:www\.)?\.theguardian\.com/|^https://pressinformant\.com/|^https://www\.jeuneafrique\.com/|^https://docs\.+google\.+com/forms|^https?://(?:www|mail|support)\.google\.com|^https://(?:[a-z\d]++\.)?(?:google|mc)usercontent\.com/|^https://go\.microsoft\.com/fwlink|^https://mail\.aol\.com/IM/|^https://www\.cfr\.org/|^https://aka\.ms/[a-z\d]++$|^https?://(?:spamassassin|wiki)\.apache\.org/|^https?://www\.nospammer\.net|^https://www\.spamcop\.net/|^https://[a-z]++\.wikipedia\.org/wiki/|^https://[a-z\d]++\.avast\.com|^https://[a-z\d-]++\.+gstatic\.+com/(?:docs|image|ui))]]}},
      reply_free={{FromList, list="mail_free_hosting", negative=true},"REPLY_TO_FREE_HOSTING"},
      reply_undis={"TO_AND_CC_MISSED_OR_UNDISCLOSED","HEADERS_DOMAIN_FROM_NOT_MATCHES_DOMAIN_REPLY_TO"},
    },
    },
    Actions={
      {DoSetInfo, info="{C1082c}"},
      {DoRateAdd, value=100},
    },
  },
  {
    Id="C1082d",
    Conditions={
      {check.text_size, max=500, min=50},
      {check.uniq_non_av_urls, value=0},
      {Any,
      fund={{CategoryMatch, category="Content/Nigerian/Funds"}},
      prop={{CategoryMatch, category="Content/Nigerian/Proposal"}},
      reas={{CategoryMatch, category="Content/Nigerian/Reason"}},
      charity={{CategoryMatch, category="Content/Nigerian/Donation"}},
      lottery={{CategoryMatch, category="Content/Lottery/General"}},
    },
      "HEADERS_NOT_IN_REPLY",
      "FROM_MAIL_FREE_HOSTING",
      "TO_AND_CC_MISSED_OR_UNDISCLOSED",
    },
    Actions={
      {DoSetInfo, info="{C1082d}"},
      {DoRateAdd, value=100},
    },
  },
}

Tracking_rules={
  {
    Id="Tracking_invalid_rcpts_to",
    Conditions={
      {AttributeMatch, regexp=[[@\s]], attribute="rcpts_to"},
    },
    Actions={
      {DoSetInfo, info="{Tracking_invalid_rcpts_to}"},
    },
  },
  {
    Id="Tracking_at_cd_mmb",
    Conditions={
      {AttachmentHeaderMatch, header="Content-Description", regexp=[[\bMail message body\b]]},
    },
    Actions={
      {DoSetInfo, info="{Tracking_at_cd_mmb}"},
    },
  },
  {
    Id="Tracking_cd_mmb",
    Conditions={
      {HeaderMatch, header="Content-Description", regexp=[[\bMail message body\b]]},
    },
    Actions={
      {DoSetInfo, info="{Tracking_cd_mmb}"},
    },
  },
  {
    Id="Tracking_go2",
    Conditions={
      {HeaderMatch, header="Message-Id", regexp=[[<\d{19}\.\d++\.\d++@]]},
      {check.mime_headers_sequence, regexp="^date:"},
      {Any,
      seq_end1={{check.mime_headers_sequence, regexp=":content-transfer-encoding:$"}},
      seq_end2={{check.mime_headers_sequence, regexp=":content-transfer-encoding:content-type:$"}},
      seq_end3={{check.mime_headers_sequence, regexp=":content-type:$"},{check.mime_headers_sequence, regexp="content-transfer-encoding:", negative=true}},
    },
      {HasHeader, header="X-Listmonk-Campaign", negative=true},
      {HasHeader, header="X-Listmonk-Subscriber", negative=true},
    },
    Actions={
      {DoSetInfo, info="{Tracking_go2}"},
    },
  },
  {
    Id="Tracking_Indy",
    Conditions={
      {HeaderMatch, header="X-Library", regexp=[[\bIndy\s++\d]]},
    },
    Actions={
      {DoSetInfo, info="{Tracking_Indy}"},
    },
  },
  {
    Id="Track_mv_test",
    Conditions={
      {Any,
      c1={"CONTENT_TYPE_BOUNDARY_EQ_LOW_LINE"},
      c2={"CONTENT_TYPE_BOUNDARY_SWIFT"},
    },
      {HeaderMatch, header="DKIM-Signature", regexp=[[v=1;\s++a=rsa-sha256;\s++c=relaxed/relaxed;\s++s=[^;\w]*[a-z]{4,10}[^;\w]*;\s*d=[^=]+h=[^=]+i=[^=]+bh=]]},
      {HeaderMatch, header="DKIM-Signature", regexp="s=(?:[^;]*mail[^;]*;|[^;]*dkim[^;]*;|[^;]*smtp[^;]*;|[^;]*default[^;]*;|[^;]*key[^;]*;|[^;]*private[^;]*;)", negative=true},
    },
    Actions={
      {DoSetInfo, info="{Track_mv_test}"},
    },
  },
  {
    Id="Tracking_MSGID_HEXADECIMAL_24_10",
    Conditions={
      "MSGID_HEXADECIMAL_24_10",
      {Exception, header="From", regexp=[[\btieraerztekammer\.at\b]]},
    },
    Actions={
      {DoSetInfo, info="{Tracking_MSGID_HEXADECIMAL_24_10}"},
    },
  },
  {
    Id="Stat_EK",
    Conditions={
      "IS_EUGENE",
    },
    Actions={
      {DoSetInfo, info="{Stat_EK}"},
    },
  },
  {
    Id="Track_Chinese_Simplified",
    Conditions={
      {Any,
      from={{HeaderMatch, header="From", regexp=[=[[\x{4E00}-\x{9FFF}]]=]}},
      subj={{HeaderMatch, header="Subject", regexp=[=[[\x{4E00}-\x{9FFF}]]=]}},
      text={{BodyMatch, where="text", regexp=[=[[\x{4E00}-\x{9FFF}]]=]}},
      headers_charset={"HEADERS_CHARSET_CN"},
    },
    },
    Actions={
      {DoSetInfo, info="{Track_Chinese_Simplified}"},
    },
  },
  {
    Id="Track_Korean",
    Conditions={
      {Any,
      from={{HeaderMatch, header="From", regexp=[=[[\x{AC00}-\x{D7FF}\x{1100}-\x{11FF}\x{3130}-\x{318F}\x{A960}-\x{A97F}]]=]}},
      subj={{HeaderMatch, header="Subject", regexp=[=[[\x{AC00}-\x{D7FF}\x{1100}-\x{11FF}\x{3130}-\x{318F}\x{A960}-\x{A97F}]]=]}},
      text={{BodyMatch, where="text", regexp=[=[[\x{AC00}-\x{D7FF}\x{1100}-\x{11FF}\x{3130}-\x{318F}\x{A960}-\x{A97F}]]=]}},
      headers_charset={"HEADERS_CHARSET_KR"},
    },
    },
    Actions={
      {DoSetInfo, info="{Track_Korean}"},
    },
  },
  {
    Id="Track_Japanese",
    Conditions={
      {HeaderMatch, header="From", regexp="gmail|googlemail|google", negative=true},
      {Any,
      from={{HeaderMatch, header="From", regexp=[=[[\x{3040}-\x{30FF}]]=]}},
      subj={{HeaderMatch, header="Subject", regexp=[=[[\x{3040}-\x{30FF}]]=]}},
      text={{BodyMatch, where="text", regexp=[=[[\x{3040}-\x{30FF}]]=]}},
      headers_charset={{HeadersList, list="charset_jp"}},
    },
    },
    Actions={
      {DoSetInfo, info="{Track_Japanese}"},
    },
  },
  {
    Id="Track_Thai",
    Conditions={
      {Any,
      from={{HeaderMatch, header="From", regexp=[=[[\x{0E00}-\x{0E7F}]]=]}},
      subj={{HeaderMatch, header="Subject", regexp=[=[[\x{0E00}-\x{0E7F}]]=]}},
      text={{BodyMatch, where="text", regexp=[=[[\x{0E00}-\x{0E7F}]]=]}},
      headers_charset={{HeadersList, list="charset_th"}},
    },
    },
    Actions={
      {DoSetInfo, info="{Track_Thai}"},
    },
  },
  {
    Id="Tracking_KSP_COM_95_2021_IS",
    Conditions={
      {FromDomainDistanceMatched, min=0.95, value="kaspersky.com"},
      {FromList, list="real_kaspersky_domains", negative=true},
      {check.from_domain, list="real_kaspersky_domains_new", negative=true},
    },
    Actions={
      {DoSetInfo, info="{Tracking_KSP_COM_95_2021_IS}"},
    },
  },
  {
    Id="Tracking_KSP_LABS_COM_97_2021_IS",
    Conditions={
      {FromDomainDistanceMatched, min=0.97, value="kaspersky-labs.com"},
      {FromList, list="real_kaspersky_domains", negative=true},
      {check.from_domain, list="real_kaspersky_domains_new", negative=true},
    },
    Actions={
      {DoSetInfo, info="{Tracking_KSP_LABS_COM_97_2021_IS}"},
    },
  },
  {
    Id="Tracking_KSP_94_2021_IS",
    Conditions={
      {FromOrganizationDistanceMatched, min=0.94, value="kaspersky"},
      {FromList, list="real_kaspersky_domains", negative=true},
      {check.from_domain, list="real_kaspersky_domains_new", negative=true},
    },
    Actions={
      {DoSetInfo, info="{Tracking_KSP_94_2021_IS}"},
    },
  },
  {
    Id="Tracking_KSP_LABS_96_2021_IS",
    Conditions={
      {FromOrganizationDistanceMatched, min=0.96, value="kaspersky-labs"},
      {FromList, list="real_kaspersky_domains", negative=true},
      {check.from_domain, list="real_kaspersky_domains_new", negative=true},
    },
    Actions={
      {DoSetInfo, info="{Tracking_KSP_LABS_96_2021_IS}"},
    },
  },
  {
    Id="Tracking_KSP_COM_TEST",
    Conditions={
      {FromDomainDistanceMatched, min=0.87, value="kaspersky.com"},
      {FromList, list="real_kaspersky_domains", negative=true},
      {check.from_domain, list="real_kaspersky_domains_new", negative=true},
    },
    Actions={
      {DoSetInfo, info="{Tracking_KSP_COM_TEST}"},
    },
  },
  {
    Id="Tracking_KSP_LABS_COM_TEST",
    Conditions={
      {FromDomainDistanceMatched, min=0.85, value="kaspersky-labs.com"},
      {FromList, list="real_kaspersky_domains", negative=true},
      {check.from_domain, list="real_kaspersky_domains_new", negative=true},
    },
    Actions={
      {DoSetInfo, info="{Tracking_KSP_LABS_COM_TEST}"},
    },
  },
  {
    Id="Tracking_KSP_TEST",
    Conditions={
      {FromOrganizationDistanceMatched, min=0.86, value="kaspersky"},
      {FromList, list="real_kaspersky_domains", negative=true},
      {check.from_domain, list="real_kaspersky_domains_new", negative=true},
    },
    Actions={
      {DoSetInfo, info="{Tracking_KSP_TEST}"},
    },
  },
  {
    Id="Tracking_KSP_LABS_TEST",
    Conditions={
      {FromOrganizationDistanceMatched, min=0.84, value="kaspersky-labs"},
      {FromList, list="real_kaspersky_domains", negative=true},
      {check.from_domain, list="real_kaspersky_domains_new", negative=true},
      {Exception, header="From", regexp=[=[[@.]kassy\.agency\b]=]},
    },
    Actions={
      {DoSetInfo, info="{Tracking_KSP_LABS_TEST}"},
    },
  },
  {
    Id="Tracking_KSP_ALERT",
    Conditions={
      {Any,
      to1={{HeaderMatch, header="To", regexp=[[(?i)@kaspersky\.]]}},
      to2={{check.rcpts_to_second_level_domains, hash="6f0c9e8027ef9720f9caedaef4e200b5"}},
      rec1={{check.received_for_second_level_domains, hash="6f0c9e8027ef9720f9caedaef4e200b5"}},
      rec2={{check.received_by_second_level_domains, hash="6f0c9e8027ef9720f9caedaef4e200b5"}},
    },
      {Any,
      k={{FromOrganizationDistanceMatched, min=0.86, value="kaspersky"}},
      kc={{FromDomainDistanceMatched, min=0.87, value="kaspersky.com"}},
      kl={{FromOrganizationDistanceMatched, min=0.84, value="kaspersky-labs"}},
      klc={{FromDomainDistanceMatched, min=0.85, value="kaspersky-labs.com"}},
    },
      {FromList, list="real_kaspersky_domains", negative=true},
      {check.from_domain, list="real_kaspersky_domains_new", negative=true},
      {HeaderMatch, header="From", regexp=[=[[@.](?:kasperskypartners\.com|kaspersky-events\.com|ariba\.com|successfactors\.com|kaspersky-labs\.com|kasperskylab\.freshdesk\.com|salesforce\.com|avp\.ru|k-asap\.com)]=], negative=true},
      {Exception, header="From", regexp=[[(?i)[@.]kasperskyclub\.ru(?:>|\s*+$)]]},
      {Exception, header="From", regexp=[[(?i)[@.]kaspersky-tw\.com(?:>|\s*+$)]]},
      {Exception, header="From", regexp=[[(?i)[@.]kaspersky-xtraining\.com(?:>|\s*+$)]]},
      {Exception, header="From", regexp=[[(?i)[@.]kaspersky-market\.ru(?:>|\s*+$)]]},
      {Exception, header="From", regexp=[[(?i)[@.]zendesk\.com(?:>|\s*+$)]]},
      {Exception, header="From", regexp=[[(?i)[@.]kaspersky-greece\.com(?:>|\s*+$)]]},
      {Exception, header="From", regexp=[[(?i)[@.]kfp-kaspersky\.com(?:>|\s*+$)]]},
      {Exception, header="From", regexp=[[(?i)[@.]onmicrosoft\.com(?:>|\s*+$)]]},
      {Exception, header="From", regexp=[[(?i)[@.]kasperskylab\.nl(?:>|\s*+$)]]},
      {Exception, header="From", regexp=[[(?i)[@.]kasperskyitaly\.it(?:>|\s*+$)]]},
      {Exception, header="From", regexp=[[(?i)[@.]kasperskyxtraining\.com(?:>|\s*+$)]]},
      {Exception, header="From", regexp=[[(?i)[@.]kasperskyAPAC\.com(?:>|\s*+$)]]},
      {Exception, header="From", regexp=[[(?i)[@.]kasperskyclubru\.smweb\.tech(?:>|\s*+$)]]},
      {Exception, header="From", regexp=[[(?i)[@.]atlassian\.net(?:>|\s*+$)]]},
      {Exception, header="From", regexp=[[(?i)[@.]kaspersky-apc\.com(?:>|\s*+$)]]},
      {Exception, header="From", regexp=[[(?i)[@.]HQIMFSUPPORT\.imf\.kaspersky\.net(?:>|\s*+$)]]},
      {Exception, header="From", regexp=[[(?i)[@.]sales-kaspersky\.com(?:>|\s*+$)]]},
      {Exception, header="From", regexp=[[(?i)[@.]kasperskybrandprotection\.com(?:>|\s*+$)]]},
      {Exception, header="From", regexp=[[(?i)[@.]kaspersky-gift\.com(?:>|\s*+$)]]},
      {Exception, header="From", regexp=[[(?i)[@.]kasperskymy\.com(?:>|\s*+$)]]},
      {Exception, header="From", regexp=[[(?i)[@.]kaspersky-security\.ru(?:>|\s*+$)]]},
      {Exception, header="From", regexp=[[(?i)[@.]kasperskyos-day2020\.online(?:>|\s*+$)]]},
      {Exception, header="From", regexp=[[(?i)[@.]kaskey\.co(?:>|\s*+$)]]},
      {Exception, header="From", regexp=[[(?i)\bkaspersky\.com\W*$]]},
      {Exception, header="From", regexp=[[(?i)[@.]kares\.com(?:>|\s*+$)]]},
      {Exception, header="From", regexp=[[(?i)[@.]kaspersky-dach\.de(?:>|\s*+$)]]},
      {Exception, header="From", regexp=[[(?i)[@.]store-kaspersky\.ru(?:>|\s*+$)]]},
      {Exception, header="From", regexp=[[(?i)[@.]kassy\.agency(?:>|\s*+$)]]},
      {Exception, header="From", regexp=[[(?i)[@.]kalser\.com(?:>|\s*+$)]]},
      {Exception, header="From", regexp=[[(?i)[@.]kaspersky\.marketing-copilot\.com(?:>|\s*+$)]]},
      {check.from_domain, regexp=[[(?i)^kaspersky\.com$]], negative=true},
    },
    Actions={
      {DoSetInfo, info="{Tracking_KSP_ALERT}"},
    },
  },
  {
    Id="Tracking_attach_html",
    Conditions={
      "ATTACHMENT_HTML_FILE",
    },
    Actions={
      {DoSetInfo, info="{Tracking_attach_html}"},
    },
  },
  {
    Id="Tracking_white_sender_ip",
    Conditions={
      {check.raw_reputation_lists, value="white_ips"},
    },
    Actions={
      {DoSetInfo, info="{Tracking_white_sender_ip}"},
    },
  },
  {
    Id="Tracking_white_helo",
    Conditions={
      {check.raw_reputation_lists, value="white_domains"},
    },
    Actions={
      {DoSetInfo, info="{Tracking_white_helo}"},
    },
  },
  {
    Id="Tracking_not_seen_urls_domains",
    Conditions={
      {check.reputation_lists, value="eternal_quarantine_domain"},
      {check.reputation_lists, value="not_seen_urls_domains"},
      {BodyMatch, where="urls", regexp="[А-ЯЁа-яё]", negative=true},
      {check.pdf_urls, count=true, value=0},
    },
    Actions={
      {DoSetInfo, info="{Tracking_not_seen_urls_domains}"},
    },
  },
  {
    Id="Tracking_from_anomaly",
    Conditions={
      {Any,
      diff={{HeaderMatch, header="From", regexp=[[\S]]},{HeaderMatch, header="From", regexp=[[@[А-ЯЁа-яёA-Za-z\d_.-]++>?\s*+$]], negative=true}},
      multi={{HeaderMatch, header="From", regexp=[[(?:^\s*+|<)[\w.-]++@[\w.-]++>?,[^@]++@\w]]}},
      space={{HeaderMatch, header="From", regexp=[[@[А-ЯЁа-яёA-Za-z\d_.-]*+\s++[А-ЯЁа-яёA-Za-z\d_.-][^@]*$]]}},
      brackets={{HeaderMatch, header="From", regexp=[=[<[^@]++@[А-ЯЁа-яё\w-]*+[^А-ЯЁа-яё\w".>-]]=]}},
      before_at={{HeaderMatch, header="From", regexp=[[<[А-ЯЁа-яё\w-]*+[^А-ЯЁа-яё\w".@-][^@]++@]]}},
      no_brackets={{HeaderMatch, header="From", regexp=[[^\s*+[^<@\s]++@[А-ЯЁа-яёA-Za-z\d.-]*+[^А-ЯЁа-яёA-Za-z\d"\s<>.-][^\s]*+\s*+$]]}},
    },
    },
    Actions={
      {DoSetInfo, info="{from_anomaly}"},
      {DoSetCategoryInfo, category="from_anomaly"},
    },
  },
  {
    Id="Tracking_not_normal_from",
    Conditions={
      {HeaderMatch, header="From", regexp=[[(?:^\s*+|<)[А-ЯЁа-яё\w.-]++@[А-ЯЁа-яё\w.-]++>?\s*+$]], negative=true},
    },
    Actions={
      {DoSetInfo, info="{Tracking_not_normal_from}"},
    },
  },
  {
    Id="Tracking_invalid_header",
    Conditions={
      {BodyMatch, where="headers", regexp=[=[\n\S[^:\r\n]*+[\r\n]]=]},
    },
    Actions={
      {DoSetInfo, info="{Tracking_invalid_header}"},
    },
  },
  {
    Id="Tracking_wrong_boundary_position",
    Conditions={
      {BodyMatch, where="headers", regexp=[=[\n--[^:\r\n]++[\r\n]]=]},
    },
    Actions={
      {DoSetInfo, info="{Tracking_wrong_boundary_position}"},
    },
  },
  {
    Id="Tracking_toh50",
    Conditions={
      {HasHeader, header="To"},
      {HeaderMatch, header="To", regexp="(?:[^@]+@){50}"},
      {HeaderMatch, header="To", regexp="(?:[^@]+@){100}", negative=true},
    },
    Actions={
      {DoSetInfo, info="{Tracking_toh50}"},
    },
  },
  {
    Id="Tracking_toh100",
    Conditions={
      {HasHeader, header="To"},
      {HeaderMatch, header="To", regexp="(?:[^@]+@){100}"},
      {HeaderMatch, header="To", regexp="(?:[^@]+@){500}", negative=true},
    },
    Actions={
      {DoSetInfo, info="{Tracking_toh100}"},
    },
  },
  {
    Id="Tracking_toh500",
    Conditions={
      {HasHeader, header="To"},
      {HeaderMatch, header="To", regexp="(?:[^@]+@){500}"},
      {HeaderMatch, header="To", regexp="(?:[^@]+@){1500}", negative=true},
    },
    Actions={
      {DoSetInfo, info="{Tracking_toh500}"},
    },
  },
  {
    Id="Tracking_toh1500",
    Conditions={
      {HasHeader, header="To"},
      {HeaderMatch, header="To", regexp="(?:[^@]+@){1500}"},
    },
    Actions={
      {DoSetInfo, info="{Tracking_toh1500}"},
    },
  },
  {
    Id="Tracking_xmsgid",
    Conditions={
      {HeaderMatch, header="X-Message-ID", regexp=[[^\s*\w++\s*$]]},
      {HasHeader, header="Form-Sub"},
      {HasHeader, header="X-EMarSys-Identify"},
    },
    Actions={
      {DoSetInfo, info="{Tracking_xmsgid}"},
    },
  },
  {
    Id="Tracking_white_kas_alert",
    Conditions={
      {check.body_size, max=100000},
      {check.smtp_from_domain, value="kaspersky.com"},
      {HeaderMatch, header="Subject", regexp="Kaspersky Security for Microsoft Office 365: Security alert"},
    },
    Actions={
      {DoSetInfo, info="{Tracking_white_kas_alert}"},
    },
  },
  {
    Id="Tracking_white_smtp_kc",
    Conditions={
      {check.smtp_from_domain, list="mail_kc_notspam"},
    },
    Actions={
      {DoSetInfo, info="{Tracking_white_smtp_kc}"},
    },
  },
  {
    Id="Tracking_test_helo_temp",
    Conditions={
      {check.helo_second_level_domain, value="thesparklebar.com"},
      {check.helo, value="zf.thesparklebar.com"},
    },
    Actions={
      {DoSetInfo, info="{Tracking_test_helo_temp}"},
    },
  },
  {
    Id="Tracking_inreply_wo_references",
    Conditions={
      {HasHeader, header="In-Reply-To"},
      {HeaderMatch, header="In-Reply-To", regexp=[[^\s*$]], negative=true},
      {HasHeader, header="References", negative=true},
    },
    Actions={
    },
  },
  {
    Id="Tracking_References_same_msgids",
    Conditions={
      {HasHeader, header="From"},
      {HasHeader, header="To"},
      {HasHeader, header="In-Reply-To"},
      {HasHeader, header="References"},
      {HeaderMatch, header="In-Reply-To", regexp=[[^\s*$]], negative=true},
      {check.msgid_second_level_domain, value=emlvalue.from_second_level_domain},
      {check.from_second_level_domain, value=emlvalue.to_second_level_domain, negative=true},
      {FromList, list="mail_free_hosting", negative=true},
      {Any,
      seq1={{BodyMatch, where="headers", regexp=[=[[\r\n]From:[^@]++@([\w.-]++)(?:[^\r\n]*+[\r\n]++)*In-Reply-To:[^@]++@\1]=]}},
      seq2={{BodyMatch, where="headers", regexp=[=[[\r\n]In-Reply-To:[^@]++@([\w.-]++)(?:[^\r\n]*+[\r\n]++)*From:[^@]++@\1]=]}},
    },
      {Any,
      seq1={{BodyMatch, where="headers", regexp=[=[[\r\n]In-Reply-To:[^@]++@([\w.-]++)(?:[^\r\n]*+[\r\n]++)*References:[^@]++@\1]=]}},
      seq2={{BodyMatch, where="headers", regexp=[=[[\r\n]References:[^@]++@([\w.-]++)(?:[^\r\n]*+[\r\n]++)*In-Reply-To:[^@]++@\1]=]}},
    },
      {HeaderMatch, header="References", regexp=[[^\s*+<[^@]++@([\w.-]++)>\s*+<[^@]++@\1>\s*+<[^@]++@\1>]]},
    },
    Actions={
    },
  },
  {
    Id="Tracking_References_header_contains_1_msgid",
    Conditions={
      {HasHeader, header="In-Reply-To"},
      {HeaderMatch, header="In-Reply-To", regexp=[[^\s*$]], negative=true},
      {HasHeader, header="References"},
      {HeaderMatch, header="References", regexp="(?:[^@]+@){1}"},
      {HeaderMatch, header="References", regexp="(?:[^@]+@){2}", negative=true},
    },
    Actions={
    },
  },
  {
    Id="Tracking_References_header_contains_several_msgids",
    Conditions={
      {HasHeader, header="In-Reply-To"},
      {HeaderMatch, header="In-Reply-To", regexp=[[^\s*$]], negative=true},
      {HasHeader, header="References"},
      {HeaderMatch, header="References", regexp="(?:[^@]+@){2}"},
      {HeaderMatch, header="References", regexp="(?:[^@]+@){10}", negative=true},
    },
    Actions={
    },
  },
  {
    Id="Tracking_References_header_contains_10_or_more_msgids",
    Conditions={
      {HasHeader, header="In-Reply-To"},
      {HeaderMatch, header="In-Reply-To", regexp=[[^\s*$]], negative=true},
      {HasHeader, header="References"},
      {HeaderMatch, header="References", regexp="(?:[^@]+@){10}"},
    },
    Actions={
    },
  },
  {
    Id="Tracking_msgid_domain_matches_inreply_domain",
    Conditions={
      {HasHeader, header="From"},
      {HasHeader, header="To"},
      {HasHeader, header="In-Reply-To"},
      {HasHeader, header="Message-Id"},
      {Any,
      from1={{check.from_second_level_domain, value=emlvalue.to_second_level_domain, negative=true},{FromList, list="mail_free_hosting", negative=true}},
      from2={"HEADERS_FROM_MATCHES_TO"},
    },
      {Any,
      seq1={{BodyMatch, where="headers", regexp=[=[[\r\n]Message-ID:[^@]++@([\w.-]++)(?:[^\r\n]*+[\r\n]++)*In-Reply-To:[^@]++@\1]=]}},
      seq2={{BodyMatch, where="headers", regexp=[=[[\r\n]In-Reply-To:[^@]++@([\w.-]++)(?:[^\r\n]*+[\r\n]++)*Message-ID:[^@]++@\1]=]}},
    },
    },
    Actions={
    },
  },
  {
    Id="Tracking_mv_test2",
    Conditions={
      {HeaderMatch, header="DKIM-Signature", regexp=[[^(?:[^\n;]++;)+\sh=(?:[\w-]++:)++\s]]},
      {HeaderMatch, header="DKIM-Signature", regexp=[[^(?:[^\n;]++;)+\ss=([a-z]+); d=[a-z-]*\1[a-z-]*\.]]},
      {HeaderMatch, header="DKIM-Signature", regexp=[[^(?:[^\n;]++;)+\ss=([a-z]+); d=\1\.]], negative=true},
      {HeaderMatch, header="DKIM-Signature", regexp="s=msgf;", negative=true},
      {check.msgid_domain, regexp="msgpanel", negative=true},
    },
    Actions={
      {DoSetInfo, info="{Tracking_mv_test2}"},
    },
  },
  {
    Id="Tracking_mv_test3",
    Conditions={
      {check.uniq_non_av_urls, max=4, min=1},
      {HeaderMatch, header="DKIM-Signature", regexp="s=[A-Za-z0-9]++;"},
      {HeaderMatch, header="DKIM-Signature", regexp=[[s=\d++;]], negative=true},
      {HeaderMatch, header="DKIM-Signature", regexp=[[d=([A-Za-z0-9]+)\.[^;]++; s=\1;]], negative=true},
      {HeaderMatch, header="DKIM-Signature", regexp=[[s=([A-Za-z0-9]+); d=\1\.]], negative=true},
      {HeaderMatch, header="DKIM-Signature", regexp="s=[^;]*(?:dkim|mail|smtp|default|mx|relay|site|cp|isp|newownms|getcource)[^;]*;", negative=true},
      {Any,
      var1={{CommentsTextMatch, regexp="[Оо]сновн|[Дд]ополнительн|[Пп]риемущ|[Пп]одвал|[Пп]риветств|[Аа]кцент|[Фф]утер|[Оо]собен|[Кк]лючев|[Гг]лавн"},{check.comments_text_count, min=4}},
      var2={{check.body_size, max=150000},{check.tags_count, "table", min=5},{BodyMatch, where="raw_content", regexp=[[<meta charset="utf-8">]]},{BodyMatch, where="raw_content", regexp=[[</table>[\n\s\r]*+</td>[\n\s\r]*+</tr>[\n\s\r]*+</table>]]}},
    },
    },
    Actions={
      {DoSetInfo, info="{Tracking_mv_test3}"},
    },
  },
  {
    Id="Tracking_white_unionb",
    Conditions={
      "FROM_MAIL_FREE_HOSTING",
      "REPLY_TO_MISSED",
      {check.to_second_level_domain, hash="1a7d9d2a9a5601a2dc96f792ede0c6a7"},
    },
    Actions={
      {DoSetInfo, info="{Tracking_white_unionb}"},
    },
  },
  {
    Id="Tracking_white_kas_notif1",
    Conditions={
      {check.body_size, max=100000},
      {check.smtp_from_domain, value="kaspersky.com"},
      {HeaderMatch, header="Subject", regexp=[[(?:^|\])\s*+Запрос зарегистрирован]]},
    },
    Actions={
      {DoSetInfo, info="{Tracking_white_kas_notif1}"},
    },
  },
  {
    Id="Tracking_white_kas_notif2",
    Conditions={
      {check.from_domain, value="KSMG-01"},
      {check.msgid_domain, value="journal.report.generator"},
      {HeaderMatch, header="Subject", regexp=[[(?:^|\])\s*+Kaspersky Secure Mail Gateway. Scan status notification]]},
    },
    Actions={
      {DoSetInfo, info="{Tracking_white_kas_notif2}"},
    },
  },
  {
    Id="Tracking_sa_sem",
    Conditions={
      {check.uniq_non_av_urls, max=10},
      "CONTENT_MIXED_OR_RELATED",
      "HEADERS_FROM_MATCHES_TO",
      "HEADERS_NOT_LIST",
      "MSGID_OE",
      "REPLY_TO_MISSED",
      {HeaderMatch, header="X-Mailer", regexp=[[\bMicrosoft Outlook 14\.0\b]]},
      {HasHeader, header="X-Get-Message-Sender-Via"},
      {HasHeader, header="X-Source"},
      {Any,
      var1={{HeaderMatch, header="X-Source", regexp=[[^\s*+$]]}},
      var2={{HeaderMatch, header="X-Get-Message-Sender-Via", regexp=[[^\s*+(?:[a-z]++-)?\d++\.]]}},
    },
    },
    Actions={
      {DoSetInfo, info="{Tracking_sa_sem}"},
    },
  },
  {
    Id="Tracking_white_kas_notif3",
    Conditions={
      {check.from, value="mail_techcfrinfra@kaspersky.com"},
      {check.msgid_domain, value="sget50.avp.ru"},
      {HeaderMatch, header="Subject", regexp=[[(?:^|\])\s*+ElastAlert]]},
    },
    Actions={
      {DoSetInfo, info="{Tracking_white_kas_notif3}"},
    },
  },
  {
    Id="Tracking_white_phish_unionb",
    Conditions={
      {check.to_second_level_domain, hash="1a7d9d2a9a5601a2dc96f792ede0c6a7"},
      {Any,
      var1={{CategoryMatch, category="Content/Phishing_test"}},
      var2={{CategoryMatch, category="Test/Prob_phish"}},
      var3={"CATEGORY_EMAIL_NOTIFICATION"},
    },
    },
    Actions={
      {DoSetInfo, info="{Tracking_white_phish_unionb}"},
    },
  },
  {
    Id="Tracking_msgid_inbound",
    Conditions={
      {HeaderMatch, header="message-id", regexp=[[-inbound(?:go)?\d+@|\.sc[\d-]++api\d++@]]},
    },
    Actions={
    },
  },
  {
    Id="Tracking_ct1",
    Conditions={
      {HasHeader, header="Content-Type", negative=true},
      {Any,
      var1={{BodyMatch, where="headers", regexp="(?mi)^.*Content-Type.*multipart.*boundary.*$"}},
      var2={{BodyMatch, where="headers", regexp=[[(?mi)^[\W_]*Content-Type[\W_]*:]]}},
      var3={{BodyMatch, where="headers", regexp="Content-Type:"}},
    },
    },
    Actions={
    },
  },
  {
    Id="Tracking_ct2",
    Conditions={
      {HeaderMatch, header="Content-Type", regexp="(?i)boundary"},
      {Any,
      var1={{check.att_number, value=0}},
      var2={{AttachmentHeaderMatch, header="Content-Type", regexp=".", negative=true}},
    },
    },
    Actions={
    },
  },
  {
    Id="Tracking_ct3",
    Conditions={
      {HasHeader, header="Content-Type", negative=true},
      {BodyMatch, where="headers", regexp="(?mi)^.*Content-Type.*multipart.*boundary.*$"},
      {Any,
      var1={{BodyMatch, where="raw_content", regexp=[[(?mi)^--[^\s]++$]]}},
      var2={{BodyMatch, where="body", regexp=[[(?mi)^--[^\s]++$]]}},
    },
    },
    Actions={
    },
  },
  {
    Id="Tracking_ct4",
    Conditions={
      {HeaderMatch, header="Content-Type", regexp="(?i)boundary"},
      {Any,
      var1={{check.att_number, value=0}},
      var2={{AttachmentHeaderMatch, header="Content-Type", regexp=".", negative=true}},
    },
      {BodyMatch, where="headers", regexp=[[(?mi)^\s*boundary\*[01]\*\s*=.+$|^Content-Type:.*boundary\*0\*\s*=]], negative=true},
      {HeaderMatch, header="Content-Type", regexp=[[^\s*+multipart/report;\s*report-type=delivery-status;\s*boundary="[\w./-]{100,}"\s*+$]], negative=true},
      {Any,
      var1={{BodyMatch, where="raw_content", regexp=[[(?mi)^--[^\s]++$]]}},
      var2={{BodyMatch, where="body", regexp=[[(?mi)^--[^\s]++$]]}},
    },
    },
    Actions={
    },
  },
  {
    Id="Tracking_QR_BLOCKS",
    Conditions={
      {check.body_size, max=500000, min=100},
      {check.text_size, max=25000, min=100},
      {check.uniq_non_av_urls, max=25},
      {BodyMatch, where="text", regexp=[[(?:[\x{2580}\x{2584}\x{2588}\x{258C}\x{2590}]+\s{1,3}){100}]]},
    },
    Actions={
      {DoSetInfo, info="qr code made from utf symbols"},
      {DoSetInfo, info="{Tracking_QR_BLOCKS}"},
    },
  },
  {
    Id="Tracking_dmesp",
    Conditions={
      {HeaderMatch, header="Message-Id", regexp=[[<[a-f\d]{8}-[a-f\d]{4}-[a-f\d]{4}@[a-f\d]{4}-[a-f\d]{12}>]]},
      {HeaderMatch, header="Received", regexp=[[\bdashasender\.ru\b]], full_received=true},
    },
    Actions={
      {DoSetInfo, info="{Tracking_dmesp}"},
    },
  },
  {
    Id="Tracking_sig_jp_ph",
    Conditions={
      {HeaderMatch, header="DKIM-Signature", regexp=[[h=from\s++:\s++to\s++:\s++subject\s++:\s++date\s++:\s++message-id;\s++bh=]]},
    },
    Actions={
    },
  },
  {
    Id="Tracking_dkim_h_with_spaces",
    Conditions={
      {HeaderMatch, header="DKIM-Signature", regexp=[[h=(?:[a-z-]++\s++:\s++){1,15}[a-z-]++;\s++bh=]]},
      {HeaderMatch, header="DKIM-Signature", regexp=[[h=from\s++:\s++to\s++:\s++subject\s++:\s++date\s++:\s++message-id;\s++bh=]], negative=true},
    },
    Actions={
    },
  },
  {
    Id="Tracking_mfdm",
    Conditions={
      {MaxFromDistanceMatched, min=0.85},
    },
    Actions={
      {DoSetInfo, info="{Tracking_mfdm}"},
    },
  },
  {
    Id="Tracking_mtdm",
    Conditions={
      {MaxToDistanceMatched, min=0.85},
    },
    Actions={
      {DoSetInfo, info="{Tracking_mtdm}"},
    },
  },
  {
    Id="Tracking_nexo_gmail",
    Conditions={
      {HeaderMatch, header="List-Unsubscribe", regexp=[[\.nexo-global\.net/unsubscribe\?]]},
      {check.msgid_domain, value="mail.gmail.com"},
    },
    Actions={
      {DoSetInfo, info="{Tracking_nexo_gmail}"},
    },
  },
  {
    Id="Tracking_RLO_symbol",
    Conditions={
      {HasHeader, header="From"},
      {Any,
      from={{HeaderMatch, header="From", regexp=[[\x{202E}]]}},
      subj={{HeaderMatch, header="Subject", regexp=[[\x{202E}]]}},
      text={{BodyMatch, where="text", regexp=[[\x{202E}]]},{BodyMatch, where="text", regexp=[=[[\x{0600}-\x{06FF}\x{0750}-\x{077F}\x{08A0}-\x{08FF}\x{FB50}-\x{FDFF}\x{FE70}-\x{FEFF}\x{0590}-\x{05FF}]]=], negative=true},{BodyMatch, where="text", regexp=[=[[\x{AC00}-\x{D7FF}\x{1100}-\x{11FF}\x{3130}-\x{318F}\x{A960}-\x{A97F}]]=], negative=true}},
    },
    },
    Actions={
    },
  },
  {
    Id="Tracking_from_ZWNJ",
    Conditions={
      {HasHeader, header="From"},
      {HeaderMatch, header="From", regexp=[=[(?i)[\x{200b}-\x{200e}\x{00ad}]]=]},
    },
    Actions={
    },
  },
  {
    Id="Tracking_ggroup_seo",
    Conditions={
      {check.body_size, max=500000, min=500},
      {check.text_size, max=25000, min=100},
      {HasHeader, header="List-Help"},
      {HasHeader, header="List-Unsubscribe"},
      {HeaderMatch, header="List-Unsubscribe", regexp=[[<mailto:googlegroups-manage[^@>]++@googlegroups\.com>]]},
      {Any,
      var1={{HeaderMatch, header="From", regexp=[[(?i)(?:\bseo\b|\b(?:web[._-]?)?site\b|\bsite[._-]?web\b|\brank(?:s|ings?)?\b|\bmarketing\b|\bdigital\b)]]},{BodyMatch, where="headers", regexp=[[(?i)[\r\n]From:\s*+"?[^@]++@([\w.-]++)(?:[^\r\n]*+[\r\n]++)*List-Help:\s*+<http[^>]++>,[\r\n\s]++<mailto:[^@>]++@\1>]]}},
      var2={{HeaderMatch, header="To", regexp=[[(?i)(?:\bseo\b|\b(?:web[._-]?)?site\b|\bsite[._-]?web\b|\brank(?:s|ings?)?\b|\bmarketing\b|\bdigital\b)]]},{BodyMatch, where="headers", regexp=[[(?i)[\r\n]To:\s*+"?[^@]++@([\w.-]++)(?:[^\r\n]*+[\r\n]++)*List-Help:\s*+<http[^>]++>,[\r\n\s]++<mailto:[^@>]++@\1>]]}},
    },
    },
    Actions={
    },
  },
  {
    Id="Tracking_bec_wapp",
    Conditions={
      {check.msg_urls, value=0},
      {check.text_size, max=1000},
      {check.from_domain, value="gmail.com"},
      "HEADERS_NOT_IN_REPLY",
      "HEADERS_NOT_LIST",
      {HeaderMatch, header="Subject", regexp=[[^\s*[A-Z]\w++\s++[A-Z]\w++\s*$]]},
      {HeaderMatch, header="From", regexp=[[(?i)\b202\d\b.*<]]},
      {BodyMatch, where="text", regexp="(?i)WhatsApp"},
    },
    Actions={
      {DoSetInfo, info="{Tracking_bec_wapp}"},
    },
  },
  {
    Id="Tracking_phish_jp_sender_pattern",
    Conditions={
      {check.from, regexp=[[\s*+[\w-]++@[\w-]++\.[^.]++\.]]},
      {check.from, regexp=[[\s*+([\w-]++)@\1\.[^.]++\.]], negative=true},
      {check.smtp_from, regexp=[[\s*+([\w-]++)@\1\.[^.]++\.]]},
      {check.smtp_from_second_level_domain, value=emlvalue.from_second_level_domain, caseless=true},
      {HasHeader, header="Sender"},
      {HeaderMatch, header="Sender", regexp=[[\s*+([\w-]++)@\1\.[^.]++\.]]},
      {HasHeader, header="DKIM-Signature"},
    },
    Actions={
    },
  },
  {
    Id="Tracking_from_domain_rfc5322",
    Conditions={
      {Any,
      case1={{check.from_domain_rfc5322, regexp="^$"},{check.from_domain, regexp="^.++$"}},
      case2={{check.from_domain_rfc5322, regexp="^.++$"},{check.from_domain, regexp="^$"}},
    },
    },
    Actions={
      {DoSetInfo, info="{Tracking_from_domain_rfc5322}"},
    },
  },
  {
    Id="Macro_TEMPLATE_SMARTLEAD_MARKETER_PATTERN",
    Conditions={
      "TEMPLATE_SMARTLEAD_MARKETER_PATTERN",
    },
    Actions={
    },
  },
  {
    Id="Tracking_anomaly_in_sender",
    Conditions={
      {Any,
      multi={{HeaderMatch, header="Sender", regexp=[[(?:^\s*+|<)[\w.-]++@[\w.-]++>?,[^@]++@\w]]}},
      space={{HeaderMatch, header="Sender", regexp=[[(?:^\s*+|<)[^@]++@[А-ЯЁа-яёA-Za-z\d_.-]*+\s++[А-ЯЁа-яёA-Za-z\d_.-][А-ЯЁа-яёA-Za-z\d\s_.-]*+>?\s*+$]]}},
      brackets={{HeaderMatch, header="Sender", regexp=[=[<[^@]++@[А-ЯЁа-яёA-Za-z\d-]*+[^А-ЯЁа-яёA-Za-z\d".>-]]=]}},
      no_brackets={{HeaderMatch, header="Sender", regexp=[[^\s*+[^<@\s]++@[А-ЯЁа-яёA-Za-z\d.-]*+[^А-ЯЁа-яёA-Za-z\d"\s<>.-][^\s]*+\s*+$]]}},
    },
    },
    Actions={
      {DoSetInfo, info="{Tracking_anomaly_in_sender}"},
    },
  },
  {
    Id="Macro_CONTENT_TYPE_BOUNDARY_NODEMAILER",
    Conditions={
      "CONTENT_TYPE_BOUNDARY_NODEMAILER",
    },
    Actions={
    },
  },
  {
    Id="Macro_HEADERS_DOMAIN_FROM_NOT_MATCHES_SMTP",
    Conditions={
      "HEADERS_DOMAIN_FROM_NOT_MATCHES_SMTP",
    },
    Actions={
    },
  },
  {
    Id="Macro_ATTACHMENT_ARCHIVED_ZIP_FILE",
    Conditions={
      "ATTACHMENT_ARCHIVED_ZIP_FILE",
    },
    Actions={
    },
  },
  {
    Id="Macro_ATTACHMENT_EXECUTABLE_FILE_IN_ARCHIVE",
    Conditions={
      "ATTACHMENT_EXECUTABLE_FILE_IN_ARCHIVE",
    },
    Actions={
    },
  },
  {
    Id="Macro_ATTACHMENT_EXECUTABLE_FILE_WO_ARCHIVE",
    Conditions={
      "ATTACHMENT_EXECUTABLE_FILE_WO_ARCHIVE",
    },
    Actions={
    },
  },
  {
    Id="Macro_ATTACHMENT_HTML_FILE",
    Conditions={
      "ATTACHMENT_HTML_FILE",
    },
    Actions={
    },
  },
  {
    Id="Macro_ATTACHMENT_IMAGE_TYPE",
    Conditions={
      "ATTACHMENT_IMAGE_TYPE",
    },
    Actions={
    },
  },
  {
    Id="Macro_ATTACHMENT_MACRO_DOC",
    Conditions={
      "ATTACHMENT_MACRO_DOC",
    },
    Actions={
    },
  },
  {
    Id="Macro_ATTACHMENT_MSDOS",
    Conditions={
      "ATTACHMENT_MSDOS",
    },
    Actions={
    },
  },
  {
    Id="Macro_ATTACHMENT_MSWORD",
    Conditions={
      "ATTACHMENT_MSWORD",
    },
    Actions={
    },
  },
  {
    Id="Macro_ATTACHMENT_OCTET_STREAM",
    Conditions={
      "ATTACHMENT_OCTET_STREAM",
    },
    Actions={
    },
  },
  {
    Id="Macro_ATTACHMENT_PDF",
    Conditions={
      "ATTACHMENT_PDF",
    },
    Actions={
    },
  },
  {
    Id="Macro_ATTACHMENT_PDF_WITH_URL",
    Conditions={
      "ATTACHMENT_PDF_WITH_URL",
    },
    Actions={
    },
  },
  {
    Id="Macro_ATTACHMENT_TXT_FILE",
    Conditions={
      "ATTACHMENT_TXT_FILE",
    },
    Actions={
    },
  },
  {
    Id="Macro_ATTACHMENT_DELETED_VIRUS",
    Conditions={
      "ATTACHMENT_DELETED_VIRUS",
    },
    Actions={
    },
  },
  {
    Id="Macro_ATTACHMENT_WEIRD_MSDOS",
    Conditions={
      "ATTACHMENT_WEIRD_MSDOS",
    },
    Actions={
    },
  },
  {
    Id="Macro_ATTACHMENT_WEIRD_MSWORD",
    Conditions={
      "ATTACHMENT_WEIRD_MSWORD",
    },
    Actions={
    },
  },
  {
    Id="Macro_ATTACHMENT_WEIRD_ZIP",
    Conditions={
      "ATTACHMENT_WEIRD_ZIP",
    },
    Actions={
    },
  },
  {
    Id="Macro_BODY_AMSPAM_TEXT_ONLY_URLS",
    Conditions={
      "BODY_AMSPAM_TEXT_ONLY_URLS",
    },
    Actions={
    },
  },
  {
    Id="Macro_BODY_DATA_URI_IMAGE",
    Conditions={
      "BODY_DATA_URI_IMAGE",
    },
    Actions={
    },
  },
  {
    Id="Macro_BODY_DOUBLE_HEAD_TAG",
    Conditions={
      "BODY_DOUBLE_HEAD_TAG",
    },
    Actions={
    },
  },
  {
    Id="Macro_BODY_DOUBLE_HTML_TAG",
    Conditions={
      "BODY_DOUBLE_HTML_TAG",
    },
    Actions={
    },
  },
  {
    Id="Macro_BODY_EMPTY_TITLE_TAG",
    Conditions={
      "BODY_EMPTY_TITLE_TAG",
    },
    Actions={
    },
  },
  {
    Id="Macro_BODY_FAKE_URLS",
    Conditions={
      "BODY_FAKE_URLS",
    },
    Actions={
    },
  },
  {
    Id="Macro_BODY_HASHBUSTING",
    Conditions={
      "BODY_HASHBUSTING",
    },
    Actions={
    },
  },
  {
    Id="Macro_BODY_HTML_INVALID_TAGS_STRONG",
    Conditions={
      "BODY_HTML_INVALID_TAGS_STRONG",
    },
    Actions={
    },
  },
  {
    Id="Macro_BODY_HTML_ONLY_CLOSING_TAG",
    Conditions={
      "BODY_HTML_ONLY_CLOSING_TAG",
    },
    Actions={
    },
  },
  {
    Id="Macro_BODY_HTML_WITH_NO_TAG",
    Conditions={
      "BODY_HTML_WITH_NO_TAG",
    },
    Actions={
    },
  },
  {
    Id="Macro_BODY_HTTP_HTTPS_MISMATCH",
    Conditions={
      "BODY_HTTP_HTTPS_MISMATCH",
    },
    Actions={
    },
  },
  {
    Id="Macro_BODY_INVALID_CENTER_TAG",
    Conditions={
      "BODY_INVALID_CENTER_TAG",
    },
    Actions={
    },
  },
  {
    Id="Macro_BODY_INVALID_DOCTYPE",
    Conditions={
      "BODY_INVALID_DOCTYPE",
    },
    Actions={
    },
  },
  {
    Id="Macro_BODY_LONG_TEXT_IN_STYLE_TAG",
    Conditions={
      "BODY_LONG_TEXT_IN_STYLE_TAG",
    },
    Actions={
    },
  },
  {
    Id="Macro_BODY_MISSING_LINK",
    Conditions={
      "BODY_MISSING_LINK",
    },
    Actions={
    },
  },
  {
    Id="Macro_BODY_SUSPICIOUS_STYLE_TAG",
    Conditions={
      "BODY_SUSPICIOUS_STYLE_TAG",
    },
    Actions={
    },
  },
  {
    Id="Macro_BODY_TAG_CENTER_ONE_OF_FIRST",
    Conditions={
      "BODY_TAG_CENTER_ONE_OF_FIRST",
    },
    Actions={
    },
  },
  {
    Id="Macro_BODY_TRASH_AFTER_LAST_TAG",
    Conditions={
      "BODY_TRASH_AFTER_LAST_TAG",
    },
    Actions={
    },
  },
  {
    Id="Macro_BODY_URL_AFTER_LAST_TAG",
    Conditions={
      "BODY_URL_AFTER_LAST_TAG",
    },
    Actions={
    },
  },
  {
    Id="Macro_BODY_WEIRD_WHITE_TEXT",
    Conditions={
      "BODY_WEIRD_WHITE_TEXT",
    },
    Actions={
    },
  },
  {
    Id="Macro_CATEGORY_DRUGS",
    Conditions={
      "CATEGORY_DRUGS",
    },
    Actions={
    },
  },
  {
    Id="Macro_CATEGORY_EMAIL_NOTIFICATION",
    Conditions={
      "CATEGORY_EMAIL_NOTIFICATION",
    },
    Actions={
    },
  },
  {
    Id="Macro_CATEGORY_MONEY_AVG",
    Conditions={
      "CATEGORY_MONEY_AVG",
    },
    Actions={
    },
  },
  {
    Id="Macro_CATEGORY_VOICE_MESSAGE",
    Conditions={
      "CATEGORY_VOICE_MESSAGE",
    },
    Actions={
    },
  },
  {
    Id="Macro_CATEGORY_URLS_AVG_FREE_CLOUD_HOSTING",
    Conditions={
      "CATEGORY_URLS_AVG_FREE_CLOUD_HOSTING",
    },
    Actions={
    },
  },
  {
    Id="Macro_URLS_POP_FREE_CLOUD_HOSTING",
    Conditions={
      "URLS_POP_FREE_CLOUD_HOSTING",
    },
    Actions={
    },
  },
  {
    Id="Macro_CC_CONTAINS_SEVERAL_EMAILS",
    Conditions={
      "CC_CONTAINS_SEVERAL_EMAILS",
    },
    Actions={
    },
  },
  {
    Id="Macro_CC_CONTAINS_5_EMAILS",
    Conditions={
      "CC_CONTAINS_5_EMAILS",
    },
    Actions={
    },
  },
  {
    Id="Macro_CC_CONTAINS_15_EMAILS",
    Conditions={
      "CC_CONTAINS_15_EMAILS",
    },
    Actions={
    },
  },
  {
    Id="Macro_CATEGORY_DATING",
    Conditions={
      "CATEGORY_DATING",
    },
    Actions={
    },
  },
  {
    Id="Macro_CONTENT_ALTERNATIVE",
    Conditions={
      "CONTENT_ALTERNATIVE",
    },
    Actions={
    },
  },
  {
    Id="Macro_CONTENT_HTML",
    Conditions={
      "CONTENT_HTML",
    },
    Actions={
    },
  },
  {
    Id="Macro_CONTENT_HTML_WITHOUT_SEMICOLON",
    Conditions={
      "CONTENT_HTML_WITHOUT_SEMICOLON",
    },
    Actions={
    },
  },
  {
    Id="Macro_CONTENT_MIXED",
    Conditions={
      "CONTENT_MIXED",
    },
    Actions={
    },
  },
  {
    Id="Macro_CONTENT_MIXED_OR_RELATED",
    Conditions={
      "CONTENT_MIXED_OR_RELATED",
    },
    Actions={
    },
  },
  {
    Id="Macro_CONTENT_MULTIPART_WITH_INCORRECT_CTE",
    Conditions={
      "CONTENT_MULTIPART_WITH_INCORRECT_CTE",
    },
    Actions={
    },
  },
  {
    Id="Macro_CONTENT_MULTIPART_WITH_SINGLE_PART",
    Conditions={
      "CONTENT_MULTIPART_WITH_SINGLE_PART",
    },
    Actions={
    },
  },
  {
    Id="Macro_CONTENT_PLAIN",
    Conditions={
      "CONTENT_PLAIN",
    },
    Actions={
    },
  },
  {
    Id="Macro_CONTENT_PLAIN_WITHOUT_SEMICOLON",
    Conditions={
      "CONTENT_PLAIN_WITHOUT_SEMICOLON",
    },
    Actions={
    },
  },
  {
    Id="Macro_CONTENT_RELATED",
    Conditions={
      "CONTENT_RELATED",
    },
    Actions={
    },
  },
  {
    Id="Macro_CONTENT_TEXT_PLAIN_OR_HTML",
    Conditions={
      "CONTENT_TEXT_PLAIN_OR_HTML",
    },
    Actions={
    },
  },
  {
    Id="Macro_CONTENT_TEXT_PLAIN_OR_HTML_WITH_BOUNDARY",
    Conditions={
      "CONTENT_TEXT_PLAIN_OR_HTML_WITH_BOUNDARY",
    },
    Actions={
    },
  },
  {
    Id="Macro_CONTENT_TYPE_BOUNDARY_10_MASH",
    Conditions={
      "CONTENT_TYPE_BOUNDARY_10_MASH",
    },
    Actions={
    },
  },
  {
    Id="Macro_CONTENT_TYPE_BOUNDARY_B1",
    Conditions={
      "CONTENT_TYPE_BOUNDARY_B1",
    },
    Actions={
    },
  },
  {
    Id="Macro_CONTENT_TYPE_BOUNDARY_DIG",
    Conditions={
      "CONTENT_TYPE_BOUNDARY_DIG",
    },
    Actions={
    },
  },
  {
    Id="Macro_CONTENT_TYPE_BOUNDARY_DIG1",
    Conditions={
      "CONTENT_TYPE_BOUNDARY_DIG1",
    },
    Actions={
    },
  },
  {
    Id="Macro_CONTENT_TYPE_BOUNDARY_DIG_5_10",
    Conditions={
      "CONTENT_TYPE_BOUNDARY_DIG_5_10",
    },
    Actions={
    },
  },
  {
    Id="Macro_CONTENT_TYPE_BOUNDARY_DIG_8",
    Conditions={
      "CONTENT_TYPE_BOUNDARY_DIG_8",
    },
    Actions={
    },
  },
  {
    Id="Macro_CONTENT_TYPE_BOUNDARY_DRAGON",
    Conditions={
      "CONTENT_TYPE_BOUNDARY_DRAGON",
    },
    Actions={
    },
  },
  {
    Id="Macro_CONTENT_TYPE_BOUNDARY_EQ_LOW_LINE",
    Conditions={
      "CONTENT_TYPE_BOUNDARY_EQ_LOW_LINE",
    },
    Actions={
    },
  },
  {
    Id="Macro_CONTENT_TYPE_BOUNDARY_HEX_28",
    Conditions={
      "CONTENT_TYPE_BOUNDARY_HEX_28",
    },
    Actions={
    },
  },
  {
    Id="Macro_CONTENT_TYPE_BOUNDARY_HEX_32",
    Conditions={
      "CONTENT_TYPE_BOUNDARY_HEX_32",
    },
    Actions={
    },
  },
  {
    Id="Macro_CONTENT_TYPE_BOUNDARY_HEX_32_WITH_EQ",
    Conditions={
      "CONTENT_TYPE_BOUNDARY_HEX_32_WITH_EQ",
    },
    Actions={
    },
  },
  {
    Id="Macro_CONTENT_TYPE_BOUNDARY_HEX_33",
    Conditions={
      "CONTENT_TYPE_BOUNDARY_HEX_33",
    },
    Actions={
    },
  },
  {
    Id="Macro_CONTENT_TYPE_BOUNDARY_HEX_LOW",
    Conditions={
      "CONTENT_TYPE_BOUNDARY_HEX_LOW",
    },
    Actions={
    },
  },
  {
    Id="Macro_CONTENT_TYPE_BOUNDARY_HEX_NOT_32_28",
    Conditions={
      "CONTENT_TYPE_BOUNDARY_HEX_NOT_32_28",
    },
    Actions={
    },
  },
  {
    Id="Macro_CONTENT_TYPE_BOUNDARY_MARK",
    Conditions={
      "CONTENT_TYPE_BOUNDARY_MARK",
    },
    Actions={
    },
  },
  {
    Id="Macro_CONTENT_TYPE_BOUNDARY_MASH",
    Conditions={
      "CONTENT_TYPE_BOUNDARY_MASH",
    },
    Actions={
    },
  },
  {
    Id="Macro_CONTENT_TYPE_BOUNDARY_MASH_WITH_DASH",
    Conditions={
      "CONTENT_TYPE_BOUNDARY_MASH_WITH_DASH",
    },
    Actions={
    },
  },
  {
    Id="Macro_CONTENT_TYPE_BOUNDARY_MS",
    Conditions={
      "CONTENT_TYPE_BOUNDARY_MS",
    },
    Actions={
    },
  },
  {
    Id="Macro_CONTENT_TYPE_BOUNDARY_NEXT_JP",
    Conditions={
      "CONTENT_TYPE_BOUNDARY_NEXT_JP",
    },
    Actions={
    },
  },
  {
    Id="Macro_CONTENT_TYPE_BOUNDARY_PART",
    Conditions={
      "CONTENT_TYPE_BOUNDARY_PART",
    },
    Actions={
    },
  },
  {
    Id="Macro_CONTENT_TYPE_BOUNDARY_SPLITOR",
    Conditions={
      "CONTENT_TYPE_BOUNDARY_SPLITOR",
    },
    Actions={
    },
  },
  {
    Id="Macro_CONTENT_TYPE_BOUNDARY_SWIFT",
    Conditions={
      "CONTENT_TYPE_BOUNDARY_SWIFT",
    },
    Actions={
    },
  },
  {
    Id="Macro_CONTENT_TYPE_BOUNDARY_THUNDERBIRD",
    Conditions={
      "CONTENT_TYPE_BOUNDARY_THUNDERBIRD",
    },
    Actions={
    },
  },
  {
    Id="Macro_CONTENT_TYPE_BOUNDARY_THUNDERBIRD_OLD",
    Conditions={
      "CONTENT_TYPE_BOUNDARY_THUNDERBIRD_OLD",
    },
    Actions={
    },
  },
  {
    Id="Macro_CONTENT_TYPE_BOUNDARY_WITHOUT_QUOT",
    Conditions={
      "CONTENT_TYPE_BOUNDARY_WITHOUT_QUOT",
    },
    Actions={
    },
  },
  {
    Id="Macro_CONTENT_TYPE_BOUNDARY_WRONGTIME",
    Conditions={
      "CONTENT_TYPE_BOUNDARY_WRONGTIME",
    },
    Actions={
    },
  },
  {
    Id="Macro_CONTENT_TYPE_INCORRECT_BIT_FOR_C_TRANSFER_ENCODING",
    Conditions={
      "CONTENT_TYPE_INCORRECT_BIT_FOR_C_TRANSFER_ENCODING",
    },
    Actions={
    },
  },
  {
    Id="Macro_CONTENT_TYPE_MISSED",
    Conditions={
      "CONTENT_TYPE_MISSED",
    },
    Actions={
    },
  },
  {
    Id="Macro_CONTENT_TYPE_PROBABLE_SPAM_RUS_BOUNDARY",
    Conditions={
      "CONTENT_TYPE_PROBABLE_SPAM_RUS_BOUNDARY",
    },
    Actions={
    },
  },
  {
    Id="Macro_CONTENT_TYPE_REPLY_TYPE_ORIGINAL",
    Conditions={
      "CONTENT_TYPE_REPLY_TYPE_ORIGINAL",
    },
    Actions={
    },
  },
  {
    Id="Macro_CONTENT_TYPE_TEXT_WITHOUT_CHARSET",
    Conditions={
      "CONTENT_TYPE_TEXT_WITHOUT_CHARSET",
    },
    Actions={
    },
  },
  {
    Id="Macro_CONTENT_TYPE_WITHOUT_C_TRANSFER_ENCODING",
    Conditions={
      "CONTENT_TYPE_WITHOUT_C_TRANSFER_ENCODING",
    },
    Actions={
    },
  },
  {
    Id="Macro_CONTENT_TYPE_WITHOUT_SOME_COMMON_HEADERS",
    Conditions={
      "CONTENT_TYPE_WITHOUT_SOME_COMMON_HEADERS",
    },
    Actions={
    },
  },
  {
    Id="Macro_DATE_JAPAN",
    Conditions={
      "DATE_JAPAN",
    },
    Actions={
    },
  },
  {
    Id="Macro_DATE_LOCAL",
    Conditions={
      "DATE_LOCAL",
    },
    Actions={
    },
  },
  {
    Id="Macro_FROM_AMSPAM_REPLICA",
    Conditions={
      "FROM_AMSPAM_REPLICA",
    },
    Actions={
    },
  },
  {
    Id="Macro_FROM_AMSPAM_SYMBOLS",
    Conditions={
      "FROM_AMSPAM_SYMBOLS",
    },
    Actions={
    },
  },
  {
    Id="Macro_FROM_AMSPAM_THEMES",
    Conditions={
      "FROM_AMSPAM_THEMES",
    },
    Actions={
    },
  },
  {
    Id="Macro_FROM_BANK_IN_REAL_NAME",
    Conditions={
      "FROM_BANK_IN_REAL_NAME",
    },
    Actions={
    },
  },
  {
    Id="Macro_FROM_BANKS_WO_CORRECT_DKIM",
    Conditions={
      "FROM_BANKS_WO_CORRECT_DKIM",
    },
    Actions={
    },
  },
  {
    Id="Macro_FROM_BANKS_WO_CORRECT_FROM_DOMAIN",
    Conditions={
      "FROM_BANKS_WO_CORRECT_FROM_DOMAIN",
    },
    Actions={
    },
  },
  {
    Id="Macro_FROM_CAPS_TRASH",
    Conditions={
      "FROM_CAPS_TRASH",
    },
    Actions={
    },
  },
  {
    Id="Macro_FROM_CONTAINS_URL",
    Conditions={
      "FROM_CONTAINS_URL",
    },
    Actions={
    },
  },
  {
    Id="Macro_FROM_DIFFERENT_KNOWN",
    Conditions={
      "FROM_DIFFERENT_KNOWN",
    },
    Actions={
    },
  },
  {
    Id="Macro_FROM_DIGITAL",
    Conditions={
      "FROM_DIGITAL",
    },
    Actions={
    },
  },
  {
    Id="Macro_FROM_DISTORTED_DRUGS",
    Conditions={
      "FROM_DISTORTED_DRUGS",
    },
    Actions={
    },
  },
  {
    Id="Macro_FROM_DOCTOR",
    Conditions={
      "FROM_DOCTOR",
    },
    Actions={
    },
  },
  {
    Id="Macro_FROM_DOMAIN_LETTERS_MIXED_DIGHTS",
    Conditions={
      "FROM_DOMAIN_LETTERS_MIXED_DIGHTS",
    },
    Actions={
    },
  },
  {
    Id="Macro_FROM_EMPTY",
    Conditions={
      "FROM_EMPTY",
    },
    Actions={
    },
  },
  {
    Id="Macro_FROM_FORMAL_NAME_IN_EMAIL",
    Conditions={
      "FROM_FORMAL_NAME_IN_EMAIL",
    },
    Actions={
    },
  },
  {
    Id="Macro_FROM_FREE_DOMAIN_URL",
    Conditions={
      "FROM_FREE_DOMAIN_URL",
    },
    Actions={
    },
  },
  {
    Id="Macro_FROM_HAS_CYR_LETTERS_IN_LATIN",
    Conditions={
      "FROM_HAS_CYR_LETTERS_IN_LATIN",
    },
    Actions={
    },
  },
  {
    Id="Macro_FROM_HAS_MIXED_LETTERS",
    Conditions={
      "FROM_HAS_MIXED_LETTERS",
    },
    Actions={
    },
  },
  {
    Id="Macro_FROM_ILLEGAL_TABULATION",
    Conditions={
      "FROM_ILLEGAL_TABULATION",
    },
    Actions={
    },
  },
  {
    Id="Macro_FROM_JAPANESE_DISTORTED",
    Conditions={
      "FROM_JAPANESE_DISTORTED",
    },
    Actions={
    },
  },
  {
    Id="Macro_FROM_KNOWN_COMPANIES",
    Conditions={
      "FROM_KNOWN_COMPANIES",
    },
    Actions={
    },
  },
  {
    Id="Macro_FROM_KNOWN_COMPANIES_WITH_MIXED_LETTERS",
    Conditions={
      "FROM_KNOWN_COMPANIES_WITH_MIXED_LETTERS",
    },
    Actions={
    },
  },
  {
    Id="Macro_FROM_KNOWN_COMPANIES_WITH_SPACES",
    Conditions={
      "FROM_KNOWN_COMPANIES_WITH_SPACES",
    },
    Actions={
    },
  },
  {
    Id="Macro_FROM_KNOWN_COMPANIES_WO_CORRECT_DKIM",
    Conditions={
      "FROM_KNOWN_COMPANIES_WO_CORRECT_DKIM",
    },
    Actions={
    },
  },
  {
    Id="Macro_FROM_KNOWN_COMPANIES_WO_KNOWN_DOMAIN",
    Conditions={
      "FROM_KNOWN_COMPANIES_WO_KNOWN_DOMAIN",
    },
    Actions={
    },
  },
  {
    Id="Macro_FROM_LETTERS_MIXED_DIGHTS",
    Conditions={
      "FROM_LETTERS_MIXED_DIGHTS",
    },
    Actions={
    },
  },
  {
    Id="Macro_FROM_LIGHT_STD_REAL_NAME",
    Conditions={
      "FROM_LIGHT_STD_REAL_NAME",
    },
    Actions={
    },
  },
  {
    Id="Macro_FROM_LIKELY_RANDOM",
    Conditions={
      "FROM_LIKELY_RANDOM",
    },
    Actions={
    },
  },
  {
    Id="Macro_FROM_MAIL",
    Conditions={
      "FROM_MAIL",
    },
    Actions={
    },
  },
  {
    Id="Macro_FROM_MAIL_CHINESE_FREE_HOSTING",
    Conditions={
      "FROM_MAIL_CHINESE_FREE_HOSTING",
    },
    Actions={
    },
  },
  {
    Id="Macro_FROM_MAIL_FREE_HOSTING",
    Conditions={
      "FROM_MAIL_FREE_HOSTING",
    },
    Actions={
    },
  },
  {
    Id="Macro_FROM_MAIL_TOP_NOTSPAM",
    Conditions={
      "FROM_MAIL_TOP_NOTSPAM",
    },
    Actions={
    },
  },
  {
    Id="Macro_FROM_MAIL_JP_POP_HOSTING",
    Conditions={
      "FROM_MAIL_JP_POP_HOSTING",
    },
    Actions={
    },
  },
  {
    Id="Macro_FROM_NEW_DOMAIN",
    Conditions={
      "FROM_NEW_DOMAIN",
    },
    Actions={
    },
  },
  {
    Id="Macro_FROM_NEW_DOMAIN_AVERAGE",
    Conditions={
      "FROM_NEW_DOMAIN_AVERAGE",
    },
    Actions={
    },
  },
  {
    Id="Macro_FROM_NO_AT",
    Conditions={
      "FROM_NO_AT",
    },
    Actions={
    },
  },
  {
    Id="Macro_FROM_NO_REAL",
    Conditions={
      "FROM_NO_REAL",
    },
    Actions={
    },
  },
  {
    Id="Macro_FROM_NOT_SPACE_LT",
    Conditions={
      "FROM_NOT_SPACE_LT",
    },
    Actions={
    },
  },
  {
    Id="Macro_FROM_NOTIFICATION_IN_EMAIL",
    Conditions={
      "FROM_NOTIFICATION_IN_EMAIL",
    },
    Actions={
    },
  },
  {
    Id="Macro_FROM_OTHER_MAIL_DOMAIN_USED_AS_NAME",
    Conditions={
      "FROM_OTHER_MAIL_DOMAIN_USED_AS_NAME",
    },
    Actions={
    },
  },
  {
    Id="Macro_FROM_PHARMACY",
    Conditions={
      "FROM_PHARMACY",
    },
    Actions={
    },
  },
  {
    Id="Macro_FROM_PROBABLE_FAKE_AMAZON",
    Conditions={
      "FROM_PROBABLE_FAKE_AMAZON",
    },
    Actions={
    },
  },
  {
    Id="Macro_FROM_PROBABLE_FAKE_APPLE",
    Conditions={
      "FROM_PROBABLE_FAKE_APPLE",
    },
    Actions={
    },
  },
  {
    Id="Macro_FROM_PROBABLE_FAKE_EBAY",
    Conditions={
      "FROM_PROBABLE_FAKE_EBAY",
    },
    Actions={
    },
  },
  {
    Id="Macro_FROM_PROBABLE_FAKE_FACEBOOK",
    Conditions={
      "FROM_PROBABLE_FAKE_FACEBOOK",
    },
    Actions={
    },
  },
  {
    Id="Macro_FROM_QUOT_QUOT",
    Conditions={
      "FROM_QUOT_QUOT",
    },
    Actions={
    },
  },
  {
    Id="Macro_FROM_REAL_NAME_IN_EMAIL_ADD",
    Conditions={
      "FROM_REAL_NAME_IN_EMAIL_ADD",
    },
    Actions={
    },
  },
  {
    Id="Macro_FROM_REAL_NAME_MATCHES_EMAIL",
    Conditions={
      "FROM_REAL_NAME_MATCHES_EMAIL",
    },
    Actions={
    },
  },
  {
    Id="Macro_FROM_RUS_LETTER",
    Conditions={
      "FROM_RUS_LETTER",
    },
    Actions={
    },
  },
  {
    Id="Macro_FROM_SENSI_LETTERS",
    Conditions={
      "FROM_SENSI_LETTERS",
    },
    Actions={
    },
  },
  {
    Id="Macro_FROM_SPACE_IN_DOMAIN",
    Conditions={
      "FROM_SPACE_IN_DOMAIN",
    },
    Actions={
    },
  },
  {
    Id="Macro_FROM_STD_REAL_NAME",
    Conditions={
      "FROM_STD_REAL_NAME",
    },
    Actions={
    },
  },
  {
    Id="Macro_FROM_SUSPICIOUS_SPACE",
    Conditions={
      "FROM_SUSPICIOUS_SPACE",
    },
    Actions={
    },
  },
  {
    Id="Macro_FROM_WEIRD_SYMBOLS",
    Conditions={
      "FROM_WEIRD_SYMBOLS",
    },
    Actions={
    },
  },
  {
    Id="Macro_FROM_WITH_DOUBLE_ANGLED_BRACKETS",
    Conditions={
      "FROM_WITH_DOUBLE_ANGLED_BRACKETS",
    },
    Actions={
    },
  },
  {
    Id="Macro_HEADERS_CHARSET_JP",
    Conditions={
      "HEADERS_CHARSET_JP",
    },
    Actions={
    },
  },
  {
    Id="Macro_HEADERS_CHARSET_KR",
    Conditions={
      "HEADERS_CHARSET_KR",
    },
    Actions={
    },
  },
  {
    Id="Macro_HEADERS_CN_CHARSET_OR_SYMBOLS",
    Conditions={
      "HEADERS_CN_CHARSET_OR_SYMBOLS",
    },
    Actions={
    },
  },
  {
    Id="Macro_HEADERS_DOMAIN_FROM_NOT_MATCHES_DOMAIN_REPLY_TO",
    Conditions={
      "HEADERS_DOMAIN_FROM_NOT_MATCHES_DOMAIN_REPLY_TO",
    },
    Actions={
    },
  },
  {
    Id="Macro_HEADERS_DOUBLE_FROM",
    Conditions={
      "HEADERS_DOUBLE_FROM",
    },
    Actions={
    },
  },
  {
    Id="Macro_HEADERS_FAKE_MS_MAILER",
    Conditions={
      "HEADERS_FAKE_MS_MAILER",
    },
    Actions={
    },
  },
  {
    Id="Macro_HEADERS_FAKE_REPLY_TO_NAME",
    Conditions={
      "HEADERS_FAKE_REPLY_TO_NAME",
    },
    Actions={
    },
  },
  {
    Id="Macro_HEADERS_FAKE_REPLY_TO_USERNAME",
    Conditions={
      "HEADERS_FAKE_REPLY_TO_USERNAME",
    },
    Actions={
    },
  },
  {
    Id="Macro_HEADERS_FROM_DOMAIN_IN_MAILER",
    Conditions={
      "HEADERS_FROM_DOMAIN_IN_MAILER",
    },
    Actions={
    },
  },
  {
    Id="Macro_HEADERS_FROM_MATCHES_TO",
    Conditions={
      "HEADERS_FROM_MATCHES_TO",
    },
    Actions={
    },
  },
  {
    Id="Macro_HEADERS_NOT_INTERNAL_OR_TEST_LETTER",
    Conditions={
      "HEADERS_NOT_INTERNAL_OR_TEST_LETTER",
    },
    Actions={
    },
  },
  {
    Id="Macro_HEADERS_NOT_IN_REPLY",
    Conditions={
      "HEADERS_NOT_IN_REPLY",
    },
    Actions={
    },
  },
  {
    Id="Macro_HEADERS_NOT_LIST",
    Conditions={
      "HEADERS_NOT_LIST",
    },
    Actions={
    },
  },
  {
    Id="Macro_HEADERS_ORGANIZATION_MATCHES_MAILER",
    Conditions={
      "HEADERS_ORGANIZATION_MATCHES_MAILER",
    },
    Actions={
    },
  },
  {
    Id="Macro_HEADERS_REAL_FROM_IN_SUBJ",
    Conditions={
      "HEADERS_REAL_FROM_IN_SUBJ",
    },
    Actions={
    },
  },
  {
    Id="Macro_HEADERS_REAL_FROM_IN_TO_DOMAIN",
    Conditions={
      "HEADERS_REAL_FROM_IN_TO_DOMAIN",
    },
    Actions={
    },
  },
  {
    Id="Macro_HEADERS_REPEATED_SUBJ_AND_TO",
    Conditions={
      "HEADERS_REPEATED_SUBJ_AND_TO",
    },
    Actions={
    },
  },
  {
    Id="Macro_HEADERS_SENDER_EMAIL_IN_MSGID",
    Conditions={
      "HEADERS_SENDER_EMAIL_IN_MSGID",
    },
    Actions={
    },
  },
  {
    Id="Macro_HEADERS_STRANGE_HEADER",
    Conditions={
      "HEADERS_STRANGE_HEADER",
    },
    Actions={
    },
  },
  {
    Id="Macro_HEADERS_SUBJ_NEED_ENCODING",
    Conditions={
      "HEADERS_SUBJ_NEED_ENCODING",
    },
    Actions={
    },
  },
  {
    Id="Macro_HEADERS_NEW_TO_DOMAIN_USED_IN_REAL_FROM",
    Conditions={
      "HEADERS_NEW_TO_DOMAIN_USED_IN_REAL_FROM",
    },
    Actions={
    },
  },
  {
    Id="Macro_HEADERS_TO_IN_SUBJ",
    Conditions={
      "HEADERS_TO_IN_SUBJ",
    },
    Actions={
    },
  },
  {
    Id="Macro_IMAGE_SINGLE_JPG",
    Conditions={
      "IMAGE_SINGLE_JPG",
    },
    Actions={
    },
  },
  {
    Id="Macro_IMAGE_SINGLE_PNG",
    Conditions={
      "IMAGE_SINGLE_PNG",
    },
    Actions={
    },
  },
  {
    Id="Macro_IMAGE_TEXT_IN_IMAGE",
    Conditions={
      "IMAGE_TEXT_IN_IMAGE",
    },
    Actions={
    },
  },
  {
    Id="Macro_MAILER_APPLE_MAIL",
    Conditions={
      "MAILER_APPLE_MAIL",
    },
    Actions={
    },
  },
  {
    Id="Macro_MAILER_COLDFUSION_SERVER",
    Conditions={
      "MAILER_COLDFUSION_SERVER",
    },
    Actions={
    },
  },
  {
    Id="Macro_MAILER_COREMAIL_WEBMAIL_SERVER",
    Conditions={
      "MAILER_COREMAIL_WEBMAIL_SERVER",
    },
    Actions={
    },
  },
  {
    Id="Macro_MAILER_CYRILLIC",
    Conditions={
      "MAILER_CYRILLIC",
    },
    Actions={
    },
  },
  {
    Id="Macro_MAILER_DIGITS_ONLY",
    Conditions={
      "MAILER_DIGITS_ONLY",
    },
    Actions={
    },
  },
  {
    Id="Macro_MAILER_END_DIGIT",
    Conditions={
      "MAILER_END_DIGIT",
    },
    Actions={
    },
  },
  {
    Id="Macro_MAILER_FOXMAIL",
    Conditions={
      "MAILER_FOXMAIL",
    },
    Actions={
    },
  },
  {
    Id="Macro_MAILER_MAILRU_WEB",
    Conditions={
      "MAILER_MAILRU_WEB",
    },
    Actions={
    },
  },
  {
    Id="Macro_MAILER_MICROSOFT",
    Conditions={
      "MAILER_MICROSOFT",
    },
    Actions={
    },
  },
  {
    Id="Macro_MAILER_MIME_LITE",
    Conditions={
      "MAILER_MIME_LITE",
    },
    Actions={
    },
  },
  {
    Id="Macro_MAILER_MISSED",
    Conditions={
      "MAILER_MISSED",
    },
    Actions={
    },
  },
  {
    Id="Macro_MAILER_MOZILLA_X_MAILER",
    Conditions={
      "MAILER_MOZILLA_X_MAILER",
    },
    Actions={
    },
  },
  {
    Id="Macro_MAILER_MSMAIL_WITHOUT_MIMEOLE",
    Conditions={
      "MAILER_MSMAIL_WITHOUT_MIMEOLE",
    },
    Actions={
    },
  },
  {
    Id="Macro_MAILER_OE",
    Conditions={
      "MAILER_OE",
    },
    Actions={
    },
  },
  {
    Id="Macro_MAILER_OFFICE_OUTLOOK",
    Conditions={
      "MAILER_OFFICE_OUTLOOK",
    },
    Actions={
    },
  },
  {
    Id="Macro_MAILER_OPERA_X_MAILER",
    Conditions={
      "MAILER_OPERA_X_MAILER",
    },
    Actions={
    },
  },
  {
    Id="Macro_MAILER_OTHER",
    Conditions={
      "MAILER_OTHER",
    },
    Actions={
    },
  },
  {
    Id="Macro_MAILER_PHP",
    Conditions={
      "MAILER_PHP",
    },
    Actions={
    },
  },
  {
    Id="Macro_MAILER_PHP_SWIFT",
    Conditions={
      "MAILER_PHP_SWIFT",
    },
    Actions={
    },
  },
  {
    Id="Macro_MAILER_POP_SPAM_MAILER",
    Conditions={
      "MAILER_POP_SPAM_MAILER",
    },
    Actions={
    },
  },
  {
    Id="Macro_MAILER_PROB_PHISH_ENGINES",
    Conditions={
      "MAILER_PROB_PHISH_ENGINES",
    },
    Actions={
    },
  },
  {
    Id="Macro_MAILER_REAL_FAKE",
    Conditions={
      "MAILER_REAL_FAKE",
    },
    Actions={
    },
  },
  {
    Id="Macro_MAILER_SEEMS_FAKE",
    Conditions={
      "MAILER_SEEMS_FAKE",
    },
    Actions={
    },
  },
  {
    Id="Macro_MAILER_SINGLE_LOWCAPS_WORD",
    Conditions={
      "MAILER_SINGLE_LOWCAPS_WORD",
    },
    Actions={
    },
  },
  {
    Id="Macro_MAILER_SOME_SPAM_MAILERS",
    Conditions={
      "MAILER_SOME_SPAM_MAILERS",
    },
    Actions={
    },
  },
  {
    Id="Macro_MAILER_THE_BAT",
    Conditions={
      "MAILER_THE_BAT",
    },
    Actions={
    },
  },
  {
    Id="Macro_MAILER_THUNDERBIRD",
    Conditions={
      "MAILER_THUNDERBIRD",
    },
    Actions={
    },
  },
  {
    Id="Macro_MAILER_THUNDERBIRD_WITH_INCORRECT_BOUNDARY",
    Conditions={
      "MAILER_THUNDERBIRD_WITH_INCORRECT_BOUNDARY",
    },
    Actions={
    },
  },
  {
    Id="Macro_MAILER_THUNDERBIRD_WITH_INCORRECT_MSGID",
    Conditions={
      "MAILER_THUNDERBIRD_WITH_INCORRECT_MSGID",
    },
    Actions={
    },
  },
  {
    Id="Macro_MAILER_TRASH_MAILERS",
    Conditions={
      "MAILER_TRASH_MAILERS",
    },
    Actions={
    },
  },
  {
    Id="Macro_MAILER_CN_TRASH_MAILERS",
    Conditions={
      "MAILER_CN_TRASH_MAILERS",
    },
    Actions={
    },
  },
  {
    Id="Macro_MAILER_UNUSUAL_USER_AGENT",
    Conditions={
      "MAILER_UNUSUAL_USER_AGENT",
    },
    Actions={
    },
  },
  {
    Id="Macro_MAILER_WINMAIL",
    Conditions={
      "MAILER_WINMAIL",
    },
    Actions={
    },
  },
  {
    Id="Macro_MAILER_YAHOO_WEBSERVICE",
    Conditions={
      "MAILER_YAHOO_WEBSERVICE",
    },
    Actions={
    },
  },
  {
    Id="Macro_MAILER_ZIMBRA",
    Conditions={
      "MAILER_ZIMBRA",
    },
    Actions={
    },
  },
  {
    Id="Macro_MAILER_ZUCKMAIL",
    Conditions={
      "MAILER_ZUCKMAIL",
    },
    Actions={
    },
  },
  {
    Id="Macro_MIME_VERSION_ONE_DIGIT",
    Conditions={
      "MIME_VERSION_ONE_DIGIT",
    },
    Actions={
    },
  },
  {
    Id="Macro_MISC_NO_REQUIRED_DKIM_SIGNATURE",
    Conditions={
      "MISC_NO_REQUIRED_DKIM_SIGNATURE",
    },
    Actions={
    },
  },
  {
    Id="Macro_MISC_ORGANIZATION_SINGLE_LOWCAPS_WORD",
    Conditions={
      "MISC_ORGANIZATION_SINGLE_LOWCAPS_WORD",
    },
    Actions={
    },
  },
  {
    Id="Macro_MISC_URGENT_PRIORITY",
    Conditions={
      "MISC_URGENT_PRIORITY",
    },
    Actions={
    },
  },
  {
    Id="Macro_MISC_X_PHP_SCRIPT",
    Conditions={
      "MISC_X_PHP_SCRIPT",
    },
    Actions={
    },
  },
  {
    Id="Macro_MISC_X_PRIORITY_HIGH",
    Conditions={
      "MISC_X_PRIORITY_HIGH",
    },
    Actions={
    },
  },
  {
    Id="Macro_MSGID_0_0_0",
    Conditions={
      "MSGID_0_0_0",
    },
    Actions={
    },
  },
  {
    Id="Macro_MSGID_24_13",
    Conditions={
      "MSGID_24_13",
    },
    Actions={
    },
  },
  {
    Id="Macro_MSGID_ALL_CAPS",
    Conditions={
      "MSGID_ALL_CAPS",
    },
    Actions={
    },
  },
  {
    Id="Macro_MSGID_AMSPAM_AVERAGE",
    Conditions={
      "MSGID_AMSPAM_AVERAGE",
    },
    Actions={
    },
  },
  {
    Id="Macro_MSGID_ANOTHER_DATE",
    Conditions={
      "MSGID_ANOTHER_DATE",
    },
    Actions={
    },
  },
  {
    Id="Macro_MSGID_APPLE",
    Conditions={
      "MSGID_APPLE",
    },
    Actions={
    },
  },
  {
    Id="Macro_MSGID_CONSONATS_VOWEL_ALTERNATION",
    Conditions={
      "MSGID_CONSONATS_VOWEL_ALTERNATION",
    },
    Actions={
    },
  },
  {
    Id="Macro_MSGID_DATE_DIGHT_CH",
    Conditions={
      "MSGID_DATE_DIGHT_CH",
    },
    Actions={
    },
  },
  {
    Id="Macro_MSGID_DATE_HEX32",
    Conditions={
      "MSGID_DATE_HEX32",
    },
    Actions={
    },
  },
  {
    Id="Macro_MSGID_E1",
    Conditions={
      "MSGID_E1",
    },
    Actions={
    },
  },
  {
    Id="Macro_MSGID_FORGED",
    Conditions={
      "MSGID_FORGED",
    },
    Actions={
    },
  },
  {
    Id="Macro_MSGID_FORMAL_GOOGLE",
    Conditions={
      "MSGID_FORMAL_GOOGLE",
    },
    Actions={
    },
  },
  {
    Id="Macro_MSGID_GOOGLE",
    Conditions={
      "MSGID_GOOGLE",
    },
    Actions={
    },
  },
  {
    Id="Macro_MSGID_HEADER_MESSAGEID",
    Conditions={
      "MSGID_HEADER_MESSAGEID",
    },
    Actions={
    },
  },
  {
    Id="Macro_MSGID_HEADER_X_MSGID",
    Conditions={
      "MSGID_HEADER_X_MSGID",
    },
    Actions={
    },
  },
  {
    Id="Macro_MSGID_HEXADECIMAL_32",
    Conditions={
      "MSGID_HEXADECIMAL_32",
    },
    Actions={
    },
  },
  {
    Id="Macro_MSGID_HEXADECIMAL_32_LOWCAPS",
    Conditions={
      "MSGID_HEXADECIMAL_32_LOWCAPS",
    },
    Actions={
    },
  },
  {
    Id="Macro_MSGID_HEXADECIMAL_40",
    Conditions={
      "MSGID_HEXADECIMAL_40",
    },
    Actions={
    },
  },
  {
    Id="Macro_MSGID_JAVAMAIL",
    Conditions={
      "MSGID_JAVAMAIL",
    },
    Actions={
    },
  },
  {
    Id="Macro_MSGID_LIKE_APPLE",
    Conditions={
      "MSGID_LIKE_APPLE",
    },
    Actions={
    },
  },
  {
    Id="Macro_MSGID_LOCALHOST_LOCALDOMAIN",
    Conditions={
      "MSGID_LOCALHOST_LOCALDOMAIN",
    },
    Actions={
    },
  },
  {
    Id="Macro_MSGID_LOWCAPS_HEX_40",
    Conditions={
      "MSGID_LOWCAPS_HEX_40",
    },
    Actions={
    },
  },
  {
    Id="Macro_MSGID_LOWCAPS_HEX_NOT_32_28",
    Conditions={
      "MSGID_LOWCAPS_HEX_NOT_32_28",
    },
    Actions={
    },
  },
  {
    Id="Macro_MSGID_LOWCAPS_HEX_NOT_32_28_WITH_40",
    Conditions={
      "MSGID_LOWCAPS_HEX_NOT_32_28_WITH_40",
    },
    Actions={
    },
  },
  {
    Id="Macro_MSGID_LOWHEX_8_4_4_4_12",
    Conditions={
      "MSGID_LOWHEX_8_4_4_4_12",
    },
    Actions={
    },
  },
  {
    Id="Macro_MSGID_MASH_TLD",
    Conditions={
      "MSGID_MASH_TLD",
    },
    Actions={
    },
  },
  {
    Id="Macro_MSGID_MISSED",
    Conditions={
      "MSGID_MISSED",
    },
    Actions={
    },
  },
  {
    Id="Macro_MSGID_MISSED_HEAVY",
    Conditions={
      "MSGID_MISSED_HEAVY",
    },
    Actions={
    },
  },
  {
    Id="Macro_MSGID_MISSED_OR_DATE_HEX32",
    Conditions={
      "MSGID_MISSED_OR_DATE_HEX32",
    },
    Actions={
    },
  },
  {
    Id="Macro_MSGID_NO_SERVER",
    Conditions={
      "MSGID_NO_SERVER",
    },
    Actions={
    },
  },
  {
    Id="Macro_MSGID_OE",
    Conditions={
      "MSGID_OE",
    },
    Actions={
    },
  },
  {
    Id="Macro_MSGID_OLD_PATTERN_THUNDERBIRD",
    Conditions={
      "MSGID_OLD_PATTERN_THUNDERBIRD",
    },
    Actions={
    },
  },
  {
    Id="Macro_MSGID_PROBABLE_AMSPAM",
    Conditions={
      "MSGID_PROBABLE_AMSPAM",
    },
    Actions={
    },
  },
  {
    Id="Macro_MSGID_QDMAIL",
    Conditions={
      "MSGID_QDMAIL",
    },
    Actions={
    },
  },
  {
    Id="Macro_MSGID_SENSI_LETTERS",
    Conditions={
      "MSGID_SENSI_LETTERS",
    },
    Actions={
    },
  },
  {
    Id="Macro_MSGID_SENSI_LETTERS_ONE_WORD",
    Conditions={
      "MSGID_SENSI_LETTERS_ONE_WORD",
    },
    Actions={
    },
  },
  {
    Id="Macro_MSGID_SENSI_LETTERS_STRONG",
    Conditions={
      "MSGID_SENSI_LETTERS_STRONG",
    },
    Actions={
    },
  },
  {
    Id="Macro_MSGID_SENSI_LETTERS_WO_DIGITS",
    Conditions={
      "MSGID_SENSI_LETTERS_WO_DIGITS",
    },
    Actions={
    },
  },
  {
    Id="Macro_MSGID_SHORT",
    Conditions={
      "MSGID_SHORT",
    },
    Actions={
    },
  },
  {
    Id="Macro_MSGID_SHORT_WEAK",
    Conditions={
      "MSGID_SHORT_WEAK",
    },
    Actions={
    },
  },
  {
    Id="Macro_MSGID_SIMPLE",
    Conditions={
      "MSGID_SIMPLE",
    },
    Actions={
    },
  },
  {
    Id="Macro_MSGID_START_DATE",
    Conditions={
      "MSGID_START_DATE",
    },
    Actions={
    },
  },
  {
    Id="Macro_MSGID_UNUSUAL_7_6_2",
    Conditions={
      "MSGID_UNUSUAL_7_6_2",
    },
    Actions={
    },
  },
  {
    Id="Macro_MSGID_WITH_DOUBLE_ANGLED_BRACKETS",
    Conditions={
      "MSGID_WITH_DOUBLE_ANGLED_BRACKETS",
    },
    Actions={
    },
  },
  {
    Id="Macro_MSGID_WITHOUT_ANGLED_BRACKETS",
    Conditions={
      "MSGID_WITHOUT_ANGLED_BRACKETS",
    },
    Actions={
    },
  },
  {
    Id="Macro_NO_DKIM",
    Conditions={
      "NO_DKIM",
    },
    Actions={
    },
  },
  {
    Id="Macro_RAW_MSGID_IN_URL",
    Conditions={
      "RAW_MSGID_IN_URL",
    },
    Actions={
    },
  },
  {
    Id="Macro_REPLY_TO_CN_FREE_HOSTING",
    Conditions={
      "REPLY_TO_CN_FREE_HOSTING",
    },
    Actions={
    },
  },
  {
    Id="Macro_REPLY_TO_DIGITAL",
    Conditions={
      "REPLY_TO_DIGITAL",
    },
    Actions={
    },
  },
  {
    Id="Macro_REPLY_TO_DISTORTED_DRUGS",
    Conditions={
      "REPLY_TO_DISTORTED_DRUGS",
    },
    Actions={
    },
  },
  {
    Id="Macro_REPLY_TO_EMPTY",
    Conditions={
      "REPLY_TO_EMPTY",
    },
    Actions={
    },
  },
  {
    Id="Macro_REPLY_TO_FREE_DOMAIN_URL",
    Conditions={
      "REPLY_TO_FREE_DOMAIN_URL",
    },
    Actions={
    },
  },
  {
    Id="Macro_REPLY_TO_MISSED",
    Conditions={
      "REPLY_TO_MISSED",
    },
    Actions={
    },
  },
  {
    Id="Macro_REPLY_TO_NO_REAL",
    Conditions={
      "REPLY_TO_NO_REAL",
    },
    Actions={
    },
  },
  {
    Id="Macro_REPLY_TO_NEW_DOMAIN_AVERAGE",
    Conditions={
      "REPLY_TO_NEW_DOMAIN_AVERAGE",
    },
    Actions={
    },
  },
  {
    Id="Macro_SMTP_NEW_DOMAIN_AVERAGE",
    Conditions={
      "SMTP_NEW_DOMAIN_AVERAGE",
    },
    Actions={
    },
  },
  {
    Id="Macro_SUBJECT_AMSPAM_SYMBOLS",
    Conditions={
      "SUBJECT_AMSPAM_SYMBOLS",
    },
    Actions={
    },
  },
  {
    Id="Macro_SUBJECT_AMSPAM_THEMES",
    Conditions={
      "SUBJECT_AMSPAM_THEMES",
    },
    Actions={
    },
  },
  {
    Id="Macro_SUBJECT_BROKEN_ENCODING",
    Conditions={
      "SUBJECT_BROKEN_ENCODING",
    },
    Actions={
    },
  },
  {
    Id="Macro_SUBJECT_DATE",
    Conditions={
      "SUBJECT_DATE",
    },
    Actions={
    },
  },
  {
    Id="Macro_SUBJECT_DELETED_VIRUS",
    Conditions={
      "SUBJECT_DELETED_VIRUS",
    },
    Actions={
    },
  },
  {
    Id="Macro_SUBJECT_DISTORTED_DRUGS",
    Conditions={
      "SUBJECT_DISTORTED_DRUGS",
    },
    Actions={
    },
  },
  {
    Id="Macro_SUBJECT_EMPTY",
    Conditions={
      "SUBJECT_EMPTY",
    },
    Actions={
    },
  },
  {
    Id="Macro_SUBJECT_GAPS",
    Conditions={
      "SUBJECT_GAPS",
    },
    Actions={
    },
  },
  {
    Id="Macro_SUBJECT_GREETINGS",
    Conditions={
      "SUBJECT_GREETINGS",
    },
    Actions={
    },
  },
  {
    Id="Macro_SUBJECT_GREETINGS_ANY_POSITION",
    Conditions={
      "SUBJECT_GREETINGS_ANY_POSITION",
    },
    Actions={
    },
  },
  {
    Id="Macro_SUBJECT_HAS_CYR_LETTERS_IN_LATIN",
    Conditions={
      "SUBJECT_HAS_CYR_LETTERS_IN_LATIN",
    },
    Actions={
    },
  },
  {
    Id="Macro_SUBJECT_HAS_MIXED_LETTERS",
    Conditions={
      "SUBJECT_HAS_MIXED_LETTERS",
    },
    Actions={
    },
  },
  {
    Id="Macro_SUBJECT_ILLEGAL_CYRILLIC",
    Conditions={
      "SUBJECT_ILLEGAL_CYRILLIC",
    },
    Actions={
    },
  },
  {
    Id="Macro_SUBJECT_JAPANESE_DISTORTED",
    Conditions={
      "SUBJECT_JAPANESE_DISTORTED",
    },
    Actions={
    },
  },
  {
    Id="Macro_SUBJECT_KNOWN_COMPANIES_WITH_MIXED_LETTERS",
    Conditions={
      "SUBJECT_KNOWN_COMPANIES_WITH_MIXED_LETTERS",
    },
    Actions={
    },
  },
  {
    Id="Macro_SUBJECT_KNOWN_COMPANIES_WO_CORRECT_DKIM",
    Conditions={
      "SUBJECT_KNOWN_COMPANIES_WO_CORRECT_DKIM",
    },
    Actions={
    },
  },
  {
    Id="Macro_SUBJECT_MISSED",
    Conditions={
      "SUBJECT_MISSED",
    },
    Actions={
    },
  },
  {
    Id="Macro_SUBJECT_MONEY_OR_NUMBER",
    Conditions={
      "SUBJECT_MONEY_OR_NUMBER",
    },
    Actions={
    },
  },
  {
    Id="Macro_SUBJECT_MONEY_RU",
    Conditions={
      "SUBJECT_MONEY_RU",
    },
    Actions={
    },
  },
  {
    Id="Macro_SUBJECT_RUS_GREETINGS",
    Conditions={
      "SUBJECT_RUS_GREETINGS",
    },
    Actions={
    },
  },
  {
    Id="Macro_SUBJECT_RUS_LETTER",
    Conditions={
      "SUBJECT_RUS_LETTER",
    },
    Actions={
    },
  },
  {
    Id="Macro_SUBJECT_RUSSIAN_WORDS_ONLY",
    Conditions={
      "SUBJECT_RUSSIAN_WORDS_ONLY",
    },
    Actions={
    },
  },
  {
    Id="Macro_SUBJECT_SINGLE_ENGLISH_LOWCAPS_WORD",
    Conditions={
      "SUBJECT_SINGLE_ENGLISH_LOWCAPS_WORD",
    },
    Actions={
    },
  },
  {
    Id="Macro_SUBJECT_SINGLE_ENGLISH_WORD",
    Conditions={
      "SUBJECT_SINGLE_ENGLISH_WORD",
    },
    Actions={
    },
  },
  {
    Id="Macro_SUBJECT_SINGLE_WORD",
    Conditions={
      "SUBJECT_SINGLE_WORD",
    },
    Actions={
    },
  },
  {
    Id="Macro_SUBJECT_TIME",
    Conditions={
      "SUBJECT_TIME",
    },
    Actions={
    },
  },
  {
    Id="Macro_SUBJECT_WEIRD_SYMBOLS",
    Conditions={
      "SUBJECT_WEIRD_SYMBOLS",
    },
    Actions={
    },
  },
  {
    Id="Macro_SUBJECT_WITH_FWD_OR_RE",
    Conditions={
      "SUBJECT_WITH_FWD_OR_RE",
    },
    Actions={
    },
  },
  {
    Id="Macro_SUBJECT_WITH_URL",
    Conditions={
      "SUBJECT_WITH_URL",
    },
    Actions={
    },
  },
  {
    Id="Macro_SUBJECT_UNDERSCORE",
    Conditions={
      "SUBJECT_UNDERSCORE",
    },
    Actions={
    },
  },
  {
    Id="Macro_SUBJECT_ZWNJ_SYMBOLS",
    Conditions={
      "SUBJECT_ZWNJ_SYMBOLS",
    },
    Actions={
    },
  },
  {
    Id="Macro_TEMPLATE_AND_ANOTHER_EMAIL_MARKETER_PATTERN",
    Conditions={
      "TEMPLATE_AND_ANOTHER_EMAIL_MARKETER_PATTERN",
    },
    Actions={
    },
  },
  {
    Id="Macro_TEMPLATE_BENCHMARKEMAIL_MARKETER",
    Conditions={
      "TEMPLATE_BENCHMARKEMAIL_MARKETER",
    },
    Actions={
    },
  },
  {
    Id="Macro_TEMPLATE_CLICKDIMENSION_MARKETER",
    Conditions={
      "TEMPLATE_CLICKDIMENSION_MARKETER",
    },
    Actions={
    },
  },
  {
    Id="Macro_TEMPLATE_CONSTANT_CONTACT_EMAIL_MARKETER_PATTERN",
    Conditions={
      "TEMPLATE_CONSTANT_CONTACT_EMAIL_MARKETER_PATTERN",
    },
    Actions={
    },
  },
  {
    Id="Macro_TEMPLATE_COREMAIL",
    Conditions={
      "TEMPLATE_COREMAIL",
    },
    Actions={
    },
  },
  {
    Id="Macro_TEMPLATE_EC_MESSENGER_MARKETER",
    Conditions={
      "TEMPLATE_EC_MESSENGER_MARKETER",
    },
    Actions={
    },
  },
  {
    Id="Macro_TEMPLATE_ELASTICEMAIL_PATTERN",
    Conditions={
      "TEMPLATE_ELASTICEMAIL_PATTERN",
    },
    Actions={
    },
  },
  {
    Id="Macro_TEMPLATE_EMAIL_MARKETER_PATTERN",
    Conditions={
      "TEMPLATE_EMAIL_MARKETER_PATTERN",
    },
    Actions={
    },
  },
  {
    Id="Macro_TEMPLATE_EMAIL_SENDING_SYSTEM_MARKETER",
    Conditions={
      "TEMPLATE_EMAIL_SENDING_SYSTEM_MARKETER",
    },
    Actions={
    },
  },
  {
    Id="Macro_TEMPLATE_ENGINE_Y",
    Conditions={
      "TEMPLATE_ENGINE_Y",
    },
    Actions={
    },
  },
  {
    Id="Macro_TEMPLATE_EXACTTARGET_MARKETER",
    Conditions={
      "TEMPLATE_EXACTTARGET_MARKETER",
    },
    Actions={
    },
  },
  {
    Id="Macro_TEMPLATE_MAILBEE_EMAIL_SERVICE",
    Conditions={
      "TEMPLATE_MAILBEE_EMAIL_SERVICE",
    },
    Actions={
    },
  },
  {
    Id="Macro_TEMPLATE_MAILCHIMP_MARKETER_PATTERN",
    Conditions={
      "TEMPLATE_MAILCHIMP_MARKETER_PATTERN",
    },
    Actions={
    },
  },
  {
    Id="Macro_TEMPLATE_MAILJET_MARKETER",
    Conditions={
      "TEMPLATE_MAILJET_MARKETER",
    },
    Actions={
    },
  },
  {
    Id="Macro_TEMPLATE_MAILSTER_MARKETER",
    Conditions={
      "TEMPLATE_MAILSTER_MARKETER",
    },
    Actions={
    },
  },
  {
    Id="Macro_TEMPLATE_MAILWIZZ_EMAIL_MARKETING_APP",
    Conditions={
      "TEMPLATE_MAILWIZZ_EMAIL_MARKETING_APP",
    },
    Actions={
    },
  },
  {
    Id="Macro_TEMPLATE_MKTOMAIL_MARKETER_PATTERN",
    Conditions={
      "TEMPLATE_MKTOMAIL_MARKETER_PATTERN",
    },
    Actions={
    },
  },
  {
    Id="Macro_TEMPLATE_MSGPANEL_EMAIL_SERVICE",
    Conditions={
      "TEMPLATE_MSGPANEL_EMAIL_SERVICE",
    },
    Actions={
    },
  },
  {
    Id="Macro_TEMPLATE_NIXMAIL_MARKETER_PATTERN",
    Conditions={
      "TEMPLATE_NIXMAIL_MARKETER_PATTERN",
    },
    Actions={
    },
  },
  {
    Id="Macro_TEMPLATE_PHISHING_PATTERN_CYRILLIC",
    Conditions={
      "TEMPLATE_PHISHING_PATTERN_CYRILLIC",
    },
    Actions={
    },
  },
  {
    Id="Macro_TEMPLATE_PROB_GRAY_MARKETERS",
    Conditions={
      "TEMPLATE_PROB_GRAY_MARKETERS",
    },
    Actions={
    },
  },
  {
    Id="Macro_TEMPLATE_SENDGRID_EMAIL_SERVICE_PATTERN",
    Conditions={
      "TEMPLATE_SENDGRID_EMAIL_SERVICE_PATTERN",
    },
    Actions={
    },
  },
  {
    Id="Macro_TEMPLATE_SENDINBLUE_MARKETER",
    Conditions={
      "TEMPLATE_SENDINBLUE_MARKETER",
    },
    Actions={
    },
  },
  {
    Id="Macro_TEMPLATE_SENDPULSE_PATTERN",
    Conditions={
      "TEMPLATE_SENDPULSE_PATTERN",
    },
    Actions={
    },
  },
  {
    Id="Macro_TEMPLATE_SMART_SEND_MARKETER",
    Conditions={
      "TEMPLATE_SMART_SEND_MARKETER",
    },
    Actions={
    },
  },
  {
    Id="Macro_TEMPLATE_SUSP_THE_BAT",
    Conditions={
      "TEMPLATE_SUSP_THE_BAT",
    },
    Actions={
    },
  },
  {
    Id="Macro_TEXT_ALL_CAPS",
    Conditions={
      "TEXT_ALL_CAPS",
    },
    Actions={
    },
  },
  {
    Id="Macro_TEXT_ALL_PARTS_HAS_SINGLE_WORD",
    Conditions={
      "TEXT_ALL_PARTS_HAS_SINGLE_WORD",
    },
    Actions={
    },
  },
  {
    Id="Macro_TEXT_BODY_HAS_SINGLE_WORD",
    Conditions={
      "TEXT_BODY_HAS_SINGLE_WORD",
    },
    Actions={
    },
  },
  {
    Id="Macro_TEXT_BTC_ADDRESS",
    Conditions={
      "TEXT_BTC_ADDRESS",
    },
    Actions={
    },
  },
  {
    Id="Macro_TEXT_CYR_ENC_WO_CYR_TEXT",
    Conditions={
      "TEXT_CYR_ENC_WO_CYR_TEXT",
    },
    Actions={
    },
  },
  {
    Id="Macro_TEXT_EMPTY",
    Conditions={
      "TEXT_EMPTY",
    },
    Actions={
    },
  },
  {
    Id="Macro_TEXT_ENDS_WITH_URL",
    Conditions={
      "TEXT_ENDS_WITH_URL",
    },
    Actions={
    },
  },
  {
    Id="Macro_TEXT_ENG_RU_HAS_EXTENDED_LATIN_LETTERS",
    Conditions={
      "TEXT_ENG_RU_HAS_EXTENDED_LATIN_LETTERS",
    },
    Actions={
    },
  },
  {
    Id="Macro_TEXT_GREETINGS_AT_BEGINNING",
    Conditions={
      "TEXT_GREETINGS_AT_BEGINNING",
    },
    Actions={
    },
  },
  {
    Id="Macro_TEXT_HAS_EXTENDED_LATIN_LETTERS",
    Conditions={
      "TEXT_HAS_EXTENDED_LATIN_LETTERS",
    },
    Actions={
    },
  },
  {
    Id="Macro_TEXT_HAS_MIXED_GREEK_LETTERS",
    Conditions={
      "TEXT_HAS_MIXED_GREEK_LETTERS",
    },
    Actions={
    },
  },
  {
    Id="Macro_TEXT_HAS_MIXED_UNUSUAL_LETTERS",
    Conditions={
      "TEXT_HAS_MIXED_UNUSUAL_LETTERS",
    },
    Actions={
    },
  },
  {
    Id="Macro_TEXT_INPUT_URL",
    Conditions={
      "TEXT_INPUT_URL",
    },
    Actions={
    },
  },
  {
    Id="Macro_TEXT_SINGLE_LINE",
    Conditions={
      "TEXT_SINGLE_LINE",
    },
    Actions={
    },
  },
  {
    Id="Macro_TEXT_SINGLE_LINE_ALL_PARTS",
    Conditions={
      "TEXT_SINGLE_LINE_ALL_PARTS",
    },
    Actions={
    },
  },
  {
    Id="Macro_TEXT_SIZE_TINY",
    Conditions={
      "TEXT_SIZE_TINY",
    },
    Actions={
    },
  },
  {
    Id="Macro_TEXT_SIZE_SMALL",
    Conditions={
      "TEXT_SIZE_SMALL",
    },
    Actions={
    },
  },
  {
    Id="Macro_TEXT_SIZE_AVERAGE",
    Conditions={
      "TEXT_SIZE_AVERAGE",
    },
    Actions={
    },
  },
  {
    Id="Macro_TEXT_SIZE_LARGE",
    Conditions={
      "TEXT_SIZE_LARGE",
    },
    Actions={
    },
  },
  {
    Id="Macro_TEXT_SOME_PART_HAS_SINGLE_WORD",
    Conditions={
      "TEXT_SOME_PART_HAS_SINGLE_WORD",
    },
    Actions={
    },
  },
  {
    Id="Macro_TEXT_SPOOF_TEXT",
    Conditions={
      "TEXT_SPOOF_TEXT",
    },
    Actions={
    },
  },
  {
    Id="Macro_TEXT_ZWNJ_SYMBOLS",
    Conditions={
      "TEXT_ZWNJ_SYMBOLS",
    },
    Actions={
    },
  },
  {
    Id="Macro_TO_AND_CC_MISSED",
    Conditions={
      "TO_AND_CC_MISSED",
    },
    Actions={
    },
  },
  {
    Id="Macro_TO_AND_CC_MISSED_OR_UNDISCLOSED",
    Conditions={
      "TO_AND_CC_MISSED_OR_UNDISCLOSED",
    },
    Actions={
    },
  },
  {
    Id="Macro_TO_CONTAINS_15_EMAILS",
    Conditions={
      "TO_CONTAINS_15_EMAILS",
    },
    Actions={
    },
  },
  {
    Id="Macro_TO_CONTAINS_5_EMAILS",
    Conditions={
      "TO_CONTAINS_5_EMAILS",
    },
    Actions={
    },
  },
  {
    Id="Macro_TO_CONTAINS_SEVERAL_EMAILS",
    Conditions={
      "TO_CONTAINS_SEVERAL_EMAILS",
    },
    Actions={
    },
  },
  {
    Id="Macro_TO_EMPTY",
    Conditions={
      "TO_EMPTY",
    },
    Actions={
    },
  },
  {
    Id="Macro_TO_MISSED",
    Conditions={
      "TO_MISSED",
    },
    Actions={
    },
  },
  {
    Id="Macro_TO_NO_AT",
    Conditions={
      "TO_NO_AT",
    },
    Actions={
    },
  },
  {
    Id="Macro_TO_QUOT_QUOT",
    Conditions={
      "TO_QUOT_QUOT",
    },
    Actions={
    },
  },
  {
    Id="Macro_TO_RECIPIENTS",
    Conditions={
      "TO_RECIPIENTS",
    },
    Actions={
    },
  },
  {
    Id="Macro_TO_UNDISCLOSED",
    Conditions={
      "TO_UNDISCLOSED",
    },
    Actions={
    },
  },
  {
    Id="Macro_URLS_ALTERATION",
    Conditions={
      "URLS_ALTERATION",
    },
    Actions={
    },
  },
  {
    Id="Macro_URLS_CHEAP_EASTERN_URLS",
    Conditions={
      "URLS_CHEAP_EASTERN_URLS",
    },
    Actions={
    },
  },
  {
    Id="Macro_URLS_CID",
    Conditions={
      "URLS_CID",
    },
    Actions={
    },
  },
  {
    Id="Macro_URLS_END_MSDOS",
    Conditions={
      "URLS_END_MSDOS",
    },
    Actions={
    },
  },
  {
    Id="Macro_URLS_FALSE_MAILING",
    Conditions={
      "URLS_FALSE_MAILING",
    },
    Actions={
    },
  },
  {
    Id="Macro_URLS_FREE_DOMAIN_URL",
    Conditions={
      "URLS_FREE_DOMAIN_URL",
    },
    Actions={
    },
  },
  {
    Id="Macro_URLS_GOOGLE_REDIRECT",
    Conditions={
      "URLS_GOOGLE_REDIRECT",
    },
    Actions={
    },
  },
  {
    Id="Macro_URLS_HACKED_SITE_AVERAGE",
    Conditions={
      "URLS_HACKED_SITE_AVERAGE",
    },
    Actions={
    },
  },
  {
    Id="Macro_URLS_HASH_HEX_32",
    Conditions={
      "URLS_HASH_HEX_32",
    },
    Actions={
    },
  },
  {
    Id="Macro_URLS_HASH_HEX_32_ALL",
    Conditions={
      "URLS_HASH_HEX_32_ALL",
    },
    Actions={
    },
  },
  {
    Id="Macro_URLS_HEXADEMICAL_32",
    Conditions={
      "URLS_HEXADEMICAL_32",
    },
    Actions={
    },
  },
  {
    Id="Macro_URLS_HIGH_LEVEL_DOMAIN",
    Conditions={
      "URLS_HIGH_LEVEL_DOMAIN",
    },
    Actions={
    },
  },
  {
    Id="Macro_URLS_IMAGE_HOSTING_HASHED",
    Conditions={
      "URLS_IMAGE_HOSTING_HASHED",
    },
    Actions={
    },
  },
  {
    Id="Macro_URLS_INCORRECT_AT",
    Conditions={
      "URLS_INCORRECT_AT",
    },
    Actions={
    },
  },
  {
    Id="Macro_URLS_INFO_URLS",
    Conditions={
      "URLS_INFO_URLS",
    },
    Actions={
    },
  },
  {
    Id="Macro_URLS_IP",
    Conditions={
      "URLS_IP",
    },
    Actions={
    },
  },
  {
    Id="Macro_URLS_JP_LONG_TAIL_ALL",
    Conditions={
      "URLS_JP_LONG_TAIL_ALL",
    },
    Actions={
    },
  },
  {
    Id="Macro_URLS_LETTERS_MIXED_DIGHTS",
    Conditions={
      "URLS_LETTERS_MIXED_DIGHTS",
    },
    Actions={
    },
  },
  {
    Id="Macro_URLS_LOADABLE_IMAGE_URLS",
    Conditions={
      "URLS_LOADABLE_IMAGE_URLS",
    },
    Actions={
    },
  },
  {
    Id="Macro_URLS_LONG_URL_WITH_HEX",
    Conditions={
      "URLS_LONG_URL_WITH_HEX",
    },
    Actions={
    },
  },
  {
    Id="Macro_URLS_MAIL_HTM",
    Conditions={
      "URLS_MAIL_HTM",
    },
    Actions={
    },
  },
  {
    Id="Macro_URLS_MAILTO",
    Conditions={
      "URLS_MAILTO",
    },
    Actions={
    },
  },
  {
    Id="Macro_URLS_MISSED_DOT",
    Conditions={
      "URLS_MISSED_DOT",
    },
    Actions={
    },
  },
  {
    Id="Macro_URLS_MORE_250_SYMBOLS",
    Conditions={
      "URLS_MORE_250_SYMBOLS",
    },
    Actions={
    },
  },
  {
    Id="Macro_URLS_PDF",
    Conditions={
      "URLS_PDF",
    },
    Actions={
    },
  },
  {
    Id="Macro_URLS_PDF_ZIP",
    Conditions={
      "URLS_PDF_ZIP",
    },
    Actions={
    },
  },
  {
    Id="Macro_URLS_PDF_SHORT_URLS_UNION",
    Conditions={
      "URLS_PDF_SHORT_URLS_UNION",
    },
    Actions={
    },
  },
  {
    Id="Macro_URLS_PDF_END_MSDOS",
    Conditions={
      "URLS_PDF_END_MSDOS",
    },
    Actions={
    },
  },
  {
    Id="Macro_URLS_PDF_SUSP_TLD",
    Conditions={
      "URLS_PDF_SUSP_TLD",
    },
    Actions={
    },
  },
  {
    Id="Macro_URLS_PDF_WP_CONTENT",
    Conditions={
      "URLS_PDF_WP_CONTENT",
    },
    Actions={
    },
  },
  {
    Id="Macro_URLS_PDF_FREE_DOMAIN_URL",
    Conditions={
      "URLS_PDF_FREE_DOMAIN_URL",
    },
    Actions={
    },
  },
  {
    Id="Macro_URLS_PDF_WEIRD_FREE_HOSTING",
    Conditions={
      "URLS_PDF_WEIRD_FREE_HOSTING",
    },
    Actions={
    },
  },
  {
    Id="Macro_URLS_PDF_AVG_FREE_CLOUD_HOSTING",
    Conditions={
      "URLS_PDF_AVG_FREE_CLOUD_HOSTING",
    },
    Actions={
    },
  },
  {
    Id="Macro_URLS_PDF_IP",
    Conditions={
      "URLS_PDF_IP",
    },
    Actions={
    },
  },
  {
    Id="Macro_URLS_PDF_PROB_PHISHING_AVG",
    Conditions={
      "URLS_PDF_PROB_PHISHING_AVG",
    },
    Actions={
    },
  },
  {
    Id="Macro_URLS_POP_DOC_SHARE_HOSTING",
    Conditions={
      "URLS_POP_DOC_SHARE_HOSTING",
    },
    Actions={
    },
  },
  {
    Id="Macro_URLS_POP_SHORT_URLS_ALL_HASHED",
    Conditions={
      "URLS_POP_SHORT_URLS_ALL_HASHED",
    },
    Actions={
    },
  },
  {
    Id="Macro_URLS_PROB_DDNS_OR_CLOUD",
    Conditions={
      "URLS_PROB_DDNS_OR_CLOUD",
    },
    Actions={
    },
  },
  {
    Id="Macro_URLS_PROB_PHISHING",
    Conditions={
      "URLS_PROB_PHISHING",
    },
    Actions={
    },
  },
  {
    Id="Macro_URLS_PROB_PHISHING_AVG",
    Conditions={
      "URLS_PROB_PHISHING_AVG",
    },
    Actions={
    },
  },
  {
    Id="Macro_URLS_PROB_SHORT_URL",
    Conditions={
      "URLS_PROB_SHORT_URL",
    },
    Actions={
    },
  },
  {
    Id="Macro_URLS_RU_URL",
    Conditions={
      "URLS_RU_URL",
    },
    Actions={
    },
  },
  {
    Id="Macro_URLS_SENSI_LETTERS",
    Conditions={
      "URLS_SENSI_LETTERS",
    },
    Actions={
    },
  },
  {
    Id="Macro_URLS_SHORT_URL_HASHED",
    Conditions={
      "URLS_SHORT_URL_HASHED",
    },
    Actions={
    },
  },
  {
    Id="Macro_URLS_SINGLE_OR_SAME",
    Conditions={
      "URLS_SINGLE_OR_SAME",
    },
    Actions={
    },
  },
  {
    Id="Macro_URLS_SPAM_LINKS_IN_PHISHING",
    Conditions={
      "URLS_SPAM_LINKS_IN_PHISHING",
    },
    Actions={
    },
  },
  {
    Id="Macro_URLS_SUPSCODING",
    Conditions={
      "URLS_SUPSCODING",
    },
    Actions={
    },
  },
  {
    Id="Macro_URLS_SUSP_DOMAIN_PHISHING",
    Conditions={
      "URLS_SUSP_DOMAIN_PHISHING",
    },
    Actions={
    },
  },
  {
    Id="Macro_URLS_SUSP_ENDING",
    Conditions={
      "URLS_SUSP_ENDING",
    },
    Actions={
    },
  },
  {
    Id="Macro_URLS_SUSP_TLD",
    Conditions={
      "URLS_SUSP_TLD",
    },
    Actions={
    },
  },
  {
    Id="Macro_URLS_SUSP_TLD_ONLY",
    Conditions={
      "URLS_SUSP_TLD_ONLY",
    },
    Actions={
    },
  },
  {
    Id="Macro_URLS_TAIL_13_ALL",
    Conditions={
      "URLS_TAIL_13_ALL",
    },
    Actions={
    },
  },
  {
    Id="Macro_URLS_TRACKER_PATTERN",
    Conditions={
      "URLS_TRACKER_PATTERN",
    },
    Actions={
    },
  },
  {
    Id="Macro_URLS_VIDEO_HOSTING",
    Conditions={
      "URLS_VIDEO_HOSTING",
    },
    Actions={
    },
  },
  {
    Id="Macro_URLS_WEIRD_FREE_HOSTING",
    Conditions={
      "URLS_WEIRD_FREE_HOSTING",
    },
    Actions={
    },
  },
  {
    Id="Macro_URLS_WEIRD_SYMBOLS_FULL",
    Conditions={
      "URLS_WEIRD_SYMBOLS_FULL",
    },
    Actions={
    },
  },
  {
    Id="Macro_URLS_WITH_INDEX_HTML_ENDING",
    Conditions={
      "URLS_WITH_INDEX_HTML_ENDING",
    },
    Actions={
    },
  },
  {
    Id="Macro_URLS_WITH_MANY_WORDS",
    Conditions={
      "URLS_WITH_MANY_WORDS",
    },
    Actions={
    },
  },
  {
    Id="Macro_URLS_WP_CONTENT",
    Conditions={
      "URLS_WP_CONTENT",
    },
    Actions={
    },
  },
  {
    Id="Macro_URLS_ZIP",
    Conditions={
      "URLS_ZIP",
    },
    Actions={
    },
  },
  {
    Id="Macro_URLS_FROM_DIF_DOMAIN",
    Conditions={
      "URLS_FROM_DIF_DOMAIN",
    },
    Actions={
    },
  },
  {
    Id="Macro_MAILER_ZZYMAIL",
    Conditions={
      "MAILER_ZZYMAIL",
    },
    Actions={
    },
  },
  {
    Id="Macro_SMTPFROM_NOT_MATCHES_SMTP",
    Conditions={
      "SMTPFROM_NOT_MATCHES_SMTP",
    },
    Actions={
    },
  },
  {
    Id="Tracking_FROM_TINK",
    Conditions={
      {FromList, list="tinkoff_emails", negative=true},
      {HeaderMatch, header="from", regexp=[[(?:[ТтTtTtТΤͲʈṯϮϯτŢƫţẗŤťŦŧƮƬȚțȶȾᴛ][ИиIiUuIil1іΙÍιⅠ৷ⅰıᴉⅼɨɩɪɫɬɭʝ][HhНнȞNnΝɴŃńŅņŇňÑñǸǹṄṅṆṇṈṉṊṋƝŉȠƞŊŋɳɲήηƞȵᥒｎոп][Ььb]?[KkКк][OoОо0Οθὃόοᴏᴑｏᴓøσө][BВвВΒḂḃḄḅḆḇƁβßẞᏰɓƄƅɃƀʙᴃьФфFfVv]|[ТтTtTtТΤͲʈṯϮϯτŢƫţẗŤťŦŧƮƬȚțȶȾᴛ][\s._-][БбƂƃBbВΒḂḃḄḅḆḇƁβßẞᏰɓƄƅɃƀʙᴃь][AaАа@ạΑＡᴀａ𝖺àǻåąǎαΔǺÅĂĀᥲáâ][HhНнȞNnΝɴŃńŅņŇňÑñǸǹṄṅṆṇṈṉṊṋƝŉȠƞŊŋɳɲήηƞȵᥒｎոп][KkКк])[^<]++<]]},
      {Exception, header="From", regexp=[=[[@.](?:afrasiabank\.com|agentbanking\.|idfcfirstbank\.com|bml\.com\.mv|neareastbank\.com|realistbank\.ru|saib\.com\.sa|targetbank\.com\.br|unicredit[a-z]*\.|ziraatbank\.com\.tr)]=]},
    },
    Actions={
    },
  },
  {
    Id="Macro_IN_REPLY_TO_OWN_MESSAGE",
    Conditions={
      "IN_REPLY_TO_OWN_MESSAGE",
    },
    Actions={
    },
  },
  {
    Id="Macro_MSGID_HEXADECIMAL_24_10",
    Conditions={
      "MSGID_HEXADECIMAL_24_10",
    },
    Actions={
    },
  },
  {
    Id="Macro_TEMPLATE_MSNDR_MARKETER",
    Conditions={
      "TEMPLATE_MSNDR_MARKETER",
    },
    Actions={
    },
  },
  {
    Id="Macro_ATTACHMENT_CONTENT_TYPE_ZIP",
    Conditions={
      "ATTACHMENT_CONTENT_TYPE_ZIP",
    },
    Actions={
      {DoSetInfo, info="{Macro_ATTACHMENT_CONTENT_TYPE_ZIP}"},
    },
  },
  {
    Id="feed_bbx_strong_tracking_based_vir_rc",
    Conditions={
      {Any,
      c_type1={"CONTENT_TYPE_BOUNDARY_HEX_32_WITH_EQ"},
      c_type2={"CONTENT_PLAIN",{HeaderMatch, header="User-Agent", regexp="Roundcube Webmail"}},
    },
      "MSGID_HEXADECIMAL_32_LOWCAPS",
      {CategoryMatch, category="Internal-LGS/RL", negative=true},
      {Any,
      type2={"TO_AND_CC_MISSED_OR_UNDISCLOSED"},
      type3={"MISC_X_PHP_SCRIPT"},
      type4={"HEADERS_FROM_MATCHES_TO"},
      type5={"FROM_KNOWN_COMPANIES_WO_CORRECT_DKIM"},
      type6={"FROM_KNOWN_COMPANIES_WO_KNOWN_DOMAIN"},
      type7={"FROM_BANKS_WO_CORRECT_DKIM"},
      type8={"FROM_BANKS_WO_CORRECT_FROM_DOMAIN"},
      type9={"HEADERS_CN_CHARSET_OR_SYMBOLS"},
    },
      {Any,
      a1={"ATTACHMENT_MSWORD"},
      a2={"ATTACHMENT_MSDOS"},
      a3={"ATTACHMENT_CONTENT_TYPE_ZIP"},
      a4={"ATTACHMENT_ARCHIVED_EXECUTABLE_FILE"},
      a5={"ATTACHMENT_EXECUTABLE_FILE_IN_ARCHIVE"},
      a6={"ATTACHMENT_EXECUTABLE_FILE_WO_ARCHIVE"},
      a7={"ATTACHMENT_DELETED_VIRUS"},
      a8={"ATTACHMENT_WEIRD_MSWORD"},
      a9={"ATTACHMENT_WEIRD_ZIP"},
      u1={{BodyMatch, where="urls", regexp=[[(?i)https://cdn\.discordapp\.com/attachments/|https://www\.mediafire\.com/file(?:_premium)?/|https?://(?:[^.]++\.)?zoho(?:public|external)\.[a-z]++/public/(?:[^/]++/)?download/|https?://files\.fm/|\bspacebar\.chat/|\bcloudup\.com/|\bfilecloudtrial\.com/|https://drive\.usercontent\.google\.com/download\?id=|https://www\.dropbox\.com/scl/fi/]]}},
      u2={{BodyMatch, where="urls", regexp=[[\.(?:scr|exe|7z|zip|cmd|js|rar|pif|vbs|vbe|bat|wsf|jar|cab|dat|vhdx|iso|dot|nls|bz2?|ace|lzh|tar|t?gz|hta|msi)$]]}},
      u3={{BodyMatch, where="urls", regexp=[[\.pages\.dev/]]}},
      u4={{check.pdf_urls, regexp=[[\.(?:scr|exe|7z|zip|cmd|js|rar|pif|vbs|vbe|bat|wsf|jar|cab|com|dat|vhdx|iso|dot|nls|bz2?|ace|lzh|tar|t?gz|hta|msi)$]]}},
      u5={"URLS_PDF_IP"},
      a10={"ATTACHMENT_HTML_FILE"},
      a11={"ATTACHMENT_ARCHIVED_ZIP_FILE"},
      a12={"ATTACHMENT_MACRO_DOC"},
    },
      {check.from_second_level_domain, regexp=[[\.(?:by|ru)\b]], negative=true},
      {HeaderMatch, header="From", regexp=[[(?i)[.@](?:stanfordproofreading\.com|ipdinstitute\.ch|sipatex\.co\.id|ppcastellon\.com|kinotuskanac\.hr|dostavazvuka\.hr|chunta\.com)]], negative=true},
    },
    Actions={
    },
  },
  {
    Id="feed_bbx_strong_tracking_based_ugr_ph",
    Conditions={
      {check.uniq_non_av_urls, value=1},
      {Any,
      var1={"TEXT_INPUT_URL"},
      var2={{CategoryMatch, category="Content/Phishing_test/LLM/email_notification"}},
      var3={{CategoryMatch, category="Content/Other/Password"}},
      var4={"CATEGORY_EMAIL_NOTIFICATION"},
    },
      "URLS_GOOGLE_REDIRECT",
      "URLS_FROM_DIF_DOMAIN",
    },
    Actions={
    },
  },
  {
    Id="feed_bbx_strong_tracking_based_cnfs_hunter",
    Conditions={
      {Any,
      var1={{CategoryMatch, category="Content/ChinaFactory/ChinaFactoryStrong"}},
      var2={{CategoryMatch, category="Content/ChinaFactory/WeAre/WeAreStrong"}},
    },
      "HEADERS_NOT_IN_REPLY",
      {check.reputation_lists, value="eternal_quarantine_domain"},
      {check.reputation_lists, value="not_seen_domains"},
    },
    Actions={
    },
  },
  {
    Id="feed_bbx_strong_tracking_based_invest_hunter",
    Conditions={
      {check.uniq_non_av_urls, max=4, min=0},
      {Any,
      var1={{CategoryMatch, category="Content/Investment/General"}},
      var2={{CategoryMatch, category="Content/Loan/General/LoanStrong"}},
    },
      {check.reputation_lists, value="eternal_quarantine_domain"},
      {check.reputation_lists, value="not_seen_domains"},
    },
    Actions={
    },
  },
  {
    Id="feed_bbx_silent_strong_tracking_based_upp_hunter",
    Conditions={
      {check.uniq_non_av_urls, value=1},
      {Any,
      var1={"URLS_PROB_PHISHING"},
      var2={"URLS_PROB_PHISHING_AVG"},
    },
      {check.reputation_lists, value="eternal_quarantine_domain"},
      {check.reputation_lists, value="not_seen_domains"},
      {BodyMatch, where="urls", regexp="^mailto:", negative=true},
      {BodyMatch, where="urls", regexp=[[\.(?:jpe?g|png|bmp|gif|svg)/b]], negative=true},
    },
    Actions={
    },
  },
  {
    Id="feed_bbx_silent_strong_tracking_based_jp_unseen",
    Conditions={
      {check.uniq_non_av_urls, max=20},
      "HEADERS_NOT_IN_REPLY",
      "HEADERS_NOT_LIST",
      "BODY_OR_HEADERS_JP",
      {Any,
      not_seen_ip={{check.reputation_lists, value="eternal_quarantine_ip"},{check.reputation_lists, value="not_seen_ips"}},
      not_seen_url={{check.reputation_lists, value="eternal_quarantine_domain"},{check.reputation_lists, value="not_seen_urls_domains"}},
      not_seen_domain={{check.reputation_lists, value="eternal_quarantine_domain"},{check.reputation_lists, value="not_seen_domains"}},
    },
      {Any,
      bb1={{CategoryMatch, category="Eastern/Content/MoneyJapanese"}},
      bb2={{CategoryMatch, category="Eastern/Content/Phishing"}},
      bb3={{CategoryMatch, category="Eastern/Content/Porns/PersonalMessage"}},
      bb4={{CategoryMatch, category="Content/Phishing/Known_Companies_Names_weak"}},
      bb5={{CategoryMatch, category="Content/ChinaFactory/CoLtd"}},
      bb6={{CategoryMatch, category="Test/PR/Payment_systems"}},
      bb7={{CategoryMatch, category="Tricks/FalseNotifications"}},
      from1={{check.from_domain, regexp=[[^[a-z]++\d++\.[^\.]++\.com$]]}},
      from2={"FROM_DIFFERENT_KNOWN"},
      from3={"FROM_KNOWN_COMPANIES_WO_KNOWN_DOMAIN"},
      from4={"FROM_NEW_DOMAIN_AVERAGE"},
      from5={"FROM_LIKELY_RANDOM"},
      one_url={"URLS_FROM_DIF_DOMAIN",{check.uniq_non_av_urls, value=1},{BodyMatch, where="urls", regexp="^https?://[^/]++/?$", negative=true}},
      url_susp={"URLS_SUSP_TLD"},
      smtp_from={{check.smtp_from_domain, regexp=[[^[a-z]++\d++\.[^\.]++\.com$]]},"HEADERS_DOMAIN_FROM_NOT_MATCHES_SMTP"},
      url_phish={"URLS_PROB_PHISHING"},
      url_weird={"URLS_WEIRD_SYMBOLS"},
      mailer_other={"MAILER_OTHER"},
      mailer_trash={"MAILER_TRASH_MAILERS"},
      mailer_cn_trash={"MAILER_CN_TRASH_MAILERS"},
    },
      {Any,
      url_from_dif={"URLS_FROM_DIF_DOMAIN"},
      urls_not_same={{check.uniq_non_av_urls, min=2},{UrlsSameDomain, negative=true}},
    },
      {FromList, list="real_kaspersky_domains", negative=true},
      {check.from_domain, list="real_kaspersky_domains_new", negative=true},
      {FromList, list="mail_free_hosting", negative=true},
      {check.msgid_domain, value="odspnotify", negative=true},
      {check.msgid_domain, value="sfdc.net", negative=true},
      {check.msgid_domain, value="shopify.com", negative=true},
      {check.msgid_domain, regexp=[[\.(?:prd\.bm\.internal|mpse\.jp|cybozu\.com|xt\.local|mgzn\.jp|wb\.t\d++\.domain|maildeliver\.jp|sakura\.ne\.jp|hubspotemail\.net|(?:prod|exchangelabs)\.outlook\.com|xserver\.jp|salesforce\.com|ponta\.jp|prod\.jp\.local)$]], negative=true},
      {check.smtp_from_domain, regexp=[[\b(?:mandrillapp\.com|cuenote\.jp|arara\.com|\d++auto\.biz)\b]], negative=true},
      {HeaderMatch, header="From", regexp="[а-яёА-ЯЁ]", negative=true},
      {HeaderMatch, header="X-Mailer", regexp=[[^\s*+(?:HM System|TRICORN KREISEL|ZuckMail \[|PHPMailer [^\(]++\(|nlserver, Build \d++\.|Zoho Marketing Automation|Becky!|ClickM@iler|Cybozu MailWise\b)]], negative=true},
      {HeaderMatch, header="Message-Id", regexp=[[\.tdm@[a-z]++\.mag2\w++\.com\b]], negative=true},
      {BodyMatch, where="urls", regexp=[[/(?:forms\.gle|meet\.google\.com|teams\.microsoft\.com/meet/|/docs\.google\.com/forms|/register\.amazonbusinessxchange\.jp/)/|/x\.com/|(?:www\.|/)instagram\.com/|\.pdf$|/timerex\.(?:net|me)/|/t\.me/|/tapupu\.work/|\.zendesk\.com/|\bzoom\.us/|\bplay\.google\.com/store/apps]], negative=true},
      {check.second_level_domains, all=true, regexp=[[\.jp$]], negative=true},
      {CheckUrlsCount, all=true, regexp=[[/aka\.ms|^mailto:|\bzoom\.us/|\.(?:jpe?g|png|bmp|gif|svg)$|\bmicrosoft\.com\b|\.cuenote\.jp/]], negative=true},
      {UrlsList, list="pop_free_hosting", negative=true},
      {UrlsList, list="doc_share_hosting", negative=true},
      {AttachmentHeaderMatch, header="Content-Type", regexp=[[(?i)(?:application/(?:pdf|zip|json)(?:;|$)|\Wname=\s*+"?.+\.pdf"?(?:;|$))]], negative=true},
      {Exception, header="From", regexp=[[\braddarj\.org\b|\bmedia-outreach\.com\b|[@.]rosatom\.kz\.local\b|\bmag2letter\.com\b|\b8card\.net\b]]},
    },
    Actions={
    },
  },
  {
    Id="feed_bbx_strong_tracking_based_rf_mcu",
    Conditions={
      "HEADERS_DOMAIN_FROM_NOT_MATCHES_DOMAIN_REPLY_TO",
      "REPLY_TO_FREE_HOSTING",
      {HeaderMatchList, list="mail_free_hosting", header="From", negative=true},
      {check.reputation_lists, value="month_created"},
      {CategoryMatch, category="Tricks/Forms", negative=true},
      {CategoryMatch, category="Tricks/Registration", negative=true},
      {check.from_domain, regexp=[[\bwixemails\.com\b|\bzohosubscriptions\.com\b]], negative=true},
    },
    Actions={
    },
  },
  {
    Id="feed_bbx_strong_tracking_based_b2b_hunter",
    Conditions={
      {CategoryMatch, category="Content/Other/B2b/B2bWeak/B2bStrong"},
      {CategoryMatch, category="Content/Other/B2b/ContactToDiscuss"},
      {CategoryMatch, category="Content/Other/my_name_is"},
      {check.reputation_lists, value="eternal_quarantine_domain"},
      {check.reputation_lists, value="not_seen_domains"},
      "HEADERS_NOT_IN_REPLY",
    },
    Actions={
    },
  },
  {
    Id="feed_bbx_md5_based_one_susp_tld",
    Conditions={
      {check.uniq_non_av_urls, value=1},
      "URLS_SUSP_TLD",
      {HeaderMatch, header="Message-Id", regexp=[[\.autoreply@mail\.ru>]], negative=true},
    },
    Actions={
    },
  },
  {
    Id="feed_bbx_engine_based_one_susp_tld",
    Conditions={
      "URLS_SUSP_TLD",
      {check.uniq_non_av_urls, value=1},
    },
    Actions={
    },
  },
  {
    Id="feed_bbx_strong_tracking_based_fkk_hunter",
    Conditions={
      {check.reputation_lists, value="eternal_quarantine_domain"},
      {check.reputation_lists, value="not_seen_domains"},
      "FROM_KNOWN_COMPANIES_WO_KNOWN_DOMAIN",
    },
    Actions={
    },
  },
  {
    Id="feed_bbx_strong_tracking_based_fkb_hunter",
    Conditions={
      {check.reputation_lists, value="eternal_quarantine_domain"},
      {check.reputation_lists, value="not_seen_domains"},
      "FROM_BANKS_WO_CORRECT_FROM_DOMAIN",
    },
    Actions={
    },
  },
  {
    Id="feed_bbx_strong_tracking_based_mua_hunter",
    Conditions={
      {check.reputation_lists, value="eternal_quarantine_domain"},
      {check.reputation_lists, value="not_seen_domains"},
      {HasHeader, header="X-Mailer"},
      {HasHeader, header="User-Agent"},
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
      {Exception, header="X-MAILER", regexp=[[^\s*+Zoho Mail\s*+$]]},
      {Exception, header="X-MAILER", regexp=[[^\s*+MessagingEngine.com]]},
      {Exception, header="X-MAILER", regexp=[[^\s*+ PromedWeb\s*+$]]},
    },
    Actions={
    },
  },
  {
    Id="feed_bbx_strong_tracking_based_mc_hunter",
    Conditions={
      "HEADERS_NOT_IN_REPLY",
      "MONTH_REGISTERED_DOMAIN",
      {check.reputation_lists, value="eternal_quarantine_domain"},
      {check.reputation_lists, value="not_seen_domains"},
      {check.rcpts_to_second_level_domains, hash="6f0c9e8027ef9720f9caedaef4e200b5", negative=true},
      {check.received_for_second_level_domains, hash="6f0c9e8027ef9720f9caedaef4e200b5", negative=true},
      {HeaderMatch, header="To", regexp=[[@kaspersky\.[a-z]{2,3}\b]], negative=true},
    },
    Actions={
    },
  },
  {
    Id="feed_bbx_strong_tracking_based_rf_hunter",
    Conditions={
      "HEADERS_DOMAIN_FROM_NOT_MATCHES_DOMAIN_REPLY_TO",
      "REPLY_TO_FREE_HOSTING",
      {check.reputation_lists, value="eternal_quarantine_domain"},
      {check.reputation_lists, value="not_seen_domains"},
      {CategoryMatch, category="Tricks/Forms", negative=true},
      {CategoryMatch, category="Tricks/Registration", negative=true},
    },
    Actions={
    },
  },
  {
    Id="feed_bbx_strong_tracking_based_cloud_hosting_app",
    Conditions={
      {Any,
      var1={{check.uniq_non_av_urls, value=1}},
      var2={{check.uniq_non_av_urls, max=10},{check.second_level_domains, regexp=[[(?:search|netlify|run|vercel|web)\.app/[^@]++@[\w-]++\.\w]]}},
    },
      {check.second_level_domains, regexp=[[(?:search|netlify|run|vercel|web)\.app$]]},
    },
    Actions={
    },
  },
  {
    Id="feed_bbx_strong_tracking_based_gg_hunter",
    Conditions={
      {HasHeader, header="X-Google-Group-Id"},
      {HasHeader, header="List-ID"},
      {HeaderMatch, header="List-Help", regexp=[[<https://support\.google\.com/]]},
      {HeaderMatch, header="List-Archive", regexp=[[<https://groups\.google\.com/]]},
      {check.reputation_lists, value="eternal_quarantine_domain"},
      {check.reputation_lists, value="not_seen_domains"},
    },
    Actions={
    },
  },
  {
    Id="feed_bbx_strong_tracking_based_wai_hunter",
    Conditions={
      {CategoryMatch, category="Tricks/WeAreInterested"},
      "HEADERS_NOT_IN_REPLY",
      "HEADERS_DOMAIN_FROM_NOT_MATCHES_DOMAIN_REPLY_TO",
      {check.reputation_lists, value="eternal_quarantine_domain"},
      {check.reputation_lists, value="not_seen_domains"},
    },
    Actions={
    },
  },
  {
    Id="feed_bbx_strong_tracking_based_asap_abuse",
    Conditions={
      {Any,
      var1={{check.any_to_email, value="asap-support-africa@kaspersky.com"}},
      var2={{check.any_to_email, value="asap-support-anz@kaspersky.com"}},
      var3={{check.any_to_email, value="asap-support-bnl@kaspersky.com"}},
      var4={{check.any_to_email, value="asap-support-china@kaspersky.com"}},
      var5={{check.any_to_email, value="asap-support-dach@kaspersky.com"}},
      var6={{check.any_to_email, value="asap-support-ee@kaspersky.com"}},
      var7={{check.any_to_email, value="asap-support-france@kaspersky.com"}},
      var8={{check.any_to_email, value="asap-support-iberia@kaspersky.com"}},
      var9={{check.any_to_email, value="asap-support-israel@kaspersky.com"}},
      var10={{check.any_to_email, value="asap-support-italy@kaspersky.com"}},
      var11={{check.any_to_email, value="asap-support-japan@kaspersky.com"}},
      var12={{check.any_to_email, value="asap-support-korea@kaspersky.com"}},
      var13={{check.any_to_email, value="asap-support-latam-pt@kaspersky.com"}},
      var14={{check.any_to_email, value="asap-support-me@kaspersky.com"}},
      var15={{check.any_to_email, value="asap-support-nordics@kaspersky.com"}},
      var16={{check.any_to_email, value="asap-support-ru@kaspersky.com"}},
      var17={{check.any_to_email, value="asap-support-sa@kaspersky.com"}},
      var18={{check.any_to_email, value="asap-support-sea@kaspersky.com"}},
      var19={{check.any_to_email, value="asap-support-turkey@kaspersky.com"}},
      var20={{check.any_to_email, value="asap-support-uk@kaspersky.com"}},
      var21={{check.received_for_email, value="asap-support-africa@kaspersky.com"}},
      var22={{check.received_for_email, value="asap-support-anz@kaspersky.com"}},
      var23={{check.received_for_email, value="asap-support-bnl@kaspersky.com"}},
      var24={{check.received_for_email, value="asap-support-china@kaspersky.com"}},
      var25={{check.received_for_email, value="asap-support-dach@kaspersky.com"}},
      var26={{check.received_for_email, value="asap-support-ee@kaspersky.com"}},
      var27={{check.received_for_email, value="asap-support-france@kaspersky.com"}},
      var28={{check.received_for_email, value="asap-support-iberia@kaspersky.com"}},
      var29={{check.received_for_email, value="asap-support-israel@kaspersky.com"}},
      var30={{check.received_for_email, value="asap-support-italy@kaspersky.com"}},
      var31={{check.received_for_email, value="asap-support-japan@kaspersky.com"}},
      var32={{check.received_for_email, value="asap-support-korea@kaspersky.com"}},
      var33={{check.received_for_email, value="asap-support-latam-pt@kaspersky.com"}},
      var34={{check.received_for_email, value="asap-support-me@kaspersky.com"}},
      var35={{check.received_for_email, value="asap-support-nordics@kaspersky.com"}},
      var36={{check.received_for_email, value="asap-support-ru@kaspersky.com"}},
      var37={{check.received_for_email, value="asap-support-sa@kaspersky.com"}},
      var38={{check.received_for_email, value="asap-support-sea@kaspersky.com"}},
      var39={{check.received_for_email, value="asap-support-turkey@kaspersky.com"}},
      var40={{check.received_for_email, value="asap-support-uk@kaspersky.com"}},
      var41={{HeaderMatch, header="To", regexp=[[(?i)\basap-support-\w++@kaspersky\.com\b]]}},
    },
      "FROM_MAIL_FREE_HOSTING",
    },
    Actions={
    },
  },
  {
    Id="feed_bbx_strong_tracking_based_en_hunter",
    Conditions={
      "CATEGORY_EMAIL_NOTIFICATION",
      {CategoryMatch, category="Test/Verification_Codes", negative=true},
      {check.reputation_lists, value="eternal_quarantine_domain"},
      {check.reputation_lists, value="not_seen_domains"},
      {check.received_for_second_level_domains, hash="6f0c9e8027ef9720f9caedaef4e200b5", negative=true},
      {check.rcpts_to_second_level_domains, hash="6f0c9e8027ef9720f9caedaef4e200b5", negative=true},
      {HeaderMatch, header="To", regexp=[[(?i)@kaspersky\.]], negative=true},
      {HasHeader, header="Referenses", negative=true},
      {HeaderMatch, header="Cc", regexp="(?:[^@]+@){2}", negative=true},
      {HeaderMatch, header="To", regexp="(?:[^@]+@){2}", negative=true},
      {Exception, header="From", regexp=[[\bprairiemeadowshotel\.com\b]]},
    },
    Actions={
    },
  },
  {
    Id="feed_bbx_engine_based_one_pdf_phish",
    Conditions={
      {check.pdf_urls, count=true, value=1},
      "URLS_PDF_PROB_PHISHING_AVG",
    },
    Actions={
    },
  },
  {
    Id="feed_bbx_engine_based_one_free_url",
    Conditions={
      {check.uniq_non_av_urls, value=1},
      "URLS_FREE_DOMAIN_URL",
    },
    Actions={
    },
  },
  {
    Id="feed_bbx_engine_based_one_msdos_url",
    Conditions={
      {check.uniq_non_av_urls, value=1},
      "URLS_END_MSDOS",
    },
    Actions={
    },
  },
  {
    Id="feed_bbx_engine_based_one_pdf_ip",
    Conditions={
      {check.pdf_urls, count=true, value=1},
      "URLS_PDF_IP",
    },
    Actions={
    },
  },
  {
    Id="feed_bbx_md5_based_one_pdf_new",
    Conditions={
      {check.pdf_urls, count=true, value=1},
      "URLS_PDF_SUSP_TLD",
    },
    Actions={
    },
  },
  {
    Id="feed_bbx_engine_based_one_weird_free",
    Conditions={
      {check.uniq_non_av_urls, value=1},
      "URLS_WEIRD_FREE_HOSTING",
    },
    Actions={
    },
  },
  {
    Id="feed_bbx_engine_based_one_pdf_free",
    Conditions={
      {check.pdf_urls, count=true, value=1},
      "URLS_PDF_AVG_FREE_CLOUD_HOSTING",
    },
    Actions={
    },
  },
  {
    Id="feed_bbx_md5_based_one_pdf_msdos",
    Conditions={
      {check.pdf_urls, count=true, value=1},
      "URLS_PDF_END_MSDOS",
    },
    Actions={
    },
  },
  {
    Id="feed_bbx_md5_based_one_msdos_url",
    Conditions={
      {check.uniq_non_av_urls, value=1},
      "URLS_END_MSDOS",
    },
    Actions={
    },
  },
  {
    Id="feed_bbx_md5_based_one_pdf_weird",
    Conditions={
      {check.pdf_urls, count=true, value=1},
      "URLS_PDF_WEIRD_FREE_HOSTING",
    },
    Actions={
    },
  },
  {
    Id="feed_bbx_md5_based_one_pdf_short",
    Conditions={
      {check.pdf_urls, count=true, value=1},
      "URLS_PDF_SHORT_URLS_UNION",
    },
    Actions={
    },
  },
  {
    Id="feed_bbx_engine_based_one_weird_sym_url",
    Conditions={
      {check.uniq_non_av_urls, value=1},
      "URLS_WEIRD_SYMBOLS_FULL",
    },
    Actions={
    },
  },
  {
    Id="feed_bbx_md5_based_one_pdf_free_dom",
    Conditions={
      {check.pdf_urls, count=true, value=1},
      "URLS_PDF_FREE_DOMAIN_URL",
    },
    Actions={
    },
  },
  {
    Id="feed_bbx_engine_based_one_pdf_weird",
    Conditions={
      {check.pdf_urls, count=true, value=1},
      "URLS_PDF_WEIRD_FREE_HOSTING",
    },
    Actions={
    },
  },
  {
    Id="feed_bbx_engine_based_one_pdf_free_dom",
    Conditions={
      {check.pdf_urls, count=true, value=1},
      "URLS_PDF_FREE_DOMAIN_URL",
    },
    Actions={
    },
  },
  {
    Id="feed_bbx_md5_based_one_free_url",
    Conditions={
      {check.uniq_non_av_urls, value=1},
      "URLS_FREE_DOMAIN_URL",
    },
    Actions={
    },
  },
  {
    Id="feed_bbx_engine_based_one_pdf_msdos",
    Conditions={
      {check.pdf_urls, count=true, value=1},
      "URLS_PDF_END_MSDOS",
    },
    Actions={
    },
  },
  {
    Id="feed_bbx_md5_based_one_weird_free",
    Conditions={
      {check.uniq_non_av_urls, value=1},
      "URLS_WEIRD_FREE_HOSTING",
    },
    Actions={
    },
  },
  {
    Id="feed_bbx_engine_based_one_pdf_new",
    Conditions={
      {check.pdf_urls, count=true, value=1},
      "URLS_PDF_SUSP_TLD",
    },
    Actions={
    },
  },
  {
    Id="feed_bbx_md5_based_one_weird_sym_url",
    Conditions={
      {check.uniq_non_av_urls, value=1},
      "URLS_WEIRD_SYMBOLS_FULL",
    },
    Actions={
    },
  },
  {
    Id="feed_bbx_md5_based_one_pdf_ip",
    Conditions={
      {check.pdf_urls, count=true, value=1},
      "URLS_PDF_IP",
    },
    Actions={
    },
  },
  {
    Id="feed_bbx_md5_based_one_pdf_free",
    Conditions={
      {check.pdf_urls, count=true, value=1},
      "URLS_PDF_AVG_FREE_CLOUD_HOSTING",
    },
    Actions={
    },
  },
  {
    Id="feed_bbx_md5_based_one_pdf_wp",
    Conditions={
      {check.pdf_urls, count=true, value=1},
      "URLS_PDF_WP_CONTENT",
    },
    Actions={
    },
  },
  {
    Id="feed_bbx_engine_based_one_pdf_wp",
    Conditions={
      {check.pdf_urls, count=true, value=1},
      "URLS_PDF_WP_CONTENT",
    },
    Actions={
    },
  },
  {
    Id="feed_bbx_md5_based_one_pdf_zip",
    Conditions={
      {check.pdf_urls, count=true, value=1},
      "URLS_PDF_ZIP",
    },
    Actions={
    },
  },
  {
    Id="feed_bbx_md5_based_one_pdf_phish",
    Conditions={
      {check.pdf_urls, count=true, value=1},
      "URLS_PDF_PROB_PHISHING_AVG",
    },
    Actions={
    },
  },
  {
    Id="feed_bbx_engine_based_one_pdf_zip",
    Conditions={
      {check.pdf_urls, count=true, value=1},
      "URLS_PDF_ZIP",
    },
    Actions={
    },
  },
  {
    Id="feed_bbx_engine_based_url_host_bl",
    Conditions={
      {check.url_host_is_black},
    },
    Actions={
    },
  },
  {
    Id="feed_bbx_md5_based_url_host_bl",
    Conditions={
      {check.url_host_is_black},
    },
    Actions={
    },
  },
  {
    Id="feed_bbx_silent_engine_based_one_pdf_short",
    Conditions={
      {check.pdf_urls, count=true, value=1},
      "URLS_PDF_SHORT_URLS_UNION",
    },
    Actions={
    },
  },
  {
    Id="feed_bbx_md5_based_ip_hunter",
    Conditions={
      {check.reputation_lists, value="eternal_quarantine_ip"},
      {check.reputation_lists, value="not_seen_ips"},
    },
    Actions={
    },
  },
  {
    Id="feed_bbx_strong_tracking_based_msgid_14_16",
    Conditions={
      "MAILER_MISSED",
      "MSGID_DATE_HEX32",
      {HeaderMatch, header="Message-ID", regexp=[[<\d{14}\.[A-F\d]{16}@]]},
      {Exception, header="From", regexp=[=[[@.]api\.de\b]=]},
      {Exception, header="From", regexp=[=[[@.]italcambio\.com\b]=]},
      {Exception, header="From", regexp=[=[[@.]newsletter\.cityline\.com\b]=]},
      {Any,
      seq1={{check.mime_headers_sequence, value="from:to:subject:date:message-id:content-type:content-transfer-encoding:"}},
      seq2={{check.mime_headers_sequence, value="from:to:date:message-id:content-type:content-transfer-encoding:"}},
      seq3={{check.mime_headers_sequence, value="from:to:date:message-id:content-type:content-transfer-encoding:subject:"}},
      seq4={{check.mime_headers_sequence, value="from:to:subject:date:message-id:list-unsubscribe:content-type:content-transfer-encoding:"}},
    },
    },
    Actions={
    },
  },
  {
    Id="feed_bbx_strong_tracking_based_not_32_28",
    Conditions={
      "CONTENT_TYPE_BOUNDARY_HEX_NOT_32_28",
      "MSGID_LOWCAPS_HEX_NOT_32_28_WITH_40",
      {Exception, header="From", regexp=[=[[@.]ac-forum\.ru\b]=]},
      {Exception, header="From", regexp=[=[[@.]cta-news\.ru\b]=]},
      {Exception, header="From", regexp=[=[[@.]primevents\.ru\b]=]},
      {Exception, header="From", regexp=[=[[@.]softlinedirect\.ru\b]=]},
    },
    Actions={
    },
  },
  {
    Id="feed_bbx_engine_based_cloud_quaran",
    Conditions={
      {CloudQuarantineStatus},
      {check.from_domain, regexp=[[(?i)\.(?:gov|edu|co\.il)(?:\.[\w-]+)?$|metrika-tech\.ru|[@.]eobuv\.sk\b]], negative=true},
      {check.msgid_second_level_domain, regexp=[[(?i)\.actionmedia]], negative=true},
      {FromList, list="cloud_quarantine_exceptions_from", negative=true},
      {UrlsList, list="cloud_quarantine_exceptions_urls", negative=true},
    },
    Actions={
    },
  },
  {
    Id="recently_registered_domain",
    Conditions={
      {check.reputation_lists, value="month_created_from"},
    },
    Actions={
      {DoSetInfo, info="{recently_registered_domain}"},
      {DoSetCategoryInfo, category="recently_registered_domain"},
    },
  },
  {
    Id="recently_registered_domain_eternal",
    Conditions={
      {HeaderMatch, header="X-Test", regexp="^ f6a4e9328489b16911a12b9ced851c69$"},
    },
    Actions={
      {DoSetInfo, info="{recently_registered_domain_eternal}"},
      {DoSetCategoryInfo, category="recently_registered_domain"},
    },
  },
  {
    Id="first_seen_domain",
    Conditions={
      {check.reputation_lists, value="eternal_quarantine_domain"},
      {check.reputation_lists, value="not_seen_domains"},
    },
    Actions={
      {DoSetInfo, info="{first_seen_domain}"},
      {DoSetCategoryInfo, category="first_seen_domain"},
    },
  },
  {
    Id="first_seen_domain_eternal",
    Conditions={
      {HeaderMatch, header="X-Test", regexp="^ f1d29a4acaf26db57211d8db09ed1adf$"},
    },
    Actions={
      {DoSetInfo, info="{first_seen_domain_eternal}"},
      {DoSetCategoryInfo, category="first_seen_domain"},
    },
  },
  {
    Id="first_seen_and_recently_registered_domain",
    Conditions={
      {check.reputation_lists, value="month_created_from"},
      {check.reputation_lists, value="eternal_quarantine_domain"},
      {check.reputation_lists, value="not_seen_domains"},
    },
    Actions={
      {DoSetInfo, info="{first_seen_and_recently_registered_domain}"},
      {DoSetCategoryInfo, category="first_seen_and_recently_registered_domain"},
    },
  },
  {
    Id="first_seen_and_recently_registered_domain_eternal",
    Conditions={
      {HeaderMatch, header="X-Test", regexp="^ 5dbc96fdca67e09bc7c880727a8d672f$"},
    },
    Actions={
      {DoSetInfo, info="{first_seen_and_recently_registered_domain_eternal}"},
      {DoSetCategoryInfo, category="first_seen_and_recently_registered_domain"},
    },
  },
  {
    Id="bec_ai",
    Conditions={
      {check.text_size, max=3000},
      {check.uniq_non_av_urls, value=0},
      {CategoryMatch, category="Content/Phishing_test/BEC_ai"},
      {check.burstiness, max=12},
      {check.perelman_burstiness, max=-0.1},
      "FROM_MAIL_FREE_HOSTING",
      {HeaderMatch, header="Content-Type", regexp="multipart/(?:mixed|report)", negative=true},
    },
    Actions={
      {DoSetInfo, info="{bec_ai}"},
      {DoSetCategoryInfo, category="bec_ai"},
    },
  },
  {
    Id="b2b_eternal",
    Conditions={
      {HeaderMatch, header="X-Test", regexp="^ 3941395667b845fd945b3c00c2d71c74$"},
    },
    Actions={
      {DoSetInfo, info="{b2b_eternal}"},
      {DoSetCategoryInfo, category="b2b"},
    },
  },
  {
    Id="list_linking_advanced_eternal",
    Conditions={
      {HeaderMatch, header="Subject", regexp="^ f04ebe728609450d80b18c73c01cdf05$"},
    },
    Actions={
      {DoSetInfo, info="{list_linking_advanced_eternal}"},
      {DoSetCategoryInfo, category="list_linking"},
    },
  },
  {
    Id="Ombmb_gd_advanced",
    Conditions={
      {Any,
      bb={{CategoryMatch, category="Tricks/Registration"}},
      fr={{HeaderMatch, header="From", regexp="@(?:subscription|update|service)"}},
      txt={{BodyMatch, where="text", regexp="GovDelivery Communications Cloud"}},
    },
      {check.uniq_non_av_urls, min=8},
      "CONTENT_ALTERNATIVE",
      "MAILER_MISSED",
      {HeaderMatch, header="Subject", regexp=[[(?i)(?:^[\s\x{FEFF}]*+|\][\s\x{FEFF}]*+|\*{3}[\s\x{FEFF}]*+)(?:R[ev]\s*+[\[:]|Fwd?\s*+:)]], negative=true},
      {HeaderMatch, header="From", regexp=[[\.gov]]},
      {HeaderMatch, header="Message-ID", regexp=[[<\d++\.\d++@]]},
      {BodyMatch, where="urls", regexp=[[\.govdelivery\.com\b|\blnks\.gd\b]]},
      {HeaderMatch, header="Errors-To", regexp=[[\.gov]]},
      "BODY_LOADABLE_IMAGE_URLS",
    },
    Actions={
      {DoSetInfo, info="{Ombmb_gd_advanced}"},
      {DoSetCategoryInfo, category="list_linking"},
    },
  },
  {
    Id="Ombmb_advanced",
    Conditions={
      {check.uniq_non_av_urls, max=70},
      {CategoryMatch, category="Tricks/Registration"},
      {CategoryMatch, category="Tricks/ReadAttachment", negative=true},
      {CategoryMatch, category="Content/Other/Rus_orders/Order_in_subj", negative=true},
      {CategoryMatch, category="Content/Other/B2b/B2bWeak/B2bStrong", negative=true},
      {HeaderMatch, header="User-Agent", regexp="Thunderbird", negative=true},
      {HeaderMatch, header="X-Mailer", regexp="Microsoft|Redmine|SAP NetWeaver|Event System|1C:Enterprise", negative=true},
      {check.from_second_level_domain, value=emlvalue.to_second_level_domain, negative=true},
      {FromList, list="known_banks", negative=true},
      {FromList, list="known_companies", negative=true},
      {FromList, list="mail_top_notspam", negative=true},
      {AttachmentHeaderMatch, header="Content-Disposition", regexp=[[\.txt|attachment;]], negative=true},
      {AttachmentHeaderMatch, header="Content-Type", regexp=[[(?i)application/(?:pdf|zip|msword|(?:x-)?msexcel|vnd\.ms-excel|vnd\.ms-word|vnd\.ms-powerpoint|vnd\.(?:[\w-]++\.)?opendocument\.text|vnd\.ms-access|msword doc|rtf|x-msword|vnd\.openxmlformats-officedocument)|message/rfc|name="?(?:[^.]++\.)++(7z|bzip2|b1|pk2|js|vbs|bat|scr|wsf|jar|exe|com|cmd|pif|ace|cab|docm|g?zip|rar|tar(?:-gz)|ace|pdf|cmd|dat|(?:doc|xls)[xm]?|x?html?|xml|txt|bin|cbr|deb|gz|one|pak|ppt|spl|tgz|xar|zipx|css|xps|iso|rtf|csv|odt|ics|psw|xll)"?\s*+(?:;|$)]], negative=true},
      {HeaderMatch, header="Subject", regexp=[[(?i)(?:^[\s\x{FEFF}]*+|\][\s\x{FEFF}]*+|\*{3}[\s\x{FEFF}]*+)(?:R[ev]\s*+[\[:]|Fwd?\s*+:)]], negative=true},
      {FromList, list="listlinking_exception_from", negative=true},
      {UrlsList, list="listlinking_exception_urls", negative=true},
      {HeaderMatch, header="List-Unsubscribe", regexp="/daily/", negative=true},
      {CheckUrlsCount, all=true, regexp=[[(?i)\bmedia-amazon\.com|https?://[^\./]++/|https?://adfs\.]], negative=true},
      {HasHeader, header="List-Subscribe", negative=true},
      {HasHeader, header="List-Post", negative=true},
    },
    Actions={
      {DoSetInfo, info="{Ombmb_advanced}"},
      {DoSetCategoryInfo, category="list_linking"},
    },
  },
  {
    Id="B2B_advanced_2",
    Conditions={
      {CategoryMatch, category="Content/Other/B2b/Themes"},
      {Any,
      bb1={{CategoryMatch, category="Content/Other/B2b/IfYouInterested"}},
      bb2={{CategoryMatch, category="Content/Other/B2b/ContactToDiscuss"}},
      bb3={{CategoryMatch, category="Content/ChinaFactory/WeAre"}},
      bb4={{CategoryMatch, category="Content/Special/SEO_Nightmare"}},
    },
      {HasHeader, header="References", negative=true},
      {HeaderMatch, header="Thread-Index", regexp=[[^\s*+\S{33,}\s*+$]], negative=true},
      {CategoryMatch, category="Content/Other/B2bException", negative=true},
      {CategoryMatch, category="Tricks/Registration", negative=true},
      {HeaderMatch, header="Content-Type", regexp=[[(?i)reply-type="?original]], negative=true},
      {FromList, list="mail_top_notspam", negative=true},
      {HeaderMatch, header="In-Reply-To", regexp=[[kaspersky\.com]], negative=true},
      {FromList, list="b2b_exception_from", negative=true},
      {UrlsList, list="b2b_exception_urls", negative=true},
    },
    Actions={
      {DoSetInfo, info="{B2B_advanced_2}"},
      {DoSetCategoryInfo, category="b2b"},
    },
  },
  {
    Id="B2B_advanced_1",
    Conditions={
      {Any,
      bb1={{CategoryMatch, category="Content/Other/B2b/Trainings"}},
      bb2={{CategoryMatch, category="Content/Massmail/Events"}},
      bb3={{CategoryMatch, category="Content/Other/B2b/General"}},
      bb4={{CategoryMatch, category="Content/Other/Databases"}},
      bb5={{CategoryMatch, category="Content/Other/B2b/B2bWeak/B2bStrong"}},
      bb6={{CategoryMatch, category="Content/ChinaFactory/ChinaFactoryStrong"}},
      bb7={{CategoryMatch, category="Content/Other/B2b/Partnership"}},
      bb8={{CategoryMatch, category="Content/Other/B2b/PublishYourPaper"}},
      bb9={{CategoryMatch, category="Content/Other/B2b/B2bRus"}},
      bb10={{CategoryMatch, category="Content/Seminar/SeminarStrong"}},
      bb11={{CategoryMatch, category="Content/Other/FirmRegistration"}},
      bb12={{CategoryMatch, category="Content/Other/Freight"}},
      bb14={{CategoryMatch, category="Content/Other/B2b/Themes"},{CategoryMatch, category="Content/Massmail/EventsDetails"},{CategoryMatch, category="Content/Massmail/Unsubscribe"},{HeaderMatch, header="Subject", regexp=[[(?i)(?:^\s*|\] ?)(Re:|Fwd?:)]], negative=true},{CategoryMatch, category="Tricks/Registration", negative=true},{HeaderMatch, header="Content-Type", regexp=[[(?i)reply-type="?original]], negative=true},{FromList, list="mail_top_notspam", negative=true}},
    },
      {CategoryMatch, category="Content/Other/B2bException", negative=true},
      {HeaderMatch, header="In-Reply-To", regexp=[[kaspersky\.com]], negative=true},
      {check.from_second_level_domain, value=emlvalue.to_second_level_domain, negative=true},
      {FromList, list="b2b_exception_from", negative=true},
      {UrlsList, list="b2b_exception_urls", negative=true},
      {HeaderMatch, header="To", regexp=[[@nzpp\.ru]], negative=true},
    },
    Actions={
      {DoSetInfo, info="{B2B_advanced_1}"},
      {DoSetCategoryInfo, category="b2b"},
    },
  },
}

White_rules={
  {
    Id="White_010",
    Conditions={
      "IS_EUGENE",
      {Any,
      var2={{HeaderMatch, header="References", regexp=[[@(?:[\w-]++\.)?kaspersky\.com>]]}},
      var3={{HeaderMatch, header="In-Reply-To", regexp=[[@(?:[\w-]++\.)?kaspersky\.com>]]}},
      var4={{BodyMatch, where="urls", regexp=[[^\s*+https?://eugene\.kaspersky\.(?:ru|com)/contacts/?\s*+$]]}},
    },
    },
    Actions={
      {DoSetInfo, info="{White_010}"},
    },
  },
  {
    Id="White_009",
    Conditions={
      {check.body_size, max=300000},
      {check.smtp_from_domain, regexp=[[kaspersky\.(?:ru|com)]]},
      {HeaderMatch, header="From", regexp=[[(?:^\s*+|<)(?:svc_bpmelmamail|ks365_noreply)@]]},
    },
    Actions={
      {DoSetInfo, info="{White_009}"},
    },
  },
  {
    Id="White_008",
    Conditions={
      {HeaderMatch, header="Subject", regexp="Suspicious SigPhish Rule"},
      {HeaderMatch, header="From", regexp="svc_ksnamr_reports"},
      {BodyMatch, where="urls", regexp=[[https://ksn-amr-reports\.avp\.ru]]},
    },
    Actions={
      {DoSetInfo, info="{White_008}"},
    },
  },
  {
    Id="White_007",
    Conditions={
      {check.body_size, max=100000},
      {check.smtp_from_domain, regexp=[[kaspersky\.(?:ru|com)]]},
      {HeaderMatch, header="From", regexp=[[<customerservicesolution@|^\s*+Kaspersky Lab\s*+<online@]]},
    },
    Actions={
      {DoSetInfo, info="{White_007}"},
    },
  },
  {
    Id="White_006",
    Conditions={
      "REPLY_TO_MISSED",
      {check.to_second_level_domain, hash="1a7d9d2a9a5601a2dc96f792ede0c6a7"},
      {check.to_second_level_domain, value=emlvalue.from_second_level_domain},
    },
    Actions={
      {DoSetInfo, info="{White_006}"},
    },
  },
  {
    Id="White_005",
    Conditions={
      {check.smtp_from_domain, regexp=[[kaspersky\.(?:com|ru)]]},
      {BodyMatch, where="urls", regexp=[[^https://sgetsearch\.cfr\.avp\.ru/app/kibana]]},
    },
    Actions={
      {DoSetInfo, info="{White_005}"},
    },
  },
  {
    Id="White_004",
    Conditions={
      {check.from, value="mail_techcfrinfra@kaspersky.com"},
      {check.msgid_domain, value="sget50.avp.ru"},
      {HeaderMatch, header="Subject", regexp=[[(?:^|\])\s*+ElastAlert]]},
    },
    Actions={
      {DoSetInfo, info="{White_004}"},
    },
  },
  {
    Id="White_003",
    Conditions={
      {check.from_domain, value="KSMG-01"},
      {check.msgid_domain, value="journal.report.generator"},
      {HeaderMatch, header="Subject", regexp=[[(?:^|\])\s*+Kaspersky Secure Mail Gateway. Scan status notification]]},
    },
    Actions={
      {DoSetInfo, info="{White_003}"},
    },
  },
  {
    Id="White_002",
    Conditions={
      "FROM_MAIL_FREE_HOSTING",
      "REPLY_TO_MISSED",
      {check.to_second_level_domain, hash="1a7d9d2a9a5601a2dc96f792ede0c6a7"},
    },
    Actions={
      {DoSetInfo, info="{White_002}"},
    },
  },
  {
    Id="White_001",
    Conditions={
      {check.body_size, max=100000},
      {check.smtp_from_domain, value="kaspersky.com"},
      {HeaderMatch, header="Subject", regexp="Kaspersky Security for Microsoft Office 365: Security alert"},
    },
    Actions={
      {DoSetInfo, info="{White_001}"},
    },
  },
}

