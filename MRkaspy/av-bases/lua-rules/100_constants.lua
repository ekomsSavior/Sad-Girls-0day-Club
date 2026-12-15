-- Error codes from KAS Engine
KasError = {
    KAS_OK                    = 0,
    KAS_ERROR_GSG             = 13,
    KAS_ERROR_INTERNAL        = 16,
    KAS_ERROR_NOT_IMPLEMENTED = 37
}

KasErrorMsg = {
    [KasError.KAS_OK]                    = "No error",
    [KasError.KAS_ERROR_GSG]             = "Image processor error",
    [KasError.KAS_ERROR_INTERNAL]        = "Internal error",
    [KasError.KAS_ERROR_NOT_IMPLEMENTED] = "Function not implemented yet"
}

-- Levels for Context:Logger
KAS_LOG_LEVEL = {
    QUIET = 0,
    CRIT = 1,
    ERROR = 2,
    WARNING = 3,
    NOTICE = 4,
    INFO = 5,
    DEBUG = 6,
    FLOOD = 7
}

-- based on enum CPCodes
KasCodePage = {
    UTF8 = 22,
}

-- Weight thresholds

probable_weight_threshold = {
  90,
  80,
  70,
  60
}

spam_weight_threshold = {
  100,
  90,
  80,
  75
}

rbl_threshold = {
    DNSBL_RESULT_LOW    = 50,
    DNSBL_RESULT_MEDIUM = 70,
    DNSBL_RESULT_HIGH   =100
}


-- Special registers
register_code= {
    REG_KE_PROFILES  = 98, -- profiles id is reported here
    REG_STATUS       = 16,
    REG_TO_QUARANTINE= 17,
    REG_METHOD       = 18
}

option_code = {
    FILTRATION_ON                    = 1,
    SPAM_RATE_LIMIT                  = 2,
    PROBABLE_SPAM_ON                 = 3,
    USE_LISTS                        = 6,
    DNS_HOST_IN_DNS                  = 8,
    HEADERS_TO_UNDISCLOSED           = 10,
    HEADERS_FROM_OR_TO_DIGITS        = 11,
    HEADERS_FROM_OR_TO_NO_DOMAIN     = 12,
    HEADERS_SUBJECT_TOO_LONG         = 13,
    HEADERS_SUBJECT_WS_OR_DOTS       = 14,
    HEADERS_SUBJECT_DIGIT_OR_TIME_ID = 15,
    LANG_CHINESE                     = 16,
    LANG_KOREAN                      = 17,
    LANG_THAI                        = 18,
    LANG_JAPANESE                    = 19,
    CF_OBSCENE                       = 20,
    DNS_DYNAMIC_RESOLVED_FROM        = 21,
    SPAM_FROM_RECIPIENT              = 22,

    CF_SIZE_LIMIT                    = 23,
    NO_TEXT_IMAGE_ONLY               = 24,
    INCORRECT_HTML_TAGS              = 25,
    EXECUTABLE_SCRIPTS               = 26,
    HIDDEN_ELEMENTS                  = 27,
    TRUST_EXCHANGE                   = 28,

    LANG_CYRILLIC                    = 29,
    LANG_UNICODE_CJK                 = 30,
    UDS1_ENABLED                     = 2147483648,
    EMPTY_BODY                       = 31,
    IP_ANALYZER_ENABLED              = 2147483649,
    DKIM_ENABLED                     = 1000,
    MTA_IS_ON_EDGE                   = 1001,
    SGET_MESSAGE_ID_HIGH             = 1002,
    SGET_MESSAGE_ID_LOW              = 1003,
    SGET_STREAM_ID                   = 1004,
    SGET_LANG_ID                     = 1005,
    NO_SKIP_AUTH                     = 1006,
    OFFICE365_AUTH                   = 1007,
    DYNAMIC_HEADERS                  = 1008,
    IP_REPUTATION_VERDICT            = 1009,
    SEND_EXTENDED_STATISTICS         = 1010,
    DEEPPHILTER                      = 1011,
    SEND_MODEL_WEIGHTS               = 1012,
    DNS_CHECK_HELO                   = 1013,
    DNS_CHECK_FROM                   = 1014,
    QRCODE_ENABLED                   = 1015,
    NO_SEND_STATISTICS               = 1016,
    SCAN_TYPE                        = 1017,
    IP_REPUTATION_RECEIVED           = 1018,
    MALFORMED_MESSAGES               = 1019,
    OUTBOUND                         = 2000,
    UNICODE_SPOOF                    = 2001,
    INTERNAL_MAIL                    = 2002,
    ADVANCE_PHISH                    = 2003,
    PRODUCT_KS365                    = 3000,
}

-- Values of option SCAN_TYPE
ScanType = {
    REGULAR = 0,
    FROM_QUARAN = 1,
    FROM_BACKUP = 2,
}

-- uds 1 categories
 UDS_CATEGORY_SPAM       = 0
 UDS_CATEGORY_NOT_SPAM   = 1
 UDS_CATEGORY_UNKNOWN    = 2
 UDS_CATEGORY_VIRUS      = 3

uds2_status = {
  CL_STAT_NOT_SPAM      = 1,
  CL_STAT_SPAM	        = 2,
  CL_STAT_PROBABLE_SPAM = 3,
  CL_STAT_SHINGLES      = 4,
  CL_STAT_CLEAN         = 5,
}

-- Rates added by misc methods

penalty_weight = {
  CONTENT_PROBABLE          = 70,
  DNSBL_MEDIUM              = 40,
  DNSBL_LOW                 = 20,
  NOT_IN_DNS                = 40,
  DYNAMIC_RESOLVED_FROM     = 10,
  UNROUTABLE_FROM           = 19,
  SURBL                     = 100,
  KAS_SURBL                 = 100,
  HEADERS_TO_UNDISCLOSED    = 20,
  HEADERS_TO_EMPTY          = 55,
  HEADERS_REPLYTO_EMPTY     = 50,
  HEADERS_TO_BAD            = 20,
  UDS2_PROBABLE             = 20,
}

-- Status codes (from rules.macro)
status_code = {
  none          = 0, -- not sure about existance
  trusted       = 1,
  blacklisted   = 2,
  spam          = 3,
  probable_spam = 4,
  formal        = 5,
  not_detected  = 6,
  mass_mail     = 7,
}


-- Methods codes (from const.def)

method_code={

  detection_disabled   = 1,
  white_ip_list        = 11,
  white_email_list     = 12,
  white_phrases_list   = 13,
  trust_exchange       = 14,
  cleaned_by_uds       = 15,

  none                 = 30,
  test1                = 31,
  test2                = 32,
  test3                = 33,
  test4                = 34,
  test5                = 35,
  test6                = 36,
  test7                = 37,
  test8                = 38,
  test9                = 39,

  probable             = 41,
  mass_mail            = 42,

  black_ip_list        = 51,
  black_email_list     = 52,
  dnsbl                = 53,
  black_phrases_list   = 54,

  gsg1                 = 61,
  gsg2                 = 62,
  gsg7                 = 63,
  headers              = 64,
  headers_plus         = 65,
  surbl                = 66,
  content_terms        = 67,
  content_samples      = 68,
  content_main         = 69,
  content_urls_exps    = 70,
  uds                  = 71,
  uds_bl               = 72,
  multiple             = 73,
  gsg8                 = 74,
  gsg9                 = 75,
  mrterms              = 76,
  mrrules              = 77,
  kas_surbl            = 78,
  gsg10                = 79,
  gsg11                = 80,
  gsg12                = 81,
  content_html         = 82,
  uds2                 = 83,
  uds2_ext             = 84,
  gsg13                = 85,
  cloud                = 86,
  moebius_gsg          = 87,
  moebius_terms        = 89,
  smtp                 = 90,
  local_base           = 91,
  headers_auto         = 92,
  moebius_rules        = 93,
  dmarc_rule           = 94,
  reputation           = 95,
  headers_crawler      = 96,
  shikari_terms        = 97,
  shikari_terms_moebius= 98,
  shikari_gsg          = 101,
  shikari_rule          = 102,
  shikari_moebius_rule  = 103,
  shikari_gsg_moebius   = 104,
  unicode_spoof        = 105,
  personal             = 106,
  features             = 107,

  user                 = 88,
  error                = 99
}

method_title={
    detection_disabled= "detection disabled",
    white_ip_list     = "white ip list",
    white_email_list  = "white email list",
    white_phrases_list= "content [white phrases list]",
    trust_exchange    = "trusted Exchange signs",
    cleaned_by_uds    = "white maillist",

    none              = "none",
    test1             = "test1",
    test2             = "test2",
    test3             = "test3",
    test4             = "test4",
    test5             = "test5",
    test6             = "test6",
    test7             = "test7",
    test8             = "test8",
    test9             = "test9",

    probable          = "probable",
    mass_mail         = "mass mail",

    black_ip_list     = "black ip list",
    black_email_list  = "black email list",
    dnsbl             = "DNSBL",
    black_phrases_list= "content [black phrases list]",
    gsg1              = "GSG1",
    gsg2              = "GSG2",
    gsg7              = "GSG7",
    gsg8              = "GSG8",
    gsg9              = "GSG9",
    gsg10             = "GSG10",
    gsg11             = "GSG11",
    gsg12             = "GSG12",
    headers           = "headers",
    headers_plus      = "headers plus",
    surbl             = "SURBL",
    kas_surbl         = "KAS SURBL",
    content_terms     = "content [recent terms]",
    mrterms           = "content [mr terms]",
    mrrules           = "headers [mr headers]",
    content_samples   = "content [recent samples]",
    content_main      = "content [main]",
    content_urls_exps = "content [urls regexps]",
    uds               = "uds",
    uds_bl            = "uds bl",
    multiple          = "multiple",
    user              = "user defined",
    content_html      = "content [html]",
    uds2              = "uds2",
    uds2_ext          = "uds2 extended",
    gsg13             = "GSG13",
    cloud             = "Cloud",
    moebius_gsg       = "Moebius GSG",
    moebius_terms     = "Moebius terms",
    smtp              = "SMTP",
    local_base        = "Local base",
    headers_auto      = "headers auto",
    moebius_rules     = "Moebius rules",
    dmarc_rule        = "Dmarc rule",
    reputation        = "Reputation [sender and content]",
    headers_crawler   = "headers plus [crawler]",
    shikari_terms     = "Shikari Terms [main]",
    shikari_terms_moebius=
                        "Shikari Terms [moebius]",
    shikari_gsg       = "Shikari gsg",
    shikari_rule      = "Shikari rule",
    shikari_moebius_rule  = "Shikari moebius rule",
    shikari_gsg_moebius = "Shikari moebius gsg",
    unicode_spoof = "Unicode spoofing",
    personal = "personal",
    features = "Feature based rules",
    error             = "Error",
}

-- Info for message catetories
category_infos={
    phishing = "Category: Phishing",
    spoofing = "Category: Spoofing",
    bec = "Category: BEC",
    bec_ai = "Category: BEC-AI",
    list_linking = "Category: List-linking",
    b2b = "Category: B2B",
    from_anomaly = "Category: From-Anomaly",
    recently_registered_domain = "Category: recently-registered-domain",
    first_seen_domain = "Category: first-seen-domain",
    first_seen_and_recently_registered_domain = "Category: first-seen-and-recently-registered-domain",
}

-- Msg part iterator modes
MSG_PARTS_ITERATOR_TYPE_RAW             = 1
MSG_PARTS_ITERATOR_TYPE_TEXT_RAW        = 2
MSG_PARTS_ITERATOR_TYPE_TEXT_CF_UTF8    = 3
MSG_PARTS_ITERATOR_TYPE_CF_RESULT       = 4

-- BodyMatch modes
CONDITION_BODY_MATCH_MODE_LIST = 1
CONDITION_BODY_MATCH_MODE_PCRE = 2

-- Attributes
attrs={
    MAIL_ATTR_CLIENT_ADDR  =  "client_address",        --/* client address */
    MAIL_ATTR_HELO_NAME   =  "helo_name",             --/* SMTP helo name */
    MAIL_ATTR_CLIENT_NAME  = "client_name",           --/* client hostname */

    MAIL_ATTR_MAIL_FROM    = "mail_from",             --/* MAIL FROM */
    MAIL_ATTR_RCPTS_TO     = "rcpts_to",              --/* Joined RCPT TO fields. ";" as a delimiter */

    MAIL_ATTR_IP_FROM_NAME = "ip_from_resolved_name", --/* PTR record of ip_from (envelope-ip) */

    MAIL_ATTR_MSG_URLS     = "msg_urls",              --/* number of urls from mime */

    MAIL_ATTR_MSG_SIZE     = "message_size",          --/* size of message */
    MAIL_ATTR_MSG_BODY_SIZE = "msg_body_size",         --/* size of full raw message body */
    MAIL_ATTR_MSG_BODY_TXT_SIZE = "msg_body_txt_size", --/* size of text part of message body. old style. for compatibility */
    MAIL_ATTR_MSG_ATT_NUM   = "att_number",            --/* number of attachments (mime parts without first one) */
    MAIL_ATTR_PEER_ADDRESS  = "peer_address",          --/* full network address of client side: unix:string or IP:string (DEPRECATED) */
    MAIL_ATTR_OS            = "os",                    --/* operation system ("linux" or "freebsd"+OS_VERSION) */
    MAIL_ATTR_CRYPTED       = "crypted",               --/* crypted message or not ("true" or "false") */
    MAIL_ATTR_KAS_VERSION   = "KAS_VERSION",           --/* kas engine version */
    MAIL_ATTR_KAS_PLUGINS_VERSION = "KAS_PLGS_VERSION", --/* kas plugins version string */

--/* KAS 3.0 mechanism support */
    MAIL_ATTR_BIG_FROM      = "FROM",                  --/* = mail_from */
    MAIL_ATTR_BIG_CATEGORY  = "CATEGORY",              --/* string with categories' names from cflib */

--/* application numbers */
    MAIL_ATTR_APPLICATION_ID               = "application_id",
    MAIL_ATTR_APPLICATION_VERSION_MAJOR    = "application_version_maj",
    MAIL_ATTR_APPLICATION_VERSION_MINOR    = "application_version_min",
    MAIL_ATTR_APPLICATION_VERSION_BUILD    = "application_version_build",

--/* GSG attributes */
    MAIL_ATTR_GSG_CORRUPTED_IMAGE_COUNT           =  "corrupted_image_count",
    MAIL_ATTR_GSG_FRAME_COUNT                     =  "frame_count",
    MAIL_ATTR_GSG_TEXT_FRAME_COUNT                =  "text_frame_count",
    MAIL_ATTR_GSG_PROCESSED_FRAMES_COUNT          =  "processed_frames_count",
    MAIL_ATTR_GSG_ALL_FRAMES_SYMBOLS_COUNT        =  "all_frames_symbols_count",
    MAIL_ATTR_GSG_ALL_FRAMES_WORDS_COUNT          =  "all_frames_words_count",
    MAIL_ATTR_GSG_ALL_FRAMES_LINES_COUNT          =  "all_frames_lines_count",
    MAIL_ATTR_GSG_BEST_FRAME_SYMBOLS_COUNT        =  "best_frame_symbols_count",
    MAIL_ATTR_GSG_BEST_FRAME_WORDS_COUNT          =  "best_frame_words_count",
    MAIL_ATTR_GSG_BEST_FRAME_LINES_COUNT          =  "best_frame_lines_count",
    MAIL_ATTR_GSG_BEST_FRAME_WIDTH                =  "best_frame_width",
    MAIL_ATTR_GSG_BEST_FRAME_TEXT_PERCENTAGE      =  "best_frame_text_percentage",
    MAIL_ATTR_GSG_BEST_FRAME_HEIGHT               =  "best_frame_height",
    MAIL_ATTR_GSG_JPG_COUNT                       =  "jpg_count",
    MAIL_ATTR_GSG_PNG_COUNT                       =  "png_count",
    MAIL_ATTR_GSG_GIF_COUNT                       =  "gif_count",
    MAIL_ATTR_GSG_MOST_WIDE_IMG_WIDTH             =  "most_wide_img_width",
    MAIL_ATTR_GSG_MOST_WIDE_IMG_HEIGHT            =  "most_wide_img_height",

--/* Matches results */
    MAIL_ATTR_ATTACHMENT_HEADER_MATCH_RESULT  =  "attachment_header_match_result",
    MAIL_ATTR_ATTACHMENT_HEADER_MATCH_PART    =  "attachment_header_match_part",
    MAIL_ATTR_FILTER_OPTIONS_RESULT   =  "options_result",

    MAIL_ATTR_MOEBIUS_POSITIVE_BASE_STAMP = "moebius_positive_base_stamp",
    MAIL_ATTR_MOEBIUS_NEGATIVE_BASE_STAMP = "moebius_negative_base_stamp",
    MAIL_ATTR_MOEBIUS_OFFLINE_BASE_STAMP  = "moebius_offline_base_stamp",

--/* bindings from config */
    MAIL_ATTR_CONFIG_USE_PROFILES           = "use_profiles",
    MAIL_ATTR_CONFIG_USE_GSG                = "use_GSG",
    MAIL_ATTR_CONFIG_USE_CONTENT_FILTRATION = "use_content_filtration",
    MAIL_ATTR_CONFIG_USE_SPF                = "use_SPF",
    MAIL_ATTR_CONFIG_USE_DNS                = "use_DNS",
    MAIL_ATTR_CONFIG_USE_SURBL              = "use_SURBL",
    MAIL_ATTR_CONFIG_USE_SURBL_DEFAULT      = "use_SURBL_default_list",
    MAIL_ATTR_CONFIG_USE_DNSBL              = "use_DNSBL",
    MAIL_ATTR_CONFIG_USE_DNSBL_DEFAULT      = "use_DNSBL_default_list",
    MAIL_ATTR_CONFIG_USE_MOEBIUS            = "use_moebius",
    MAIL_ATTR_CONFIG_PARSE_PLAIN_TEXT       = "parse_plain_text",
    MAIL_ATTR_CONFIG_PARSE_HTML             = "parse_html",
    MAIL_ATTR_CONFIG_PARSE_PDF              = "parse_pdf",
    MAIL_ATTR_CONFIG_PARSE_MSOFFICE         = "parse_msoffice",
    MAIL_ATTR_CONFIG_PARSE_RTF              = "parse_rtf",
    MAIL_ATTR_CONFIG_DNS_TIMEOUT            = "DNS_timeout_in_ms",
    MAIL_ATTR_CONFIG_RECEIVED_HEADERS_LIMIT = "received_headers_limit",
    MAIL_ATTR_CONFIG_IPS_OFFSET             = "ips_offset",
    MAIL_ATTR_CONFIG_CHECK_TIMEOUT          = "check_timeout",
    MAIL_ATTR_CONFIG_CLOUD_TRANSPORT_TYPE   = "cloud_transport_type",
    MAIL_ATTR_CONFIG_USE_CLOUD_VERDICT      = "use_cloud_verdict",
    MAIL_ATTR_CONFIG_USE_CLOUD_NOTIFICATION = "use_cloud_notification",
    MAIL_ATTR_CONFIG_CLOUD_VERDICT_TIMEOUT  = "cloud_verdict_timeout_in_ms",
}

UDS2=
{
    SHINGLES_DISTANCE_THRESHOLD = 30000,
    QUARANTINE_DISTANCE_THRESHOLD = 60000,
    MASS_MAIL_MINIMUM = 10
}

application_id_code =
{
    kis     = '1560421634',
    old_kis = '838350640',
    kse     = '1168',
    klms    = '1463',
    crawler = '46881',
    va      = '1735',
    kassdk  = '54945',
    kse365  = '1947',
}

HtmlErrorCode = {
    [1] = "NotClosedTag",                 -- <tag1 attr1 <tag2 attr2>
    [2] = "NotOpenedTag",                 -- <tag1 attr1> text1 > text2 <tag2 attr2>
    [3] = "DoubleSlashInCloseTag",        -- </font/>   
    [4] = "NotClosedAttributeQuote",      -- <font color="#006600" face="Verdan> I am invisibale text </font></table></BODY></HTML>
    [5] = "NotClosedTagInTail",           -- <font color="#006600" face="Verdana" I am invisibale text ... EOF
    [6] = "SpacesAfterSlashInCloseTag",   -- </ font>
    [7] = "EmptyTagName",                 -- < >
    [8] = "NullCharInUtf8Stream",         -- '\0' char in stream
    --5.6
    [9] = "BomInUtf8Stream",              -- "\xEF\xBB\xBF" char in stream
} 

CrawlerVerdict = {
    spam =          "1",
    empty =         "2",
    unsubsribe =    "3",
    test_page =     "4",
    fake_redirect =       "5",
}
                                    
MAX_HEADER_LENGTH = 1000 - 100 -- RFC 821: The maximum total length of a text line including the <CRLF> is 1000 characters
                               -- 100 includes CRLF and maximum possible product header name

MAX_STATISTICS_URLS = 100

MAX_OFFLINE_REPUTATION_URL_HOSTS = 10
