OptionsDefault={
    {key="FILTRATION_ON",                    id=1,  default=1, min=0, max=1, default_str="true", valuetype="bool"},
    {key="SPAM_RATE_LIMIT",                  id=2,  default=2, min=1, max=4, default_str="2", valuetype="int"},
    {key="PROBABLE_SPAM_ON",                 id=3,  default=1, min=0, max=1, default_str="true", valuetype="bool"},
    {key="USE_LISTS",                        id=6,  default=1, min=0, max=1, default_str="true", valuetype="bool"},
    {key="DNS_HOST_IN_DNS",                  id=8,  default=1, min=0, max=1, default_str="true", valuetype="bool"},
    {key="HEADERS_TO_UNDISCLOSED",           id=10, default=1, min=0, max=1, default_str="true", valuetype="bool"},
    {key="HEADERS_FROM_OR_TO_DIGITS",        id=11, default=1, min=0, max=1, default_str="true", valuetype="bool"},
    {key="HEADERS_FROM_OR_TO_NO_DOMAIN",     id=12, default=1, min=0, max=1, default_str="true", valuetype="bool"},
    {key="HEADERS_SUBJECT_TOO_LONG",         id=13, default=1, min=0, max=1, default_str="true", valuetype="bool"},
    {key="HEADERS_SUBJECT_WS_OR_DOTS",       id=14, default=1, min=0, max=1, default_str="true", valuetype="bool"},
    {key="HEADERS_SUBJECT_DIGIT_OR_TIME_ID", id=15, default=1, min=0, max=1, default_str="true", valuetype="bool"},
    {key="LANG_CHINESE",                     id=16, default=0, min=0, max=1, default_str="false", valuetype="bool"},
    {key="LANG_KOREAN",                      id=17, default=0, min=0, max=1, default_str="false", valuetype="bool"},
    {key="LANG_THAI",                        id=18, default=0, min=0, max=1, default_str="false", valuetype="bool"},
    {key="LANG_JAPANESE",                    id=19, default=0, min=0, max=1, default_str="false", valuetype="bool"},
    {key="CF_OBSCENE",                       id=20, default=1, min=0, max=1, default_str="true", valuetype="bool"},
    {key="DNS_DYNAMIC_RESOLVED_FROM",        id=21, default=0, min=0, max=1, default_str="false", valuetype="bool"},
    {key="SPAM_FROM_RECIPIENT",              id=22, default=0, min=0, max=1, default_str="false", valuetype="bool"},
    {key="CF_SIZE_LIMIT",                    id=23, default=1500000, min=0, max=100000000, default_str="1500000", valuetype="int"},
    {key="NO_TEXT_IMAGE_ONLY",               id=24, default=0, min=0, max=1, default_str="false", valuetype="bool"},
    {key="INCORRECT_HTML_TAGS",              id=25, default=0, min=0, max=1, default_str="false", valuetype="bool"},
    {key="EXECUTABLE_SCRIPTS",               id=26, default=0, min=0, max=1, default_str="false", valuetype="bool"},
    {key="HIDDEN_ELEMENTS",                  id=27, default=0, min=0, max=1, default_str="false", valuetype="bool"},
    {key="TRUST_EXCHANGE",                   id=28, default=0, min=0, max=1, default_str="false", valuetype="bool"},
    {key="LANG_CYRILLIC",                    id=29, default=0, min=0, max=1, default_str="false", valuetype="bool"},
    {key="LANG_UNICODE_CJK",                 id=30, default=0, min=0, max=1, default_str="false", valuetype="bool"},
    {key="UDS1_ENABLED",                     id=2147483648,  default=1, min=0, max=1, default_str="true", valuetype="bool"}, 
    {key="EMPTY_BODY",                       id=31, default=0, min=0, max=1, default_str="false", valuetype="bool"}, 
    {key="IP_ANALYZER_ENABLED",              id=2147483649,  default=1, min=0, max=1, default_str="true", valuetype="bool"},
    {key="DKIM_ENABLED",                     id=1000, default=1, min=0, max=1, default_str="true", valuetype="bool"},
    {key="MTA_IS_ON_EDGE",                   id=1001, default=0, min=0, max=1, default_str="false", valuetype="bool"},
    {key="SGET_MESSAGE_ID_HIGH",             id=1002, default=0, min=0, max=4294967295, default_str="0", valuetype="uint"},
    {key="SGET_MESSAGE_ID_LOW",              id=1003, default=0, min=0, max=4294967295, default_str="0", valuetype="uint"},
    {key="SGET_STREAM_ID",                   id=1004, default=0, min=0, max=4294967295, default_str="0", valuetype="uint"},
    {key="SGET_LANG_ID",                     id=1005, default=0, min=0, max=4294967295, default_str="0", valuetype="uint"},
    {key="NO_SKIP_AUTH",                     id=1006, default=0, min=0, max=1, default_str="false", valuetype="bool"},
    {key="OFFICE365_AUTH",                   id=1007, default=0, min=0, max=1, default_str="false", valuetype="bool"},
    {key="DYNAMIC_HEADERS",                  id=1008, default=1, min=0, max=1, default_str="true", valuetype="bool"},
    {key="IP_REPUTATION_VERDICT",            id=1009, default=1, min=0, max=1, default_str="true", valuetype="bool"},
    {key="SEND_EXTENDED_STATISTICS",         id=1010, default=0, min=0, max=1, default_str="false", valuetype="bool"},
    {key="DEEPPHILTER",                      id=1011, default=1, min=0, max=1, default_str="true", valuetype="bool"},
    {key="SEND_MODEL_WEIGHTS",               id=1012, default=0, min=0, max=1, default_str="false", valuetype="bool"},
    {key="DNS_CHECK_HELO",                   id=1013, default=0, min=0, max=1, default_str="false", valuetype="bool"},
    {key="DNS_CHECK_FROM",                   id=1014, default=0, min=0, max=1, default_str="false", valuetype="bool"},
    {key="QRCODE_ENABLED",                   id=1015, default=1, min=0, max=1, default_str="true", valuetype="bool"},
    {key="NO_SEND_STATISTICS",               id=1016, default=0, min=0, max=1, default_str="false", valuetype="bool"},
    {key="SCAN_TYPE",                        id=1017, default=0, min=0, max=2, default_str="0", valuetype="int"},
    {key="IP_REPUTATION_RECEIVED",           id=1018, default=0, min=0, max=1, default_str="false", valuetype="bool"},
    {key="MALFORMED_MESSAGES",               id=1019, default=0, min=0, max=1, default_str="false", valuetype="bool"},
    {key="OUTBOUND",                         id=2000, default=0, min=0, max=1, default_str="true", valuetype="bool"},
    {key="UNICODE_SPOOF",                    id=2001, default=0, min=0, max=1, default_str="false", valuetype="bool"},
    {key="INTERNAL_MAIL",                    id=2002, default=0, min=0, max=1, default_str="false", valuetype="bool"},
    {key="ADVANCE_PHISH",                    id=2003, default=0, min=0, max=1, default_str="false", valuetype="bool"},
    {key="PRODUCT_KS365",                    id=3000, default=0, min=0, max=1, default_str="false", valuetype="bool"}
}

--rbl list types
RBL_LIST_TYPE_DNSBL=1
RBL_LIST_TYPE_SURBL=2
RBL_LIST_TYPE_KASSURBL=3

RBLS={
    {
        name="kas_dnsbl", list_type=RBL_LIST_TYPE_DNSBL,
        {zone="sget39.kaspersky-labs.com", weight=15}
    },
    {
        name="kas_surbl", list_type=RBL_LIST_TYPE_KASSURBL,
        {zone="surbl.kaspersky-labs.com", weight=100}
    },
}

ReputationZone = 'sugar.kaspersky-labs.com'

GeneralParameters={
    CloudRequestSizeLimit =         50000,
    CloudURLSizeLimit =             5000,
    CloudURLsNumberLimit =          30,
    CloudGSG12SizeLimit =           0,
    CloudGSGsNumberLimit =          0,
    CloudFileNamesNumberLimit =     10,
    CloudUDS2RequestsNumberLimit=   10,
    CloudGSG13SizeLimit =           0,
    CloudMD5TermsLimit =            10,
    CloudTimeLimit =                0,
}

MoebiusConfig = {
    {id=2, value=8000},    -- MaxTermsCount
    {id=3, value=2000},    -- MaxGSG1SigsCount
    {id=4, value=2000},    -- MaxGSG10SigsCount
    {id=5, value=2000},    -- MaxGSG12SigsCount
    {id=6, value=2000},    -- MaxGSG13SigsCount
    {id=13, value=2000},    -- MaxGSG11SigsCount
    {id=9,
        {address="ksn-msk-fe10-9.kaspersky-labs.com", port=443},
        {address="ksn-fft-st-2.kaspersky-labs.com", port=443},
        {address="ksn-fft-st-3.kaspersky-labs.com", port=443},
        {address="ksn-trt-as-2.kaspersky-labs.com", port=443},
        {address="ksn-hkg-as-2.kaspersky-labs.com", port=443},
    },
    {id=11, value="-----BEGIN CERTIFICATE-----MIIDEzCCAnygAwIBAgIJAMfJZi/SEDd7MA0GCSqGSIb3DQEBBQUAMGUxCzAJBgNVBAYTAlJVMQswCQYDVQQIEwJOQTEPMA0GA1UEBxMGTU9TQ09XMRAwDgYDVQQKEwdDQ1RSLUtMMSYwJAYJKoZIhvcNAQkBFhdjZnJhZG1pbnNAa2FzcGVyc2t5LmNvbTAeFw0xMTAzMjMxMDU2MDJaFw0yMTAzMjAxMDU2MDJaMGUxCzAJBgNVBAYTAlJVMQswCQYDVQQIEwJOQTEPMA0GA1UEBxMGTU9TQ09XMRAwDgYDVQQKEwdDQ1RSLUtMMSYwJAYJKoZIhvcNAQkBFhdjZnJhZG1pbnNAa2FzcGVyc2t5LmNvbTCBnzANBgkqhkiG9w0BAQEFAAOBjQAwgYkCgYEA38M7dH4LK/ONpOTrb6XK8j6gMJKpw7s0MpdY3fBwfgiRA7SCYFJqy/QRZf5hOsk3sBkwvtAtqH7bEHFd3m3CZb+AIHhHiesJAWN9jLK1QqEcgq+rTtqBjz1CBg2LcUiqbqjOGEsgkwEhLtcdvRRt6Go72RiXrQmWjZKAGoN45VsCAwEAAaOByjCBxzAdBgNVHQ4EFgQUtXItUcby5WT1vip6Q9hhdK+wwhgwgZcGA1UdIwSBjzCBjIAUtXItUcby5WT1vip6Q9hhdK+wwhihaaRnMGUxCzAJBgNVBAYTAlJVMQswCQYDVQQIEwJOQTEPMA0GA1UEBxMGTU9TQ09XMRAwDgYDVQQKEwdDQ1RSLUtMMSYwJAYJKoZIhvcNAQkBFhdjZnJhZG1pbnNAa2FzcGVyc2t5LmNvbYIJAMfJZi/SEDd7MAwGA1UdEwQFMAMBAf8wDQYJKoZIhvcNAQEFBQADgYEAlN5gF/lJjnyLztPOeFbOFvpWiClcR2N20OQkXvYAkLaVt2rJVD5HYSFtqx3Gu4LngM6cuuGy8NjHIn8EF/SVzQv5DYCid+FCADyJrKlNLLJGBhRDxd8umMNR/VH+sVlPDexENM99JVwaZ3KAT2xJ9/DF7ruofpmMqVYlrXizLrI=-----END CERTIFICATE-----"}
}

MoebiusConfig2 = {
    {id=9,
        {address="moebius-new.kaspersky-labs.com", port=443},
    },
    {id=11, value="-----BEGIN CERTIFICATE-----MIIFWzCCA0OgAwIBAgIQFsZBqFQzMIpHOJr55GQ7zzANBgkqhkiG9w0BAQwFADBAMQswCQYDVQQGEwJSVTESMBAGA1UEChMJS2FzcGVyc2t5MR0wGwYDVQQDExRLYXNwZXJza3kgUm9vdCBDQSBHMzAeFw0xOTA5MDMxNDQxMTlaFw0zNzA5MDMxNDUwNDlaMEAxCzAJBgNVBAYTAlJVMRIwEAYDVQQKEwlLYXNwZXJza3kxHTAbBgNVBAMTFEthc3BlcnNreSBSb290IENBIEczMIICIjANBgkqhkiG9w0BAQEFAAOCAg8AMIICCgKCAgEAx4112MuiUE7V8vuBV2mIrePqbAkaQylQP6tnvtUe37R+g1/guy71nR0T6fG52qyZc+xfYDGIQjFxxGKHaBCVIiDPjdR7dqPEgVQjlvEHPEiflUMZWXvXYbMyca4Ng795AQGQ0lzDg8QPHYA5oZHaC8AyiWPOplAWOfFmXb+SfHEzUbzEoryD0uitoxu+gM25sDQDFgVwVfGgMd25a+fd7IHFf37VYt34M8xdU4mizKRo7CrKXgIIWqqdbs/lZtIavLdYYutO1jFEysu6BO4RW3D0FIe2fMaIPdcV5JV86PxwkN4LaCimdWCELpSLc8o6ULFL/TB/0gxMjVKMuWKOuq0vUTgAzr+wPg9F7pc73AnQ13/l1ZotzFCQggnthwQisSNOLtzHcgUod2OpZ67WpA+bdyUJfPDibPE9yJ6Z9EzBpZwWBbfDe2NDIPYcPyfLYG6GejHzJNNEcRUPwPAF0uKmer8So5Nc4XHrlZMWjgIUe/CfeoFtBocKdynydTg2q/w/0DPLaOy8r2dYy2aYh37l3jHfdj967/TYmkdu/ykGgpbA1nU2T6wYaMbsdoxhcnHVryE/KW4o2rMy1d36+YiCedkfcf2xHWW66e6OdGoNho1K/vuFt9CzkmG0HDuKMGu8nzmcQX6/GANC1VQLAaSNRPZiB2eAKbJgKqKsHl0CAwEAAaNRME8wCwYDVR0PBAQDAgGGMA8GA1UdEwEB/wQFMAMBAf8wHQYDVR0OBBYEFG30ROMcEw8e09cyAWImY1VdNG4xMBAGCSsGAQQBgjcVAQQDAgEAMA0GCSqGSIb3DQEBDAUAA4ICAQBs3r8rDUCntF5XGnbFb5hdIlGUkKvqcjg1R19Mnx8L695x5fCyCpgmg2W5+2haA/z21t9E7qIe0otDojY3rR2XWsgyKLKVs3ST1LOUrFXqzALQpEgvIqZAvN8Q+T4RH+cnlHf15CKkPrYcF9KSZh+nQQyzDSa9+70MhZ+ndJDXF7DZVur5p9cqTOzSKsFspaA5yqeY5YppTF8afXqBC6XuM3Hu4qaejU2xFD3RCVX4N3tnW+8FaSq+yLkPmX3/w6h7ikagvXqShktuftIvN7d0iY7Ts3Etn299meEUz3N6JEvItJCLTLF4cP7F9jDXTsMaaaA1nEGK4SZQoBs174szfswslDBaVyr/B6HzPqmIzHSLIoNqZiVWW026/dVfLB2/j/nVBnn1uMHuUS4hsLuB1IDItxzjF+jtqnMEMOg1W9sxo0oWrS8opbGRPaqY/uSj4DX7alhkfkD0UktLRIF6z0TNADYZ7yei3OGknoOXh6sCMGhJdJv8wcJgAUdS/SMEgqLvXDWPalI3Js/5kDwa0VLFsSuGFwvzSvWeNboEpaL6IRlBSQ/0bW02aXMn+FvgZL/H7pX9SA4Yc7QWjV9KqKHhDlV6eAeSQ3gRM6LFXQF20pvjukFU0wfQYFtbt0wAna0VkG6OQfy2DC+lDFp+h+au4lrl/o19IRN58EKCUw==-----END CERTIFICATE-----"}
}

UDS1Config = "UdsRttUpdate 1800\nUdsServers   uds1.kaspersky-labs.com:7060\nUdsSenderID  32768\nUdsSenderPsw Jhf!0U73%Efm608io\nUdsThoroughness MEDIUM"

UDS2Config = "Uds2ConfReset 0\nUds2Server 81.19.104.123:7084\nUds2Server 62.128.100.67:7084\nUds2Server 38.113.165.95:7084\nUds2Server 202.177.216.245:7084\nUds2Server 119.255.133.24:7084\n"

UDS_TEXT_SIZE_LIMIT = 500000

CFConfig = {
    break_words_on_hieroglyphs=true
    -- if you have to change it, notify CFRadmins (project updated2)
    -- если нужно поменять это, сообщите CFRadmins (проект updated2)
}
