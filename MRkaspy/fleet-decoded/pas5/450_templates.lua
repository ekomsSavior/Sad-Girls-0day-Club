--[[!
 * @file 450_templates.lua
 * @brief Rules and tables for describing specific spammer templates (mainly from bontets' sources)
 */
]]
--------------- TEMPLATES ---------------

bot_templates = {

    ---------------- Hlux ---------------------
    --! These templates describe Hlux (Kelihos) botnet
    hlux_templates = {
        --! First seen: Apr 2012 and earlier / Died: June 2013
        hlux1 = {           
            Sequence = "Received:Message-ID:From:To:Subject:Date:MIME-Version:Content-Type:Content-Transfer-Encoding:X-Priority:X-MSMail-Priority:X-Mailer:X-MimeOLE:",
            SlotsFill = {   
                {number = 7, header = "X-Mailer",  captcha = "%d+%.%d+%.%d+%.(%d+)"},
            },
            SlotsCheck = {
                {number = 7, header = "X-MimeOLE", captcha = "%d+%.%d+%.%d+%.(%d+)"},
            },
            Headers = {
                {header = "Received",                   regex = "^\\s*from\\s++unknown\\s++\\(HELO\\s++(?:[a-z\\d]{2,6}|localhost)\\)"},
                {header = "Message-ID",                 regex = "\\s*<[\\da-f]{12}"},
                {header = "To",                         regex = "^\\s*<[a-z\\d._-]++@[a-z\\d.]++>"},
                {header = "Date",                       regex = "^\\s*(?:Mon|Tue|Wed|Thu|Fri|Sat|Sun),\\s+[1-9][0-9]?\\s+(?:Jan|Feb|Ma[ry]|Apr|Ju[nl]|Aug|Sep|Oct|Nov|Dec)\\s+2\\d{3}\\s+[0-2][0-9]:[0-5][0-9]:[0-5][0-9]\\s+[+-]\\d{3}0"},
                {header = "MIME-Version",               regex = "^\\s*1\\.0"},
                {header = "Content-Type",               regex = "^\\s*text/plain;(?:\\r\\n\\t|\\s)format=flowed;(?:\\r\\n\\t|\\s)charset=\"?[a-zA-Z\\d-]++\"?;(?:\\r\\n\\t|\\s)reply-type=original"},
                {header = "Content-Transfer-Encoding",  regex = "^\\s*[78]bit"},
                {header = "X-Priority",                 regex = "^\\s*3"},
                {header = "X-MSMail-Priority",          regex = "^\\s*Normal"},
                {header = "X-Mailer",                   regex = "^\\s*Microsoft\\sOutlook\\sExpress\\s6\\.00\\.\\d"},
                {header = "X-MimeOLE",                  regex = "^\\s*Produced\\sBy\\sMicrosoft\\sMimeOLE\\sV6\\.00\\.\\d"}
            },
            Additional = {

                --{negative = "no", func = "CheckContentFilenamesNotEqual"}
                --{negative="no" func=MsgidHlux},
                --{negative="yes" func=map(function(...) return ... end, x)}
                --Strings_total = {2, 200},
            }
        },
        --! First seen: June 2013; Variation: 1/4
        hlux2 = {           
            Sequence = "Received:From:To:Subject:",
            SlotsFill = {   
                {number = 0, header = "Received",  captcha = "%(([a-z0-9%._%-]+@[a-z0-9%._%-]+)@"},
            },
            SlotsCheck = {
                {number = 0, header = "From", captcha = "%S+"},
            },
            Headers = {  
                {header = "Received",                   regex = "^\\s*from\\s++unknown\\s++\\(HELO\\s++localhost\\)\\s++\\((?:[a-z0-9._-]++@){2}(?:[0-9]{1,3}\\.){3}[0-9]{1,3}\\)\\t++by\\s++[A-Za-z0-9._-]++\\s++with\\s++ESMTPA;\\s++(?:Mon|Tue|Wed|Thu|Fri|Sat|Sun),\\s+[1-9][0-9]?\\s+(?:Jan|Feb|Ma[ry]|Apr|Ju[nl]|Aug|Sep|Oct|Nov|Dec)\\s+[12]\\d{3}\\s+[0-2][0-9]:[0-5][0-9]:[0-5][0-9]\\s+[+-]\\d{3}0"},
                {header = "To",                         regex = "^\\s*[a-z\\d._-]++@[a-z\\d.-]++"},
                {header = "From",                       regex = "^\\s*[a-z\\d._-]++@[a-z\\d.-]++"}
            },
            Additional = {}
        },
        --! First seen: June 2013; Variation: 2/4
        hlux3 = {           
            Sequence = "Received:From:To:Subject:Date:",
            SlotsFill = {   
                {number = 0, header = "Received",  captcha = "%(([a-z0-9%._%-]+@[a-z0-9%._%-]+)@"},
            },
            SlotsCheck = {
                {number = 0, header = "From", captcha = "%S+"},
            },
            Headers = {  
                {header = "Received",                   regex = "^\\s*from\\s++unknown\\s++\\(HELO\\s++localhost\\)\\s++\\((?:[a-z0-9._-]++@){2}(?:[0-9]{1,3}\\.){3}[0-9]{1,3}\\)\\t++by\\s++[A-Za-z0-9._-]++\\s++with\\s++ESMTPA;\\s++(?:Mon|Tue|Wed|Thu|Fri|Sat|Sun),\\s+[1-9][0-9]?\\s+(?:Jan|Feb|Ma[ry]|Apr|Ju[nl]|Aug|Sep|Oct|Nov|Dec)\\s+[12]\\d{3}\\s+[0-2][0-9]:[0-5][0-9]:[0-5][0-9]\\s+[+-]\\d{3}0"},
                {header = "To",                         regex = "^\\s*[a-z\\d._-]++@[a-z\\d.-]++"},
                {header = "From",                       regex = "^\\s*[a-z\\d._-]++@[a-z\\d.-]++"},
                {header = "Date",                       regex = "^\\s*(?:Mon|Tue|Wed|Thu|Fri|Sat|Sun),\\s+[1-9][0-9]?\\s+(?:Jan|Feb|Ma[ry]|Apr|Ju[nl]|Aug|Sep|Oct|Nov|Dec)\\s+[12]\\d{3}\\s+[0-2][0-9]:[0-5][0-9]:[0-5][0-9]\\s+[+-]\\d{3}0"},
            },
            Additional = {}
        },
        --! First seen: June 2013; Variation: 3/4
        hlux4 = {           
            Sequence = "Received:X-Originating-IP:From:To:Subject:",
            SlotsFill = {   
                {number = 0, header = "Received",  captcha = "%(([a-z0-9%._%-]+@[a-z0-9%._%-]+)@"},
                {number = 6, header = "Received",  captcha = "@(%d+%.%d+%.%d+%.%d+)%)"},
            },
            SlotsCheck = {
                {number = 0, header = "From", captcha = "%S+"},
                {number = 6, header = "X-Originating-IP", captcha = "%S+"},
            },
            Headers = {  
                {header = "Received",                   regex = "^\\s*from\\s++unknown\\s++\\(HELO\\s++localhost\\)\\s++\\((?:[a-z0-9._-]++@){2}(?:[0-9]{1,3}\\.){3}[0-9]{1,3}\\)\\t++by\\s++[A-Za-z0-9._-]++\\s++with\\s++ESMTPA;\\s++(?:Mon|Tue|Wed|Thu|Fri|Sat|Sun),\\s+[1-9][0-9]?\\s+(?:Jan|Feb|Ma[ry]|Apr|Ju[nl]|Aug|Sep|Oct|Nov|Dec)\\s+[12]\\d{3}\\s+[0-2][0-9]:[0-5][0-9]:[0-5][0-9]\\s+[+-]\\d{3}0"},
                {header = "To",                         regex = "^\\s*[a-z\\d._-]++@[a-z\\d.-]++"},
                {header = "From",                       regex = "^\\s*[a-z\\d._-]++@[a-z\\d.-]++"},
                {header = "X-Originating-IP",           regex = "^\\s*(?:[0-9]{1,3}\\.){3}[0-9]{1,3}"},
            },
            Additional = {}
        },
        --! First seen: June 2013; Variation: 4/4
        hlux5 = {           
            Sequence = "Received:X-Originating-IP:From:To:Subject:Date:",
            SlotsFill = {   
                {number = 0, header = "Received",  captcha = "%(([a-z0-9%._%-]+@[a-z0-9%._%-]+)@"},
                {number = 6, header = "Received",  captcha = "@(%d+%.%d+%.%d+%.%d+)%)"},
            },
            SlotsCheck = {
                {number = 0, header = "From", captcha = "%S+"},
                {number = 6, header = "X-Originating-IP", captcha = "%S+"},
            },
            Headers = {  
                {header = "Received",                   regex = "^\\s*from\\s++unknown\\s++\\(HELO\\s++localhost\\)\\s++\\((?:[a-z0-9._-]++@){2}(?:[0-9]{1,3}\\.){3}[0-9]{1,3}\\)\\t++by\\s++[A-Za-z0-9._-]++\\s++with\\s++ESMTPA;\\s++(?:Mon|Tue|Wed|Thu|Fri|Sat|Sun),\\s+[1-9][0-9]?\\s+(?:Jan|Feb|Ma[ry]|Apr|Ju[nl]|Aug|Sep|Oct|Nov|Dec)\\s+[12]\\d{3}\\s+[0-2][0-9]:[0-5][0-9]:[0-5][0-9]\\s+[+-]\\d{3}0"},
                {header = "To",                         regex = "^\\s*[a-z\\d._-]++@[a-z\\d.-]++"},
                {header = "From",                       regex = "^\\s*[a-z\\d._-]++@[a-z\\d.-]++"},
                {header = "X-Originating-IP",           regex = "^\\s*(?:[0-9]{1,3}\\.){3}[0-9]{1,3}"},
                {header = "Date",                       regex = "^\\s*(?:Mon|Tue|Wed|Thu|Fri|Sat|Sun),\\s+[1-9][0-9]?\\s+(?:Jan|Feb|Ma[ry]|Apr|Ju[nl]|Aug|Sep|Oct|Nov|Dec)\\s+[12]\\d{3}\\s+[0-2][0-9]:[0-5][0-9]:[0-5][0-9]\\s+[+-]\\d{3}0"},
            },
            Additional = {}
        },
        --! Minor modification of hlux5
        hlux7 = {           
            Sequence = "Received:From:To:Subject:",
            SlotsFill = {   
                {number = 0, header = "Received",  captcha = "%(([a-z0-9%._%-]+@[a-z0-9%._%-]+)@"},
            },
            SlotsCheck = {
                {number = 0, header = "From", captcha = "%S+"},
            },
            Headers = {  
                {header = "Received",                   regex = "^\\s*from\\s++unknown\\s++\\(HELO\\s++localhost\\)\\s++\\((?:[a-z0-9._-]++@){2}(?:[0-9]{1,3}\\.){3}[0-9]{1,3}\\)\\t++by\\s++[A-Za-z0-9._-]++\\s++with\\s++ESMTPA;\\s++(?:Mon|Tue|Wed|Thu|Fri|Sat|Sun),\\s+[1-9][0-9]?\\s+(?:Jan|Feb|Ma[ry]|Apr|Ju[nl]|Aug|Sep|Oct|Nov|Dec)\\s+[12]\\d{3}\\s+[0-2][0-9]:[0-5][0-9]:[0-5][0-9]"},
                {header = "From",                       regex = "^\\s*[a-z\\d._-]++@[a-z\\d.-]++"}
            },
            Additional = {}
        },
        --! First seen: June 2013; Variation: 2/4
        hlux8 = {           
            Sequence = "Received:From:To:Subject:Date:",
            SlotsFill = {   
                {number = 0, header = "Received",  captcha = "%(([a-z0-9%._%-]+@[a-z0-9%._%-]+)@"},
            },
            SlotsCheck = {
                {number = 0, header = "From", captcha = "%S+"},
            },
            Headers = {  
                {header = "Received",                   regex = "^\\s*from\\s++unknown\\s++\\(HELO\\s++localhost\\)\\s++\\((?:[a-z0-9._-]++@){2}(?:[0-9]{1,3}\\.){3}[0-9]{1,3}\\)\\t++by\\s++[A-Za-z0-9._-]++\\s++with\\s++ESMTPA;\\s++(?:Mon|Tue|Wed|Thu|Fri|Sat|Sun),\\s+[1-9][0-9]?\\s+(?:Jan|Feb|Ma[ry]|Apr|Ju[nl]|Aug|Sep|Oct|Nov|Dec)\\s+[12]\\d{3}\\s+[0-2][0-9]:[0-5][0-9]:[0-5][0-9]"},
                {header = "From",                       regex = "^\\s*[a-z\\d._-]++@[a-z\\d.-]++"},
                {header = "Date",                       regex = "^\\s*(?:Mon|Tue|Wed|Thu|Fri|Sat|Sun),\\s+[1-9][0-9]?\\s+(?:Jan|Feb|Ma[ry]|Apr|Ju[nl]|Aug|Sep|Oct|Nov|Dec)\\s+[12]\\d{3}\\s+[0-2][0-9]:[0-5][0-9]:[0-5][0-9]"},
            },
            Additional = {}
        },
        --! First seen: June 2013; Variation: 3/4
        hlux9 = {           
            Sequence = "Received:X-Originating-IP:From:To:Subject:",
            SlotsFill = {   
                {number = 0, header = "Received",  captcha = "%(([a-z0-9%._%-]+@[a-z0-9%._%-]+)@"},
                {number = 6, header = "Received",  captcha = "@(%d+%.%d+%.%d+%.%d+)%)"},
            },
            SlotsCheck = {
                {number = 0, header = "From", captcha = "%S+"},
                {number = 6, header = "X-Originating-IP", captcha = "%S+"},
            },
            Headers = {  
                {header = "Received",                   regex = "^\\s*from\\s++unknown\\s++\\(HELO\\s++localhost\\)\\s++\\((?:[a-z0-9._-]++@){2}(?:[0-9]{1,3}\\.){3}[0-9]{1,3}\\)\\t++by\\s++[A-Za-z0-9._-]++\\s++with\\s++ESMTPA;\\s++(?:Mon|Tue|Wed|Thu|Fri|Sat|Sun),\\s+[1-9][0-9]?\\s+(?:Jan|Feb|Ma[ry]|Apr|Ju[nl]|Aug|Sep|Oct|Nov|Dec)\\s+[12]\\d{3}\\s+[0-2][0-9]:[0-5][0-9]:[0-5][0-9]"},
                {header = "From",                       regex = "^\\s*[a-z\\d._-]++@[a-z\\d.-]++"},
                {header = "X-Originating-IP",           regex = "^\\s*(?:[0-9]{1,3}\\.){3}[0-9]{1,3}"},
            },
            Additional = {}
        },
        --! First seen: June 2013; Variation: 4/4
        hlux10 = {           
            Sequence = "Received:X-Originating-IP:From:To:Subject:Date:",
            SlotsFill = {   
                {number = 0, header = "Received",  captcha = "%(([a-z0-9%._%-]+@[a-z0-9%._%-]+)@"},
                {number = 6, header = "Received",  captcha = "@(%d+%.%d+%.%d+%.%d+)%)"},
            },
            SlotsCheck = {
                {number = 0, header = "From", captcha = "%S+"},
                {number = 6, header = "X-Originating-IP", captcha = "%S+"},
            },
            Headers = {  
                {header = "Received",                   regex = "^\\s*from\\s++unknown\\s++\\(HELO\\s++localhost\\)\\s++\\((?:[a-z0-9._-]++@){2}(?:[0-9]{1,3}\\.){3}[0-9]{1,3}\\)\\t++by\\s++[A-Za-z0-9._-]++\\s++with\\s++ESMTPA;\\s++(?:Mon|Tue|Wed|Thu|Fri|Sat|Sun),\\s+[1-9][0-9]?\\s+(?:Jan|Feb|Ma[ry]|Apr|Ju[nl]|Aug|Sep|Oct|Nov|Dec)\\s+[12]\\d{3}\\s+[0-2][0-9]:[0-5][0-9]:[0-5][0-9]"},
                {header = "From",                       regex = "^\\s*[a-z\\d._-]++@[a-z\\d.-]++"},
                {header = "X-Originating-IP",           regex = "^\\s*(?:[0-9]{1,3}\\.){3}[0-9]{1,3}"},
                {header = "Date",                       regex = "^\\s*(?:Mon|Tue|Wed|Thu|Fri|Sat|Sun),\\s+[1-9][0-9]?\\s+(?:Jan|Feb|Ma[ry]|Apr|Ju[nl]|Aug|Sep|Oct|Nov|Dec)\\s+[12]\\d{3}\\s+[0-2][0-9]:[0-5][0-9]:[0-5][0-9]"},
            },
            Additional = {}
        },
    },

    ---------------- DMSpammer ---------------------
    --! These templates describe DMSpammer bot's mail
    dmspammer_templates = {
        --! First seen: Aug 2012 and earlier
        dmspammer1 = {          
            Sequence = "Received:Message-ID:From:To:Subject:Date:MIME-Version:Content-Type:X-Priority:X-MSMail-Priority:X-Mailer:X-MimeOLE:",
            SlotsFill = {},
            SlotsCheck = {},
            Headers = {
                {header = "X-Mailer",               regex = "^\\s*+Microsoft Outlook Express 6\\.00\\.2900\\.[2-4]\\d{3}\\s*+$"},
                {header = "X-MimeOLE",              regex = "^\\s*+Produced By Microsoft MimeOLE V6\\.00\\.2900\\.[2-4]\\d{3}\\s*+$"},
                {header = "Received",               regex = "from\\s*+(?:\\d{1,3}(?:\\.\\d{1,3}){3}|\\[%RND_IP\\])\\s*+\\(HELO\\s*+[A-Z]{3,10}\\)\\s*+by\\s*+\\d{1,3}(?:\\.\\d{1,3}){3}\\s*+\\(CommuniGate\\s*+Pro\\s*+SMTP\\s*+5\\.0\\.11\\)\\s*+with\\s*+SMTP\\s*+id\\s*+[34]\\d{7}\\s*+for"},
                {header = "Content-Type",           regex = "multipart/alternative;[ \\n\\r]*+\\t"},
                {header = "X-Priority",             regex = "3"},
                {header = "X-MSMail-Priority",      regex = "Normal"},
                
            },
            Additional = {

            }
        },
        -- TODO Rename me dmspammer1_1:
        --! ...
        dmspammer1_1 = {           -- First seen: Aug 2012 and earlier
            Sequence = "Received:Message-ID:From:To:Subject:Date:MIME-Version:Content-Type:X-Priority:X-MSMail-Priority:X-Mailer:X-MimeOLE:",
            SlotsFill = {
                {number = 1, header = "Received",   captcha = "for%s+([a-z0-9%._%-]+@[a-z0-9%._%-]+)%s*;"},
                {number = 2, header = "Received",   captcha = ";%s*([A-Za-z0-9%s:%+%-,]+)"},
            },
            SlotsCheck = {
                {number = 1, header = "To",         captcha = "[a-z0-9%._%-]+@[a-z0-9%._%-]+"},
                {number = 2, header = "Date",       captcha = "%s*([A-Za-z0-9%s:%+%-,]+)"},
            },
            Headers = {
                {header = "X-Mailer",               regex = "^\\s*+Microsoft Outlook Express 6\\.00\\.2900\\.[2-4]\\d{3}\\s*+$"},
                {header = "X-MimeOLE",              regex = "^\\s*+Produced By Microsoft MimeOLE V6\\.00\\.2900\\.[2-4]\\d{3}\\s*+$"},
                {header = "Received",               regex = "from\\s*+(?:\\d{1,3}(?:\\.\\d{1,3}){3}|\\[%RND_IP\\])\\s*+\\(HELO\\s*+[A-Z]{3,10}\\)[ \\n\\r]*+\\t++by\\s*+\\d{1,3}(?:\\.\\d{1,3}){3}\\s*+\\(CommuniGate\\s*+Pro\\s*+SMTP\\s*+5\\.0\\.11\\)[ \\n\\r]*+\\t++with\\s*+SMTP\\s*+id\\s*+[34]\\d{7}\\s*+for"},
                {header = "Content-Type",           regex = "multipart/alternative;[ \\n\\r]*+\\t"},
                {header = "X-Priority",             regex = "3"},
                {header = "X-MSMail-Priority",      regex = "Normal"},
                
            },
            AttachmentHeaders = {
                {part = 1, header = "Content-Type",                         regex = "^\\s*+text/plain;[ \\n\\r]*+\\t++charset=\"us-ascii\"\\s*+$"},
                {part = 1, header = "Content-Transfer-Encoding",            regex = "^\\s*quoted-printable\\s*+$"},
                {part = 2, header = "Content-Type",                         regex = "^\\s*+text/html;[ \\n\\r]*+\\t++charset=\"us-ascii\"\\s*+$"},
                {part = 2, header = "Content-Transfer-Encoding",            regex = "^\\s*quoted-printable\\s*+$"},
            },        
            Additional = {

            }
        },
        --! ...
        dmspammer2 = {           
            Sequence = "Received:Message-ID:From:To:Subject:Date:MIME-Version:Content-Type:Content-Transfer-Encoding:X-Priority:X-MSMail-Priority:X-Mailer:X-MimeOLE",
            SlotsFill = {},
            SlotsCheck = {},
            Headers = {
                {header = "Received",                       regex = "from\\s*+\\d{1,3}(?:\\.\\d{1,3}){3}\\s*+\\(HELO\\s*+[A-Z]{3,10}\\)[ \\n\\r]*+\\t++by\\s*+\\d{1,3}(?:\\.\\d{1,3}){3}\\s*+\\(8\\.14\\.5/8\\.14\\.5\\)"},
                {header = "From",                           regex = "^\\s*+\"[^\"]++\"\\s*+<[^@<>]++@[^@<>]++>"},
                {header = "To",                             regex = "^\\s*+<[^@<>\\s]++@[^@<>\\s]++>"},
                {header = "Content-Type",                   regex = "^\\s*+text/plain;[ \\n\\r]*+\\t++format=flowed;[ \\n\\r]*+\\t++charset=\"us-ascii\"[ \\n\\r]*+\\t++reply-type=original"},
                {header = "Content-Transfer-Encoding",      regex = "7bit"},
                {header = "X-Priority",                     regex = "3"},
                {header = "X-MSMail-Priority",              regex = "Normal"},
                {header = "X-Mailer",                       regex = "^\\s*+Microsoft Outlook Express 6\\.00\\.2900\\.[2-7]\\d{3}\\s*+$"},
                {header = "X-MimeOLE",                      regex = "^\\s*+Produced By Microsoft MimeOLE V6\\.00\\.2900\\.[2-7]\\d{3}\\s*+$"},
               
            },
            Additional = {
                -- 
            }
        },
        --! ...
        dmspammer3 = {          
            Sequence = "Received:To:Message-ID:Sender:From:MIME-Version:Subject:Content-Type:Content-Transfer-Encoding",
            SlotsFill = {
                {number = 1, header = "Sender",  captcha = "%S+"},
            },
            SlotsCheck = {
                {number = 1, header = "From",  captcha = "[a-z0-9%._%-]+@[a-z0-9%._%-]+"},
            },
            Headers = {
                {header = "Received",                       regex = "from\\s*+[a-zA-Z0-9\\.-]++\\s*+\\(unknown\\s++\\d{1,3}(?:\\.\\d{1,3}){3}\\)[ \\n\\r]*+\\t++by\\s*+\\d{1,3}(?:\\.\\d{1,3}){3}\\s*+\\(8\\.14\\.5/8\\.14\\.5\\)"},
                {header = "To",                             regex = "^\\s*+<[^@<>\\s]++@[^@<>\\s]++>"}, -- <email>
                {header = "Sender",                             regex = "^\\s*+[^@<>\\s]++@[^@<>\\s]++\\s*+$"}, -- email
                {header = "From",                             regex = "^\\s*+\"[^\"]++\"\\s*+<[^@<>]++@[^@<>]++>"}, -- "display name" <email>
                {header = "Content-Type",                   regex = "^\\s*+text/plain;[ \\n\\r]*+\\t++charset=\"us-ascii\"\\s*+$"},
                {header = "Content-Transfer-Encoding",        regex = "8bit"},
               
            },
            Additional = {
                -- 
            }
        },
        --! ...
        dmspammer4 = {
            Sequence = "Received:Message-ID:From:To:Subject:Date:MIME-Version:Content-Type:X-Priority:X-MSMail-Priority:X-Mailer:X-MimeOLE",
            SlotsFill = {
                {number = 1, header = "Received",  captcha = ";%s*([A-Za-z0-9%s:%+%-,]+)"},
            },
            SlotsCheck = {
                {number = 1, header = "Date",  captcha = "%s*([A-Za-z0-9%s:%+%-,]+)"},
            },
            Headers = {
                {header = "X-Mailer",               regex = "^\\s*+Microsoft Outlook Express 6\\.00\\.2900\\.[2-4]\\d{3}\\s*+$"},
                {header = "X-MimeOLE",              regex = "^\\s*+Produced By Microsoft MimeOLE V6\\.00\\.2900\\.[2-4]\\d{3}\\s*+$"},
                {header = "Received",               regex = "from\\s*+\\d{1,3}(?:\\.\\d{1,3}){3}\\s*+\\(HELO\\s*+[A-Z]{3,10}\\)[ \\n\\r]*+\\t++by\\s*+\\d{1,3}(?:\\.\\d{1,3}){3}\\s*+\\(8\\.14\\.3/8\\.14\\.3\\)[ \\n\\r]*+\\t++with\\s*+SMTP\\s*+id\\s*+[34]\\d{7}\\s*+for"},
                {header = "Content-Type",           regex = "multipart/alternative;[ \\n\\r]*+\\t"},
                {header = "X-Priority",             regex = "3"},
                {header = "X-MSMail-Priority",      regex = "Normal"},
                
            },
            AttachmentHeaders = {
                {part = 1, header = "Content-Type",                 regex = "^\\s*+text/plain;[ \\n\\r]*+charset\"us-ascii\"\\s*+$"},
                {part = 1, header = "Content-Transfer-Encoding",    regex = "^\\s*quoted-printable\\s*+$"},
                {part = 2, header = "Content-Type",                 regex = "^\\s*+text/html;[ \\n\\r]*+charset=\"us-ascii\"\\s*+$"},
                {part = 2, header = "Content-Transfer-Encoding",    regex = "^\\s*quoted-printable\\s*+$"},
            },        
            Additional = {
                -- TODO: отсутствие пустой строки, 
                -- разные html для id 12 и id 13
            }
        },
        --! ...
        dmspammer5 = {   
            Sequence = "Received:Message-ID:From:To:Subject:Date:MIME-Version:Content-Type:X-Priority:X-MSMail-Priority:X-Mailer:X-MimeOLE",
            SlotsFill = {},
            SlotsCheck = {},
            Headers = {
                {header = "X-Mailer",               regex = "^\\s*+Microsoft Outlook Express 6\\.00\\.2900\\.[2-7]\\d{3}\\s*+$"},
                {header = "X-MimeOLE",              regex = "^\\s*+Produced By Microsoft MimeOLE V6\\.00\\.2900\\.[2-7]\\d{3}\\s*+$"},
                {header = "Received",               regex = "from\\s*+\\d{1,3}(?:\\.\\d{1,3}){3}\\s*+\\(HELO\\s*+[A-Z]{3,10}\\)[ \\n\\r]*+\\t++by\\s*+\\d{1,3}(?:\\.\\d{1,3}){3}\\s*+\\(8\\.14\\.5/8\\.14\\.5\\)"},
                {header = "Content-Type",           regex = "multipart/alternative;[ \\n\\r]*+\\t"},
                {header = "X-Priority",             regex = "3"},
                {header = "X-MSMail-Priority",      regex = "Normal"},
                
            },
            AttachmentHeaders = {
                {part = 1, header = "Content-Type",                 regex = "^\\s*+text/plain;[ \\n\\r]*+\\t++charset=\"us-ascii\"\\s*+$"},
                {part = 1, header = "Content-Transfer-Encoding",    regex = "^\\s*quoted-printable\\s*+$"},
                {part = 2, header = "Content-Type",                 regex = "^\\s*+text/html;[ \\n\\r]*+\\t++charset=\"us-ascii\"\\s*+$"},
                {part = 2, header = "Content-Transfer-Encoding",    regex = "^\\s*quoted-printable\\s*+$"},
            },        
            Additional = {
                -- html структура
            }
        }
    },

    ---------------- China Templates ---------------------
    china_templates = {
        Zusy = {           -- First seen: unknown
            Sequence = "Message-ID:From:To:Subject:Date:MIME-Version:Content-Type:X-Priority:X-MSMail-Priority:X-Mailer:X-MimeOLE:",
            SlotsFill = {},
            SlotsCheck = {},
            Headers = {
                {header = "Message-ID",                 regex = "^\\s*<[\\dA-F]++@"},
                {header = "Date",                       regex = "\\+0800"},
                {header = "X-Mailer",                   regex = "^\\s*Microsoft Outlook Express 6\\.00\\.2"},
            },
            Additional = {}
        },
        Zusy = {           -- First seen: unknown
            Sequence = "Message-ID:From:To:Subject:Date:MIME-Version:Content-Type:X-Priority:X-MSMail-Priority:X-Mailer:X-MimeOLE:",
            SlotsFill = {},
            SlotsCheck = {},
            Headers = {
                {header = "Message-ID",                 regex = "^\\s*<[\\dA-F]++@"},
                {header = "Date",                       regex = "\\+0800"},
                {header = "X-Mailer",                   regex = "^\\s*Microsoft Outlook Express 6\\.00\\.2"},
            },
            Additional = {}
        },
    },
    
    


    ---------------- Maazben ---------------------
    --! These templates describe Maasben bot's mail, probably
    maazben_templates = {   -- First seen: unknown
        --! casino
        maazben_1 = {          
            Sequence = "Message-ID:Date:From:To:Subject:MIME-Version:Content-Type:Content-Transfer-Encoding:",
            SlotsFill = {},
            SlotsCheck = {},
            Headers = {
                {header = "Message-ID", regex = "<\\d++\\.\\d++@"},
            },
            Additional = {

            }
        },
    },

    ---------------- Rodecap ---------------------
    --! These templates describe Rodecap bot's mail, probably
    rodecap_templates = {   -- First seen: unknown
        --! phishing
        rodecap_1 = {          
            Sequence = "Received:To:Subject:From",
            SlotsFill = {},
            SlotsCheck = {},
            Headers = {
                {header = "Received", regex = "with local \\(Exim 4\\.80(?:\\.1)?\\)"},
            },
            Additional = {

            }
        },
    },

    
 
    ---------------- Cutwail ---------------------
    cutwail_templates = {   -- First seen: unknown
        --! health
        cutwail1 = {          
            Sequence = "Received:Date:From:Sender:To:Message-ID:Subject:Errors-To:MIME-Version:Content-Type:",
            SlotsFill = {},
            SlotsCheck = {},
            Headers = {
                {header = "Message-ID",             regex = "JavaMail"},
                {header = "Content-Type",           regex = "boundary=\"----=_Part_\\d++_\\d++\\.\\d"},
                {header = "Received",               regex = "ecelerity \\d"}
                
            },
            Additional = {

            }
        },
        cutwail2 = {          
            Sequence = "Date:From:To:Subject:Message-Id:MIME-Version:Content-Type:",
            SlotsFill = {},
            SlotsCheck = {},
            Headers = {
                 {header = "Content-Type",      regex = "boundary=\"----=a__[a-z]++_\\d{2}_\\d{2}_\\d{2}\""}
       
        
            },
            Additional = {

            }
        },
        cutwail3 = {          
            Sequence = "Message-ID:From:To:Subject:Date:MIME-Version:Content-Type:",
            SlotsFill = {},
            SlotsCheck = {},
            Headers = {
                 {header = "Content-Type",      regex = "boundary=\"----=a__[a-z]++_\\d{2}_\\d{2}_\\d{2}\""}
       
        
            },
            Additional = {

            }
        },
        --dating
        cutwail4 = {          
            Sequence = "Date:From:Sender:To:Message-ID:Subject:MIME-Version:Content-Type:Content-Transfer-Encoding:Content-Disposition:List-Unsubscribe:",
            SlotsFill = {},
            SlotsCheck = {},
             Headers = {
                {header = "Message-ID",     regex = "JavaMail"},
                {header = "Content-Type",       regex = "charset=utf-8"},
                {header = "Content-Disposition",    regex = "inline"},
                {header = "Received",       regex = "ecelerity \\d"},
                {header = "Content-Transfer-Encoding",  regex = "quoted-printable"},
            },
            Additional = {

            }
        },
        cutwail5 = {          
            Sequence = "Date:From:Reply-To:To:Message-ID:Subject:MIME-Version:Content-Type:X-Mailer:",
            SlotsFill = {},
            SlotsCheck = {},
             Headers = {
                  {header = "Content-Type",         regex = "boundary=\"----=_Part_\\d++_\\d++\\.\\d"},
                  {header = "Received",             regex = "ecelerity \\d"},
            },
            Additional = {

            }
        },
        ----Trojan-Spy.Win32.Zbot.qsjm 
        cutwail6 = {          
            Sequence = "Date:From:X-Priority:MIME-Version:To:Message-ID:Subject:Content-Type:",
            SlotsFill = {},
            SlotsCheck = {},
             Headers = {
                  {header = "Content-Type",         regex = "boundary=\"-++[A-F\\d]{10,25}\""},
                  {header = "Message-ID",           regex = "<[A-F\\d]++\\.201\\d++\\.[A-F\\d]++@"},
            },
            Additional = {

            }
        },
	    	
        cutwail7 = {          
            Sequence = "Received:Message-ID:Date:From:User-Agent:MIME-Version:To:Subject:Content-Type:",
            SlotsFill = {},
            SlotsCheck = {},
             Headers = {
                  {header = "Content-Type",         regex = "boundary=\"----=_NextPart_[A-Z\\d]{8}_[A-Z\\d]{4}_[A-Z\\d]{4}_[A-Z\\d]{4}_[A-Z\\d]{12}\""},
                  {header = "Message-ID",           regex = "<[A-Z\\d]{8}\\.[A-Z\\d]{7}@"},
                  {header = "User-Agent",           regex = "Mozilla/5\\.0 \\(Windows NT 6\\.1"},
            },
            Additional = {}
        },
	    
        cutwail8 = {
            Sequence = "Received:Message-ID:Date:From:User-Agent:MIME-Version:To:Subject:Content-Type:",
            SlotsFill = {},
            SlotsCheck = {},
            Headers = {
                {header = "Content-Type", regex = "boundary=\"----=_NextPart_[A-Z\\d]{8}_[A-Z\\d]{4}_[A-Z\\d]{4}_[A-Z\\d]{4}_[A-Z\\d]{12}\""},
                {header = "Message-ID", regex = "<[A-Z\\d]{8}\\.[A-Z\\d]{7}@"},
                {header = "User-Agent", regex = "Mozilla/5\\.0 \\(Windows NT 6\\.1"},
            },
            Additional = {}
        },
        cutwail9 = {          
            Sequence = "Message-ID:Date:From:User-Agent:MIME-Version:To:Subject:Content-Type:",
            SlotsFill = {},
            SlotsCheck = {},
             Headers = {
                  {header = "Content-Type",         regex = "boundary=\"----=_Part_\\d++_\\d++\\.\\d++\""},
                  {header = "Message-ID",           regex = "<[A-Z\\d]{8}\\.\\d{7}@"},
                  {header = "User-Agent",           regex = "Mozilla/5\\.0 \\(Windows NT 6\\.1"},
            },
            Additional = {}
        }, 
    },




    ---------------- PHP bot ---------------------
    --! templates from internet

    php_templates = {   -- First seen: unknown
        --! Это может быть и festi, но маскируются они от души. (+ X-PHP-Originating-Script местами)
        php1 = {          
            Sequence = "From:Reply-To:X-Mailer:MIME-Version:Content-Type:",
            SlotsFill = {},
            SlotsCheck = {},
            Headers = {
                {header = "X-Mailer",               regex = "^\\s*+[A-Z][a-z]++\\s\\d{1,2}\\.\\d{1,2}\\s*+$"},
                {header = "Content-Type",           regex = "^\\s*+text/(?:html|plain)\\s*+$"},
                
            },
            Additional = {

            }
        },
    },
        
    ---------------- Lethic ---------------------
        
    lethic_templates = {
            lethic1 = {         
            Sequence = "Date:From:To:Subject:MIME-Version:Content-Type:Content-Transfer-Encoding:",
            SlotsFill = {},
            SlotsCheck = {},
            Headers = {
                {header = "Date",                  regex = ":\\d{2} (?:-|\\+)\\d-?\\d{3} (?:-|\\+)\\d{4}"},
                {header = "Content-Transfer-Encoding",       regex = "(?:7|8)bit"},
                {header = "Content-Type",          regex = "charset=iso-8859-1"},
            },
            Additional = {
                -- TODO: new functions over here
            }
         },

            lethic2 = {         
            Sequence = "To:Date:Subject:From:MIME-Version:Content-Type:Content-Transfer-Encoding:",
            SlotsFill = {},
            SlotsCheck = {},
            Headers = { 
                {header = "Date",                  regex = ":\\d{2} (?:-|\\+)\\d-?\\d{3} (?:-|\\+)\\d{4}"},
                {header = "Content-Transfer-Encoding",       regex = "(?:7|8)bit"},
                {header = "Content-Type",          regex = "charset=iso-8859-1"},
            },
            Additional = {
                -- TODO: new functions over here
            }
        },
            lethic3 = {         
            Sequence = "Received:Subject:From:MIME-Version:Content-Type:Date:",
            SlotsFill = {},
            SlotsCheck = {},
            Headers = { 
            },
            Additional = {
                -- TODO: new functions over here
            }
        },
    },

    ---------------- Festi ---------------------

    festi_templates = {
          
            festi1 = {         
            Sequence = "Message-ID:From:To:Subject:Date:MIME-Version:Content-Type:X-Priority:Content-Transfer-Encoding",
            SlotsFill = {},
            SlotsCheck = {},
            Headers = {
                {header = "Message-ID",             regex = "<[A-Z\\d]{32}@"},
                {header = "Content-Type",           regex = "charset=\"koi8-(?:r|u)|iso-8859-5|windows-1251|utf-8\""},
                {header = "From",           regex = "^\\s*+[А-Я][а-яё]++\\s[А-Я][а-я]+(?:ин|ов|ев|ёв|ий|ая|ко|ок)а?\\s<"},
                {header = "X-Priority",             regex = "3"},
            },
            Additional = {

            }
        },
           festi2 = {         
            Sequence = "Message-ID:From:To:Subject:Date:MIME-Version:Content-Type:Content-Transfer-Encoding:X-Priority:",
            SlotsFill = {},
            SlotsCheck = {},
            Headers = {
                {header = "Message-ID",             regex = "<[A-Z\\d]{32}@"},
                {header = "Content-Type",           regex = "charset=\"koi8-(?:r|u)|iso-8859-5|windows-1251|utf-8\""},
                {header = "From",           regex = "^\\s*+[А-Я][а-яё]++\\s[А-Я][а-я]+(?:ин|ов|ев|ёв|ий|ая|ко|ок)а?\\s<"},
                {header = "X-Priority",             regex = "3"},
            },
            Additional = {

            },
        },
    },
    
    ---------------- Drugs ---------------------
    doctormedic_templates = {
        doctormedic1= {
            Sequence = "From:To:Subject:Reply-To:Content-Type:Content-Transfer-Encoding:MIME-Version:Message-Id:Date:",
            SlotsFill = {},
            SlotsCheck = {},
            Headers = {
                {header = "Message-ID", regex = "<\\d++\\.\\d++@\\[\\d{1,3}\\.\\d{1,3}\\.\\d{1,3}\\.\\d{1,3}\\]>"},
            },
            Additional = {}
        },
        doctormedic1_1= {
            Sequence = "From:To:Subject:Reply-To:Content-Type:MIME-Version:Message-Id:Date:",
            SlotsFill = {},
            SlotsCheck = {},
            Headers = {
                {header = "Message-ID", regex = "<\\d++\\.\\d++@\\[\\d{1,3}\\.\\d{1,3}\\.\\d{1,3}\\.\\d{1,3}\\]>"},
            },
            Additional = {}
        },
        doctormedic2= {
            Sequence = "From:To:Subject:Date:MIME-Version:Content-Type:Content-Transfer-Encoding:List-Unsubscribe:Message-ID:",
            SlotsFill = {},
            SlotsCheck = {},
            Headers = {
                {header = "Message-ID", regex = "<\\d++-\\d++-\\d{4}\\.\\d{2}\\.\\d{2}-\\d{2}\\.\\d{2}\\.\\d{2}--[a-z]"},
                {header = "Message-ID", regex = "#"},
                {header = "List-Unsubscribe", regex = "<mailto:leave-"},
            },
            Additional = {}
        },
        doctormedic2_1= {
            Sequence = "From:To:Subject:Date:MIME-Version:Content-Type:List-Unsubscribe:Message-ID:",
            SlotsFill = {},
            SlotsCheck = {},
            Headers = {
                {header = "Message-ID", regex = "<\\d++-\\d++-\\d{4}\\.\\d{2}\\.\\d{2}-\\d{2}\\.\\d{2}\\.\\d{2}--[a-z]"},
                {header = "Message-ID", regex = "#"},
                {header = "List-Unsubscribe", regex = "<mailto:leave-"},
            },
            Additional = {}
        },
	doctormedic3= {
            Sequence = "Date:From:To:Message-ID:Subject:MIME-Version:Content-Type:",
            SlotsFill = {},
            SlotsCheck = {},
            Headers = {
                {header = "From", regex = "^\\s*\"[A-Z][a-z]+[A-Z]"},
                {header = "Message-ID", regex = "<[a-z0-9]{8}\\.[a-z0-9]{8}\\.[a-z0-9]{3}@"},
                {header = "Content-Type", regex = "boundary=\"[a-z0-9]{8}-[a-z0-9]{8}\\.[A-Z0-9]{5}\""},
            },
            Additional = {}
        },
     },
     
     ---------------- Feodo ---------------------
     feodo_templates = {
        -- v.B
        feodo1= {
            Sequence = "Subject:To:From:Date:MIME-Version:Content-Type:X-Priority:X-MSMail-Priority:X-Unsent:X-MimeOLE:",
            SlotsFill = {},
            SlotsCheck = {},
            Headers = {
                {header = "X-MimeOLE", regex = "Produced By Microsoft MimeOLE V6\\.00\\.2900\\.5512"},
                {header = "X-Unsent", regex = "1"},
                {header = "X-MSMail-Priority", regex = "Normal"},
                {header = "X-Priority", regex = "3"},
            },
            Additional = {}
        },
      },
      
      ---------------- Gheg ---------------------
      gheg_templates = {
      
         gheg1 = {
            Sequence = "Return-Path:From:To:Subject:Date:MIME-Version:Content-Type:",
            SlotsFill = {   
                {number = 0, header = "Return-Path", captcha = "[a-z0-9%._%-]+@[a-z0-9%._%-]+"},
            },
            SlotsCheck = {
                {number = 0, header = "From", captcha = "[a-z0-9%._%-]+@[a-z0-9%._%-]+"},
            },
            Headers = {
                {header = "Mime-Version",            regex = "^\\s*+1\\.0\\s*+$"},
                {header = "Content-Transfer-Encoding",        regex = "quoted-printable"},
                {header = "Content-Type",            regex = "text/html"},
                },
            Additional = {

                --{negative = "no", func = "CheckContentFilenamesNotEqual"}
                --{negative="no" func=MsgidHlux},
                --{negative="yes" func=map(function(...) return ... end, x)}
                --Strings_total = {2, 200},
            },
         },
         gheg2 = {
            Sequence = "Message-ID:Date:From:MIME-Version:To:Subject:Content-Type:",
            SlotsFill = {   
                {number = 10, header = "Message-ID", captcha = "@[a-z0-9%._%-]+"},
            },
            SlotsCheck = {
                {number = 10, header = "From", captcha = "@[a-z0-9%._%-]+"},
            },
            Headers = {
                {header = "Mime-Version",            regex = "^\\s*+1\\.0\\s*+$"},
                {header = "Content-Transfer-Encoding",        regex = "quoted-printable"},
                {header = "Content-Type",            regex = "text/html"},
                {header = "Message-ID",                  regex = "<[A-F\\d]{8}\\.\\d{5,8}@"},
                      },
            Additional = {

                --{negative = "no", func = "CheckContentFilenamesNotEqual"}
                --{negative="no" func=MsgidHlux},
                --{negative="yes" func=map(function(...) return ... end, x)}
                --Strings_total = {2, 200},
                      },
         },
         gheg3 = {
            Sequence = "Message-ID:Date:From:MIME-Version:To:Subject:Content-Type:",
            SlotsFill = {   
                {number = 0, header = "Message-ID", captcha = "@[a-z0-9%._%-]+"},
            },
            SlotsCheck = {
                {number = 0, header = "From", captcha = "@[a-z0-9%._%-]+"},
            },
            Headers = {
                {header = "Mime-Version",            regex = "^\\s*+1\\.0\\s*+$"},
                {header = "Content-Type",            regex = "multipart/alternative; boundary=\"(?:===============(?:[A-F\\d]{15,25}|[a-f\\d]{15,25})==|-{12}(?:[A-F\\d]{20,28}|[a-f\\d]{20,28})|[A-F\\d]{30,40}|[a-f\\d]{30,40})\""},
                {header = "Message-ID",                  regex = "<[A-F\\d]{8}\\.\\d{5,8}@"},
                        },
           Additional = {

                --{negative = "no", func = "CheckContentFilenamesNotEqual"}
                --{negative="no" func=MsgidHlux},
                --{negative="yes" func=map(function(...) return ... end, x)}
                --Strings_total = {2, 200},
                 },
           },
       },
       ---------------- Vasnasea ---------------------
       --! These templates describe vasnasea bot's mail
       vasnasea_templates = {
         vasnasea1 = {
            Sequence = "Date:To:From:Reply-To:Subject:Message-ID:X-Priority:X-Mailer:Mime-Version:Content-Type:Content-Transfer-Encoding:",
            SlotsFill = {   
                {number = 10, header = "Reply-To", captcha = "<[A-Za-z0-9%._%@-]+>"},
            },
            SlotsCheck = {
                {number = 10, header = "From", captcha = "<[A-Za-z0-9%._%@-]+>"},
            },
            Headers = {
                {header = "Mime-Version",            regex = "^\\s*+1\\.0\\s*+\\(1\\.0\\)\\s*+$"},
                {header = "Content-Transfer-Encoding",        regex = "quoted-printable"},
                {header = "Content-Type",            regex = "text/html; charset=\"UTF-8"},
        {header = "X-Priority",            regex = "3"},
        {header = "X-Mailer",            regex = "^\\s*+iPhone Mail \\(10B329\\)\\s*+$"},
                {header = "Message-ID",                  regex = "<[A-F\\d]{8}-[A-F\\d]{4}-[A-F\\d]{4}-[A-F\\d]{4}-[A-F\\d]{12}@"},
                      },
            Additional = {

                --{negative = "no", func = "CheckContentFilenamesNotEqual"}
                --{negative="no" func=MsgidHlux},
                --{negative="yes" func=map(function(...) return ... end, x)}
                --Strings_total = {2, 200},
                      },
           },
       },
}
	
