Crawler_rules={
  {
    Id="N19",
    Conditions={
      {check.body_size, max=8000, min=500},
      {check.text_size, max=800, min=50},
      {BodyMatch, where="body", regexp=[[background="images/main_page\.jpg"]]},
      {BodyMatch, where="body", regexp=[[<input type="text" onclick="this.value='' " name="email" value="enter your e-mail here" />]]},
    },
    Actions={
      {DoSetSpamRate, info="{Crawler rules: N19}"},
      {SetUrlVerdict, verdict="unsubsribe"},
    },
  },
  {
    Id="N18",
    Conditions={
      {check.body_size, max=10000, min=500},
      {check.text_size, max=1000, min=50},
      {BodyMatch, where="body", regexp="<title>Unsubscribe</title>"},
      {BodyMatch, where="body", regexp=[[To unsubscribe from , enter your email address below\.<br>]]},
      {BodyMatch, where="text", regexp=[[^Unsubscribe\s++UNSUBSCRIBE]]},
    },
    Actions={
      {DoSetSpamRate, info="{Crawler rules: N18}"},
      {SetUrlVerdict, verdict="unsubsribe"},
    },
  },
  {
    Id="N17",
    Conditions={
      {check.body_size, max=3000, min=200},
      {check.text_size, max=500, min=20},
      {BodyMatch, where="body", regexp="<title>Unsub Page</title>"},
      {BodyMatch, where="body", regexp=[[<form method="POST" action="unsub\.php">]]},
      {BodyMatch, where="text", regexp="[Yy]our e-?mail(?:[ -]address)? (?:below|here)(?: to unsubscribe)?:"},
    },
    Actions={
      {DoSetSpamRate, info="{Crawler rules: N17}"},
      {SetUrlVerdict, verdict="unsubsribe"},
    },
  },
  {
    Id="N16",
    Conditions={
      {check.body_size, max=8000, min=500},
      {check.text_size, max=2500, min=50},
      {BodyMatch, where="body", regexp="<title>Unsubscribe</title>"},
      {BodyMatch, where="body", regexp=[[(?:<img src="/unsubscribe/\d++/\w++\.gif|color="#[A-F\d]{6}">\s++<b>UNSUBSCRIBE</b></font>)]]},
      {BodyMatch, where="body", regexp=[[<form name=['"]unsubform['"] method=['"]POST['"]>]]},
    },
    Actions={
      {DoSetSpamRate, info="{Crawler rules: N16}"},
      {SetUrlVerdict, verdict="unsubsribe"},
    },
  },
  {
    Id="N15",
    Conditions={
      {check.body_size, max=8000, min=500},
      {check.text_size, max=2000, min=50},
      {BodyMatch, where="body", regexp="<title>Home</title>"},
      {BodyMatch, where="body", regexp=[[<input type="text" onclick="this.value='' " name="email" value="enter your e-mail here">]]},
      {BodyMatch, where="body", regexp=[[<input type="submit" name="Submit" value="Unsubscribe">]]},
    },
    Actions={
      {DoSetSpamRate, info="{Crawler rules: N15}"},
      {SetUrlVerdict, verdict="unsubsribe"},
    },
  },
  {
    Id="N14",
    Conditions={
      {check.body_size, max=2000, min=200},
      {check.text_size, max=1500, min=50},
      {HeaderMatch, header="X-Redirect", regexp=[[/unsub\.php$]]},
      {BodyMatch, where="body", regexp=[[<form method=['"]POST['"]>]]},
      {BodyMatch, where="text", regexp="[Ee]-?mail(?:[ -][Aa]ddress)?: Remove"},
    },
    Actions={
      {DoSetSpamRate, info="{Crawler rules: N14}"},
      {SetUrlVerdict, verdict="unsubsribe"},
    },
  },
  {
    Id="N13",
    Conditions={
      {check.body_size, max=6000, min=500},
      {check.text_size, max=2000, min=100},
      {BodyMatch, where="body", regexp="<title>Home</title>"},
      {BodyMatch, where="body", regexp=[=[class=['"]subscribe_form['"] method=['"]post['"]]=]},
      {BodyMatch, where="body", regexp=[[<input type="submit" id="search-submit" value="Unsubscribe">]]},
    },
    Actions={
      {DoSetSpamRate, info="{Crawler rules: N13}"},
      {SetUrlVerdict, verdict="unsubsribe"},
    },
  },
  {
    Id="N12",
    Conditions={
      {check.body_size, max=1000, min=100},
      {check.text_size, max=500, min=10},
      {check.msg_urls, value=0},
      {BodyMatch, where="body", regexp="<title>Index of /</title>"},
      {BodyMatch, where="body", regexp="<h1>Index of /</h1>"},
      {BodyMatch, where="body", regexp=[[<address>Apache Server at [a-z0-9-]++(?:\.\w++){1,2} Port \d++</address>]]},
    },
    Actions={
      {DoSetSpamRate, info="{Crawler rules: N12}"},
      {SetUrlVerdict, verdict="test_page"},
    },
  },
  {
    Id="N11",
    Conditions={
      {check.body_size, max=50000, min=30000},
      {check.text_size, max=800, min=200},
      {check.msg_urls, value=0},
      {BodyMatch, where="body", regexp="<title>Unsubscription Page</title>"},
      {BodyMatch, where="body", regexp=[[<!--<img src="images/main.gif"]]},
      {BodyMatch, where="body", regexp=[[<form method="GET" action="unsub.php" name="unsub">]]},
    },
    Actions={
      {DoSetSpamRate, info="{Crawler rules: N11}"},
      {SetUrlVerdict, verdict="unsubsribe"},
    },
  },
  {
    Id="N10",
    Conditions={
      {check.body_size, max=9000, min=500},
      {check.text_size, max=1150, min=50},
      {check.msg_urls, max=5, min=0},
      {HeaderMatch, header="X-Original-Url", regexp=[[^\s*+http://[^/]++/\s*+$]]},
      {BodyMatch, where="text", regexp=[[enter your e-mail here\s++Unsubscribe]]},
      {BodyMatch, where="body", regexp=[[<input type="text" (?:title="Email Address" )?(?:size="\d++" maxlength="\d++" )?onclick="this\.value='' ?" name="email" value="enter your e-mail here"(?: size="\d++" maxlength="\d++")?>]]},
    },
    Actions={
      {DoSetSpamRate, info="{Crawler rules: N10}"},
      {SetUrlVerdict, verdict="unsubsribe"},
    },
  },
  {
    Id="N9",
    Conditions={
      {check.body_size, max=1500, min=500},
      {check.text_size, max=80, min=50},
      {check.msg_urls, value=0},
      {BodyMatch, where="body", regexp="<title>Unsubscribe</title>"},
      {BodyMatch, where="body", regexp=[[<h2><span class="highlight">Unsubscribe</span></h2>]]},
      {BodyMatch, where="body", regexp=[[<td><button name="submit">Unsubscribe</button></td>]]},
    },
    Actions={
      {DoSetSpamRate, info="{Crawler rules: N9}"},
      {SetUrlVerdict, verdict="unsubsribe"},
    },
  },
  {
    Id="N8",
    Conditions={
      {HeaderMatch, header="X-Redirect", regexp=[[www\.vocabulary\.com]]},
      {HeaderMatch, header="X-Original-Url", regexp=[[www\.vocabulary\.com]], negative=true},
      {HeaderMatch, header="X-Original-Url", regexp=[[^\s*+http://[^/]++/\s*+$]]},
    },
    Actions={
      {DoSetSpamRate, info="{Crawler rules: N8}"},
      {SetUrlVerdict, verdict="fake_redirect"},
    },
  },
  {
    Id="N7",
    Conditions={
      {check.body_size, max=100000, min=10000},
      {check.text_size, max=60000, min=10000},
      {check.msg_urls, max=100, min=30},
      "URLS_WITH_MANY_WORDS",
      {BodyMatch, where="body", regexp="<title>Top News Stories</title>"},
      "BODY_CSS_SCRIPT",
      "BODY_WHITE_BACKGROUND",
    },
    Actions={
      {DoSetSpamRate, info="{Crawler rules: N7}"},
      {SetUrlVerdict, verdict="test_page"},
    },
  },
  {
    Id="N6",
    Conditions={
      {HeaderMatch, header="X-Redirect", regexp=[[www\.youtube\.com]]},
      {HeaderMatch, header="X-Original-Url", regexp="^(?:https?://)?[^/]*youtube", negative=true},
      {HeaderMatch, header="X-Original-Url", regexp=[[^\s*+http://[^/]++/\s*+$]]},
    },
    Actions={
      {DoSetSpamRate, info="{Crawler rules: N6}"},
      {SetUrlVerdict, verdict="fake_redirect"},
    },
  },
  {
    Id="N5",
    Conditions={
      {check.body_size, max=7000, min=4000},
      {check.text_size, max=4000, min=2000},
      {BodyMatch, where="body", regexp="<title>Apache HTTP Server Test Page powered by CentOS</title>"},
      "BODY_CSS_SCRIPT",
    },
    Actions={
      {DoSetSpamRate, info="{Crawler rules: N5}"},
      {SetUrlVerdict, verdict="test_page"},
    },
  },
  {
    Id="N1",
    Conditions={
      {check.body_size, max=175, min=74},
      {check.text_size, max=83, min=33},
      {check.msg_urls, value=0},
      {BodyMatch, where="text", regexp=[[^\s*+43cf26e53dd40f62d013e12b381ba7fd\s*+$]]},
    },
    Actions={
      {DoSetSpamRate, info="{Crawler rules: N1}"},
      {SetUrlVerdict, verdict="spam"},
    },
  },
  {
    Id="N2",
    Conditions={
      {BodyMatch, where="body", regexp=[[<script type="text/javascript">\s*+alert\("\*{3,}\n\nПоздравляем!\n\nВы сегодняшний счастливый посетитель.\n\nНажмите OK, чтобы продолжить]]},
    },
    Actions={
      {DoSetSpamRate, info="{Crawler rules: N2}"},
      {SetUrlVerdict, verdict="spam"},
    },
  },
  {
    Id="N3",
    Conditions={
      {check.body_size, max=192, min=7},
      {check.text_size, max=158, min=0},
      {BodyMatch, where="body", regexp=[[^\s*(?:<!-- open\.php -->)?<html><head></head><body>(?:Sorry, the Advertiser currently unavailable|Invalid Access\.)?</body></html>\s*$]]},
    },
    Actions={
      {DoSetSpamRate, info="{Crawler rules: N3}"},
      {SetUrlVerdict, verdict="empty"},
    },
  },
  {
    Id="N4",
    Conditions={
      {check.body_size, max=19440, min=14625},
      {check.text_size, max=3010, min=2470},
      {HeaderMatch, header="X-Redirect", regexp=[[liteserveronline\.xyz]]},
    },
    Actions={
      {DoSetSpamRate, info="{Crawler rules: N4}"},
      {SetUrlVerdict, verdict="spam"},
    },
  },
}

