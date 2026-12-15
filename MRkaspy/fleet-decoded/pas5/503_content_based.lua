Content_based_rules={
  {
    Id="test_rule_503",
    Conditions={
      {check.body_size, max=30},
      {HeaderMatch, header="Message-Id", regexp="^ Test rule 503"},
    },
    Actions={
      {DoSetInfo, info="{Headers: test rule 503}"},
    },
  },
}

