Content_based_add_rules={
  {
    Id="test_rule_504",
    Conditions={
      {check.body_size, max=30},
      {HeaderMatch, header="Message-Id", regexp="^ Test rule 504"},
    },
    Actions={
      {DoSetInfo, info="{Headers: test rule 504}"},
    },
  },
}

