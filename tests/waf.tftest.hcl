##
# (c) 2021-2026
#     Cloud Ops Works LLC - https://cloudops.works/
#     Find us on:
#       GitHub: https://github.com/cloudopsworks
#       WebSite: https://cloudops.works
#     Distributed Under Apache v2.0 License
#

##
# Plan-only module tests with a mocked AWS provider (no credentials needed).
#
# Every run plans the full module against the provider schema resolved at init,
# so CI (which resolves the latest hashicorp/aws allowed by versions.tf) fails
# as soon as a provider release drops a block the module still renders — the
# class of break that hit v2.0.3 when AWS provider 6.73 removed nested
# rate_based_statement from aws_wafv2_web_acl_rule.
##

mock_provider "aws" {
  # locals.tf derives the region short code by splitting the region on "-",
  # so the mocked region must be a real region string ("us-east-1" -> "usea1").
  mock_data "aws_region" {
    defaults = {
      region = "us-east-1"
    }
  }

  # The provider validates ARN length on references, so mocked ARNs must look real.
  mock_resource "aws_wafv2_web_acl" {
    defaults = {
      arn = "arn:aws:wafv2:us-east-1:123456789012:regional/webacl/mock/00000000-0000-0000-0000-000000000000"
    }
  }
  mock_resource "aws_wafv2_ip_set" {
    defaults = {
      arn = "arn:aws:wafv2:us-east-1:123456789012:regional/ipset/mock/00000000-0000-0000-0000-000000000000"
    }
  }
  mock_resource "aws_wafv2_regex_pattern_set" {
    defaults = {
      arn = "arn:aws:wafv2:us-east-1:123456789012:regional/regexpatternset/mock/00000000-0000-0000-0000-000000000000"
    }
  }
  mock_resource "aws_wafv2_rule_group" {
    defaults = {
      arn = "arn:aws:wafv2:us-east-1:123456789012:regional/rulegroup/mock/00000000-0000-0000-0000-000000000000"
    }
  }
  mock_resource "aws_cloudwatch_log_group" {
    defaults = {
      arn = "arn:aws:logs:us-east-1:123456789012:log-group:aws-waf-logs-mock"
    }
  }
}

variables {
  org = {
    organization_name = "cloudopsworks"
    organization_unit = "devops"
    environment_type  = "production"
    environment_name  = "prod"
  }
  spoke_def = "001"
}

# ── Naming ──────────────────────────────────────────────────────────────────

run "explicit_name_is_used_verbatim" {
  command = plan

  variables {
    name = "my-waf-acl"
  }

  assert {
    condition     = aws_wafv2_web_acl.this.name == "my-waf-acl"
    error_message = "An explicit name must be used verbatim as the Web ACL name."
  }

  assert {
    condition     = aws_wafv2_web_acl.this.scope == "REGIONAL"
    error_message = "Scope must default to REGIONAL."
  }

  assert {
    condition     = length(aws_wafv2_web_acl.this.default_action[0].allow) == 1 && length(aws_wafv2_web_acl.this.default_action[0].block) == 0
    error_message = "Default action must default to allow."
  }

  assert {
    condition     = length(aws_cloudwatch_log_group.waf_logging) == 0 && length(aws_wafv2_web_acl_logging_configuration.this) == 0
    error_message = "Logging must be disabled by default."
  }
}

run "name_prefix_appends_system_name" {
  command = plan

  variables {
    name_prefix = "app"
  }

  assert {
    condition     = aws_wafv2_web_acl.this.name == "app-devops-prod-production-001-usea1"
    error_message = "name_prefix must produce <name_prefix>-<system_name>."
  }
}

run "block_default_action_and_cloudfront_scope" {
  command = plan

  variables {
    name = "edge-acl"
    settings = {
      scope          = "CLOUDFRONT"
      default_action = "block"
      token_domains  = ["example.com"]
    }
  }

  assert {
    condition     = aws_wafv2_web_acl.this.scope == "CLOUDFRONT"
    error_message = "Scope must follow settings.scope."
  }

  assert {
    condition     = length(aws_wafv2_web_acl.this.default_action[0].block) == 1 && length(aws_wafv2_web_acl.this.default_action[0].allow) == 0
    error_message = "default_action = block must render a block default action."
  }

  assert {
    condition     = contains(aws_wafv2_web_acl.this.token_domains, "example.com") && length(aws_wafv2_web_acl.this.token_domains) == 1
    error_message = "token_domains must be passed through to the Web ACL."
  }
}

# ── IP sets, regex pattern sets and custom rules ────────────────────────────

run "custom_rules_with_compound_statements" {
  command = plan

  variables {
    name = "app-acl"
    settings = {
      ip_sets = [
        {
          name               = "AllowVPN"
          ip_address_version = "IPV4"
          addresses          = ["10.0.0.1/32"]
          description        = "VPN"
        }
      ]
      regex_pattern_sets = [
        {
          name     = "bad-paths"
          patterns = ["^/admin/.*", "^/wp-.*"]
        }
      ]
      custom_rules = [
        {
          name        = "AllowVPN"
          priority    = 0
          action      = "allow"
          rule_labels = ["app:allow:vpn"]
          ip_set_reference = {
            ref = "AllowVPN"
          }
        },
        {
          name     = "AllowCurl"
          priority = 1
          action   = "allow"
          or_statement = {
            statements = [
              {
                byte_match = {
                  search_string         = "curl/"
                  positional_constraint = "STARTS_WITH"
                  field_to_match        = { type = "SINGLE_HEADER", name = "User-Agent" }
                }
              },
              {
                byte_match = {
                  search_string         = "PostmanRuntime/"
                  positional_constraint = "STARTS_WITH"
                  field_to_match        = { type = "SINGLE_HEADER", name = "user-agent" }
                }
              }
            ]
          }
        },
        {
          name     = "AllowAjaxFromVPN"
          priority = 2
          action   = "allow"
          and_statement = {
            statements = [
              {
                regex_match = {
                  regex_string   = "^/wp-admin/admin-ajax\\.php$"
                  field_to_match = { type = "URI_PATH" }
                }
              },
              {
                ip_set_reference = {
                  ref = "AllowVPN"
                }
              }
            ]
          }
        },
        {
          name     = "BlockOutsideUS"
          priority = 3
          action   = "block"
          not_statement = {
            geo_match = {
              country_codes = ["US"]
            }
          }
        },
        {
          name     = "BlockBadPaths"
          priority = 4
          action   = "block"
          regex_pattern_set_reference = {
            ref            = "bad-paths"
            field_to_match = { type = "URI_PATH" }
          }
        },
        {
          name     = "RateLimit"
          priority = 5
          action   = "block"
          rate_based = {
            limit                 = 2000
            evaluation_window_sec = 60
          }
        }
      ]
    }
  }

  assert {
    condition     = aws_wafv2_ip_set.this["AllowVPN"].name == "AllowVPN" && contains(aws_wafv2_ip_set.this["AllowVPN"].addresses, "10.0.0.1/32")
    error_message = "IP sets must be created with their configured name and addresses."
  }

  assert {
    condition     = length(aws_wafv2_regex_pattern_set.this["bad-paths"].regular_expression) == 2
    error_message = "Regex pattern sets must render one regular_expression per pattern."
  }

  assert {
    condition     = length(aws_wafv2_web_acl_rule.custom) == 6
    error_message = "Every custom rule must become an aws_wafv2_web_acl_rule."
  }

  assert {
    condition     = aws_wafv2_web_acl_rule.custom["AllowVPN"].priority == 0 && length(aws_wafv2_web_acl_rule.custom["AllowVPN"].action[0].allow) == 1
    error_message = "Custom rule priority and allow action must be rendered."
  }

  assert {
    condition     = length(aws_wafv2_web_acl_rule.custom["AllowVPN"].statement[0].ip_set_reference_statement) == 1
    error_message = "ip_set_reference with ref must render an ip_set_reference_statement."
  }

  assert {
    condition     = length(aws_wafv2_web_acl_rule.custom["AllowCurl"].statement[0].or_statement[0].statement) == 2
    error_message = "or_statement must render one inner statement per entry."
  }

  assert {
    condition     = aws_wafv2_web_acl_rule.custom["AllowCurl"].statement[0].or_statement[0].statement[0].byte_match_statement[0].field_to_match[0].single_header[0].name == "user-agent"
    error_message = "SINGLE_HEADER names must be lowercased."
  }

  assert {
    condition     = length(aws_wafv2_web_acl_rule.custom["AllowAjaxFromVPN"].statement[0].and_statement[0].statement) == 2
    error_message = "and_statement must render one inner statement per entry."
  }

  assert {
    condition     = length(aws_wafv2_web_acl_rule.custom["AllowAjaxFromVPN"].statement[0].and_statement[0].statement[1].ip_set_reference_statement) == 1
    error_message = "ip_set_reference inside and_statement must render."
  }

  assert {
    condition     = contains(aws_wafv2_web_acl_rule.custom["BlockOutsideUS"].statement[0].not_statement[0].statement[0].geo_match_statement[0].country_codes, "US")
    error_message = "not_statement must wrap the inner geo_match_statement."
  }

  assert {
    condition     = length(aws_wafv2_web_acl_rule.custom["BlockBadPaths"].statement[0].regex_pattern_set_reference_statement) == 1
    error_message = "regex_pattern_set_reference with ref must render."
  }

  assert {
    condition     = aws_wafv2_web_acl_rule.custom["RateLimit"].statement[0].rate_based_statement[0].limit == 2000 && aws_wafv2_web_acl_rule.custom["RateLimit"].statement[0].rate_based_statement[0].aggregate_key_type == "IP"
    error_message = "Top-level rate_based must render with aggregate_key_type defaulting to IP."
  }
}

# ── Nested logical statements ───────────────────────────────────────────────

run "logical_statements_nest_three_levels" {
  command = plan

  variables {
    name = "app-acl"
    settings = {
      custom_rules = [
        {
          name     = "AndOrNot"
          priority = 0
          and_statement = {
            statements = [
              { geo_match = { country_codes = ["US"] } },
              {
                or_statement = {
                  statements = [
                    { label_match = { scope = "LABEL", key = "app:a" } },
                    { not_statement = { byte_match = {
                      search_string         = "GET"
                      positional_constraint = "EXACTLY"
                      field_to_match        = { type = "METHOD" }
                    } } }
                  ]
                }
              }
            ]
          }
        },
        {
          name     = "OrAndNot"
          priority = 1
          or_statement = {
            statements = [
              { geo_match = { country_codes = ["KP"] } },
              {
                and_statement = {
                  statements = [
                    { label_match = { scope = "LABEL", key = "app:b" } },
                    { not_statement = { geo_match = {
                      country_codes       = ["CA"]
                      forwarded_ip_config = { fallback_behavior = "NO_MATCH", header_name = "X-Forwarded-For" }
                    } } }
                  ]
                }
              }
            ]
          }
        },
        {
          name     = "NotOrAnd"
          priority = 2
          not_statement = {
            or_statement = {
              statements = [
                { geo_match = { country_codes = ["US"] } },
                {
                  and_statement = {
                    statements = [
                      { geo_match = { country_codes = ["CA"] } },
                      { label_match = { scope = "LABEL", key = "app:c" } }
                    ]
                  }
                }
              ]
            }
          }
        }
      ]
    }
  }

  assert {
    condition     = aws_wafv2_web_acl_rule.custom["AndOrNot"].statement[0].and_statement[0].statement[1].or_statement[0].statement[0].label_match_statement[0].key == "app:a"
    error_message = "or_statement inside and_statement must render its leaf statements."
  }

  assert {
    condition     = length(aws_wafv2_web_acl_rule.custom["AndOrNot"].statement[0].and_statement[0].statement[1].or_statement[0].statement[1].not_statement[0].statement[0].byte_match_statement[0].field_to_match[0].method) == 1
    error_message = "not_statement inside or_statement inside and_statement must render."
  }

  assert {
    condition     = aws_wafv2_web_acl_rule.custom["OrAndNot"].statement[0].or_statement[0].statement[1].and_statement[0].statement[1].not_statement[0].statement[0].geo_match_statement[0].forwarded_ip_config[0].header_name == "X-Forwarded-For"
    error_message = "Nested geo_match must render its forwarded_ip_config."
  }

  assert {
    condition     = length(aws_wafv2_web_acl_rule.custom["NotOrAnd"].statement[0].not_statement[0].statement[0].or_statement[0].statement[1].and_statement[0].statement) == 2
    error_message = "and_statement inside or_statement inside not_statement must render."
  }
}

run "and_directly_inside_and_is_rejected" {
  command = plan

  variables {
    name = "app-acl"
    settings = {
      custom_rules = [{
        name          = "Invalid"
        priority      = 0
        and_statement = { statements = [{ geo_match = { country_codes = ["US"] } }, { and_statement = { statements = [{ geo_match = { country_codes = ["US"] } }, { geo_match = { country_codes = ["CA"] } }] } }] }
      }]
    }
  }

  expect_failures = [aws_wafv2_web_acl_rule.custom]
}

run "rate_based_inside_or_is_rejected" {
  command = plan

  variables {
    name = "app-acl"
    settings = {
      custom_rules = [{
        name         = "Invalid"
        priority     = 0
        or_statement = { statements = [{ geo_match = { country_codes = ["US"] } }, { rate_based = { limit = 2000 } }] }
      }]
    }
  }

  expect_failures = [aws_wafv2_web_acl_rule.custom]
}

run "four_logical_levels_is_rejected" {
  command = plan

  variables {
    name = "app-acl"
    settings = {
      custom_rules = [{
        name          = "Invalid"
        priority      = 0
        not_statement = { not_statement = { not_statement = { not_statement = { geo_match = { country_codes = ["US"] } } } } }
      }]
    }
  }

  expect_failures = [aws_wafv2_web_acl_rule.custom]
}

# ── Rate-based statement parameters ─────────────────────────────────────────

run "rate_based_scope_down_and_custom_keys" {
  command = plan

  variables {
    name = "app-acl"
    settings = {
      custom_rules = [
        {
          name     = "ScopedLeaf"
          priority = 0
          rate_based = {
            limit                = 500
            aggregate_key_type   = "CONSTANT"
            scope_down_statement = { geo_match = { country_codes = ["US"] } }
          }
        },
        {
          name     = "ScopedNested"
          priority = 1
          rate_based = {
            limit = 500
            scope_down_statement = {
              and_statement = {
                statements = [
                  { not_statement = { label_match = { scope = "LABEL", key = "app:trusted" } } },
                  { or_statement = { statements = [
                    { geo_match = { country_codes = ["US"] } },
                    { geo_match = { country_codes = ["CA"] } },
                  ] } },
                ]
              }
            }
          }
        },
        {
          name     = "CustomKeys"
          priority = 2
          rate_based = {
            limit               = 500
            aggregate_key_type  = "CUSTOM_KEYS"
            forwarded_ip_config = { fallback_behavior = "MATCH", header_name = "X-Forwarded-For" }
            custom_keys = [
              { forwarded_ip = {} },
              { header = { name = "X-Api-Key", text_transformations = [{ priority = 0, type = "LOWERCASE" }] } },
              { uri_path = {} },
              { label_namespace = { namespace = "awswaf:clientip:geo:" } },
              { ja4_fingerprint = { fallback_behavior = "NO_MATCH" } },
            ]
          }
        },
      ]
      rule_groups = [{
        name     = "rates"
        priority = 9
        capacity = 100
        rules = [{
          name     = "PerForwardedIpAndMethod"
          priority = 0
          rate_based = {
            limit                = 500
            aggregate_key_type   = "CUSTOM_KEYS"
            forwarded_ip_config  = { fallback_behavior = "MATCH", header_name = "X-Forwarded-For" }
            custom_keys          = [{ forwarded_ip = {} }, { http_method = {} }]
            scope_down_statement = { not_statement = { geo_match = { country_codes = ["US"] } } }
          }
        }]
      }]
    }
  }

  assert {
    condition     = contains(aws_wafv2_web_acl_rule.custom["ScopedLeaf"].statement[0].rate_based_statement[0].scope_down_statement[0].geo_match_statement[0].country_codes, "US")
    error_message = "scope_down_statement must render a leaf statement."
  }

  assert {
    condition     = aws_wafv2_web_acl_rule.custom["ScopedNested"].statement[0].rate_based_statement[0].scope_down_statement[0].and_statement[0].statement[0].not_statement[0].statement[0].label_match_statement[0].key == "app:trusted"
    error_message = "not_statement inside and_statement must render in scope_down_statement."
  }

  assert {
    condition     = length(aws_wafv2_web_acl_rule.custom["ScopedNested"].statement[0].rate_based_statement[0].scope_down_statement[0].and_statement[0].statement[1].or_statement[0].statement) == 2
    error_message = "or_statement inside and_statement must render in scope_down_statement."
  }

  assert {
    condition     = length(aws_wafv2_web_acl_rule.custom["CustomKeys"].statement[0].rate_based_statement[0].custom_keys) == 5 && length(aws_wafv2_web_acl_rule.custom["CustomKeys"].statement[0].rate_based_statement[0].custom_keys[0].forwarded_ip) == 1 && aws_wafv2_web_acl_rule.custom["CustomKeys"].statement[0].rate_based_statement[0].custom_keys[1].header[0].name == "x-api-key"
    error_message = "custom_keys must render every key, in order."
  }

  assert {
    condition     = aws_wafv2_web_acl_rule.custom["CustomKeys"].statement[0].rate_based_statement[0].custom_keys[2].uri_path[0].text_transformation[0].type == "NONE"
    error_message = "Custom key text transformations must default to NONE."
  }

  assert {
    condition     = length(one(aws_wafv2_rule_group.this["rates"].rule).statement[0].rate_based_statement[0].custom_key) == 2 && one(aws_wafv2_rule_group.this["rates"].rule).statement[0].rate_based_statement[0].forwarded_ip_config[0].header_name == "X-Forwarded-For"
    error_message = "Rule groups must render custom_keys and forwarded_ip_config."
  }

  assert {
    condition     = length(one(aws_wafv2_rule_group.this["rates"].rule).statement[0].rate_based_statement[0].scope_down_statement[0].not_statement[0].statement[0].geo_match_statement) == 1
    error_message = "Rule groups must render scope_down_statement."
  }
}

run "scope_down_with_three_logical_levels_is_rejected" {
  command = plan

  variables {
    name = "app-acl"
    settings = {
      custom_rules = [{ name = "Invalid", priority = 0, rate_based = { limit = 500, scope_down_statement = { not_statement = { not_statement = { not_statement = { geo_match = { country_codes = ["US"] } } } } } } }]
      rule_groups  = [{ name = "invalid", priority = 9, capacity = 100, rules = [{ name = "Invalid", priority = 0, rate_based = { limit = 500, scope_down_statement = { not_statement = { not_statement = { not_statement = { geo_match = { country_codes = ["US"] } } } } } } }] }]
    }
  }

  expect_failures = [aws_wafv2_web_acl_rule.custom, aws_wafv2_rule_group.this]
}

run "scope_down_with_statement_wrapper_is_rejected" {
  command = plan

  variables {
    name = "app-acl"
    settings = {
      custom_rules = [{ name = "Invalid", priority = 0, rate_based = { limit = 500, scope_down_statement = { statement = { geo_match = { country_codes = ["US"] } } } } }]
      rule_groups  = [{ name = "invalid", priority = 9, capacity = 100, rules = [{ name = "Invalid", priority = 0, rate_based = { limit = 500, scope_down_statement = { statement = { geo_match = { country_codes = ["US"] } } } } }] }]
    }
  }

  expect_failures = [aws_wafv2_web_acl_rule.custom, aws_wafv2_rule_group.this]
}

run "custom_keys_without_custom_keys_type_is_rejected" {
  command = plan

  variables {
    name = "app-acl"
    settings = {
      custom_rules = [{ name = "Invalid", priority = 0, rate_based = { limit = 500, custom_keys = [{ http_method = {} }] } }]
      rule_groups  = [{ name = "invalid", priority = 9, capacity = 100, rules = [{ name = "Invalid", priority = 0, rate_based = { limit = 500, custom_keys = [{ http_method = {} }] } }] }]
    }
  }

  expect_failures = [aws_wafv2_web_acl_rule.custom, aws_wafv2_rule_group.this]
}

run "two_types_in_one_custom_key_is_rejected" {
  command = plan

  variables {
    name = "app-acl"
    settings = {
      custom_rules = [{ name = "Invalid", priority = 0, rate_based = { limit = 500, aggregate_key_type = "CUSTOM_KEYS", custom_keys = [{ http_method = {}, uri_path = {} }] } }]
      rule_groups  = [{ name = "invalid", priority = 9, capacity = 100, rules = [{ name = "Invalid", priority = 0, rate_based = { limit = 500, aggregate_key_type = "CUSTOM_KEYS", custom_keys = [{ http_method = {}, uri_path = {} }] } }] }]
    }
  }

  expect_failures = [aws_wafv2_web_acl_rule.custom, aws_wafv2_rule_group.this]
}

run "forwarded_ip_without_config_is_rejected" {
  command = plan

  variables {
    name = "app-acl"
    settings = {
      custom_rules = [{ name = "Invalid", priority = 0, rate_based = { limit = 500, aggregate_key_type = "FORWARDED_IP" } }]
      rule_groups  = [{ name = "invalid", priority = 9, capacity = 100, rules = [{ name = "Invalid", priority = 0, rate_based = { limit = 500, aggregate_key_type = "FORWARDED_IP" } }] }]
    }
  }

  expect_failures = [aws_wafv2_web_acl_rule.custom, aws_wafv2_rule_group.this]
}

run "constant_without_scope_down_is_rejected" {
  command = plan

  variables {
    name = "app-acl"
    settings = {
      custom_rules = [{ name = "Invalid", priority = 0, rate_based = { limit = 500, aggregate_key_type = "CONSTANT" } }]
      rule_groups  = [{ name = "invalid", priority = 9, capacity = 100, rules = [{ name = "Invalid", priority = 0, rate_based = { limit = 500, aggregate_key_type = "CONSTANT" } }] }]
    }
  }

  expect_failures = [aws_wafv2_web_acl_rule.custom, aws_wafv2_rule_group.this]
}

# ── AWS managed rule groups ─────────────────────────────────────────────────

run "managed_rules" {
  command = plan

  variables {
    name = "app-acl"
    settings = {
      managed_rules = [
        {
          name     = "AWSManagedRulesCommonRuleSet"
          priority = 10
          rule_action_overrides = [
            { name = "SizeRestrictions_BODY", action = "allow" }
          ]
        },
        {
          name            = "AWSManagedRulesSQLiRuleSet"
          priority        = 11
          override_action = "count"
        },
        {
          name     = "AWSManagedRulesBotControlRuleSet"
          priority = 12
          managed_rule_group_configs = [
            { bot_control = { inspection_level = "TARGETED", enable_machine_learning = true } }
          ]
        }
      ]
    }
  }

  assert {
    condition     = aws_wafv2_web_acl_rule.managed["AWSManagedRulesCommonRuleSet"].name == "AWS-AWSManagedRulesCommonRuleSet"
    error_message = "Managed rule names must be prefixed with the vendor name."
  }

  assert {
    condition     = aws_wafv2_web_acl_rule.managed["AWSManagedRulesCommonRuleSet"].priority == 10
    error_message = "Managed rule priority must be rendered."
  }

  assert {
    condition     = length(aws_wafv2_web_acl_rule.managed["AWSManagedRulesCommonRuleSet"].override_action[0].none) == 1
    error_message = "override_action must default to none."
  }

  assert {
    condition     = length(aws_wafv2_web_acl_rule.managed["AWSManagedRulesSQLiRuleSet"].override_action[0].count) == 1
    error_message = "override_action = count must render a count override."
  }

  assert {
    condition     = length(aws_wafv2_web_acl_rule.managed["AWSManagedRulesCommonRuleSet"].statement[0].managed_rule_group_statement[0].rule_action_override) == 1
    error_message = "rule_action_overrides must render on the managed rule group statement."
  }

  assert {
    condition     = aws_wafv2_web_acl_rule.managed["AWSManagedRulesBotControlRuleSet"].statement[0].managed_rule_group_statement[0].managed_rule_group_configs[0].aws_managed_rules_bot_control_rule_set[0].inspection_level == "TARGETED"
    error_message = "Bot Control managed_rule_group_configs must render."
  }
}

# ── Custom rule groups and references ───────────────────────────────────────

run "rule_groups_and_references" {
  command = plan

  variables {
    name = "app-acl"
    settings = {
      rule_groups = [
        {
          name     = "geo-controls"
          priority = 60
          capacity = 50
          rules = [
            {
              name      = "block-kp"
              priority  = 1
              action    = "block"
              geo_match = { country_codes = ["KP"] }
            }
          ]
        }
      ]
      rule_group_references = [
        {
          name     = "geo-controls-ref"
          priority = 61
          ref      = "geo-controls"
        }
      ]
    }
  }

  assert {
    condition     = aws_wafv2_rule_group.this["geo-controls"].name == "app-acl-geo-controls" && aws_wafv2_rule_group.this["geo-controls"].capacity == 50
    error_message = "Rule groups must be named <acl-name>-<name> with their capacity."
  }

  assert {
    condition     = length(aws_wafv2_rule_group.this["geo-controls"].rule) == 1
    error_message = "Rule group rules must be rendered."
  }

  assert {
    condition     = aws_wafv2_web_acl_rule.custom_rule_groups["geo-controls"].priority == 60
    error_message = "Module-managed rule groups must be attached to the ACL at their priority."
  }

  assert {
    condition     = aws_wafv2_web_acl_rule.rule_group_references["geo-controls-ref"].priority == 61
    error_message = "rule_group_references with ref must be attached to the ACL."
  }
}

# ── Logging ─────────────────────────────────────────────────────────────────

run "logging_enabled_creates_log_group" {
  command = plan

  variables {
    name = "app-acl"
    settings = {
      logging = {
        enabled           = true
        retention_in_days = 7
        redacted_fields = [
          { type = "SINGLE_HEADER", name = "Authorization" }
        ]
      }
    }
  }

  assert {
    condition     = aws_cloudwatch_log_group.waf_logging[0].name == "aws-waf-logs-app-acl"
    error_message = "The log group must be named aws-waf-logs-<acl-name>."
  }

  assert {
    condition     = aws_cloudwatch_log_group.waf_logging[0].retention_in_days == 7
    error_message = "Log retention must follow settings.logging.retention_in_days."
  }

  assert {
    condition     = length(aws_wafv2_web_acl_logging_configuration.this) == 1
    error_message = "Enabling logging must create the logging configuration."
  }

  assert {
    condition     = aws_wafv2_web_acl_logging_configuration.this[0].redacted_fields[0].single_header[0].name == "authorization"
    error_message = "Redacted SINGLE_HEADER names must be lowercased."
  }
}
