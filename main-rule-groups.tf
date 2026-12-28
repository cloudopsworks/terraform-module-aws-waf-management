##
# (c) 2021-2026
#     Cloud Ops Works LLC - https://cloudops.works/
#     Find us on:
#       GitHub: https://github.com/cloudopsworks
#       WebSite: https://cloudops.works
#     Distributed Under Apache v2.0 License
#

##
# Custom WAFv2 Rule Groups
# One resource per entry in settings.rule_groups.
# Rules within each group support ref:<name> in ip_set_reference and
# regex_pattern_set_reference ARNs to reference module-managed resources.
#
# The rate_based_statement block matches the one in main-custom-rules.tf, except that
# this resource names its block custom_key. Apply a change to both files.
##
resource "aws_wafv2_rule_group" "this" {
  for_each = { for rg in local.custom_rule_groups : rg.name => rg }

  name        = format("%s-%s", local.waf_name, each.value.name)
  scope       = local.waf_scope
  capacity    = each.value.capacity
  description = try(each.value.description, null)

  dynamic "rule" {
    for_each = try(each.value.rules, [])

    content {
      name     = rule.value.name
      priority = rule.value.priority

      action {
        dynamic "allow" {
          for_each = try(rule.value.action, "block") == "allow" ? [1] : []
          content {}
        }
        dynamic "block" {
          for_each = try(rule.value.action, "block") == "block" ? [1] : []
          content {}
        }
        dynamic "count" {
          for_each = try(rule.value.action, "block") == "count" ? [1] : []
          content {}
        }
        dynamic "captcha" {
          for_each = try(rule.value.action, "block") == "captcha" ? [1] : []
          content {}
        }
      }

      statement {
        ##
        # IP Set Reference Statement
        # Use arn for a literal ARN, or ref for a module-managed ip set name.
        ##
        dynamic "ip_set_reference_statement" {
          for_each = try(rule.value.ip_set_reference, null) != null ? [rule.value.ip_set_reference] : []
          content {
            arn = try(ip_set_reference_statement.value.ref, null) != null ? aws_wafv2_ip_set.this[ip_set_reference_statement.value.ref].arn : ip_set_reference_statement.value.arn
          }
        }

        ##
        # Geo Match Statement
        ##
        dynamic "geo_match_statement" {
          for_each = try(rule.value.geo_match, null) != null ? [rule.value.geo_match] : []
          content {
            country_codes = geo_match_statement.value.country_codes
          }
        }

        ##
        # Rate-Based Statement
        ##
        dynamic "rate_based_statement" {
          for_each = try(rule.value.rate_based, null) != null ? [rule.value.rate_based] : []
          content {
            limit                 = rate_based_statement.value.limit
            aggregate_key_type    = try(rate_based_statement.value.aggregate_key_type, "IP")
            evaluation_window_sec = try(rate_based_statement.value.evaluation_window_sec, 300)

            dynamic "forwarded_ip_config" {
              for_each = try(rate_based_statement.value.forwarded_ip_config, null) != null ? [rate_based_statement.value.forwarded_ip_config] : []
              content {
                fallback_behavior = forwarded_ip_config.value.fallback_behavior
                header_name       = forwarded_ip_config.value.header_name
              }
            }

            dynamic "custom_key" {
              for_each = try([for k in rate_based_statement.value.custom_keys : k], [])
              iterator = custom_key
              content {
                dynamic "ip" {
                  for_each = contains(keys(custom_key.value), "ip") ? [1] : []
                  content {}
                }
                dynamic "forwarded_ip" {
                  for_each = contains(keys(custom_key.value), "forwarded_ip") ? [1] : []
                  content {}
                }
                dynamic "http_method" {
                  for_each = contains(keys(custom_key.value), "http_method") ? [1] : []
                  content {}
                }
                dynamic "asn" {
                  for_each = contains(keys(custom_key.value), "asn") ? [1] : []
                  content {}
                }
                dynamic "header" {
                  for_each = contains(keys(custom_key.value), "header") ? [1] : []
                  content {
                    name = lower(custom_key.value.header.name)
                    dynamic "text_transformation" {
                      for_each = try(custom_key.value.header.text_transformations, [{ priority = 0, type = "NONE" }])
                      content {
                        priority = text_transformation.value.priority
                        type     = text_transformation.value.type
                      }
                    }
                  }
                }
                dynamic "cookie" {
                  for_each = contains(keys(custom_key.value), "cookie") ? [1] : []
                  content {
                    name = custom_key.value.cookie.name
                    dynamic "text_transformation" {
                      for_each = try(custom_key.value.cookie.text_transformations, [{ priority = 0, type = "NONE" }])
                      content {
                        priority = text_transformation.value.priority
                        type     = text_transformation.value.type
                      }
                    }
                  }
                }
                dynamic "query_argument" {
                  for_each = contains(keys(custom_key.value), "query_argument") ? [1] : []
                  content {
                    name = custom_key.value.query_argument.name
                    dynamic "text_transformation" {
                      for_each = try(custom_key.value.query_argument.text_transformations, [{ priority = 0, type = "NONE" }])
                      content {
                        priority = text_transformation.value.priority
                        type     = text_transformation.value.type
                      }
                    }
                  }
                }
                dynamic "query_string" {
                  for_each = contains(keys(custom_key.value), "query_string") ? [1] : []
                  content {
                    dynamic "text_transformation" {
                      for_each = try(custom_key.value.query_string.text_transformations, [{ priority = 0, type = "NONE" }])
                      content {
                        priority = text_transformation.value.priority
                        type     = text_transformation.value.type
                      }
                    }
                  }
                }
                dynamic "uri_path" {
                  for_each = contains(keys(custom_key.value), "uri_path") ? [1] : []
                  content {
                    dynamic "text_transformation" {
                      for_each = try(custom_key.value.uri_path.text_transformations, [{ priority = 0, type = "NONE" }])
                      content {
                        priority = text_transformation.value.priority
                        type     = text_transformation.value.type
                      }
                    }
                  }
                }
                dynamic "label_namespace" {
                  for_each = contains(keys(custom_key.value), "label_namespace") ? [1] : []
                  content {
                    namespace = custom_key.value.label_namespace.namespace
                  }
                }
                dynamic "ja3_fingerprint" {
                  for_each = contains(keys(custom_key.value), "ja3_fingerprint") ? [1] : []
                  content {
                    fallback_behavior = custom_key.value.ja3_fingerprint.fallback_behavior
                  }
                }
                dynamic "ja4_fingerprint" {
                  for_each = contains(keys(custom_key.value), "ja4_fingerprint") ? [1] : []
                  content {
                    fallback_behavior = custom_key.value.ja4_fingerprint.fallback_behavior
                  }
                }
              }
            }

            dynamic "scope_down_statement" {
              for_each = try(rate_based_statement.value.scope_down_statement, null) != null ? [rate_based_statement.value.scope_down_statement] : []
              content {
                dynamic "ip_set_reference_statement" {
                  for_each = try(scope_down_statement.value.ip_set_reference, null) != null ? [scope_down_statement.value.ip_set_reference] : []
                  content {
                    arn = try(ip_set_reference_statement.value.ref, null) != null ? aws_wafv2_ip_set.this[ip_set_reference_statement.value.ref].arn : ip_set_reference_statement.value.arn
                    dynamic "ip_set_forwarded_ip_config" {
                      for_each = try(ip_set_reference_statement.value.forwarded_ip_config, null) != null ? [ip_set_reference_statement.value.forwarded_ip_config] : []
                      content {
                        fallback_behavior = ip_set_forwarded_ip_config.value.fallback_behavior
                        header_name       = ip_set_forwarded_ip_config.value.header_name
                        position          = ip_set_forwarded_ip_config.value.position
                      }
                    }
                  }
                }
                dynamic "geo_match_statement" {
                  for_each = try(scope_down_statement.value.geo_match, null) != null ? [scope_down_statement.value.geo_match] : []
                  content {
                    country_codes = geo_match_statement.value.country_codes
                    dynamic "forwarded_ip_config" {
                      for_each = try(geo_match_statement.value.forwarded_ip_config, null) != null ? [geo_match_statement.value.forwarded_ip_config] : []
                      content {
                        fallback_behavior = forwarded_ip_config.value.fallback_behavior
                        header_name       = forwarded_ip_config.value.header_name
                      }
                    }
                  }
                }
                dynamic "label_match_statement" {
                  for_each = try(scope_down_statement.value.label_match, null) != null ? [scope_down_statement.value.label_match] : []
                  content {
                    scope = label_match_statement.value.scope
                    key   = label_match_statement.value.key
                  }
                }
                dynamic "asn_match_statement" {
                  for_each = try(scope_down_statement.value.asn_match, null) != null ? [scope_down_statement.value.asn_match] : []
                  content {
                    asn_list = asn_match_statement.value.asn_list
                    dynamic "forwarded_ip_config" {
                      for_each = try(asn_match_statement.value.forwarded_ip_config, null) != null ? [asn_match_statement.value.forwarded_ip_config] : []
                      content {
                        fallback_behavior = forwarded_ip_config.value.fallback_behavior
                        header_name       = forwarded_ip_config.value.header_name
                      }
                    }
                  }
                }
                dynamic "byte_match_statement" {
                  for_each = try(scope_down_statement.value.byte_match, null) != null ? [scope_down_statement.value.byte_match] : []
                  content {
                    search_string         = byte_match_statement.value.search_string
                    positional_constraint = byte_match_statement.value.positional_constraint
                    field_to_match {
                      dynamic "uri_path" {
                        for_each = try(byte_match_statement.value.field_to_match.type, "") == "URI_PATH" ? [1] : []
                        content {}
                      }
                      dynamic "query_string" {
                        for_each = try(byte_match_statement.value.field_to_match.type, "") == "QUERY_STRING" ? [1] : []
                        content {}
                      }
                      dynamic "method" {
                        for_each = try(byte_match_statement.value.field_to_match.type, "") == "METHOD" ? [1] : []
                        content {}
                      }
                      dynamic "all_query_arguments" {
                        for_each = try(byte_match_statement.value.field_to_match.type, "") == "ALL_QUERY_ARGUMENTS" ? [1] : []
                        content {}
                      }
                      dynamic "body" {
                        for_each = try(byte_match_statement.value.field_to_match.type, "") == "BODY" ? [1] : []
                        content {
                          oversize_handling = try(byte_match_statement.value.field_to_match.oversize_handling, "NO_MATCH")
                        }
                      }
                      dynamic "single_header" {
                        for_each = try(byte_match_statement.value.field_to_match.type, "") == "SINGLE_HEADER" ? [1] : []
                        content {
                          name = lower(byte_match_statement.value.field_to_match.name)
                        }
                      }
                      dynamic "single_query_argument" {
                        for_each = try(byte_match_statement.value.field_to_match.type, "") == "SINGLE_QUERY_ARGUMENT" ? [1] : []
                        content {
                          name = lower(byte_match_statement.value.field_to_match.name)
                        }
                      }
                    }
                    dynamic "text_transformation" {
                      for_each = try(byte_match_statement.value.text_transformations, [{ priority = 0, type = "NONE" }])
                      content {
                        priority = text_transformation.value.priority
                        type     = text_transformation.value.type
                      }
                    }
                  }
                }
                dynamic "size_constraint_statement" {
                  for_each = try(scope_down_statement.value.size_constraint, null) != null ? [scope_down_statement.value.size_constraint] : []
                  content {
                    comparison_operator = size_constraint_statement.value.comparison_operator
                    size                = size_constraint_statement.value.size
                    field_to_match {
                      dynamic "uri_path" {
                        for_each = try(size_constraint_statement.value.field_to_match.type, "") == "URI_PATH" ? [1] : []
                        content {}
                      }
                      dynamic "query_string" {
                        for_each = try(size_constraint_statement.value.field_to_match.type, "") == "QUERY_STRING" ? [1] : []
                        content {}
                      }
                      dynamic "method" {
                        for_each = try(size_constraint_statement.value.field_to_match.type, "") == "METHOD" ? [1] : []
                        content {}
                      }
                      dynamic "all_query_arguments" {
                        for_each = try(size_constraint_statement.value.field_to_match.type, "") == "ALL_QUERY_ARGUMENTS" ? [1] : []
                        content {}
                      }
                      dynamic "body" {
                        for_each = try(size_constraint_statement.value.field_to_match.type, "") == "BODY" ? [1] : []
                        content {
                          oversize_handling = try(size_constraint_statement.value.field_to_match.oversize_handling, "NO_MATCH")
                        }
                      }
                      dynamic "single_header" {
                        for_each = try(size_constraint_statement.value.field_to_match.type, "") == "SINGLE_HEADER" ? [1] : []
                        content {
                          name = lower(size_constraint_statement.value.field_to_match.name)
                        }
                      }
                      dynamic "single_query_argument" {
                        for_each = try(size_constraint_statement.value.field_to_match.type, "") == "SINGLE_QUERY_ARGUMENT" ? [1] : []
                        content {
                          name = lower(size_constraint_statement.value.field_to_match.name)
                        }
                      }
                    }
                    dynamic "text_transformation" {
                      for_each = try(size_constraint_statement.value.text_transformations, [{ priority = 0, type = "NONE" }])
                      content {
                        priority = text_transformation.value.priority
                        type     = text_transformation.value.type
                      }
                    }
                  }
                }
                dynamic "sqli_match_statement" {
                  for_each = try(scope_down_statement.value.sqli_match, null) != null ? [scope_down_statement.value.sqli_match] : []
                  content {
                    sensitivity_level = try(sqli_match_statement.value.sensitivity_level, "LOW")
                    field_to_match {
                      dynamic "uri_path" {
                        for_each = try(sqli_match_statement.value.field_to_match.type, "") == "URI_PATH" ? [1] : []
                        content {}
                      }
                      dynamic "query_string" {
                        for_each = try(sqli_match_statement.value.field_to_match.type, "") == "QUERY_STRING" ? [1] : []
                        content {}
                      }
                      dynamic "method" {
                        for_each = try(sqli_match_statement.value.field_to_match.type, "") == "METHOD" ? [1] : []
                        content {}
                      }
                      dynamic "all_query_arguments" {
                        for_each = try(sqli_match_statement.value.field_to_match.type, "") == "ALL_QUERY_ARGUMENTS" ? [1] : []
                        content {}
                      }
                      dynamic "body" {
                        for_each = try(sqli_match_statement.value.field_to_match.type, "") == "BODY" ? [1] : []
                        content {
                          oversize_handling = try(sqli_match_statement.value.field_to_match.oversize_handling, "NO_MATCH")
                        }
                      }
                      dynamic "single_header" {
                        for_each = try(sqli_match_statement.value.field_to_match.type, "") == "SINGLE_HEADER" ? [1] : []
                        content {
                          name = lower(sqli_match_statement.value.field_to_match.name)
                        }
                      }
                      dynamic "single_query_argument" {
                        for_each = try(sqli_match_statement.value.field_to_match.type, "") == "SINGLE_QUERY_ARGUMENT" ? [1] : []
                        content {
                          name = lower(sqli_match_statement.value.field_to_match.name)
                        }
                      }
                    }
                    dynamic "text_transformation" {
                      for_each = try(sqli_match_statement.value.text_transformations, [{ priority = 0, type = "NONE" }])
                      content {
                        priority = text_transformation.value.priority
                        type     = text_transformation.value.type
                      }
                    }
                  }
                }
                dynamic "xss_match_statement" {
                  for_each = try(scope_down_statement.value.xss_match, null) != null ? [scope_down_statement.value.xss_match] : []
                  content {
                    field_to_match {
                      dynamic "uri_path" {
                        for_each = try(xss_match_statement.value.field_to_match.type, "") == "URI_PATH" ? [1] : []
                        content {}
                      }
                      dynamic "query_string" {
                        for_each = try(xss_match_statement.value.field_to_match.type, "") == "QUERY_STRING" ? [1] : []
                        content {}
                      }
                      dynamic "method" {
                        for_each = try(xss_match_statement.value.field_to_match.type, "") == "METHOD" ? [1] : []
                        content {}
                      }
                      dynamic "all_query_arguments" {
                        for_each = try(xss_match_statement.value.field_to_match.type, "") == "ALL_QUERY_ARGUMENTS" ? [1] : []
                        content {}
                      }
                      dynamic "body" {
                        for_each = try(xss_match_statement.value.field_to_match.type, "") == "BODY" ? [1] : []
                        content {
                          oversize_handling = try(xss_match_statement.value.field_to_match.oversize_handling, "NO_MATCH")
                        }
                      }
                      dynamic "single_header" {
                        for_each = try(xss_match_statement.value.field_to_match.type, "") == "SINGLE_HEADER" ? [1] : []
                        content {
                          name = lower(xss_match_statement.value.field_to_match.name)
                        }
                      }
                      dynamic "single_query_argument" {
                        for_each = try(xss_match_statement.value.field_to_match.type, "") == "SINGLE_QUERY_ARGUMENT" ? [1] : []
                        content {
                          name = lower(xss_match_statement.value.field_to_match.name)
                        }
                      }
                    }
                    dynamic "text_transformation" {
                      for_each = try(xss_match_statement.value.text_transformations, [{ priority = 0, type = "NONE" }])
                      content {
                        priority = text_transformation.value.priority
                        type     = text_transformation.value.type
                      }
                    }
                  }
                }
                dynamic "regex_match_statement" {
                  for_each = try(scope_down_statement.value.regex_match, null) != null ? [scope_down_statement.value.regex_match] : []
                  content {
                    regex_string = regex_match_statement.value.regex_string
                    field_to_match {
                      dynamic "uri_path" {
                        for_each = try(regex_match_statement.value.field_to_match.type, "") == "URI_PATH" ? [1] : []
                        content {}
                      }
                      dynamic "query_string" {
                        for_each = try(regex_match_statement.value.field_to_match.type, "") == "QUERY_STRING" ? [1] : []
                        content {}
                      }
                      dynamic "method" {
                        for_each = try(regex_match_statement.value.field_to_match.type, "") == "METHOD" ? [1] : []
                        content {}
                      }
                      dynamic "all_query_arguments" {
                        for_each = try(regex_match_statement.value.field_to_match.type, "") == "ALL_QUERY_ARGUMENTS" ? [1] : []
                        content {}
                      }
                      dynamic "body" {
                        for_each = try(regex_match_statement.value.field_to_match.type, "") == "BODY" ? [1] : []
                        content {
                          oversize_handling = try(regex_match_statement.value.field_to_match.oversize_handling, "NO_MATCH")
                        }
                      }
                      dynamic "single_header" {
                        for_each = try(regex_match_statement.value.field_to_match.type, "") == "SINGLE_HEADER" ? [1] : []
                        content {
                          name = lower(regex_match_statement.value.field_to_match.name)
                        }
                      }
                      dynamic "single_query_argument" {
                        for_each = try(regex_match_statement.value.field_to_match.type, "") == "SINGLE_QUERY_ARGUMENT" ? [1] : []
                        content {
                          name = lower(regex_match_statement.value.field_to_match.name)
                        }
                      }
                    }
                    dynamic "text_transformation" {
                      for_each = try(regex_match_statement.value.text_transformations, [{ priority = 0, type = "NONE" }])
                      content {
                        priority = text_transformation.value.priority
                        type     = text_transformation.value.type
                      }
                    }
                  }
                }
                dynamic "regex_pattern_set_reference_statement" {
                  for_each = try(scope_down_statement.value.regex_pattern_set_reference, null) != null ? [scope_down_statement.value.regex_pattern_set_reference] : []
                  content {
                    arn = try(regex_pattern_set_reference_statement.value.ref, null) != null ? aws_wafv2_regex_pattern_set.this[regex_pattern_set_reference_statement.value.ref].arn : regex_pattern_set_reference_statement.value.arn
                    field_to_match {
                      dynamic "uri_path" {
                        for_each = try(regex_pattern_set_reference_statement.value.field_to_match.type, "") == "URI_PATH" ? [1] : []
                        content {}
                      }
                      dynamic "query_string" {
                        for_each = try(regex_pattern_set_reference_statement.value.field_to_match.type, "") == "QUERY_STRING" ? [1] : []
                        content {}
                      }
                      dynamic "method" {
                        for_each = try(regex_pattern_set_reference_statement.value.field_to_match.type, "") == "METHOD" ? [1] : []
                        content {}
                      }
                      dynamic "all_query_arguments" {
                        for_each = try(regex_pattern_set_reference_statement.value.field_to_match.type, "") == "ALL_QUERY_ARGUMENTS" ? [1] : []
                        content {}
                      }
                      dynamic "body" {
                        for_each = try(regex_pattern_set_reference_statement.value.field_to_match.type, "") == "BODY" ? [1] : []
                        content {
                          oversize_handling = try(regex_pattern_set_reference_statement.value.field_to_match.oversize_handling, "NO_MATCH")
                        }
                      }
                      dynamic "single_header" {
                        for_each = try(regex_pattern_set_reference_statement.value.field_to_match.type, "") == "SINGLE_HEADER" ? [1] : []
                        content {
                          name = lower(regex_pattern_set_reference_statement.value.field_to_match.name)
                        }
                      }
                      dynamic "single_query_argument" {
                        for_each = try(regex_pattern_set_reference_statement.value.field_to_match.type, "") == "SINGLE_QUERY_ARGUMENT" ? [1] : []
                        content {
                          name = lower(regex_pattern_set_reference_statement.value.field_to_match.name)
                        }
                      }
                    }
                    dynamic "text_transformation" {
                      for_each = try(regex_pattern_set_reference_statement.value.text_transformations, [{ priority = 0, type = "NONE" }])
                      content {
                        priority = text_transformation.value.priority
                        type     = text_transformation.value.type
                      }
                    }
                  }
                }

                ##
                # SCOPE DOWN > NOT (logical level 1 of 2)
                ##
                dynamic "not_statement" {
                  for_each = try(scope_down_statement.value.not_statement, null) != null ? [scope_down_statement.value.not_statement] : []
                  iterator = not_l1
                  content {
                    statement {
                      dynamic "ip_set_reference_statement" {
                        for_each = try(not_l1.value.ip_set_reference, null) != null ? [not_l1.value.ip_set_reference] : []
                        content {
                          arn = try(ip_set_reference_statement.value.ref, null) != null ? aws_wafv2_ip_set.this[ip_set_reference_statement.value.ref].arn : ip_set_reference_statement.value.arn
                          dynamic "ip_set_forwarded_ip_config" {
                            for_each = try(ip_set_reference_statement.value.forwarded_ip_config, null) != null ? [ip_set_reference_statement.value.forwarded_ip_config] : []
                            content {
                              fallback_behavior = ip_set_forwarded_ip_config.value.fallback_behavior
                              header_name       = ip_set_forwarded_ip_config.value.header_name
                              position          = ip_set_forwarded_ip_config.value.position
                            }
                          }
                        }
                      }
                      dynamic "geo_match_statement" {
                        for_each = try(not_l1.value.geo_match, null) != null ? [not_l1.value.geo_match] : []
                        content {
                          country_codes = geo_match_statement.value.country_codes
                          dynamic "forwarded_ip_config" {
                            for_each = try(geo_match_statement.value.forwarded_ip_config, null) != null ? [geo_match_statement.value.forwarded_ip_config] : []
                            content {
                              fallback_behavior = forwarded_ip_config.value.fallback_behavior
                              header_name       = forwarded_ip_config.value.header_name
                            }
                          }
                        }
                      }
                      dynamic "label_match_statement" {
                        for_each = try(not_l1.value.label_match, null) != null ? [not_l1.value.label_match] : []
                        content {
                          scope = label_match_statement.value.scope
                          key   = label_match_statement.value.key
                        }
                      }
                      dynamic "asn_match_statement" {
                        for_each = try(not_l1.value.asn_match, null) != null ? [not_l1.value.asn_match] : []
                        content {
                          asn_list = asn_match_statement.value.asn_list
                          dynamic "forwarded_ip_config" {
                            for_each = try(asn_match_statement.value.forwarded_ip_config, null) != null ? [asn_match_statement.value.forwarded_ip_config] : []
                            content {
                              fallback_behavior = forwarded_ip_config.value.fallback_behavior
                              header_name       = forwarded_ip_config.value.header_name
                            }
                          }
                        }
                      }
                      dynamic "byte_match_statement" {
                        for_each = try(not_l1.value.byte_match, null) != null ? [not_l1.value.byte_match] : []
                        content {
                          search_string         = byte_match_statement.value.search_string
                          positional_constraint = byte_match_statement.value.positional_constraint
                          field_to_match {
                            dynamic "uri_path" {
                              for_each = try(byte_match_statement.value.field_to_match.type, "") == "URI_PATH" ? [1] : []
                              content {}
                            }
                            dynamic "query_string" {
                              for_each = try(byte_match_statement.value.field_to_match.type, "") == "QUERY_STRING" ? [1] : []
                              content {}
                            }
                            dynamic "method" {
                              for_each = try(byte_match_statement.value.field_to_match.type, "") == "METHOD" ? [1] : []
                              content {}
                            }
                            dynamic "all_query_arguments" {
                              for_each = try(byte_match_statement.value.field_to_match.type, "") == "ALL_QUERY_ARGUMENTS" ? [1] : []
                              content {}
                            }
                            dynamic "body" {
                              for_each = try(byte_match_statement.value.field_to_match.type, "") == "BODY" ? [1] : []
                              content {
                                oversize_handling = try(byte_match_statement.value.field_to_match.oversize_handling, "NO_MATCH")
                              }
                            }
                            dynamic "single_header" {
                              for_each = try(byte_match_statement.value.field_to_match.type, "") == "SINGLE_HEADER" ? [1] : []
                              content {
                                name = lower(byte_match_statement.value.field_to_match.name)
                              }
                            }
                            dynamic "single_query_argument" {
                              for_each = try(byte_match_statement.value.field_to_match.type, "") == "SINGLE_QUERY_ARGUMENT" ? [1] : []
                              content {
                                name = lower(byte_match_statement.value.field_to_match.name)
                              }
                            }
                          }
                          dynamic "text_transformation" {
                            for_each = try(byte_match_statement.value.text_transformations, [{ priority = 0, type = "NONE" }])
                            content {
                              priority = text_transformation.value.priority
                              type     = text_transformation.value.type
                            }
                          }
                        }
                      }
                      dynamic "size_constraint_statement" {
                        for_each = try(not_l1.value.size_constraint, null) != null ? [not_l1.value.size_constraint] : []
                        content {
                          comparison_operator = size_constraint_statement.value.comparison_operator
                          size                = size_constraint_statement.value.size
                          field_to_match {
                            dynamic "uri_path" {
                              for_each = try(size_constraint_statement.value.field_to_match.type, "") == "URI_PATH" ? [1] : []
                              content {}
                            }
                            dynamic "query_string" {
                              for_each = try(size_constraint_statement.value.field_to_match.type, "") == "QUERY_STRING" ? [1] : []
                              content {}
                            }
                            dynamic "method" {
                              for_each = try(size_constraint_statement.value.field_to_match.type, "") == "METHOD" ? [1] : []
                              content {}
                            }
                            dynamic "all_query_arguments" {
                              for_each = try(size_constraint_statement.value.field_to_match.type, "") == "ALL_QUERY_ARGUMENTS" ? [1] : []
                              content {}
                            }
                            dynamic "body" {
                              for_each = try(size_constraint_statement.value.field_to_match.type, "") == "BODY" ? [1] : []
                              content {
                                oversize_handling = try(size_constraint_statement.value.field_to_match.oversize_handling, "NO_MATCH")
                              }
                            }
                            dynamic "single_header" {
                              for_each = try(size_constraint_statement.value.field_to_match.type, "") == "SINGLE_HEADER" ? [1] : []
                              content {
                                name = lower(size_constraint_statement.value.field_to_match.name)
                              }
                            }
                            dynamic "single_query_argument" {
                              for_each = try(size_constraint_statement.value.field_to_match.type, "") == "SINGLE_QUERY_ARGUMENT" ? [1] : []
                              content {
                                name = lower(size_constraint_statement.value.field_to_match.name)
                              }
                            }
                          }
                          dynamic "text_transformation" {
                            for_each = try(size_constraint_statement.value.text_transformations, [{ priority = 0, type = "NONE" }])
                            content {
                              priority = text_transformation.value.priority
                              type     = text_transformation.value.type
                            }
                          }
                        }
                      }
                      dynamic "sqli_match_statement" {
                        for_each = try(not_l1.value.sqli_match, null) != null ? [not_l1.value.sqli_match] : []
                        content {
                          sensitivity_level = try(sqli_match_statement.value.sensitivity_level, "LOW")
                          field_to_match {
                            dynamic "uri_path" {
                              for_each = try(sqli_match_statement.value.field_to_match.type, "") == "URI_PATH" ? [1] : []
                              content {}
                            }
                            dynamic "query_string" {
                              for_each = try(sqli_match_statement.value.field_to_match.type, "") == "QUERY_STRING" ? [1] : []
                              content {}
                            }
                            dynamic "method" {
                              for_each = try(sqli_match_statement.value.field_to_match.type, "") == "METHOD" ? [1] : []
                              content {}
                            }
                            dynamic "all_query_arguments" {
                              for_each = try(sqli_match_statement.value.field_to_match.type, "") == "ALL_QUERY_ARGUMENTS" ? [1] : []
                              content {}
                            }
                            dynamic "body" {
                              for_each = try(sqli_match_statement.value.field_to_match.type, "") == "BODY" ? [1] : []
                              content {
                                oversize_handling = try(sqli_match_statement.value.field_to_match.oversize_handling, "NO_MATCH")
                              }
                            }
                            dynamic "single_header" {
                              for_each = try(sqli_match_statement.value.field_to_match.type, "") == "SINGLE_HEADER" ? [1] : []
                              content {
                                name = lower(sqli_match_statement.value.field_to_match.name)
                              }
                            }
                            dynamic "single_query_argument" {
                              for_each = try(sqli_match_statement.value.field_to_match.type, "") == "SINGLE_QUERY_ARGUMENT" ? [1] : []
                              content {
                                name = lower(sqli_match_statement.value.field_to_match.name)
                              }
                            }
                          }
                          dynamic "text_transformation" {
                            for_each = try(sqli_match_statement.value.text_transformations, [{ priority = 0, type = "NONE" }])
                            content {
                              priority = text_transformation.value.priority
                              type     = text_transformation.value.type
                            }
                          }
                        }
                      }
                      dynamic "xss_match_statement" {
                        for_each = try(not_l1.value.xss_match, null) != null ? [not_l1.value.xss_match] : []
                        content {
                          field_to_match {
                            dynamic "uri_path" {
                              for_each = try(xss_match_statement.value.field_to_match.type, "") == "URI_PATH" ? [1] : []
                              content {}
                            }
                            dynamic "query_string" {
                              for_each = try(xss_match_statement.value.field_to_match.type, "") == "QUERY_STRING" ? [1] : []
                              content {}
                            }
                            dynamic "method" {
                              for_each = try(xss_match_statement.value.field_to_match.type, "") == "METHOD" ? [1] : []
                              content {}
                            }
                            dynamic "all_query_arguments" {
                              for_each = try(xss_match_statement.value.field_to_match.type, "") == "ALL_QUERY_ARGUMENTS" ? [1] : []
                              content {}
                            }
                            dynamic "body" {
                              for_each = try(xss_match_statement.value.field_to_match.type, "") == "BODY" ? [1] : []
                              content {
                                oversize_handling = try(xss_match_statement.value.field_to_match.oversize_handling, "NO_MATCH")
                              }
                            }
                            dynamic "single_header" {
                              for_each = try(xss_match_statement.value.field_to_match.type, "") == "SINGLE_HEADER" ? [1] : []
                              content {
                                name = lower(xss_match_statement.value.field_to_match.name)
                              }
                            }
                            dynamic "single_query_argument" {
                              for_each = try(xss_match_statement.value.field_to_match.type, "") == "SINGLE_QUERY_ARGUMENT" ? [1] : []
                              content {
                                name = lower(xss_match_statement.value.field_to_match.name)
                              }
                            }
                          }
                          dynamic "text_transformation" {
                            for_each = try(xss_match_statement.value.text_transformations, [{ priority = 0, type = "NONE" }])
                            content {
                              priority = text_transformation.value.priority
                              type     = text_transformation.value.type
                            }
                          }
                        }
                      }
                      dynamic "regex_match_statement" {
                        for_each = try(not_l1.value.regex_match, null) != null ? [not_l1.value.regex_match] : []
                        content {
                          regex_string = regex_match_statement.value.regex_string
                          field_to_match {
                            dynamic "uri_path" {
                              for_each = try(regex_match_statement.value.field_to_match.type, "") == "URI_PATH" ? [1] : []
                              content {}
                            }
                            dynamic "query_string" {
                              for_each = try(regex_match_statement.value.field_to_match.type, "") == "QUERY_STRING" ? [1] : []
                              content {}
                            }
                            dynamic "method" {
                              for_each = try(regex_match_statement.value.field_to_match.type, "") == "METHOD" ? [1] : []
                              content {}
                            }
                            dynamic "all_query_arguments" {
                              for_each = try(regex_match_statement.value.field_to_match.type, "") == "ALL_QUERY_ARGUMENTS" ? [1] : []
                              content {}
                            }
                            dynamic "body" {
                              for_each = try(regex_match_statement.value.field_to_match.type, "") == "BODY" ? [1] : []
                              content {
                                oversize_handling = try(regex_match_statement.value.field_to_match.oversize_handling, "NO_MATCH")
                              }
                            }
                            dynamic "single_header" {
                              for_each = try(regex_match_statement.value.field_to_match.type, "") == "SINGLE_HEADER" ? [1] : []
                              content {
                                name = lower(regex_match_statement.value.field_to_match.name)
                              }
                            }
                            dynamic "single_query_argument" {
                              for_each = try(regex_match_statement.value.field_to_match.type, "") == "SINGLE_QUERY_ARGUMENT" ? [1] : []
                              content {
                                name = lower(regex_match_statement.value.field_to_match.name)
                              }
                            }
                          }
                          dynamic "text_transformation" {
                            for_each = try(regex_match_statement.value.text_transformations, [{ priority = 0, type = "NONE" }])
                            content {
                              priority = text_transformation.value.priority
                              type     = text_transformation.value.type
                            }
                          }
                        }
                      }
                      dynamic "regex_pattern_set_reference_statement" {
                        for_each = try(not_l1.value.regex_pattern_set_reference, null) != null ? [not_l1.value.regex_pattern_set_reference] : []
                        content {
                          arn = try(regex_pattern_set_reference_statement.value.ref, null) != null ? aws_wafv2_regex_pattern_set.this[regex_pattern_set_reference_statement.value.ref].arn : regex_pattern_set_reference_statement.value.arn
                          field_to_match {
                            dynamic "uri_path" {
                              for_each = try(regex_pattern_set_reference_statement.value.field_to_match.type, "") == "URI_PATH" ? [1] : []
                              content {}
                            }
                            dynamic "query_string" {
                              for_each = try(regex_pattern_set_reference_statement.value.field_to_match.type, "") == "QUERY_STRING" ? [1] : []
                              content {}
                            }
                            dynamic "method" {
                              for_each = try(regex_pattern_set_reference_statement.value.field_to_match.type, "") == "METHOD" ? [1] : []
                              content {}
                            }
                            dynamic "all_query_arguments" {
                              for_each = try(regex_pattern_set_reference_statement.value.field_to_match.type, "") == "ALL_QUERY_ARGUMENTS" ? [1] : []
                              content {}
                            }
                            dynamic "body" {
                              for_each = try(regex_pattern_set_reference_statement.value.field_to_match.type, "") == "BODY" ? [1] : []
                              content {
                                oversize_handling = try(regex_pattern_set_reference_statement.value.field_to_match.oversize_handling, "NO_MATCH")
                              }
                            }
                            dynamic "single_header" {
                              for_each = try(regex_pattern_set_reference_statement.value.field_to_match.type, "") == "SINGLE_HEADER" ? [1] : []
                              content {
                                name = lower(regex_pattern_set_reference_statement.value.field_to_match.name)
                              }
                            }
                            dynamic "single_query_argument" {
                              for_each = try(regex_pattern_set_reference_statement.value.field_to_match.type, "") == "SINGLE_QUERY_ARGUMENT" ? [1] : []
                              content {
                                name = lower(regex_pattern_set_reference_statement.value.field_to_match.name)
                              }
                            }
                          }
                          dynamic "text_transformation" {
                            for_each = try(regex_pattern_set_reference_statement.value.text_transformations, [{ priority = 0, type = "NONE" }])
                            content {
                              priority = text_transformation.value.priority
                              type     = text_transformation.value.type
                            }
                          }
                        }
                      }

                      ##
                      # SCOPE DOWN > NOT > NOT (logical level 2 of 2)
                      ##
                      dynamic "not_statement" {
                        for_each = try(not_l1.value.not_statement, null) != null ? [not_l1.value.not_statement] : []
                        iterator = not_l2
                        content {
                          statement {
                            dynamic "ip_set_reference_statement" {
                              for_each = try(not_l2.value.ip_set_reference, null) != null ? [not_l2.value.ip_set_reference] : []
                              content {
                                arn = try(ip_set_reference_statement.value.ref, null) != null ? aws_wafv2_ip_set.this[ip_set_reference_statement.value.ref].arn : ip_set_reference_statement.value.arn
                                dynamic "ip_set_forwarded_ip_config" {
                                  for_each = try(ip_set_reference_statement.value.forwarded_ip_config, null) != null ? [ip_set_reference_statement.value.forwarded_ip_config] : []
                                  content {
                                    fallback_behavior = ip_set_forwarded_ip_config.value.fallback_behavior
                                    header_name       = ip_set_forwarded_ip_config.value.header_name
                                    position          = ip_set_forwarded_ip_config.value.position
                                  }
                                }
                              }
                            }
                            dynamic "geo_match_statement" {
                              for_each = try(not_l2.value.geo_match, null) != null ? [not_l2.value.geo_match] : []
                              content {
                                country_codes = geo_match_statement.value.country_codes
                                dynamic "forwarded_ip_config" {
                                  for_each = try(geo_match_statement.value.forwarded_ip_config, null) != null ? [geo_match_statement.value.forwarded_ip_config] : []
                                  content {
                                    fallback_behavior = forwarded_ip_config.value.fallback_behavior
                                    header_name       = forwarded_ip_config.value.header_name
                                  }
                                }
                              }
                            }
                            dynamic "label_match_statement" {
                              for_each = try(not_l2.value.label_match, null) != null ? [not_l2.value.label_match] : []
                              content {
                                scope = label_match_statement.value.scope
                                key   = label_match_statement.value.key
                              }
                            }
                            dynamic "asn_match_statement" {
                              for_each = try(not_l2.value.asn_match, null) != null ? [not_l2.value.asn_match] : []
                              content {
                                asn_list = asn_match_statement.value.asn_list
                                dynamic "forwarded_ip_config" {
                                  for_each = try(asn_match_statement.value.forwarded_ip_config, null) != null ? [asn_match_statement.value.forwarded_ip_config] : []
                                  content {
                                    fallback_behavior = forwarded_ip_config.value.fallback_behavior
                                    header_name       = forwarded_ip_config.value.header_name
                                  }
                                }
                              }
                            }
                            dynamic "byte_match_statement" {
                              for_each = try(not_l2.value.byte_match, null) != null ? [not_l2.value.byte_match] : []
                              content {
                                search_string         = byte_match_statement.value.search_string
                                positional_constraint = byte_match_statement.value.positional_constraint
                                field_to_match {
                                  dynamic "uri_path" {
                                    for_each = try(byte_match_statement.value.field_to_match.type, "") == "URI_PATH" ? [1] : []
                                    content {}
                                  }
                                  dynamic "query_string" {
                                    for_each = try(byte_match_statement.value.field_to_match.type, "") == "QUERY_STRING" ? [1] : []
                                    content {}
                                  }
                                  dynamic "method" {
                                    for_each = try(byte_match_statement.value.field_to_match.type, "") == "METHOD" ? [1] : []
                                    content {}
                                  }
                                  dynamic "all_query_arguments" {
                                    for_each = try(byte_match_statement.value.field_to_match.type, "") == "ALL_QUERY_ARGUMENTS" ? [1] : []
                                    content {}
                                  }
                                  dynamic "body" {
                                    for_each = try(byte_match_statement.value.field_to_match.type, "") == "BODY" ? [1] : []
                                    content {
                                      oversize_handling = try(byte_match_statement.value.field_to_match.oversize_handling, "NO_MATCH")
                                    }
                                  }
                                  dynamic "single_header" {
                                    for_each = try(byte_match_statement.value.field_to_match.type, "") == "SINGLE_HEADER" ? [1] : []
                                    content {
                                      name = lower(byte_match_statement.value.field_to_match.name)
                                    }
                                  }
                                  dynamic "single_query_argument" {
                                    for_each = try(byte_match_statement.value.field_to_match.type, "") == "SINGLE_QUERY_ARGUMENT" ? [1] : []
                                    content {
                                      name = lower(byte_match_statement.value.field_to_match.name)
                                    }
                                  }
                                }
                                dynamic "text_transformation" {
                                  for_each = try(byte_match_statement.value.text_transformations, [{ priority = 0, type = "NONE" }])
                                  content {
                                    priority = text_transformation.value.priority
                                    type     = text_transformation.value.type
                                  }
                                }
                              }
                            }
                            dynamic "size_constraint_statement" {
                              for_each = try(not_l2.value.size_constraint, null) != null ? [not_l2.value.size_constraint] : []
                              content {
                                comparison_operator = size_constraint_statement.value.comparison_operator
                                size                = size_constraint_statement.value.size
                                field_to_match {
                                  dynamic "uri_path" {
                                    for_each = try(size_constraint_statement.value.field_to_match.type, "") == "URI_PATH" ? [1] : []
                                    content {}
                                  }
                                  dynamic "query_string" {
                                    for_each = try(size_constraint_statement.value.field_to_match.type, "") == "QUERY_STRING" ? [1] : []
                                    content {}
                                  }
                                  dynamic "method" {
                                    for_each = try(size_constraint_statement.value.field_to_match.type, "") == "METHOD" ? [1] : []
                                    content {}
                                  }
                                  dynamic "all_query_arguments" {
                                    for_each = try(size_constraint_statement.value.field_to_match.type, "") == "ALL_QUERY_ARGUMENTS" ? [1] : []
                                    content {}
                                  }
                                  dynamic "body" {
                                    for_each = try(size_constraint_statement.value.field_to_match.type, "") == "BODY" ? [1] : []
                                    content {
                                      oversize_handling = try(size_constraint_statement.value.field_to_match.oversize_handling, "NO_MATCH")
                                    }
                                  }
                                  dynamic "single_header" {
                                    for_each = try(size_constraint_statement.value.field_to_match.type, "") == "SINGLE_HEADER" ? [1] : []
                                    content {
                                      name = lower(size_constraint_statement.value.field_to_match.name)
                                    }
                                  }
                                  dynamic "single_query_argument" {
                                    for_each = try(size_constraint_statement.value.field_to_match.type, "") == "SINGLE_QUERY_ARGUMENT" ? [1] : []
                                    content {
                                      name = lower(size_constraint_statement.value.field_to_match.name)
                                    }
                                  }
                                }
                                dynamic "text_transformation" {
                                  for_each = try(size_constraint_statement.value.text_transformations, [{ priority = 0, type = "NONE" }])
                                  content {
                                    priority = text_transformation.value.priority
                                    type     = text_transformation.value.type
                                  }
                                }
                              }
                            }
                            dynamic "sqli_match_statement" {
                              for_each = try(not_l2.value.sqli_match, null) != null ? [not_l2.value.sqli_match] : []
                              content {
                                sensitivity_level = try(sqli_match_statement.value.sensitivity_level, "LOW")
                                field_to_match {
                                  dynamic "uri_path" {
                                    for_each = try(sqli_match_statement.value.field_to_match.type, "") == "URI_PATH" ? [1] : []
                                    content {}
                                  }
                                  dynamic "query_string" {
                                    for_each = try(sqli_match_statement.value.field_to_match.type, "") == "QUERY_STRING" ? [1] : []
                                    content {}
                                  }
                                  dynamic "method" {
                                    for_each = try(sqli_match_statement.value.field_to_match.type, "") == "METHOD" ? [1] : []
                                    content {}
                                  }
                                  dynamic "all_query_arguments" {
                                    for_each = try(sqli_match_statement.value.field_to_match.type, "") == "ALL_QUERY_ARGUMENTS" ? [1] : []
                                    content {}
                                  }
                                  dynamic "body" {
                                    for_each = try(sqli_match_statement.value.field_to_match.type, "") == "BODY" ? [1] : []
                                    content {
                                      oversize_handling = try(sqli_match_statement.value.field_to_match.oversize_handling, "NO_MATCH")
                                    }
                                  }
                                  dynamic "single_header" {
                                    for_each = try(sqli_match_statement.value.field_to_match.type, "") == "SINGLE_HEADER" ? [1] : []
                                    content {
                                      name = lower(sqli_match_statement.value.field_to_match.name)
                                    }
                                  }
                                  dynamic "single_query_argument" {
                                    for_each = try(sqli_match_statement.value.field_to_match.type, "") == "SINGLE_QUERY_ARGUMENT" ? [1] : []
                                    content {
                                      name = lower(sqli_match_statement.value.field_to_match.name)
                                    }
                                  }
                                }
                                dynamic "text_transformation" {
                                  for_each = try(sqli_match_statement.value.text_transformations, [{ priority = 0, type = "NONE" }])
                                  content {
                                    priority = text_transformation.value.priority
                                    type     = text_transformation.value.type
                                  }
                                }
                              }
                            }
                            dynamic "xss_match_statement" {
                              for_each = try(not_l2.value.xss_match, null) != null ? [not_l2.value.xss_match] : []
                              content {
                                field_to_match {
                                  dynamic "uri_path" {
                                    for_each = try(xss_match_statement.value.field_to_match.type, "") == "URI_PATH" ? [1] : []
                                    content {}
                                  }
                                  dynamic "query_string" {
                                    for_each = try(xss_match_statement.value.field_to_match.type, "") == "QUERY_STRING" ? [1] : []
                                    content {}
                                  }
                                  dynamic "method" {
                                    for_each = try(xss_match_statement.value.field_to_match.type, "") == "METHOD" ? [1] : []
                                    content {}
                                  }
                                  dynamic "all_query_arguments" {
                                    for_each = try(xss_match_statement.value.field_to_match.type, "") == "ALL_QUERY_ARGUMENTS" ? [1] : []
                                    content {}
                                  }
                                  dynamic "body" {
                                    for_each = try(xss_match_statement.value.field_to_match.type, "") == "BODY" ? [1] : []
                                    content {
                                      oversize_handling = try(xss_match_statement.value.field_to_match.oversize_handling, "NO_MATCH")
                                    }
                                  }
                                  dynamic "single_header" {
                                    for_each = try(xss_match_statement.value.field_to_match.type, "") == "SINGLE_HEADER" ? [1] : []
                                    content {
                                      name = lower(xss_match_statement.value.field_to_match.name)
                                    }
                                  }
                                  dynamic "single_query_argument" {
                                    for_each = try(xss_match_statement.value.field_to_match.type, "") == "SINGLE_QUERY_ARGUMENT" ? [1] : []
                                    content {
                                      name = lower(xss_match_statement.value.field_to_match.name)
                                    }
                                  }
                                }
                                dynamic "text_transformation" {
                                  for_each = try(xss_match_statement.value.text_transformations, [{ priority = 0, type = "NONE" }])
                                  content {
                                    priority = text_transformation.value.priority
                                    type     = text_transformation.value.type
                                  }
                                }
                              }
                            }
                            dynamic "regex_match_statement" {
                              for_each = try(not_l2.value.regex_match, null) != null ? [not_l2.value.regex_match] : []
                              content {
                                regex_string = regex_match_statement.value.regex_string
                                field_to_match {
                                  dynamic "uri_path" {
                                    for_each = try(regex_match_statement.value.field_to_match.type, "") == "URI_PATH" ? [1] : []
                                    content {}
                                  }
                                  dynamic "query_string" {
                                    for_each = try(regex_match_statement.value.field_to_match.type, "") == "QUERY_STRING" ? [1] : []
                                    content {}
                                  }
                                  dynamic "method" {
                                    for_each = try(regex_match_statement.value.field_to_match.type, "") == "METHOD" ? [1] : []
                                    content {}
                                  }
                                  dynamic "all_query_arguments" {
                                    for_each = try(regex_match_statement.value.field_to_match.type, "") == "ALL_QUERY_ARGUMENTS" ? [1] : []
                                    content {}
                                  }
                                  dynamic "body" {
                                    for_each = try(regex_match_statement.value.field_to_match.type, "") == "BODY" ? [1] : []
                                    content {
                                      oversize_handling = try(regex_match_statement.value.field_to_match.oversize_handling, "NO_MATCH")
                                    }
                                  }
                                  dynamic "single_header" {
                                    for_each = try(regex_match_statement.value.field_to_match.type, "") == "SINGLE_HEADER" ? [1] : []
                                    content {
                                      name = lower(regex_match_statement.value.field_to_match.name)
                                    }
                                  }
                                  dynamic "single_query_argument" {
                                    for_each = try(regex_match_statement.value.field_to_match.type, "") == "SINGLE_QUERY_ARGUMENT" ? [1] : []
                                    content {
                                      name = lower(regex_match_statement.value.field_to_match.name)
                                    }
                                  }
                                }
                                dynamic "text_transformation" {
                                  for_each = try(regex_match_statement.value.text_transformations, [{ priority = 0, type = "NONE" }])
                                  content {
                                    priority = text_transformation.value.priority
                                    type     = text_transformation.value.type
                                  }
                                }
                              }
                            }
                            dynamic "regex_pattern_set_reference_statement" {
                              for_each = try(not_l2.value.regex_pattern_set_reference, null) != null ? [not_l2.value.regex_pattern_set_reference] : []
                              content {
                                arn = try(regex_pattern_set_reference_statement.value.ref, null) != null ? aws_wafv2_regex_pattern_set.this[regex_pattern_set_reference_statement.value.ref].arn : regex_pattern_set_reference_statement.value.arn
                                field_to_match {
                                  dynamic "uri_path" {
                                    for_each = try(regex_pattern_set_reference_statement.value.field_to_match.type, "") == "URI_PATH" ? [1] : []
                                    content {}
                                  }
                                  dynamic "query_string" {
                                    for_each = try(regex_pattern_set_reference_statement.value.field_to_match.type, "") == "QUERY_STRING" ? [1] : []
                                    content {}
                                  }
                                  dynamic "method" {
                                    for_each = try(regex_pattern_set_reference_statement.value.field_to_match.type, "") == "METHOD" ? [1] : []
                                    content {}
                                  }
                                  dynamic "all_query_arguments" {
                                    for_each = try(regex_pattern_set_reference_statement.value.field_to_match.type, "") == "ALL_QUERY_ARGUMENTS" ? [1] : []
                                    content {}
                                  }
                                  dynamic "body" {
                                    for_each = try(regex_pattern_set_reference_statement.value.field_to_match.type, "") == "BODY" ? [1] : []
                                    content {
                                      oversize_handling = try(regex_pattern_set_reference_statement.value.field_to_match.oversize_handling, "NO_MATCH")
                                    }
                                  }
                                  dynamic "single_header" {
                                    for_each = try(regex_pattern_set_reference_statement.value.field_to_match.type, "") == "SINGLE_HEADER" ? [1] : []
                                    content {
                                      name = lower(regex_pattern_set_reference_statement.value.field_to_match.name)
                                    }
                                  }
                                  dynamic "single_query_argument" {
                                    for_each = try(regex_pattern_set_reference_statement.value.field_to_match.type, "") == "SINGLE_QUERY_ARGUMENT" ? [1] : []
                                    content {
                                      name = lower(regex_pattern_set_reference_statement.value.field_to_match.name)
                                    }
                                  }
                                }
                                dynamic "text_transformation" {
                                  for_each = try(regex_pattern_set_reference_statement.value.text_transformations, [{ priority = 0, type = "NONE" }])
                                  content {
                                    priority = text_transformation.value.priority
                                    type     = text_transformation.value.type
                                  }
                                }
                              }
                            }
                          }
                        }
                      }

                      ##
                      # SCOPE DOWN > NOT > AND (logical level 2 of 2)
                      ##
                      dynamic "and_statement" {
                        for_each = try(not_l1.value.and_statement, null) != null ? [not_l1.value.and_statement] : []
                        iterator = and_l2
                        content {
                          dynamic "statement" {
                            for_each = and_l2.value.statements
                            iterator = stmt_l2
                            content {
                              dynamic "ip_set_reference_statement" {
                                for_each = try(stmt_l2.value.ip_set_reference, null) != null ? [stmt_l2.value.ip_set_reference] : []
                                content {
                                  arn = try(ip_set_reference_statement.value.ref, null) != null ? aws_wafv2_ip_set.this[ip_set_reference_statement.value.ref].arn : ip_set_reference_statement.value.arn
                                  dynamic "ip_set_forwarded_ip_config" {
                                    for_each = try(ip_set_reference_statement.value.forwarded_ip_config, null) != null ? [ip_set_reference_statement.value.forwarded_ip_config] : []
                                    content {
                                      fallback_behavior = ip_set_forwarded_ip_config.value.fallback_behavior
                                      header_name       = ip_set_forwarded_ip_config.value.header_name
                                      position          = ip_set_forwarded_ip_config.value.position
                                    }
                                  }
                                }
                              }
                              dynamic "geo_match_statement" {
                                for_each = try(stmt_l2.value.geo_match, null) != null ? [stmt_l2.value.geo_match] : []
                                content {
                                  country_codes = geo_match_statement.value.country_codes
                                  dynamic "forwarded_ip_config" {
                                    for_each = try(geo_match_statement.value.forwarded_ip_config, null) != null ? [geo_match_statement.value.forwarded_ip_config] : []
                                    content {
                                      fallback_behavior = forwarded_ip_config.value.fallback_behavior
                                      header_name       = forwarded_ip_config.value.header_name
                                    }
                                  }
                                }
                              }
                              dynamic "label_match_statement" {
                                for_each = try(stmt_l2.value.label_match, null) != null ? [stmt_l2.value.label_match] : []
                                content {
                                  scope = label_match_statement.value.scope
                                  key   = label_match_statement.value.key
                                }
                              }
                              dynamic "asn_match_statement" {
                                for_each = try(stmt_l2.value.asn_match, null) != null ? [stmt_l2.value.asn_match] : []
                                content {
                                  asn_list = asn_match_statement.value.asn_list
                                  dynamic "forwarded_ip_config" {
                                    for_each = try(asn_match_statement.value.forwarded_ip_config, null) != null ? [asn_match_statement.value.forwarded_ip_config] : []
                                    content {
                                      fallback_behavior = forwarded_ip_config.value.fallback_behavior
                                      header_name       = forwarded_ip_config.value.header_name
                                    }
                                  }
                                }
                              }
                              dynamic "byte_match_statement" {
                                for_each = try(stmt_l2.value.byte_match, null) != null ? [stmt_l2.value.byte_match] : []
                                content {
                                  search_string         = byte_match_statement.value.search_string
                                  positional_constraint = byte_match_statement.value.positional_constraint
                                  field_to_match {
                                    dynamic "uri_path" {
                                      for_each = try(byte_match_statement.value.field_to_match.type, "") == "URI_PATH" ? [1] : []
                                      content {}
                                    }
                                    dynamic "query_string" {
                                      for_each = try(byte_match_statement.value.field_to_match.type, "") == "QUERY_STRING" ? [1] : []
                                      content {}
                                    }
                                    dynamic "method" {
                                      for_each = try(byte_match_statement.value.field_to_match.type, "") == "METHOD" ? [1] : []
                                      content {}
                                    }
                                    dynamic "all_query_arguments" {
                                      for_each = try(byte_match_statement.value.field_to_match.type, "") == "ALL_QUERY_ARGUMENTS" ? [1] : []
                                      content {}
                                    }
                                    dynamic "body" {
                                      for_each = try(byte_match_statement.value.field_to_match.type, "") == "BODY" ? [1] : []
                                      content {
                                        oversize_handling = try(byte_match_statement.value.field_to_match.oversize_handling, "NO_MATCH")
                                      }
                                    }
                                    dynamic "single_header" {
                                      for_each = try(byte_match_statement.value.field_to_match.type, "") == "SINGLE_HEADER" ? [1] : []
                                      content {
                                        name = lower(byte_match_statement.value.field_to_match.name)
                                      }
                                    }
                                    dynamic "single_query_argument" {
                                      for_each = try(byte_match_statement.value.field_to_match.type, "") == "SINGLE_QUERY_ARGUMENT" ? [1] : []
                                      content {
                                        name = lower(byte_match_statement.value.field_to_match.name)
                                      }
                                    }
                                  }
                                  dynamic "text_transformation" {
                                    for_each = try(byte_match_statement.value.text_transformations, [{ priority = 0, type = "NONE" }])
                                    content {
                                      priority = text_transformation.value.priority
                                      type     = text_transformation.value.type
                                    }
                                  }
                                }
                              }
                              dynamic "size_constraint_statement" {
                                for_each = try(stmt_l2.value.size_constraint, null) != null ? [stmt_l2.value.size_constraint] : []
                                content {
                                  comparison_operator = size_constraint_statement.value.comparison_operator
                                  size                = size_constraint_statement.value.size
                                  field_to_match {
                                    dynamic "uri_path" {
                                      for_each = try(size_constraint_statement.value.field_to_match.type, "") == "URI_PATH" ? [1] : []
                                      content {}
                                    }
                                    dynamic "query_string" {
                                      for_each = try(size_constraint_statement.value.field_to_match.type, "") == "QUERY_STRING" ? [1] : []
                                      content {}
                                    }
                                    dynamic "method" {
                                      for_each = try(size_constraint_statement.value.field_to_match.type, "") == "METHOD" ? [1] : []
                                      content {}
                                    }
                                    dynamic "all_query_arguments" {
                                      for_each = try(size_constraint_statement.value.field_to_match.type, "") == "ALL_QUERY_ARGUMENTS" ? [1] : []
                                      content {}
                                    }
                                    dynamic "body" {
                                      for_each = try(size_constraint_statement.value.field_to_match.type, "") == "BODY" ? [1] : []
                                      content {
                                        oversize_handling = try(size_constraint_statement.value.field_to_match.oversize_handling, "NO_MATCH")
                                      }
                                    }
                                    dynamic "single_header" {
                                      for_each = try(size_constraint_statement.value.field_to_match.type, "") == "SINGLE_HEADER" ? [1] : []
                                      content {
                                        name = lower(size_constraint_statement.value.field_to_match.name)
                                      }
                                    }
                                    dynamic "single_query_argument" {
                                      for_each = try(size_constraint_statement.value.field_to_match.type, "") == "SINGLE_QUERY_ARGUMENT" ? [1] : []
                                      content {
                                        name = lower(size_constraint_statement.value.field_to_match.name)
                                      }
                                    }
                                  }
                                  dynamic "text_transformation" {
                                    for_each = try(size_constraint_statement.value.text_transformations, [{ priority = 0, type = "NONE" }])
                                    content {
                                      priority = text_transformation.value.priority
                                      type     = text_transformation.value.type
                                    }
                                  }
                                }
                              }
                              dynamic "sqli_match_statement" {
                                for_each = try(stmt_l2.value.sqli_match, null) != null ? [stmt_l2.value.sqli_match] : []
                                content {
                                  sensitivity_level = try(sqli_match_statement.value.sensitivity_level, "LOW")
                                  field_to_match {
                                    dynamic "uri_path" {
                                      for_each = try(sqli_match_statement.value.field_to_match.type, "") == "URI_PATH" ? [1] : []
                                      content {}
                                    }
                                    dynamic "query_string" {
                                      for_each = try(sqli_match_statement.value.field_to_match.type, "") == "QUERY_STRING" ? [1] : []
                                      content {}
                                    }
                                    dynamic "method" {
                                      for_each = try(sqli_match_statement.value.field_to_match.type, "") == "METHOD" ? [1] : []
                                      content {}
                                    }
                                    dynamic "all_query_arguments" {
                                      for_each = try(sqli_match_statement.value.field_to_match.type, "") == "ALL_QUERY_ARGUMENTS" ? [1] : []
                                      content {}
                                    }
                                    dynamic "body" {
                                      for_each = try(sqli_match_statement.value.field_to_match.type, "") == "BODY" ? [1] : []
                                      content {
                                        oversize_handling = try(sqli_match_statement.value.field_to_match.oversize_handling, "NO_MATCH")
                                      }
                                    }
                                    dynamic "single_header" {
                                      for_each = try(sqli_match_statement.value.field_to_match.type, "") == "SINGLE_HEADER" ? [1] : []
                                      content {
                                        name = lower(sqli_match_statement.value.field_to_match.name)
                                      }
                                    }
                                    dynamic "single_query_argument" {
                                      for_each = try(sqli_match_statement.value.field_to_match.type, "") == "SINGLE_QUERY_ARGUMENT" ? [1] : []
                                      content {
                                        name = lower(sqli_match_statement.value.field_to_match.name)
                                      }
                                    }
                                  }
                                  dynamic "text_transformation" {
                                    for_each = try(sqli_match_statement.value.text_transformations, [{ priority = 0, type = "NONE" }])
                                    content {
                                      priority = text_transformation.value.priority
                                      type     = text_transformation.value.type
                                    }
                                  }
                                }
                              }
                              dynamic "xss_match_statement" {
                                for_each = try(stmt_l2.value.xss_match, null) != null ? [stmt_l2.value.xss_match] : []
                                content {
                                  field_to_match {
                                    dynamic "uri_path" {
                                      for_each = try(xss_match_statement.value.field_to_match.type, "") == "URI_PATH" ? [1] : []
                                      content {}
                                    }
                                    dynamic "query_string" {
                                      for_each = try(xss_match_statement.value.field_to_match.type, "") == "QUERY_STRING" ? [1] : []
                                      content {}
                                    }
                                    dynamic "method" {
                                      for_each = try(xss_match_statement.value.field_to_match.type, "") == "METHOD" ? [1] : []
                                      content {}
                                    }
                                    dynamic "all_query_arguments" {
                                      for_each = try(xss_match_statement.value.field_to_match.type, "") == "ALL_QUERY_ARGUMENTS" ? [1] : []
                                      content {}
                                    }
                                    dynamic "body" {
                                      for_each = try(xss_match_statement.value.field_to_match.type, "") == "BODY" ? [1] : []
                                      content {
                                        oversize_handling = try(xss_match_statement.value.field_to_match.oversize_handling, "NO_MATCH")
                                      }
                                    }
                                    dynamic "single_header" {
                                      for_each = try(xss_match_statement.value.field_to_match.type, "") == "SINGLE_HEADER" ? [1] : []
                                      content {
                                        name = lower(xss_match_statement.value.field_to_match.name)
                                      }
                                    }
                                    dynamic "single_query_argument" {
                                      for_each = try(xss_match_statement.value.field_to_match.type, "") == "SINGLE_QUERY_ARGUMENT" ? [1] : []
                                      content {
                                        name = lower(xss_match_statement.value.field_to_match.name)
                                      }
                                    }
                                  }
                                  dynamic "text_transformation" {
                                    for_each = try(xss_match_statement.value.text_transformations, [{ priority = 0, type = "NONE" }])
                                    content {
                                      priority = text_transformation.value.priority
                                      type     = text_transformation.value.type
                                    }
                                  }
                                }
                              }
                              dynamic "regex_match_statement" {
                                for_each = try(stmt_l2.value.regex_match, null) != null ? [stmt_l2.value.regex_match] : []
                                content {
                                  regex_string = regex_match_statement.value.regex_string
                                  field_to_match {
                                    dynamic "uri_path" {
                                      for_each = try(regex_match_statement.value.field_to_match.type, "") == "URI_PATH" ? [1] : []
                                      content {}
                                    }
                                    dynamic "query_string" {
                                      for_each = try(regex_match_statement.value.field_to_match.type, "") == "QUERY_STRING" ? [1] : []
                                      content {}
                                    }
                                    dynamic "method" {
                                      for_each = try(regex_match_statement.value.field_to_match.type, "") == "METHOD" ? [1] : []
                                      content {}
                                    }
                                    dynamic "all_query_arguments" {
                                      for_each = try(regex_match_statement.value.field_to_match.type, "") == "ALL_QUERY_ARGUMENTS" ? [1] : []
                                      content {}
                                    }
                                    dynamic "body" {
                                      for_each = try(regex_match_statement.value.field_to_match.type, "") == "BODY" ? [1] : []
                                      content {
                                        oversize_handling = try(regex_match_statement.value.field_to_match.oversize_handling, "NO_MATCH")
                                      }
                                    }
                                    dynamic "single_header" {
                                      for_each = try(regex_match_statement.value.field_to_match.type, "") == "SINGLE_HEADER" ? [1] : []
                                      content {
                                        name = lower(regex_match_statement.value.field_to_match.name)
                                      }
                                    }
                                    dynamic "single_query_argument" {
                                      for_each = try(regex_match_statement.value.field_to_match.type, "") == "SINGLE_QUERY_ARGUMENT" ? [1] : []
                                      content {
                                        name = lower(regex_match_statement.value.field_to_match.name)
                                      }
                                    }
                                  }
                                  dynamic "text_transformation" {
                                    for_each = try(regex_match_statement.value.text_transformations, [{ priority = 0, type = "NONE" }])
                                    content {
                                      priority = text_transformation.value.priority
                                      type     = text_transformation.value.type
                                    }
                                  }
                                }
                              }
                              dynamic "regex_pattern_set_reference_statement" {
                                for_each = try(stmt_l2.value.regex_pattern_set_reference, null) != null ? [stmt_l2.value.regex_pattern_set_reference] : []
                                content {
                                  arn = try(regex_pattern_set_reference_statement.value.ref, null) != null ? aws_wafv2_regex_pattern_set.this[regex_pattern_set_reference_statement.value.ref].arn : regex_pattern_set_reference_statement.value.arn
                                  field_to_match {
                                    dynamic "uri_path" {
                                      for_each = try(regex_pattern_set_reference_statement.value.field_to_match.type, "") == "URI_PATH" ? [1] : []
                                      content {}
                                    }
                                    dynamic "query_string" {
                                      for_each = try(regex_pattern_set_reference_statement.value.field_to_match.type, "") == "QUERY_STRING" ? [1] : []
                                      content {}
                                    }
                                    dynamic "method" {
                                      for_each = try(regex_pattern_set_reference_statement.value.field_to_match.type, "") == "METHOD" ? [1] : []
                                      content {}
                                    }
                                    dynamic "all_query_arguments" {
                                      for_each = try(regex_pattern_set_reference_statement.value.field_to_match.type, "") == "ALL_QUERY_ARGUMENTS" ? [1] : []
                                      content {}
                                    }
                                    dynamic "body" {
                                      for_each = try(regex_pattern_set_reference_statement.value.field_to_match.type, "") == "BODY" ? [1] : []
                                      content {
                                        oversize_handling = try(regex_pattern_set_reference_statement.value.field_to_match.oversize_handling, "NO_MATCH")
                                      }
                                    }
                                    dynamic "single_header" {
                                      for_each = try(regex_pattern_set_reference_statement.value.field_to_match.type, "") == "SINGLE_HEADER" ? [1] : []
                                      content {
                                        name = lower(regex_pattern_set_reference_statement.value.field_to_match.name)
                                      }
                                    }
                                    dynamic "single_query_argument" {
                                      for_each = try(regex_pattern_set_reference_statement.value.field_to_match.type, "") == "SINGLE_QUERY_ARGUMENT" ? [1] : []
                                      content {
                                        name = lower(regex_pattern_set_reference_statement.value.field_to_match.name)
                                      }
                                    }
                                  }
                                  dynamic "text_transformation" {
                                    for_each = try(regex_pattern_set_reference_statement.value.text_transformations, [{ priority = 0, type = "NONE" }])
                                    content {
                                      priority = text_transformation.value.priority
                                      type     = text_transformation.value.type
                                    }
                                  }
                                }
                              }
                            }
                          }
                        }
                      }

                      ##
                      # SCOPE DOWN > NOT > OR (logical level 2 of 2)
                      ##
                      dynamic "or_statement" {
                        for_each = try(not_l1.value.or_statement, null) != null ? [not_l1.value.or_statement] : []
                        iterator = or_l2
                        content {
                          dynamic "statement" {
                            for_each = or_l2.value.statements
                            iterator = stmt_l2
                            content {
                              dynamic "ip_set_reference_statement" {
                                for_each = try(stmt_l2.value.ip_set_reference, null) != null ? [stmt_l2.value.ip_set_reference] : []
                                content {
                                  arn = try(ip_set_reference_statement.value.ref, null) != null ? aws_wafv2_ip_set.this[ip_set_reference_statement.value.ref].arn : ip_set_reference_statement.value.arn
                                  dynamic "ip_set_forwarded_ip_config" {
                                    for_each = try(ip_set_reference_statement.value.forwarded_ip_config, null) != null ? [ip_set_reference_statement.value.forwarded_ip_config] : []
                                    content {
                                      fallback_behavior = ip_set_forwarded_ip_config.value.fallback_behavior
                                      header_name       = ip_set_forwarded_ip_config.value.header_name
                                      position          = ip_set_forwarded_ip_config.value.position
                                    }
                                  }
                                }
                              }
                              dynamic "geo_match_statement" {
                                for_each = try(stmt_l2.value.geo_match, null) != null ? [stmt_l2.value.geo_match] : []
                                content {
                                  country_codes = geo_match_statement.value.country_codes
                                  dynamic "forwarded_ip_config" {
                                    for_each = try(geo_match_statement.value.forwarded_ip_config, null) != null ? [geo_match_statement.value.forwarded_ip_config] : []
                                    content {
                                      fallback_behavior = forwarded_ip_config.value.fallback_behavior
                                      header_name       = forwarded_ip_config.value.header_name
                                    }
                                  }
                                }
                              }
                              dynamic "label_match_statement" {
                                for_each = try(stmt_l2.value.label_match, null) != null ? [stmt_l2.value.label_match] : []
                                content {
                                  scope = label_match_statement.value.scope
                                  key   = label_match_statement.value.key
                                }
                              }
                              dynamic "asn_match_statement" {
                                for_each = try(stmt_l2.value.asn_match, null) != null ? [stmt_l2.value.asn_match] : []
                                content {
                                  asn_list = asn_match_statement.value.asn_list
                                  dynamic "forwarded_ip_config" {
                                    for_each = try(asn_match_statement.value.forwarded_ip_config, null) != null ? [asn_match_statement.value.forwarded_ip_config] : []
                                    content {
                                      fallback_behavior = forwarded_ip_config.value.fallback_behavior
                                      header_name       = forwarded_ip_config.value.header_name
                                    }
                                  }
                                }
                              }
                              dynamic "byte_match_statement" {
                                for_each = try(stmt_l2.value.byte_match, null) != null ? [stmt_l2.value.byte_match] : []
                                content {
                                  search_string         = byte_match_statement.value.search_string
                                  positional_constraint = byte_match_statement.value.positional_constraint
                                  field_to_match {
                                    dynamic "uri_path" {
                                      for_each = try(byte_match_statement.value.field_to_match.type, "") == "URI_PATH" ? [1] : []
                                      content {}
                                    }
                                    dynamic "query_string" {
                                      for_each = try(byte_match_statement.value.field_to_match.type, "") == "QUERY_STRING" ? [1] : []
                                      content {}
                                    }
                                    dynamic "method" {
                                      for_each = try(byte_match_statement.value.field_to_match.type, "") == "METHOD" ? [1] : []
                                      content {}
                                    }
                                    dynamic "all_query_arguments" {
                                      for_each = try(byte_match_statement.value.field_to_match.type, "") == "ALL_QUERY_ARGUMENTS" ? [1] : []
                                      content {}
                                    }
                                    dynamic "body" {
                                      for_each = try(byte_match_statement.value.field_to_match.type, "") == "BODY" ? [1] : []
                                      content {
                                        oversize_handling = try(byte_match_statement.value.field_to_match.oversize_handling, "NO_MATCH")
                                      }
                                    }
                                    dynamic "single_header" {
                                      for_each = try(byte_match_statement.value.field_to_match.type, "") == "SINGLE_HEADER" ? [1] : []
                                      content {
                                        name = lower(byte_match_statement.value.field_to_match.name)
                                      }
                                    }
                                    dynamic "single_query_argument" {
                                      for_each = try(byte_match_statement.value.field_to_match.type, "") == "SINGLE_QUERY_ARGUMENT" ? [1] : []
                                      content {
                                        name = lower(byte_match_statement.value.field_to_match.name)
                                      }
                                    }
                                  }
                                  dynamic "text_transformation" {
                                    for_each = try(byte_match_statement.value.text_transformations, [{ priority = 0, type = "NONE" }])
                                    content {
                                      priority = text_transformation.value.priority
                                      type     = text_transformation.value.type
                                    }
                                  }
                                }
                              }
                              dynamic "size_constraint_statement" {
                                for_each = try(stmt_l2.value.size_constraint, null) != null ? [stmt_l2.value.size_constraint] : []
                                content {
                                  comparison_operator = size_constraint_statement.value.comparison_operator
                                  size                = size_constraint_statement.value.size
                                  field_to_match {
                                    dynamic "uri_path" {
                                      for_each = try(size_constraint_statement.value.field_to_match.type, "") == "URI_PATH" ? [1] : []
                                      content {}
                                    }
                                    dynamic "query_string" {
                                      for_each = try(size_constraint_statement.value.field_to_match.type, "") == "QUERY_STRING" ? [1] : []
                                      content {}
                                    }
                                    dynamic "method" {
                                      for_each = try(size_constraint_statement.value.field_to_match.type, "") == "METHOD" ? [1] : []
                                      content {}
                                    }
                                    dynamic "all_query_arguments" {
                                      for_each = try(size_constraint_statement.value.field_to_match.type, "") == "ALL_QUERY_ARGUMENTS" ? [1] : []
                                      content {}
                                    }
                                    dynamic "body" {
                                      for_each = try(size_constraint_statement.value.field_to_match.type, "") == "BODY" ? [1] : []
                                      content {
                                        oversize_handling = try(size_constraint_statement.value.field_to_match.oversize_handling, "NO_MATCH")
                                      }
                                    }
                                    dynamic "single_header" {
                                      for_each = try(size_constraint_statement.value.field_to_match.type, "") == "SINGLE_HEADER" ? [1] : []
                                      content {
                                        name = lower(size_constraint_statement.value.field_to_match.name)
                                      }
                                    }
                                    dynamic "single_query_argument" {
                                      for_each = try(size_constraint_statement.value.field_to_match.type, "") == "SINGLE_QUERY_ARGUMENT" ? [1] : []
                                      content {
                                        name = lower(size_constraint_statement.value.field_to_match.name)
                                      }
                                    }
                                  }
                                  dynamic "text_transformation" {
                                    for_each = try(size_constraint_statement.value.text_transformations, [{ priority = 0, type = "NONE" }])
                                    content {
                                      priority = text_transformation.value.priority
                                      type     = text_transformation.value.type
                                    }
                                  }
                                }
                              }
                              dynamic "sqli_match_statement" {
                                for_each = try(stmt_l2.value.sqli_match, null) != null ? [stmt_l2.value.sqli_match] : []
                                content {
                                  sensitivity_level = try(sqli_match_statement.value.sensitivity_level, "LOW")
                                  field_to_match {
                                    dynamic "uri_path" {
                                      for_each = try(sqli_match_statement.value.field_to_match.type, "") == "URI_PATH" ? [1] : []
                                      content {}
                                    }
                                    dynamic "query_string" {
                                      for_each = try(sqli_match_statement.value.field_to_match.type, "") == "QUERY_STRING" ? [1] : []
                                      content {}
                                    }
                                    dynamic "method" {
                                      for_each = try(sqli_match_statement.value.field_to_match.type, "") == "METHOD" ? [1] : []
                                      content {}
                                    }
                                    dynamic "all_query_arguments" {
                                      for_each = try(sqli_match_statement.value.field_to_match.type, "") == "ALL_QUERY_ARGUMENTS" ? [1] : []
                                      content {}
                                    }
                                    dynamic "body" {
                                      for_each = try(sqli_match_statement.value.field_to_match.type, "") == "BODY" ? [1] : []
                                      content {
                                        oversize_handling = try(sqli_match_statement.value.field_to_match.oversize_handling, "NO_MATCH")
                                      }
                                    }
                                    dynamic "single_header" {
                                      for_each = try(sqli_match_statement.value.field_to_match.type, "") == "SINGLE_HEADER" ? [1] : []
                                      content {
                                        name = lower(sqli_match_statement.value.field_to_match.name)
                                      }
                                    }
                                    dynamic "single_query_argument" {
                                      for_each = try(sqli_match_statement.value.field_to_match.type, "") == "SINGLE_QUERY_ARGUMENT" ? [1] : []
                                      content {
                                        name = lower(sqli_match_statement.value.field_to_match.name)
                                      }
                                    }
                                  }
                                  dynamic "text_transformation" {
                                    for_each = try(sqli_match_statement.value.text_transformations, [{ priority = 0, type = "NONE" }])
                                    content {
                                      priority = text_transformation.value.priority
                                      type     = text_transformation.value.type
                                    }
                                  }
                                }
                              }
                              dynamic "xss_match_statement" {
                                for_each = try(stmt_l2.value.xss_match, null) != null ? [stmt_l2.value.xss_match] : []
                                content {
                                  field_to_match {
                                    dynamic "uri_path" {
                                      for_each = try(xss_match_statement.value.field_to_match.type, "") == "URI_PATH" ? [1] : []
                                      content {}
                                    }
                                    dynamic "query_string" {
                                      for_each = try(xss_match_statement.value.field_to_match.type, "") == "QUERY_STRING" ? [1] : []
                                      content {}
                                    }
                                    dynamic "method" {
                                      for_each = try(xss_match_statement.value.field_to_match.type, "") == "METHOD" ? [1] : []
                                      content {}
                                    }
                                    dynamic "all_query_arguments" {
                                      for_each = try(xss_match_statement.value.field_to_match.type, "") == "ALL_QUERY_ARGUMENTS" ? [1] : []
                                      content {}
                                    }
                                    dynamic "body" {
                                      for_each = try(xss_match_statement.value.field_to_match.type, "") == "BODY" ? [1] : []
                                      content {
                                        oversize_handling = try(xss_match_statement.value.field_to_match.oversize_handling, "NO_MATCH")
                                      }
                                    }
                                    dynamic "single_header" {
                                      for_each = try(xss_match_statement.value.field_to_match.type, "") == "SINGLE_HEADER" ? [1] : []
                                      content {
                                        name = lower(xss_match_statement.value.field_to_match.name)
                                      }
                                    }
                                    dynamic "single_query_argument" {
                                      for_each = try(xss_match_statement.value.field_to_match.type, "") == "SINGLE_QUERY_ARGUMENT" ? [1] : []
                                      content {
                                        name = lower(xss_match_statement.value.field_to_match.name)
                                      }
                                    }
                                  }
                                  dynamic "text_transformation" {
                                    for_each = try(xss_match_statement.value.text_transformations, [{ priority = 0, type = "NONE" }])
                                    content {
                                      priority = text_transformation.value.priority
                                      type     = text_transformation.value.type
                                    }
                                  }
                                }
                              }
                              dynamic "regex_match_statement" {
                                for_each = try(stmt_l2.value.regex_match, null) != null ? [stmt_l2.value.regex_match] : []
                                content {
                                  regex_string = regex_match_statement.value.regex_string
                                  field_to_match {
                                    dynamic "uri_path" {
                                      for_each = try(regex_match_statement.value.field_to_match.type, "") == "URI_PATH" ? [1] : []
                                      content {}
                                    }
                                    dynamic "query_string" {
                                      for_each = try(regex_match_statement.value.field_to_match.type, "") == "QUERY_STRING" ? [1] : []
                                      content {}
                                    }
                                    dynamic "method" {
                                      for_each = try(regex_match_statement.value.field_to_match.type, "") == "METHOD" ? [1] : []
                                      content {}
                                    }
                                    dynamic "all_query_arguments" {
                                      for_each = try(regex_match_statement.value.field_to_match.type, "") == "ALL_QUERY_ARGUMENTS" ? [1] : []
                                      content {}
                                    }
                                    dynamic "body" {
                                      for_each = try(regex_match_statement.value.field_to_match.type, "") == "BODY" ? [1] : []
                                      content {
                                        oversize_handling = try(regex_match_statement.value.field_to_match.oversize_handling, "NO_MATCH")
                                      }
                                    }
                                    dynamic "single_header" {
                                      for_each = try(regex_match_statement.value.field_to_match.type, "") == "SINGLE_HEADER" ? [1] : []
                                      content {
                                        name = lower(regex_match_statement.value.field_to_match.name)
                                      }
                                    }
                                    dynamic "single_query_argument" {
                                      for_each = try(regex_match_statement.value.field_to_match.type, "") == "SINGLE_QUERY_ARGUMENT" ? [1] : []
                                      content {
                                        name = lower(regex_match_statement.value.field_to_match.name)
                                      }
                                    }
                                  }
                                  dynamic "text_transformation" {
                                    for_each = try(regex_match_statement.value.text_transformations, [{ priority = 0, type = "NONE" }])
                                    content {
                                      priority = text_transformation.value.priority
                                      type     = text_transformation.value.type
                                    }
                                  }
                                }
                              }
                              dynamic "regex_pattern_set_reference_statement" {
                                for_each = try(stmt_l2.value.regex_pattern_set_reference, null) != null ? [stmt_l2.value.regex_pattern_set_reference] : []
                                content {
                                  arn = try(regex_pattern_set_reference_statement.value.ref, null) != null ? aws_wafv2_regex_pattern_set.this[regex_pattern_set_reference_statement.value.ref].arn : regex_pattern_set_reference_statement.value.arn
                                  field_to_match {
                                    dynamic "uri_path" {
                                      for_each = try(regex_pattern_set_reference_statement.value.field_to_match.type, "") == "URI_PATH" ? [1] : []
                                      content {}
                                    }
                                    dynamic "query_string" {
                                      for_each = try(regex_pattern_set_reference_statement.value.field_to_match.type, "") == "QUERY_STRING" ? [1] : []
                                      content {}
                                    }
                                    dynamic "method" {
                                      for_each = try(regex_pattern_set_reference_statement.value.field_to_match.type, "") == "METHOD" ? [1] : []
                                      content {}
                                    }
                                    dynamic "all_query_arguments" {
                                      for_each = try(regex_pattern_set_reference_statement.value.field_to_match.type, "") == "ALL_QUERY_ARGUMENTS" ? [1] : []
                                      content {}
                                    }
                                    dynamic "body" {
                                      for_each = try(regex_pattern_set_reference_statement.value.field_to_match.type, "") == "BODY" ? [1] : []
                                      content {
                                        oversize_handling = try(regex_pattern_set_reference_statement.value.field_to_match.oversize_handling, "NO_MATCH")
                                      }
                                    }
                                    dynamic "single_header" {
                                      for_each = try(regex_pattern_set_reference_statement.value.field_to_match.type, "") == "SINGLE_HEADER" ? [1] : []
                                      content {
                                        name = lower(regex_pattern_set_reference_statement.value.field_to_match.name)
                                      }
                                    }
                                    dynamic "single_query_argument" {
                                      for_each = try(regex_pattern_set_reference_statement.value.field_to_match.type, "") == "SINGLE_QUERY_ARGUMENT" ? [1] : []
                                      content {
                                        name = lower(regex_pattern_set_reference_statement.value.field_to_match.name)
                                      }
                                    }
                                  }
                                  dynamic "text_transformation" {
                                    for_each = try(regex_pattern_set_reference_statement.value.text_transformations, [{ priority = 0, type = "NONE" }])
                                    content {
                                      priority = text_transformation.value.priority
                                      type     = text_transformation.value.type
                                    }
                                  }
                                }
                              }
                            }
                          }
                        }
                      }
                    }
                  }
                }

                ##
                # SCOPE DOWN > AND (logical level 1 of 2)
                ##
                dynamic "and_statement" {
                  for_each = try(scope_down_statement.value.and_statement, null) != null ? [scope_down_statement.value.and_statement] : []
                  iterator = and_l1
                  content {
                    dynamic "statement" {
                      for_each = and_l1.value.statements
                      iterator = stmt_l1
                      content {
                        dynamic "ip_set_reference_statement" {
                          for_each = try(stmt_l1.value.ip_set_reference, null) != null ? [stmt_l1.value.ip_set_reference] : []
                          content {
                            arn = try(ip_set_reference_statement.value.ref, null) != null ? aws_wafv2_ip_set.this[ip_set_reference_statement.value.ref].arn : ip_set_reference_statement.value.arn
                            dynamic "ip_set_forwarded_ip_config" {
                              for_each = try(ip_set_reference_statement.value.forwarded_ip_config, null) != null ? [ip_set_reference_statement.value.forwarded_ip_config] : []
                              content {
                                fallback_behavior = ip_set_forwarded_ip_config.value.fallback_behavior
                                header_name       = ip_set_forwarded_ip_config.value.header_name
                                position          = ip_set_forwarded_ip_config.value.position
                              }
                            }
                          }
                        }
                        dynamic "geo_match_statement" {
                          for_each = try(stmt_l1.value.geo_match, null) != null ? [stmt_l1.value.geo_match] : []
                          content {
                            country_codes = geo_match_statement.value.country_codes
                            dynamic "forwarded_ip_config" {
                              for_each = try(geo_match_statement.value.forwarded_ip_config, null) != null ? [geo_match_statement.value.forwarded_ip_config] : []
                              content {
                                fallback_behavior = forwarded_ip_config.value.fallback_behavior
                                header_name       = forwarded_ip_config.value.header_name
                              }
                            }
                          }
                        }
                        dynamic "label_match_statement" {
                          for_each = try(stmt_l1.value.label_match, null) != null ? [stmt_l1.value.label_match] : []
                          content {
                            scope = label_match_statement.value.scope
                            key   = label_match_statement.value.key
                          }
                        }
                        dynamic "asn_match_statement" {
                          for_each = try(stmt_l1.value.asn_match, null) != null ? [stmt_l1.value.asn_match] : []
                          content {
                            asn_list = asn_match_statement.value.asn_list
                            dynamic "forwarded_ip_config" {
                              for_each = try(asn_match_statement.value.forwarded_ip_config, null) != null ? [asn_match_statement.value.forwarded_ip_config] : []
                              content {
                                fallback_behavior = forwarded_ip_config.value.fallback_behavior
                                header_name       = forwarded_ip_config.value.header_name
                              }
                            }
                          }
                        }
                        dynamic "byte_match_statement" {
                          for_each = try(stmt_l1.value.byte_match, null) != null ? [stmt_l1.value.byte_match] : []
                          content {
                            search_string         = byte_match_statement.value.search_string
                            positional_constraint = byte_match_statement.value.positional_constraint
                            field_to_match {
                              dynamic "uri_path" {
                                for_each = try(byte_match_statement.value.field_to_match.type, "") == "URI_PATH" ? [1] : []
                                content {}
                              }
                              dynamic "query_string" {
                                for_each = try(byte_match_statement.value.field_to_match.type, "") == "QUERY_STRING" ? [1] : []
                                content {}
                              }
                              dynamic "method" {
                                for_each = try(byte_match_statement.value.field_to_match.type, "") == "METHOD" ? [1] : []
                                content {}
                              }
                              dynamic "all_query_arguments" {
                                for_each = try(byte_match_statement.value.field_to_match.type, "") == "ALL_QUERY_ARGUMENTS" ? [1] : []
                                content {}
                              }
                              dynamic "body" {
                                for_each = try(byte_match_statement.value.field_to_match.type, "") == "BODY" ? [1] : []
                                content {
                                  oversize_handling = try(byte_match_statement.value.field_to_match.oversize_handling, "NO_MATCH")
                                }
                              }
                              dynamic "single_header" {
                                for_each = try(byte_match_statement.value.field_to_match.type, "") == "SINGLE_HEADER" ? [1] : []
                                content {
                                  name = lower(byte_match_statement.value.field_to_match.name)
                                }
                              }
                              dynamic "single_query_argument" {
                                for_each = try(byte_match_statement.value.field_to_match.type, "") == "SINGLE_QUERY_ARGUMENT" ? [1] : []
                                content {
                                  name = lower(byte_match_statement.value.field_to_match.name)
                                }
                              }
                            }
                            dynamic "text_transformation" {
                              for_each = try(byte_match_statement.value.text_transformations, [{ priority = 0, type = "NONE" }])
                              content {
                                priority = text_transformation.value.priority
                                type     = text_transformation.value.type
                              }
                            }
                          }
                        }
                        dynamic "size_constraint_statement" {
                          for_each = try(stmt_l1.value.size_constraint, null) != null ? [stmt_l1.value.size_constraint] : []
                          content {
                            comparison_operator = size_constraint_statement.value.comparison_operator
                            size                = size_constraint_statement.value.size
                            field_to_match {
                              dynamic "uri_path" {
                                for_each = try(size_constraint_statement.value.field_to_match.type, "") == "URI_PATH" ? [1] : []
                                content {}
                              }
                              dynamic "query_string" {
                                for_each = try(size_constraint_statement.value.field_to_match.type, "") == "QUERY_STRING" ? [1] : []
                                content {}
                              }
                              dynamic "method" {
                                for_each = try(size_constraint_statement.value.field_to_match.type, "") == "METHOD" ? [1] : []
                                content {}
                              }
                              dynamic "all_query_arguments" {
                                for_each = try(size_constraint_statement.value.field_to_match.type, "") == "ALL_QUERY_ARGUMENTS" ? [1] : []
                                content {}
                              }
                              dynamic "body" {
                                for_each = try(size_constraint_statement.value.field_to_match.type, "") == "BODY" ? [1] : []
                                content {
                                  oversize_handling = try(size_constraint_statement.value.field_to_match.oversize_handling, "NO_MATCH")
                                }
                              }
                              dynamic "single_header" {
                                for_each = try(size_constraint_statement.value.field_to_match.type, "") == "SINGLE_HEADER" ? [1] : []
                                content {
                                  name = lower(size_constraint_statement.value.field_to_match.name)
                                }
                              }
                              dynamic "single_query_argument" {
                                for_each = try(size_constraint_statement.value.field_to_match.type, "") == "SINGLE_QUERY_ARGUMENT" ? [1] : []
                                content {
                                  name = lower(size_constraint_statement.value.field_to_match.name)
                                }
                              }
                            }
                            dynamic "text_transformation" {
                              for_each = try(size_constraint_statement.value.text_transformations, [{ priority = 0, type = "NONE" }])
                              content {
                                priority = text_transformation.value.priority
                                type     = text_transformation.value.type
                              }
                            }
                          }
                        }
                        dynamic "sqli_match_statement" {
                          for_each = try(stmt_l1.value.sqli_match, null) != null ? [stmt_l1.value.sqli_match] : []
                          content {
                            sensitivity_level = try(sqli_match_statement.value.sensitivity_level, "LOW")
                            field_to_match {
                              dynamic "uri_path" {
                                for_each = try(sqli_match_statement.value.field_to_match.type, "") == "URI_PATH" ? [1] : []
                                content {}
                              }
                              dynamic "query_string" {
                                for_each = try(sqli_match_statement.value.field_to_match.type, "") == "QUERY_STRING" ? [1] : []
                                content {}
                              }
                              dynamic "method" {
                                for_each = try(sqli_match_statement.value.field_to_match.type, "") == "METHOD" ? [1] : []
                                content {}
                              }
                              dynamic "all_query_arguments" {
                                for_each = try(sqli_match_statement.value.field_to_match.type, "") == "ALL_QUERY_ARGUMENTS" ? [1] : []
                                content {}
                              }
                              dynamic "body" {
                                for_each = try(sqli_match_statement.value.field_to_match.type, "") == "BODY" ? [1] : []
                                content {
                                  oversize_handling = try(sqli_match_statement.value.field_to_match.oversize_handling, "NO_MATCH")
                                }
                              }
                              dynamic "single_header" {
                                for_each = try(sqli_match_statement.value.field_to_match.type, "") == "SINGLE_HEADER" ? [1] : []
                                content {
                                  name = lower(sqli_match_statement.value.field_to_match.name)
                                }
                              }
                              dynamic "single_query_argument" {
                                for_each = try(sqli_match_statement.value.field_to_match.type, "") == "SINGLE_QUERY_ARGUMENT" ? [1] : []
                                content {
                                  name = lower(sqli_match_statement.value.field_to_match.name)
                                }
                              }
                            }
                            dynamic "text_transformation" {
                              for_each = try(sqli_match_statement.value.text_transformations, [{ priority = 0, type = "NONE" }])
                              content {
                                priority = text_transformation.value.priority
                                type     = text_transformation.value.type
                              }
                            }
                          }
                        }
                        dynamic "xss_match_statement" {
                          for_each = try(stmt_l1.value.xss_match, null) != null ? [stmt_l1.value.xss_match] : []
                          content {
                            field_to_match {
                              dynamic "uri_path" {
                                for_each = try(xss_match_statement.value.field_to_match.type, "") == "URI_PATH" ? [1] : []
                                content {}
                              }
                              dynamic "query_string" {
                                for_each = try(xss_match_statement.value.field_to_match.type, "") == "QUERY_STRING" ? [1] : []
                                content {}
                              }
                              dynamic "method" {
                                for_each = try(xss_match_statement.value.field_to_match.type, "") == "METHOD" ? [1] : []
                                content {}
                              }
                              dynamic "all_query_arguments" {
                                for_each = try(xss_match_statement.value.field_to_match.type, "") == "ALL_QUERY_ARGUMENTS" ? [1] : []
                                content {}
                              }
                              dynamic "body" {
                                for_each = try(xss_match_statement.value.field_to_match.type, "") == "BODY" ? [1] : []
                                content {
                                  oversize_handling = try(xss_match_statement.value.field_to_match.oversize_handling, "NO_MATCH")
                                }
                              }
                              dynamic "single_header" {
                                for_each = try(xss_match_statement.value.field_to_match.type, "") == "SINGLE_HEADER" ? [1] : []
                                content {
                                  name = lower(xss_match_statement.value.field_to_match.name)
                                }
                              }
                              dynamic "single_query_argument" {
                                for_each = try(xss_match_statement.value.field_to_match.type, "") == "SINGLE_QUERY_ARGUMENT" ? [1] : []
                                content {
                                  name = lower(xss_match_statement.value.field_to_match.name)
                                }
                              }
                            }
                            dynamic "text_transformation" {
                              for_each = try(xss_match_statement.value.text_transformations, [{ priority = 0, type = "NONE" }])
                              content {
                                priority = text_transformation.value.priority
                                type     = text_transformation.value.type
                              }
                            }
                          }
                        }
                        dynamic "regex_match_statement" {
                          for_each = try(stmt_l1.value.regex_match, null) != null ? [stmt_l1.value.regex_match] : []
                          content {
                            regex_string = regex_match_statement.value.regex_string
                            field_to_match {
                              dynamic "uri_path" {
                                for_each = try(regex_match_statement.value.field_to_match.type, "") == "URI_PATH" ? [1] : []
                                content {}
                              }
                              dynamic "query_string" {
                                for_each = try(regex_match_statement.value.field_to_match.type, "") == "QUERY_STRING" ? [1] : []
                                content {}
                              }
                              dynamic "method" {
                                for_each = try(regex_match_statement.value.field_to_match.type, "") == "METHOD" ? [1] : []
                                content {}
                              }
                              dynamic "all_query_arguments" {
                                for_each = try(regex_match_statement.value.field_to_match.type, "") == "ALL_QUERY_ARGUMENTS" ? [1] : []
                                content {}
                              }
                              dynamic "body" {
                                for_each = try(regex_match_statement.value.field_to_match.type, "") == "BODY" ? [1] : []
                                content {
                                  oversize_handling = try(regex_match_statement.value.field_to_match.oversize_handling, "NO_MATCH")
                                }
                              }
                              dynamic "single_header" {
                                for_each = try(regex_match_statement.value.field_to_match.type, "") == "SINGLE_HEADER" ? [1] : []
                                content {
                                  name = lower(regex_match_statement.value.field_to_match.name)
                                }
                              }
                              dynamic "single_query_argument" {
                                for_each = try(regex_match_statement.value.field_to_match.type, "") == "SINGLE_QUERY_ARGUMENT" ? [1] : []
                                content {
                                  name = lower(regex_match_statement.value.field_to_match.name)
                                }
                              }
                            }
                            dynamic "text_transformation" {
                              for_each = try(regex_match_statement.value.text_transformations, [{ priority = 0, type = "NONE" }])
                              content {
                                priority = text_transformation.value.priority
                                type     = text_transformation.value.type
                              }
                            }
                          }
                        }
                        dynamic "regex_pattern_set_reference_statement" {
                          for_each = try(stmt_l1.value.regex_pattern_set_reference, null) != null ? [stmt_l1.value.regex_pattern_set_reference] : []
                          content {
                            arn = try(regex_pattern_set_reference_statement.value.ref, null) != null ? aws_wafv2_regex_pattern_set.this[regex_pattern_set_reference_statement.value.ref].arn : regex_pattern_set_reference_statement.value.arn
                            field_to_match {
                              dynamic "uri_path" {
                                for_each = try(regex_pattern_set_reference_statement.value.field_to_match.type, "") == "URI_PATH" ? [1] : []
                                content {}
                              }
                              dynamic "query_string" {
                                for_each = try(regex_pattern_set_reference_statement.value.field_to_match.type, "") == "QUERY_STRING" ? [1] : []
                                content {}
                              }
                              dynamic "method" {
                                for_each = try(regex_pattern_set_reference_statement.value.field_to_match.type, "") == "METHOD" ? [1] : []
                                content {}
                              }
                              dynamic "all_query_arguments" {
                                for_each = try(regex_pattern_set_reference_statement.value.field_to_match.type, "") == "ALL_QUERY_ARGUMENTS" ? [1] : []
                                content {}
                              }
                              dynamic "body" {
                                for_each = try(regex_pattern_set_reference_statement.value.field_to_match.type, "") == "BODY" ? [1] : []
                                content {
                                  oversize_handling = try(regex_pattern_set_reference_statement.value.field_to_match.oversize_handling, "NO_MATCH")
                                }
                              }
                              dynamic "single_header" {
                                for_each = try(regex_pattern_set_reference_statement.value.field_to_match.type, "") == "SINGLE_HEADER" ? [1] : []
                                content {
                                  name = lower(regex_pattern_set_reference_statement.value.field_to_match.name)
                                }
                              }
                              dynamic "single_query_argument" {
                                for_each = try(regex_pattern_set_reference_statement.value.field_to_match.type, "") == "SINGLE_QUERY_ARGUMENT" ? [1] : []
                                content {
                                  name = lower(regex_pattern_set_reference_statement.value.field_to_match.name)
                                }
                              }
                            }
                            dynamic "text_transformation" {
                              for_each = try(regex_pattern_set_reference_statement.value.text_transformations, [{ priority = 0, type = "NONE" }])
                              content {
                                priority = text_transformation.value.priority
                                type     = text_transformation.value.type
                              }
                            }
                          }
                        }

                        ##
                        # SCOPE DOWN > AND > NOT (logical level 2 of 2)
                        ##
                        dynamic "not_statement" {
                          for_each = try(stmt_l1.value.not_statement, null) != null ? [stmt_l1.value.not_statement] : []
                          iterator = not_l2
                          content {
                            statement {
                              dynamic "ip_set_reference_statement" {
                                for_each = try(not_l2.value.ip_set_reference, null) != null ? [not_l2.value.ip_set_reference] : []
                                content {
                                  arn = try(ip_set_reference_statement.value.ref, null) != null ? aws_wafv2_ip_set.this[ip_set_reference_statement.value.ref].arn : ip_set_reference_statement.value.arn
                                  dynamic "ip_set_forwarded_ip_config" {
                                    for_each = try(ip_set_reference_statement.value.forwarded_ip_config, null) != null ? [ip_set_reference_statement.value.forwarded_ip_config] : []
                                    content {
                                      fallback_behavior = ip_set_forwarded_ip_config.value.fallback_behavior
                                      header_name       = ip_set_forwarded_ip_config.value.header_name
                                      position          = ip_set_forwarded_ip_config.value.position
                                    }
                                  }
                                }
                              }
                              dynamic "geo_match_statement" {
                                for_each = try(not_l2.value.geo_match, null) != null ? [not_l2.value.geo_match] : []
                                content {
                                  country_codes = geo_match_statement.value.country_codes
                                  dynamic "forwarded_ip_config" {
                                    for_each = try(geo_match_statement.value.forwarded_ip_config, null) != null ? [geo_match_statement.value.forwarded_ip_config] : []
                                    content {
                                      fallback_behavior = forwarded_ip_config.value.fallback_behavior
                                      header_name       = forwarded_ip_config.value.header_name
                                    }
                                  }
                                }
                              }
                              dynamic "label_match_statement" {
                                for_each = try(not_l2.value.label_match, null) != null ? [not_l2.value.label_match] : []
                                content {
                                  scope = label_match_statement.value.scope
                                  key   = label_match_statement.value.key
                                }
                              }
                              dynamic "asn_match_statement" {
                                for_each = try(not_l2.value.asn_match, null) != null ? [not_l2.value.asn_match] : []
                                content {
                                  asn_list = asn_match_statement.value.asn_list
                                  dynamic "forwarded_ip_config" {
                                    for_each = try(asn_match_statement.value.forwarded_ip_config, null) != null ? [asn_match_statement.value.forwarded_ip_config] : []
                                    content {
                                      fallback_behavior = forwarded_ip_config.value.fallback_behavior
                                      header_name       = forwarded_ip_config.value.header_name
                                    }
                                  }
                                }
                              }
                              dynamic "byte_match_statement" {
                                for_each = try(not_l2.value.byte_match, null) != null ? [not_l2.value.byte_match] : []
                                content {
                                  search_string         = byte_match_statement.value.search_string
                                  positional_constraint = byte_match_statement.value.positional_constraint
                                  field_to_match {
                                    dynamic "uri_path" {
                                      for_each = try(byte_match_statement.value.field_to_match.type, "") == "URI_PATH" ? [1] : []
                                      content {}
                                    }
                                    dynamic "query_string" {
                                      for_each = try(byte_match_statement.value.field_to_match.type, "") == "QUERY_STRING" ? [1] : []
                                      content {}
                                    }
                                    dynamic "method" {
                                      for_each = try(byte_match_statement.value.field_to_match.type, "") == "METHOD" ? [1] : []
                                      content {}
                                    }
                                    dynamic "all_query_arguments" {
                                      for_each = try(byte_match_statement.value.field_to_match.type, "") == "ALL_QUERY_ARGUMENTS" ? [1] : []
                                      content {}
                                    }
                                    dynamic "body" {
                                      for_each = try(byte_match_statement.value.field_to_match.type, "") == "BODY" ? [1] : []
                                      content {
                                        oversize_handling = try(byte_match_statement.value.field_to_match.oversize_handling, "NO_MATCH")
                                      }
                                    }
                                    dynamic "single_header" {
                                      for_each = try(byte_match_statement.value.field_to_match.type, "") == "SINGLE_HEADER" ? [1] : []
                                      content {
                                        name = lower(byte_match_statement.value.field_to_match.name)
                                      }
                                    }
                                    dynamic "single_query_argument" {
                                      for_each = try(byte_match_statement.value.field_to_match.type, "") == "SINGLE_QUERY_ARGUMENT" ? [1] : []
                                      content {
                                        name = lower(byte_match_statement.value.field_to_match.name)
                                      }
                                    }
                                  }
                                  dynamic "text_transformation" {
                                    for_each = try(byte_match_statement.value.text_transformations, [{ priority = 0, type = "NONE" }])
                                    content {
                                      priority = text_transformation.value.priority
                                      type     = text_transformation.value.type
                                    }
                                  }
                                }
                              }
                              dynamic "size_constraint_statement" {
                                for_each = try(not_l2.value.size_constraint, null) != null ? [not_l2.value.size_constraint] : []
                                content {
                                  comparison_operator = size_constraint_statement.value.comparison_operator
                                  size                = size_constraint_statement.value.size
                                  field_to_match {
                                    dynamic "uri_path" {
                                      for_each = try(size_constraint_statement.value.field_to_match.type, "") == "URI_PATH" ? [1] : []
                                      content {}
                                    }
                                    dynamic "query_string" {
                                      for_each = try(size_constraint_statement.value.field_to_match.type, "") == "QUERY_STRING" ? [1] : []
                                      content {}
                                    }
                                    dynamic "method" {
                                      for_each = try(size_constraint_statement.value.field_to_match.type, "") == "METHOD" ? [1] : []
                                      content {}
                                    }
                                    dynamic "all_query_arguments" {
                                      for_each = try(size_constraint_statement.value.field_to_match.type, "") == "ALL_QUERY_ARGUMENTS" ? [1] : []
                                      content {}
                                    }
                                    dynamic "body" {
                                      for_each = try(size_constraint_statement.value.field_to_match.type, "") == "BODY" ? [1] : []
                                      content {
                                        oversize_handling = try(size_constraint_statement.value.field_to_match.oversize_handling, "NO_MATCH")
                                      }
                                    }
                                    dynamic "single_header" {
                                      for_each = try(size_constraint_statement.value.field_to_match.type, "") == "SINGLE_HEADER" ? [1] : []
                                      content {
                                        name = lower(size_constraint_statement.value.field_to_match.name)
                                      }
                                    }
                                    dynamic "single_query_argument" {
                                      for_each = try(size_constraint_statement.value.field_to_match.type, "") == "SINGLE_QUERY_ARGUMENT" ? [1] : []
                                      content {
                                        name = lower(size_constraint_statement.value.field_to_match.name)
                                      }
                                    }
                                  }
                                  dynamic "text_transformation" {
                                    for_each = try(size_constraint_statement.value.text_transformations, [{ priority = 0, type = "NONE" }])
                                    content {
                                      priority = text_transformation.value.priority
                                      type     = text_transformation.value.type
                                    }
                                  }
                                }
                              }
                              dynamic "sqli_match_statement" {
                                for_each = try(not_l2.value.sqli_match, null) != null ? [not_l2.value.sqli_match] : []
                                content {
                                  sensitivity_level = try(sqli_match_statement.value.sensitivity_level, "LOW")
                                  field_to_match {
                                    dynamic "uri_path" {
                                      for_each = try(sqli_match_statement.value.field_to_match.type, "") == "URI_PATH" ? [1] : []
                                      content {}
                                    }
                                    dynamic "query_string" {
                                      for_each = try(sqli_match_statement.value.field_to_match.type, "") == "QUERY_STRING" ? [1] : []
                                      content {}
                                    }
                                    dynamic "method" {
                                      for_each = try(sqli_match_statement.value.field_to_match.type, "") == "METHOD" ? [1] : []
                                      content {}
                                    }
                                    dynamic "all_query_arguments" {
                                      for_each = try(sqli_match_statement.value.field_to_match.type, "") == "ALL_QUERY_ARGUMENTS" ? [1] : []
                                      content {}
                                    }
                                    dynamic "body" {
                                      for_each = try(sqli_match_statement.value.field_to_match.type, "") == "BODY" ? [1] : []
                                      content {
                                        oversize_handling = try(sqli_match_statement.value.field_to_match.oversize_handling, "NO_MATCH")
                                      }
                                    }
                                    dynamic "single_header" {
                                      for_each = try(sqli_match_statement.value.field_to_match.type, "") == "SINGLE_HEADER" ? [1] : []
                                      content {
                                        name = lower(sqli_match_statement.value.field_to_match.name)
                                      }
                                    }
                                    dynamic "single_query_argument" {
                                      for_each = try(sqli_match_statement.value.field_to_match.type, "") == "SINGLE_QUERY_ARGUMENT" ? [1] : []
                                      content {
                                        name = lower(sqli_match_statement.value.field_to_match.name)
                                      }
                                    }
                                  }
                                  dynamic "text_transformation" {
                                    for_each = try(sqli_match_statement.value.text_transformations, [{ priority = 0, type = "NONE" }])
                                    content {
                                      priority = text_transformation.value.priority
                                      type     = text_transformation.value.type
                                    }
                                  }
                                }
                              }
                              dynamic "xss_match_statement" {
                                for_each = try(not_l2.value.xss_match, null) != null ? [not_l2.value.xss_match] : []
                                content {
                                  field_to_match {
                                    dynamic "uri_path" {
                                      for_each = try(xss_match_statement.value.field_to_match.type, "") == "URI_PATH" ? [1] : []
                                      content {}
                                    }
                                    dynamic "query_string" {
                                      for_each = try(xss_match_statement.value.field_to_match.type, "") == "QUERY_STRING" ? [1] : []
                                      content {}
                                    }
                                    dynamic "method" {
                                      for_each = try(xss_match_statement.value.field_to_match.type, "") == "METHOD" ? [1] : []
                                      content {}
                                    }
                                    dynamic "all_query_arguments" {
                                      for_each = try(xss_match_statement.value.field_to_match.type, "") == "ALL_QUERY_ARGUMENTS" ? [1] : []
                                      content {}
                                    }
                                    dynamic "body" {
                                      for_each = try(xss_match_statement.value.field_to_match.type, "") == "BODY" ? [1] : []
                                      content {
                                        oversize_handling = try(xss_match_statement.value.field_to_match.oversize_handling, "NO_MATCH")
                                      }
                                    }
                                    dynamic "single_header" {
                                      for_each = try(xss_match_statement.value.field_to_match.type, "") == "SINGLE_HEADER" ? [1] : []
                                      content {
                                        name = lower(xss_match_statement.value.field_to_match.name)
                                      }
                                    }
                                    dynamic "single_query_argument" {
                                      for_each = try(xss_match_statement.value.field_to_match.type, "") == "SINGLE_QUERY_ARGUMENT" ? [1] : []
                                      content {
                                        name = lower(xss_match_statement.value.field_to_match.name)
                                      }
                                    }
                                  }
                                  dynamic "text_transformation" {
                                    for_each = try(xss_match_statement.value.text_transformations, [{ priority = 0, type = "NONE" }])
                                    content {
                                      priority = text_transformation.value.priority
                                      type     = text_transformation.value.type
                                    }
                                  }
                                }
                              }
                              dynamic "regex_match_statement" {
                                for_each = try(not_l2.value.regex_match, null) != null ? [not_l2.value.regex_match] : []
                                content {
                                  regex_string = regex_match_statement.value.regex_string
                                  field_to_match {
                                    dynamic "uri_path" {
                                      for_each = try(regex_match_statement.value.field_to_match.type, "") == "URI_PATH" ? [1] : []
                                      content {}
                                    }
                                    dynamic "query_string" {
                                      for_each = try(regex_match_statement.value.field_to_match.type, "") == "QUERY_STRING" ? [1] : []
                                      content {}
                                    }
                                    dynamic "method" {
                                      for_each = try(regex_match_statement.value.field_to_match.type, "") == "METHOD" ? [1] : []
                                      content {}
                                    }
                                    dynamic "all_query_arguments" {
                                      for_each = try(regex_match_statement.value.field_to_match.type, "") == "ALL_QUERY_ARGUMENTS" ? [1] : []
                                      content {}
                                    }
                                    dynamic "body" {
                                      for_each = try(regex_match_statement.value.field_to_match.type, "") == "BODY" ? [1] : []
                                      content {
                                        oversize_handling = try(regex_match_statement.value.field_to_match.oversize_handling, "NO_MATCH")
                                      }
                                    }
                                    dynamic "single_header" {
                                      for_each = try(regex_match_statement.value.field_to_match.type, "") == "SINGLE_HEADER" ? [1] : []
                                      content {
                                        name = lower(regex_match_statement.value.field_to_match.name)
                                      }
                                    }
                                    dynamic "single_query_argument" {
                                      for_each = try(regex_match_statement.value.field_to_match.type, "") == "SINGLE_QUERY_ARGUMENT" ? [1] : []
                                      content {
                                        name = lower(regex_match_statement.value.field_to_match.name)
                                      }
                                    }
                                  }
                                  dynamic "text_transformation" {
                                    for_each = try(regex_match_statement.value.text_transformations, [{ priority = 0, type = "NONE" }])
                                    content {
                                      priority = text_transformation.value.priority
                                      type     = text_transformation.value.type
                                    }
                                  }
                                }
                              }
                              dynamic "regex_pattern_set_reference_statement" {
                                for_each = try(not_l2.value.regex_pattern_set_reference, null) != null ? [not_l2.value.regex_pattern_set_reference] : []
                                content {
                                  arn = try(regex_pattern_set_reference_statement.value.ref, null) != null ? aws_wafv2_regex_pattern_set.this[regex_pattern_set_reference_statement.value.ref].arn : regex_pattern_set_reference_statement.value.arn
                                  field_to_match {
                                    dynamic "uri_path" {
                                      for_each = try(regex_pattern_set_reference_statement.value.field_to_match.type, "") == "URI_PATH" ? [1] : []
                                      content {}
                                    }
                                    dynamic "query_string" {
                                      for_each = try(regex_pattern_set_reference_statement.value.field_to_match.type, "") == "QUERY_STRING" ? [1] : []
                                      content {}
                                    }
                                    dynamic "method" {
                                      for_each = try(regex_pattern_set_reference_statement.value.field_to_match.type, "") == "METHOD" ? [1] : []
                                      content {}
                                    }
                                    dynamic "all_query_arguments" {
                                      for_each = try(regex_pattern_set_reference_statement.value.field_to_match.type, "") == "ALL_QUERY_ARGUMENTS" ? [1] : []
                                      content {}
                                    }
                                    dynamic "body" {
                                      for_each = try(regex_pattern_set_reference_statement.value.field_to_match.type, "") == "BODY" ? [1] : []
                                      content {
                                        oversize_handling = try(regex_pattern_set_reference_statement.value.field_to_match.oversize_handling, "NO_MATCH")
                                      }
                                    }
                                    dynamic "single_header" {
                                      for_each = try(regex_pattern_set_reference_statement.value.field_to_match.type, "") == "SINGLE_HEADER" ? [1] : []
                                      content {
                                        name = lower(regex_pattern_set_reference_statement.value.field_to_match.name)
                                      }
                                    }
                                    dynamic "single_query_argument" {
                                      for_each = try(regex_pattern_set_reference_statement.value.field_to_match.type, "") == "SINGLE_QUERY_ARGUMENT" ? [1] : []
                                      content {
                                        name = lower(regex_pattern_set_reference_statement.value.field_to_match.name)
                                      }
                                    }
                                  }
                                  dynamic "text_transformation" {
                                    for_each = try(regex_pattern_set_reference_statement.value.text_transformations, [{ priority = 0, type = "NONE" }])
                                    content {
                                      priority = text_transformation.value.priority
                                      type     = text_transformation.value.type
                                    }
                                  }
                                }
                              }
                            }
                          }
                        }

                        ##
                        # SCOPE DOWN > AND > OR (logical level 2 of 2)
                        ##
                        dynamic "or_statement" {
                          for_each = try(stmt_l1.value.or_statement, null) != null ? [stmt_l1.value.or_statement] : []
                          iterator = or_l2
                          content {
                            dynamic "statement" {
                              for_each = or_l2.value.statements
                              iterator = stmt_l2
                              content {
                                dynamic "ip_set_reference_statement" {
                                  for_each = try(stmt_l2.value.ip_set_reference, null) != null ? [stmt_l2.value.ip_set_reference] : []
                                  content {
                                    arn = try(ip_set_reference_statement.value.ref, null) != null ? aws_wafv2_ip_set.this[ip_set_reference_statement.value.ref].arn : ip_set_reference_statement.value.arn
                                    dynamic "ip_set_forwarded_ip_config" {
                                      for_each = try(ip_set_reference_statement.value.forwarded_ip_config, null) != null ? [ip_set_reference_statement.value.forwarded_ip_config] : []
                                      content {
                                        fallback_behavior = ip_set_forwarded_ip_config.value.fallback_behavior
                                        header_name       = ip_set_forwarded_ip_config.value.header_name
                                        position          = ip_set_forwarded_ip_config.value.position
                                      }
                                    }
                                  }
                                }
                                dynamic "geo_match_statement" {
                                  for_each = try(stmt_l2.value.geo_match, null) != null ? [stmt_l2.value.geo_match] : []
                                  content {
                                    country_codes = geo_match_statement.value.country_codes
                                    dynamic "forwarded_ip_config" {
                                      for_each = try(geo_match_statement.value.forwarded_ip_config, null) != null ? [geo_match_statement.value.forwarded_ip_config] : []
                                      content {
                                        fallback_behavior = forwarded_ip_config.value.fallback_behavior
                                        header_name       = forwarded_ip_config.value.header_name
                                      }
                                    }
                                  }
                                }
                                dynamic "label_match_statement" {
                                  for_each = try(stmt_l2.value.label_match, null) != null ? [stmt_l2.value.label_match] : []
                                  content {
                                    scope = label_match_statement.value.scope
                                    key   = label_match_statement.value.key
                                  }
                                }
                                dynamic "asn_match_statement" {
                                  for_each = try(stmt_l2.value.asn_match, null) != null ? [stmt_l2.value.asn_match] : []
                                  content {
                                    asn_list = asn_match_statement.value.asn_list
                                    dynamic "forwarded_ip_config" {
                                      for_each = try(asn_match_statement.value.forwarded_ip_config, null) != null ? [asn_match_statement.value.forwarded_ip_config] : []
                                      content {
                                        fallback_behavior = forwarded_ip_config.value.fallback_behavior
                                        header_name       = forwarded_ip_config.value.header_name
                                      }
                                    }
                                  }
                                }
                                dynamic "byte_match_statement" {
                                  for_each = try(stmt_l2.value.byte_match, null) != null ? [stmt_l2.value.byte_match] : []
                                  content {
                                    search_string         = byte_match_statement.value.search_string
                                    positional_constraint = byte_match_statement.value.positional_constraint
                                    field_to_match {
                                      dynamic "uri_path" {
                                        for_each = try(byte_match_statement.value.field_to_match.type, "") == "URI_PATH" ? [1] : []
                                        content {}
                                      }
                                      dynamic "query_string" {
                                        for_each = try(byte_match_statement.value.field_to_match.type, "") == "QUERY_STRING" ? [1] : []
                                        content {}
                                      }
                                      dynamic "method" {
                                        for_each = try(byte_match_statement.value.field_to_match.type, "") == "METHOD" ? [1] : []
                                        content {}
                                      }
                                      dynamic "all_query_arguments" {
                                        for_each = try(byte_match_statement.value.field_to_match.type, "") == "ALL_QUERY_ARGUMENTS" ? [1] : []
                                        content {}
                                      }
                                      dynamic "body" {
                                        for_each = try(byte_match_statement.value.field_to_match.type, "") == "BODY" ? [1] : []
                                        content {
                                          oversize_handling = try(byte_match_statement.value.field_to_match.oversize_handling, "NO_MATCH")
                                        }
                                      }
                                      dynamic "single_header" {
                                        for_each = try(byte_match_statement.value.field_to_match.type, "") == "SINGLE_HEADER" ? [1] : []
                                        content {
                                          name = lower(byte_match_statement.value.field_to_match.name)
                                        }
                                      }
                                      dynamic "single_query_argument" {
                                        for_each = try(byte_match_statement.value.field_to_match.type, "") == "SINGLE_QUERY_ARGUMENT" ? [1] : []
                                        content {
                                          name = lower(byte_match_statement.value.field_to_match.name)
                                        }
                                      }
                                    }
                                    dynamic "text_transformation" {
                                      for_each = try(byte_match_statement.value.text_transformations, [{ priority = 0, type = "NONE" }])
                                      content {
                                        priority = text_transformation.value.priority
                                        type     = text_transformation.value.type
                                      }
                                    }
                                  }
                                }
                                dynamic "size_constraint_statement" {
                                  for_each = try(stmt_l2.value.size_constraint, null) != null ? [stmt_l2.value.size_constraint] : []
                                  content {
                                    comparison_operator = size_constraint_statement.value.comparison_operator
                                    size                = size_constraint_statement.value.size
                                    field_to_match {
                                      dynamic "uri_path" {
                                        for_each = try(size_constraint_statement.value.field_to_match.type, "") == "URI_PATH" ? [1] : []
                                        content {}
                                      }
                                      dynamic "query_string" {
                                        for_each = try(size_constraint_statement.value.field_to_match.type, "") == "QUERY_STRING" ? [1] : []
                                        content {}
                                      }
                                      dynamic "method" {
                                        for_each = try(size_constraint_statement.value.field_to_match.type, "") == "METHOD" ? [1] : []
                                        content {}
                                      }
                                      dynamic "all_query_arguments" {
                                        for_each = try(size_constraint_statement.value.field_to_match.type, "") == "ALL_QUERY_ARGUMENTS" ? [1] : []
                                        content {}
                                      }
                                      dynamic "body" {
                                        for_each = try(size_constraint_statement.value.field_to_match.type, "") == "BODY" ? [1] : []
                                        content {
                                          oversize_handling = try(size_constraint_statement.value.field_to_match.oversize_handling, "NO_MATCH")
                                        }
                                      }
                                      dynamic "single_header" {
                                        for_each = try(size_constraint_statement.value.field_to_match.type, "") == "SINGLE_HEADER" ? [1] : []
                                        content {
                                          name = lower(size_constraint_statement.value.field_to_match.name)
                                        }
                                      }
                                      dynamic "single_query_argument" {
                                        for_each = try(size_constraint_statement.value.field_to_match.type, "") == "SINGLE_QUERY_ARGUMENT" ? [1] : []
                                        content {
                                          name = lower(size_constraint_statement.value.field_to_match.name)
                                        }
                                      }
                                    }
                                    dynamic "text_transformation" {
                                      for_each = try(size_constraint_statement.value.text_transformations, [{ priority = 0, type = "NONE" }])
                                      content {
                                        priority = text_transformation.value.priority
                                        type     = text_transformation.value.type
                                      }
                                    }
                                  }
                                }
                                dynamic "sqli_match_statement" {
                                  for_each = try(stmt_l2.value.sqli_match, null) != null ? [stmt_l2.value.sqli_match] : []
                                  content {
                                    sensitivity_level = try(sqli_match_statement.value.sensitivity_level, "LOW")
                                    field_to_match {
                                      dynamic "uri_path" {
                                        for_each = try(sqli_match_statement.value.field_to_match.type, "") == "URI_PATH" ? [1] : []
                                        content {}
                                      }
                                      dynamic "query_string" {
                                        for_each = try(sqli_match_statement.value.field_to_match.type, "") == "QUERY_STRING" ? [1] : []
                                        content {}
                                      }
                                      dynamic "method" {
                                        for_each = try(sqli_match_statement.value.field_to_match.type, "") == "METHOD" ? [1] : []
                                        content {}
                                      }
                                      dynamic "all_query_arguments" {
                                        for_each = try(sqli_match_statement.value.field_to_match.type, "") == "ALL_QUERY_ARGUMENTS" ? [1] : []
                                        content {}
                                      }
                                      dynamic "body" {
                                        for_each = try(sqli_match_statement.value.field_to_match.type, "") == "BODY" ? [1] : []
                                        content {
                                          oversize_handling = try(sqli_match_statement.value.field_to_match.oversize_handling, "NO_MATCH")
                                        }
                                      }
                                      dynamic "single_header" {
                                        for_each = try(sqli_match_statement.value.field_to_match.type, "") == "SINGLE_HEADER" ? [1] : []
                                        content {
                                          name = lower(sqli_match_statement.value.field_to_match.name)
                                        }
                                      }
                                      dynamic "single_query_argument" {
                                        for_each = try(sqli_match_statement.value.field_to_match.type, "") == "SINGLE_QUERY_ARGUMENT" ? [1] : []
                                        content {
                                          name = lower(sqli_match_statement.value.field_to_match.name)
                                        }
                                      }
                                    }
                                    dynamic "text_transformation" {
                                      for_each = try(sqli_match_statement.value.text_transformations, [{ priority = 0, type = "NONE" }])
                                      content {
                                        priority = text_transformation.value.priority
                                        type     = text_transformation.value.type
                                      }
                                    }
                                  }
                                }
                                dynamic "xss_match_statement" {
                                  for_each = try(stmt_l2.value.xss_match, null) != null ? [stmt_l2.value.xss_match] : []
                                  content {
                                    field_to_match {
                                      dynamic "uri_path" {
                                        for_each = try(xss_match_statement.value.field_to_match.type, "") == "URI_PATH" ? [1] : []
                                        content {}
                                      }
                                      dynamic "query_string" {
                                        for_each = try(xss_match_statement.value.field_to_match.type, "") == "QUERY_STRING" ? [1] : []
                                        content {}
                                      }
                                      dynamic "method" {
                                        for_each = try(xss_match_statement.value.field_to_match.type, "") == "METHOD" ? [1] : []
                                        content {}
                                      }
                                      dynamic "all_query_arguments" {
                                        for_each = try(xss_match_statement.value.field_to_match.type, "") == "ALL_QUERY_ARGUMENTS" ? [1] : []
                                        content {}
                                      }
                                      dynamic "body" {
                                        for_each = try(xss_match_statement.value.field_to_match.type, "") == "BODY" ? [1] : []
                                        content {
                                          oversize_handling = try(xss_match_statement.value.field_to_match.oversize_handling, "NO_MATCH")
                                        }
                                      }
                                      dynamic "single_header" {
                                        for_each = try(xss_match_statement.value.field_to_match.type, "") == "SINGLE_HEADER" ? [1] : []
                                        content {
                                          name = lower(xss_match_statement.value.field_to_match.name)
                                        }
                                      }
                                      dynamic "single_query_argument" {
                                        for_each = try(xss_match_statement.value.field_to_match.type, "") == "SINGLE_QUERY_ARGUMENT" ? [1] : []
                                        content {
                                          name = lower(xss_match_statement.value.field_to_match.name)
                                        }
                                      }
                                    }
                                    dynamic "text_transformation" {
                                      for_each = try(xss_match_statement.value.text_transformations, [{ priority = 0, type = "NONE" }])
                                      content {
                                        priority = text_transformation.value.priority
                                        type     = text_transformation.value.type
                                      }
                                    }
                                  }
                                }
                                dynamic "regex_match_statement" {
                                  for_each = try(stmt_l2.value.regex_match, null) != null ? [stmt_l2.value.regex_match] : []
                                  content {
                                    regex_string = regex_match_statement.value.regex_string
                                    field_to_match {
                                      dynamic "uri_path" {
                                        for_each = try(regex_match_statement.value.field_to_match.type, "") == "URI_PATH" ? [1] : []
                                        content {}
                                      }
                                      dynamic "query_string" {
                                        for_each = try(regex_match_statement.value.field_to_match.type, "") == "QUERY_STRING" ? [1] : []
                                        content {}
                                      }
                                      dynamic "method" {
                                        for_each = try(regex_match_statement.value.field_to_match.type, "") == "METHOD" ? [1] : []
                                        content {}
                                      }
                                      dynamic "all_query_arguments" {
                                        for_each = try(regex_match_statement.value.field_to_match.type, "") == "ALL_QUERY_ARGUMENTS" ? [1] : []
                                        content {}
                                      }
                                      dynamic "body" {
                                        for_each = try(regex_match_statement.value.field_to_match.type, "") == "BODY" ? [1] : []
                                        content {
                                          oversize_handling = try(regex_match_statement.value.field_to_match.oversize_handling, "NO_MATCH")
                                        }
                                      }
                                      dynamic "single_header" {
                                        for_each = try(regex_match_statement.value.field_to_match.type, "") == "SINGLE_HEADER" ? [1] : []
                                        content {
                                          name = lower(regex_match_statement.value.field_to_match.name)
                                        }
                                      }
                                      dynamic "single_query_argument" {
                                        for_each = try(regex_match_statement.value.field_to_match.type, "") == "SINGLE_QUERY_ARGUMENT" ? [1] : []
                                        content {
                                          name = lower(regex_match_statement.value.field_to_match.name)
                                        }
                                      }
                                    }
                                    dynamic "text_transformation" {
                                      for_each = try(regex_match_statement.value.text_transformations, [{ priority = 0, type = "NONE" }])
                                      content {
                                        priority = text_transformation.value.priority
                                        type     = text_transformation.value.type
                                      }
                                    }
                                  }
                                }
                                dynamic "regex_pattern_set_reference_statement" {
                                  for_each = try(stmt_l2.value.regex_pattern_set_reference, null) != null ? [stmt_l2.value.regex_pattern_set_reference] : []
                                  content {
                                    arn = try(regex_pattern_set_reference_statement.value.ref, null) != null ? aws_wafv2_regex_pattern_set.this[regex_pattern_set_reference_statement.value.ref].arn : regex_pattern_set_reference_statement.value.arn
                                    field_to_match {
                                      dynamic "uri_path" {
                                        for_each = try(regex_pattern_set_reference_statement.value.field_to_match.type, "") == "URI_PATH" ? [1] : []
                                        content {}
                                      }
                                      dynamic "query_string" {
                                        for_each = try(regex_pattern_set_reference_statement.value.field_to_match.type, "") == "QUERY_STRING" ? [1] : []
                                        content {}
                                      }
                                      dynamic "method" {
                                        for_each = try(regex_pattern_set_reference_statement.value.field_to_match.type, "") == "METHOD" ? [1] : []
                                        content {}
                                      }
                                      dynamic "all_query_arguments" {
                                        for_each = try(regex_pattern_set_reference_statement.value.field_to_match.type, "") == "ALL_QUERY_ARGUMENTS" ? [1] : []
                                        content {}
                                      }
                                      dynamic "body" {
                                        for_each = try(regex_pattern_set_reference_statement.value.field_to_match.type, "") == "BODY" ? [1] : []
                                        content {
                                          oversize_handling = try(regex_pattern_set_reference_statement.value.field_to_match.oversize_handling, "NO_MATCH")
                                        }
                                      }
                                      dynamic "single_header" {
                                        for_each = try(regex_pattern_set_reference_statement.value.field_to_match.type, "") == "SINGLE_HEADER" ? [1] : []
                                        content {
                                          name = lower(regex_pattern_set_reference_statement.value.field_to_match.name)
                                        }
                                      }
                                      dynamic "single_query_argument" {
                                        for_each = try(regex_pattern_set_reference_statement.value.field_to_match.type, "") == "SINGLE_QUERY_ARGUMENT" ? [1] : []
                                        content {
                                          name = lower(regex_pattern_set_reference_statement.value.field_to_match.name)
                                        }
                                      }
                                    }
                                    dynamic "text_transformation" {
                                      for_each = try(regex_pattern_set_reference_statement.value.text_transformations, [{ priority = 0, type = "NONE" }])
                                      content {
                                        priority = text_transformation.value.priority
                                        type     = text_transformation.value.type
                                      }
                                    }
                                  }
                                }
                              }
                            }
                          }
                        }
                      }
                    }
                  }
                }

                ##
                # SCOPE DOWN > OR (logical level 1 of 2)
                ##
                dynamic "or_statement" {
                  for_each = try(scope_down_statement.value.or_statement, null) != null ? [scope_down_statement.value.or_statement] : []
                  iterator = or_l1
                  content {
                    dynamic "statement" {
                      for_each = or_l1.value.statements
                      iterator = stmt_l1
                      content {
                        dynamic "ip_set_reference_statement" {
                          for_each = try(stmt_l1.value.ip_set_reference, null) != null ? [stmt_l1.value.ip_set_reference] : []
                          content {
                            arn = try(ip_set_reference_statement.value.ref, null) != null ? aws_wafv2_ip_set.this[ip_set_reference_statement.value.ref].arn : ip_set_reference_statement.value.arn
                            dynamic "ip_set_forwarded_ip_config" {
                              for_each = try(ip_set_reference_statement.value.forwarded_ip_config, null) != null ? [ip_set_reference_statement.value.forwarded_ip_config] : []
                              content {
                                fallback_behavior = ip_set_forwarded_ip_config.value.fallback_behavior
                                header_name       = ip_set_forwarded_ip_config.value.header_name
                                position          = ip_set_forwarded_ip_config.value.position
                              }
                            }
                          }
                        }
                        dynamic "geo_match_statement" {
                          for_each = try(stmt_l1.value.geo_match, null) != null ? [stmt_l1.value.geo_match] : []
                          content {
                            country_codes = geo_match_statement.value.country_codes
                            dynamic "forwarded_ip_config" {
                              for_each = try(geo_match_statement.value.forwarded_ip_config, null) != null ? [geo_match_statement.value.forwarded_ip_config] : []
                              content {
                                fallback_behavior = forwarded_ip_config.value.fallback_behavior
                                header_name       = forwarded_ip_config.value.header_name
                              }
                            }
                          }
                        }
                        dynamic "label_match_statement" {
                          for_each = try(stmt_l1.value.label_match, null) != null ? [stmt_l1.value.label_match] : []
                          content {
                            scope = label_match_statement.value.scope
                            key   = label_match_statement.value.key
                          }
                        }
                        dynamic "asn_match_statement" {
                          for_each = try(stmt_l1.value.asn_match, null) != null ? [stmt_l1.value.asn_match] : []
                          content {
                            asn_list = asn_match_statement.value.asn_list
                            dynamic "forwarded_ip_config" {
                              for_each = try(asn_match_statement.value.forwarded_ip_config, null) != null ? [asn_match_statement.value.forwarded_ip_config] : []
                              content {
                                fallback_behavior = forwarded_ip_config.value.fallback_behavior
                                header_name       = forwarded_ip_config.value.header_name
                              }
                            }
                          }
                        }
                        dynamic "byte_match_statement" {
                          for_each = try(stmt_l1.value.byte_match, null) != null ? [stmt_l1.value.byte_match] : []
                          content {
                            search_string         = byte_match_statement.value.search_string
                            positional_constraint = byte_match_statement.value.positional_constraint
                            field_to_match {
                              dynamic "uri_path" {
                                for_each = try(byte_match_statement.value.field_to_match.type, "") == "URI_PATH" ? [1] : []
                                content {}
                              }
                              dynamic "query_string" {
                                for_each = try(byte_match_statement.value.field_to_match.type, "") == "QUERY_STRING" ? [1] : []
                                content {}
                              }
                              dynamic "method" {
                                for_each = try(byte_match_statement.value.field_to_match.type, "") == "METHOD" ? [1] : []
                                content {}
                              }
                              dynamic "all_query_arguments" {
                                for_each = try(byte_match_statement.value.field_to_match.type, "") == "ALL_QUERY_ARGUMENTS" ? [1] : []
                                content {}
                              }
                              dynamic "body" {
                                for_each = try(byte_match_statement.value.field_to_match.type, "") == "BODY" ? [1] : []
                                content {
                                  oversize_handling = try(byte_match_statement.value.field_to_match.oversize_handling, "NO_MATCH")
                                }
                              }
                              dynamic "single_header" {
                                for_each = try(byte_match_statement.value.field_to_match.type, "") == "SINGLE_HEADER" ? [1] : []
                                content {
                                  name = lower(byte_match_statement.value.field_to_match.name)
                                }
                              }
                              dynamic "single_query_argument" {
                                for_each = try(byte_match_statement.value.field_to_match.type, "") == "SINGLE_QUERY_ARGUMENT" ? [1] : []
                                content {
                                  name = lower(byte_match_statement.value.field_to_match.name)
                                }
                              }
                            }
                            dynamic "text_transformation" {
                              for_each = try(byte_match_statement.value.text_transformations, [{ priority = 0, type = "NONE" }])
                              content {
                                priority = text_transformation.value.priority
                                type     = text_transformation.value.type
                              }
                            }
                          }
                        }
                        dynamic "size_constraint_statement" {
                          for_each = try(stmt_l1.value.size_constraint, null) != null ? [stmt_l1.value.size_constraint] : []
                          content {
                            comparison_operator = size_constraint_statement.value.comparison_operator
                            size                = size_constraint_statement.value.size
                            field_to_match {
                              dynamic "uri_path" {
                                for_each = try(size_constraint_statement.value.field_to_match.type, "") == "URI_PATH" ? [1] : []
                                content {}
                              }
                              dynamic "query_string" {
                                for_each = try(size_constraint_statement.value.field_to_match.type, "") == "QUERY_STRING" ? [1] : []
                                content {}
                              }
                              dynamic "method" {
                                for_each = try(size_constraint_statement.value.field_to_match.type, "") == "METHOD" ? [1] : []
                                content {}
                              }
                              dynamic "all_query_arguments" {
                                for_each = try(size_constraint_statement.value.field_to_match.type, "") == "ALL_QUERY_ARGUMENTS" ? [1] : []
                                content {}
                              }
                              dynamic "body" {
                                for_each = try(size_constraint_statement.value.field_to_match.type, "") == "BODY" ? [1] : []
                                content {
                                  oversize_handling = try(size_constraint_statement.value.field_to_match.oversize_handling, "NO_MATCH")
                                }
                              }
                              dynamic "single_header" {
                                for_each = try(size_constraint_statement.value.field_to_match.type, "") == "SINGLE_HEADER" ? [1] : []
                                content {
                                  name = lower(size_constraint_statement.value.field_to_match.name)
                                }
                              }
                              dynamic "single_query_argument" {
                                for_each = try(size_constraint_statement.value.field_to_match.type, "") == "SINGLE_QUERY_ARGUMENT" ? [1] : []
                                content {
                                  name = lower(size_constraint_statement.value.field_to_match.name)
                                }
                              }
                            }
                            dynamic "text_transformation" {
                              for_each = try(size_constraint_statement.value.text_transformations, [{ priority = 0, type = "NONE" }])
                              content {
                                priority = text_transformation.value.priority
                                type     = text_transformation.value.type
                              }
                            }
                          }
                        }
                        dynamic "sqli_match_statement" {
                          for_each = try(stmt_l1.value.sqli_match, null) != null ? [stmt_l1.value.sqli_match] : []
                          content {
                            sensitivity_level = try(sqli_match_statement.value.sensitivity_level, "LOW")
                            field_to_match {
                              dynamic "uri_path" {
                                for_each = try(sqli_match_statement.value.field_to_match.type, "") == "URI_PATH" ? [1] : []
                                content {}
                              }
                              dynamic "query_string" {
                                for_each = try(sqli_match_statement.value.field_to_match.type, "") == "QUERY_STRING" ? [1] : []
                                content {}
                              }
                              dynamic "method" {
                                for_each = try(sqli_match_statement.value.field_to_match.type, "") == "METHOD" ? [1] : []
                                content {}
                              }
                              dynamic "all_query_arguments" {
                                for_each = try(sqli_match_statement.value.field_to_match.type, "") == "ALL_QUERY_ARGUMENTS" ? [1] : []
                                content {}
                              }
                              dynamic "body" {
                                for_each = try(sqli_match_statement.value.field_to_match.type, "") == "BODY" ? [1] : []
                                content {
                                  oversize_handling = try(sqli_match_statement.value.field_to_match.oversize_handling, "NO_MATCH")
                                }
                              }
                              dynamic "single_header" {
                                for_each = try(sqli_match_statement.value.field_to_match.type, "") == "SINGLE_HEADER" ? [1] : []
                                content {
                                  name = lower(sqli_match_statement.value.field_to_match.name)
                                }
                              }
                              dynamic "single_query_argument" {
                                for_each = try(sqli_match_statement.value.field_to_match.type, "") == "SINGLE_QUERY_ARGUMENT" ? [1] : []
                                content {
                                  name = lower(sqli_match_statement.value.field_to_match.name)
                                }
                              }
                            }
                            dynamic "text_transformation" {
                              for_each = try(sqli_match_statement.value.text_transformations, [{ priority = 0, type = "NONE" }])
                              content {
                                priority = text_transformation.value.priority
                                type     = text_transformation.value.type
                              }
                            }
                          }
                        }
                        dynamic "xss_match_statement" {
                          for_each = try(stmt_l1.value.xss_match, null) != null ? [stmt_l1.value.xss_match] : []
                          content {
                            field_to_match {
                              dynamic "uri_path" {
                                for_each = try(xss_match_statement.value.field_to_match.type, "") == "URI_PATH" ? [1] : []
                                content {}
                              }
                              dynamic "query_string" {
                                for_each = try(xss_match_statement.value.field_to_match.type, "") == "QUERY_STRING" ? [1] : []
                                content {}
                              }
                              dynamic "method" {
                                for_each = try(xss_match_statement.value.field_to_match.type, "") == "METHOD" ? [1] : []
                                content {}
                              }
                              dynamic "all_query_arguments" {
                                for_each = try(xss_match_statement.value.field_to_match.type, "") == "ALL_QUERY_ARGUMENTS" ? [1] : []
                                content {}
                              }
                              dynamic "body" {
                                for_each = try(xss_match_statement.value.field_to_match.type, "") == "BODY" ? [1] : []
                                content {
                                  oversize_handling = try(xss_match_statement.value.field_to_match.oversize_handling, "NO_MATCH")
                                }
                              }
                              dynamic "single_header" {
                                for_each = try(xss_match_statement.value.field_to_match.type, "") == "SINGLE_HEADER" ? [1] : []
                                content {
                                  name = lower(xss_match_statement.value.field_to_match.name)
                                }
                              }
                              dynamic "single_query_argument" {
                                for_each = try(xss_match_statement.value.field_to_match.type, "") == "SINGLE_QUERY_ARGUMENT" ? [1] : []
                                content {
                                  name = lower(xss_match_statement.value.field_to_match.name)
                                }
                              }
                            }
                            dynamic "text_transformation" {
                              for_each = try(xss_match_statement.value.text_transformations, [{ priority = 0, type = "NONE" }])
                              content {
                                priority = text_transformation.value.priority
                                type     = text_transformation.value.type
                              }
                            }
                          }
                        }
                        dynamic "regex_match_statement" {
                          for_each = try(stmt_l1.value.regex_match, null) != null ? [stmt_l1.value.regex_match] : []
                          content {
                            regex_string = regex_match_statement.value.regex_string
                            field_to_match {
                              dynamic "uri_path" {
                                for_each = try(regex_match_statement.value.field_to_match.type, "") == "URI_PATH" ? [1] : []
                                content {}
                              }
                              dynamic "query_string" {
                                for_each = try(regex_match_statement.value.field_to_match.type, "") == "QUERY_STRING" ? [1] : []
                                content {}
                              }
                              dynamic "method" {
                                for_each = try(regex_match_statement.value.field_to_match.type, "") == "METHOD" ? [1] : []
                                content {}
                              }
                              dynamic "all_query_arguments" {
                                for_each = try(regex_match_statement.value.field_to_match.type, "") == "ALL_QUERY_ARGUMENTS" ? [1] : []
                                content {}
                              }
                              dynamic "body" {
                                for_each = try(regex_match_statement.value.field_to_match.type, "") == "BODY" ? [1] : []
                                content {
                                  oversize_handling = try(regex_match_statement.value.field_to_match.oversize_handling, "NO_MATCH")
                                }
                              }
                              dynamic "single_header" {
                                for_each = try(regex_match_statement.value.field_to_match.type, "") == "SINGLE_HEADER" ? [1] : []
                                content {
                                  name = lower(regex_match_statement.value.field_to_match.name)
                                }
                              }
                              dynamic "single_query_argument" {
                                for_each = try(regex_match_statement.value.field_to_match.type, "") == "SINGLE_QUERY_ARGUMENT" ? [1] : []
                                content {
                                  name = lower(regex_match_statement.value.field_to_match.name)
                                }
                              }
                            }
                            dynamic "text_transformation" {
                              for_each = try(regex_match_statement.value.text_transformations, [{ priority = 0, type = "NONE" }])
                              content {
                                priority = text_transformation.value.priority
                                type     = text_transformation.value.type
                              }
                            }
                          }
                        }
                        dynamic "regex_pattern_set_reference_statement" {
                          for_each = try(stmt_l1.value.regex_pattern_set_reference, null) != null ? [stmt_l1.value.regex_pattern_set_reference] : []
                          content {
                            arn = try(regex_pattern_set_reference_statement.value.ref, null) != null ? aws_wafv2_regex_pattern_set.this[regex_pattern_set_reference_statement.value.ref].arn : regex_pattern_set_reference_statement.value.arn
                            field_to_match {
                              dynamic "uri_path" {
                                for_each = try(regex_pattern_set_reference_statement.value.field_to_match.type, "") == "URI_PATH" ? [1] : []
                                content {}
                              }
                              dynamic "query_string" {
                                for_each = try(regex_pattern_set_reference_statement.value.field_to_match.type, "") == "QUERY_STRING" ? [1] : []
                                content {}
                              }
                              dynamic "method" {
                                for_each = try(regex_pattern_set_reference_statement.value.field_to_match.type, "") == "METHOD" ? [1] : []
                                content {}
                              }
                              dynamic "all_query_arguments" {
                                for_each = try(regex_pattern_set_reference_statement.value.field_to_match.type, "") == "ALL_QUERY_ARGUMENTS" ? [1] : []
                                content {}
                              }
                              dynamic "body" {
                                for_each = try(regex_pattern_set_reference_statement.value.field_to_match.type, "") == "BODY" ? [1] : []
                                content {
                                  oversize_handling = try(regex_pattern_set_reference_statement.value.field_to_match.oversize_handling, "NO_MATCH")
                                }
                              }
                              dynamic "single_header" {
                                for_each = try(regex_pattern_set_reference_statement.value.field_to_match.type, "") == "SINGLE_HEADER" ? [1] : []
                                content {
                                  name = lower(regex_pattern_set_reference_statement.value.field_to_match.name)
                                }
                              }
                              dynamic "single_query_argument" {
                                for_each = try(regex_pattern_set_reference_statement.value.field_to_match.type, "") == "SINGLE_QUERY_ARGUMENT" ? [1] : []
                                content {
                                  name = lower(regex_pattern_set_reference_statement.value.field_to_match.name)
                                }
                              }
                            }
                            dynamic "text_transformation" {
                              for_each = try(regex_pattern_set_reference_statement.value.text_transformations, [{ priority = 0, type = "NONE" }])
                              content {
                                priority = text_transformation.value.priority
                                type     = text_transformation.value.type
                              }
                            }
                          }
                        }

                        ##
                        # SCOPE DOWN > OR > NOT (logical level 2 of 2)
                        ##
                        dynamic "not_statement" {
                          for_each = try(stmt_l1.value.not_statement, null) != null ? [stmt_l1.value.not_statement] : []
                          iterator = not_l2
                          content {
                            statement {
                              dynamic "ip_set_reference_statement" {
                                for_each = try(not_l2.value.ip_set_reference, null) != null ? [not_l2.value.ip_set_reference] : []
                                content {
                                  arn = try(ip_set_reference_statement.value.ref, null) != null ? aws_wafv2_ip_set.this[ip_set_reference_statement.value.ref].arn : ip_set_reference_statement.value.arn
                                  dynamic "ip_set_forwarded_ip_config" {
                                    for_each = try(ip_set_reference_statement.value.forwarded_ip_config, null) != null ? [ip_set_reference_statement.value.forwarded_ip_config] : []
                                    content {
                                      fallback_behavior = ip_set_forwarded_ip_config.value.fallback_behavior
                                      header_name       = ip_set_forwarded_ip_config.value.header_name
                                      position          = ip_set_forwarded_ip_config.value.position
                                    }
                                  }
                                }
                              }
                              dynamic "geo_match_statement" {
                                for_each = try(not_l2.value.geo_match, null) != null ? [not_l2.value.geo_match] : []
                                content {
                                  country_codes = geo_match_statement.value.country_codes
                                  dynamic "forwarded_ip_config" {
                                    for_each = try(geo_match_statement.value.forwarded_ip_config, null) != null ? [geo_match_statement.value.forwarded_ip_config] : []
                                    content {
                                      fallback_behavior = forwarded_ip_config.value.fallback_behavior
                                      header_name       = forwarded_ip_config.value.header_name
                                    }
                                  }
                                }
                              }
                              dynamic "label_match_statement" {
                                for_each = try(not_l2.value.label_match, null) != null ? [not_l2.value.label_match] : []
                                content {
                                  scope = label_match_statement.value.scope
                                  key   = label_match_statement.value.key
                                }
                              }
                              dynamic "asn_match_statement" {
                                for_each = try(not_l2.value.asn_match, null) != null ? [not_l2.value.asn_match] : []
                                content {
                                  asn_list = asn_match_statement.value.asn_list
                                  dynamic "forwarded_ip_config" {
                                    for_each = try(asn_match_statement.value.forwarded_ip_config, null) != null ? [asn_match_statement.value.forwarded_ip_config] : []
                                    content {
                                      fallback_behavior = forwarded_ip_config.value.fallback_behavior
                                      header_name       = forwarded_ip_config.value.header_name
                                    }
                                  }
                                }
                              }
                              dynamic "byte_match_statement" {
                                for_each = try(not_l2.value.byte_match, null) != null ? [not_l2.value.byte_match] : []
                                content {
                                  search_string         = byte_match_statement.value.search_string
                                  positional_constraint = byte_match_statement.value.positional_constraint
                                  field_to_match {
                                    dynamic "uri_path" {
                                      for_each = try(byte_match_statement.value.field_to_match.type, "") == "URI_PATH" ? [1] : []
                                      content {}
                                    }
                                    dynamic "query_string" {
                                      for_each = try(byte_match_statement.value.field_to_match.type, "") == "QUERY_STRING" ? [1] : []
                                      content {}
                                    }
                                    dynamic "method" {
                                      for_each = try(byte_match_statement.value.field_to_match.type, "") == "METHOD" ? [1] : []
                                      content {}
                                    }
                                    dynamic "all_query_arguments" {
                                      for_each = try(byte_match_statement.value.field_to_match.type, "") == "ALL_QUERY_ARGUMENTS" ? [1] : []
                                      content {}
                                    }
                                    dynamic "body" {
                                      for_each = try(byte_match_statement.value.field_to_match.type, "") == "BODY" ? [1] : []
                                      content {
                                        oversize_handling = try(byte_match_statement.value.field_to_match.oversize_handling, "NO_MATCH")
                                      }
                                    }
                                    dynamic "single_header" {
                                      for_each = try(byte_match_statement.value.field_to_match.type, "") == "SINGLE_HEADER" ? [1] : []
                                      content {
                                        name = lower(byte_match_statement.value.field_to_match.name)
                                      }
                                    }
                                    dynamic "single_query_argument" {
                                      for_each = try(byte_match_statement.value.field_to_match.type, "") == "SINGLE_QUERY_ARGUMENT" ? [1] : []
                                      content {
                                        name = lower(byte_match_statement.value.field_to_match.name)
                                      }
                                    }
                                  }
                                  dynamic "text_transformation" {
                                    for_each = try(byte_match_statement.value.text_transformations, [{ priority = 0, type = "NONE" }])
                                    content {
                                      priority = text_transformation.value.priority
                                      type     = text_transformation.value.type
                                    }
                                  }
                                }
                              }
                              dynamic "size_constraint_statement" {
                                for_each = try(not_l2.value.size_constraint, null) != null ? [not_l2.value.size_constraint] : []
                                content {
                                  comparison_operator = size_constraint_statement.value.comparison_operator
                                  size                = size_constraint_statement.value.size
                                  field_to_match {
                                    dynamic "uri_path" {
                                      for_each = try(size_constraint_statement.value.field_to_match.type, "") == "URI_PATH" ? [1] : []
                                      content {}
                                    }
                                    dynamic "query_string" {
                                      for_each = try(size_constraint_statement.value.field_to_match.type, "") == "QUERY_STRING" ? [1] : []
                                      content {}
                                    }
                                    dynamic "method" {
                                      for_each = try(size_constraint_statement.value.field_to_match.type, "") == "METHOD" ? [1] : []
                                      content {}
                                    }
                                    dynamic "all_query_arguments" {
                                      for_each = try(size_constraint_statement.value.field_to_match.type, "") == "ALL_QUERY_ARGUMENTS" ? [1] : []
                                      content {}
                                    }
                                    dynamic "body" {
                                      for_each = try(size_constraint_statement.value.field_to_match.type, "") == "BODY" ? [1] : []
                                      content {
                                        oversize_handling = try(size_constraint_statement.value.field_to_match.oversize_handling, "NO_MATCH")
                                      }
                                    }
                                    dynamic "single_header" {
                                      for_each = try(size_constraint_statement.value.field_to_match.type, "") == "SINGLE_HEADER" ? [1] : []
                                      content {
                                        name = lower(size_constraint_statement.value.field_to_match.name)
                                      }
                                    }
                                    dynamic "single_query_argument" {
                                      for_each = try(size_constraint_statement.value.field_to_match.type, "") == "SINGLE_QUERY_ARGUMENT" ? [1] : []
                                      content {
                                        name = lower(size_constraint_statement.value.field_to_match.name)
                                      }
                                    }
                                  }
                                  dynamic "text_transformation" {
                                    for_each = try(size_constraint_statement.value.text_transformations, [{ priority = 0, type = "NONE" }])
                                    content {
                                      priority = text_transformation.value.priority
                                      type     = text_transformation.value.type
                                    }
                                  }
                                }
                              }
                              dynamic "sqli_match_statement" {
                                for_each = try(not_l2.value.sqli_match, null) != null ? [not_l2.value.sqli_match] : []
                                content {
                                  sensitivity_level = try(sqli_match_statement.value.sensitivity_level, "LOW")
                                  field_to_match {
                                    dynamic "uri_path" {
                                      for_each = try(sqli_match_statement.value.field_to_match.type, "") == "URI_PATH" ? [1] : []
                                      content {}
                                    }
                                    dynamic "query_string" {
                                      for_each = try(sqli_match_statement.value.field_to_match.type, "") == "QUERY_STRING" ? [1] : []
                                      content {}
                                    }
                                    dynamic "method" {
                                      for_each = try(sqli_match_statement.value.field_to_match.type, "") == "METHOD" ? [1] : []
                                      content {}
                                    }
                                    dynamic "all_query_arguments" {
                                      for_each = try(sqli_match_statement.value.field_to_match.type, "") == "ALL_QUERY_ARGUMENTS" ? [1] : []
                                      content {}
                                    }
                                    dynamic "body" {
                                      for_each = try(sqli_match_statement.value.field_to_match.type, "") == "BODY" ? [1] : []
                                      content {
                                        oversize_handling = try(sqli_match_statement.value.field_to_match.oversize_handling, "NO_MATCH")
                                      }
                                    }
                                    dynamic "single_header" {
                                      for_each = try(sqli_match_statement.value.field_to_match.type, "") == "SINGLE_HEADER" ? [1] : []
                                      content {
                                        name = lower(sqli_match_statement.value.field_to_match.name)
                                      }
                                    }
                                    dynamic "single_query_argument" {
                                      for_each = try(sqli_match_statement.value.field_to_match.type, "") == "SINGLE_QUERY_ARGUMENT" ? [1] : []
                                      content {
                                        name = lower(sqli_match_statement.value.field_to_match.name)
                                      }
                                    }
                                  }
                                  dynamic "text_transformation" {
                                    for_each = try(sqli_match_statement.value.text_transformations, [{ priority = 0, type = "NONE" }])
                                    content {
                                      priority = text_transformation.value.priority
                                      type     = text_transformation.value.type
                                    }
                                  }
                                }
                              }
                              dynamic "xss_match_statement" {
                                for_each = try(not_l2.value.xss_match, null) != null ? [not_l2.value.xss_match] : []
                                content {
                                  field_to_match {
                                    dynamic "uri_path" {
                                      for_each = try(xss_match_statement.value.field_to_match.type, "") == "URI_PATH" ? [1] : []
                                      content {}
                                    }
                                    dynamic "query_string" {
                                      for_each = try(xss_match_statement.value.field_to_match.type, "") == "QUERY_STRING" ? [1] : []
                                      content {}
                                    }
                                    dynamic "method" {
                                      for_each = try(xss_match_statement.value.field_to_match.type, "") == "METHOD" ? [1] : []
                                      content {}
                                    }
                                    dynamic "all_query_arguments" {
                                      for_each = try(xss_match_statement.value.field_to_match.type, "") == "ALL_QUERY_ARGUMENTS" ? [1] : []
                                      content {}
                                    }
                                    dynamic "body" {
                                      for_each = try(xss_match_statement.value.field_to_match.type, "") == "BODY" ? [1] : []
                                      content {
                                        oversize_handling = try(xss_match_statement.value.field_to_match.oversize_handling, "NO_MATCH")
                                      }
                                    }
                                    dynamic "single_header" {
                                      for_each = try(xss_match_statement.value.field_to_match.type, "") == "SINGLE_HEADER" ? [1] : []
                                      content {
                                        name = lower(xss_match_statement.value.field_to_match.name)
                                      }
                                    }
                                    dynamic "single_query_argument" {
                                      for_each = try(xss_match_statement.value.field_to_match.type, "") == "SINGLE_QUERY_ARGUMENT" ? [1] : []
                                      content {
                                        name = lower(xss_match_statement.value.field_to_match.name)
                                      }
                                    }
                                  }
                                  dynamic "text_transformation" {
                                    for_each = try(xss_match_statement.value.text_transformations, [{ priority = 0, type = "NONE" }])
                                    content {
                                      priority = text_transformation.value.priority
                                      type     = text_transformation.value.type
                                    }
                                  }
                                }
                              }
                              dynamic "regex_match_statement" {
                                for_each = try(not_l2.value.regex_match, null) != null ? [not_l2.value.regex_match] : []
                                content {
                                  regex_string = regex_match_statement.value.regex_string
                                  field_to_match {
                                    dynamic "uri_path" {
                                      for_each = try(regex_match_statement.value.field_to_match.type, "") == "URI_PATH" ? [1] : []
                                      content {}
                                    }
                                    dynamic "query_string" {
                                      for_each = try(regex_match_statement.value.field_to_match.type, "") == "QUERY_STRING" ? [1] : []
                                      content {}
                                    }
                                    dynamic "method" {
                                      for_each = try(regex_match_statement.value.field_to_match.type, "") == "METHOD" ? [1] : []
                                      content {}
                                    }
                                    dynamic "all_query_arguments" {
                                      for_each = try(regex_match_statement.value.field_to_match.type, "") == "ALL_QUERY_ARGUMENTS" ? [1] : []
                                      content {}
                                    }
                                    dynamic "body" {
                                      for_each = try(regex_match_statement.value.field_to_match.type, "") == "BODY" ? [1] : []
                                      content {
                                        oversize_handling = try(regex_match_statement.value.field_to_match.oversize_handling, "NO_MATCH")
                                      }
                                    }
                                    dynamic "single_header" {
                                      for_each = try(regex_match_statement.value.field_to_match.type, "") == "SINGLE_HEADER" ? [1] : []
                                      content {
                                        name = lower(regex_match_statement.value.field_to_match.name)
                                      }
                                    }
                                    dynamic "single_query_argument" {
                                      for_each = try(regex_match_statement.value.field_to_match.type, "") == "SINGLE_QUERY_ARGUMENT" ? [1] : []
                                      content {
                                        name = lower(regex_match_statement.value.field_to_match.name)
                                      }
                                    }
                                  }
                                  dynamic "text_transformation" {
                                    for_each = try(regex_match_statement.value.text_transformations, [{ priority = 0, type = "NONE" }])
                                    content {
                                      priority = text_transformation.value.priority
                                      type     = text_transformation.value.type
                                    }
                                  }
                                }
                              }
                              dynamic "regex_pattern_set_reference_statement" {
                                for_each = try(not_l2.value.regex_pattern_set_reference, null) != null ? [not_l2.value.regex_pattern_set_reference] : []
                                content {
                                  arn = try(regex_pattern_set_reference_statement.value.ref, null) != null ? aws_wafv2_regex_pattern_set.this[regex_pattern_set_reference_statement.value.ref].arn : regex_pattern_set_reference_statement.value.arn
                                  field_to_match {
                                    dynamic "uri_path" {
                                      for_each = try(regex_pattern_set_reference_statement.value.field_to_match.type, "") == "URI_PATH" ? [1] : []
                                      content {}
                                    }
                                    dynamic "query_string" {
                                      for_each = try(regex_pattern_set_reference_statement.value.field_to_match.type, "") == "QUERY_STRING" ? [1] : []
                                      content {}
                                    }
                                    dynamic "method" {
                                      for_each = try(regex_pattern_set_reference_statement.value.field_to_match.type, "") == "METHOD" ? [1] : []
                                      content {}
                                    }
                                    dynamic "all_query_arguments" {
                                      for_each = try(regex_pattern_set_reference_statement.value.field_to_match.type, "") == "ALL_QUERY_ARGUMENTS" ? [1] : []
                                      content {}
                                    }
                                    dynamic "body" {
                                      for_each = try(regex_pattern_set_reference_statement.value.field_to_match.type, "") == "BODY" ? [1] : []
                                      content {
                                        oversize_handling = try(regex_pattern_set_reference_statement.value.field_to_match.oversize_handling, "NO_MATCH")
                                      }
                                    }
                                    dynamic "single_header" {
                                      for_each = try(regex_pattern_set_reference_statement.value.field_to_match.type, "") == "SINGLE_HEADER" ? [1] : []
                                      content {
                                        name = lower(regex_pattern_set_reference_statement.value.field_to_match.name)
                                      }
                                    }
                                    dynamic "single_query_argument" {
                                      for_each = try(regex_pattern_set_reference_statement.value.field_to_match.type, "") == "SINGLE_QUERY_ARGUMENT" ? [1] : []
                                      content {
                                        name = lower(regex_pattern_set_reference_statement.value.field_to_match.name)
                                      }
                                    }
                                  }
                                  dynamic "text_transformation" {
                                    for_each = try(regex_pattern_set_reference_statement.value.text_transformations, [{ priority = 0, type = "NONE" }])
                                    content {
                                      priority = text_transformation.value.priority
                                      type     = text_transformation.value.type
                                    }
                                  }
                                }
                              }
                            }
                          }
                        }

                        ##
                        # SCOPE DOWN > OR > AND (logical level 2 of 2)
                        ##
                        dynamic "and_statement" {
                          for_each = try(stmt_l1.value.and_statement, null) != null ? [stmt_l1.value.and_statement] : []
                          iterator = and_l2
                          content {
                            dynamic "statement" {
                              for_each = and_l2.value.statements
                              iterator = stmt_l2
                              content {
                                dynamic "ip_set_reference_statement" {
                                  for_each = try(stmt_l2.value.ip_set_reference, null) != null ? [stmt_l2.value.ip_set_reference] : []
                                  content {
                                    arn = try(ip_set_reference_statement.value.ref, null) != null ? aws_wafv2_ip_set.this[ip_set_reference_statement.value.ref].arn : ip_set_reference_statement.value.arn
                                    dynamic "ip_set_forwarded_ip_config" {
                                      for_each = try(ip_set_reference_statement.value.forwarded_ip_config, null) != null ? [ip_set_reference_statement.value.forwarded_ip_config] : []
                                      content {
                                        fallback_behavior = ip_set_forwarded_ip_config.value.fallback_behavior
                                        header_name       = ip_set_forwarded_ip_config.value.header_name
                                        position          = ip_set_forwarded_ip_config.value.position
                                      }
                                    }
                                  }
                                }
                                dynamic "geo_match_statement" {
                                  for_each = try(stmt_l2.value.geo_match, null) != null ? [stmt_l2.value.geo_match] : []
                                  content {
                                    country_codes = geo_match_statement.value.country_codes
                                    dynamic "forwarded_ip_config" {
                                      for_each = try(geo_match_statement.value.forwarded_ip_config, null) != null ? [geo_match_statement.value.forwarded_ip_config] : []
                                      content {
                                        fallback_behavior = forwarded_ip_config.value.fallback_behavior
                                        header_name       = forwarded_ip_config.value.header_name
                                      }
                                    }
                                  }
                                }
                                dynamic "label_match_statement" {
                                  for_each = try(stmt_l2.value.label_match, null) != null ? [stmt_l2.value.label_match] : []
                                  content {
                                    scope = label_match_statement.value.scope
                                    key   = label_match_statement.value.key
                                  }
                                }
                                dynamic "asn_match_statement" {
                                  for_each = try(stmt_l2.value.asn_match, null) != null ? [stmt_l2.value.asn_match] : []
                                  content {
                                    asn_list = asn_match_statement.value.asn_list
                                    dynamic "forwarded_ip_config" {
                                      for_each = try(asn_match_statement.value.forwarded_ip_config, null) != null ? [asn_match_statement.value.forwarded_ip_config] : []
                                      content {
                                        fallback_behavior = forwarded_ip_config.value.fallback_behavior
                                        header_name       = forwarded_ip_config.value.header_name
                                      }
                                    }
                                  }
                                }
                                dynamic "byte_match_statement" {
                                  for_each = try(stmt_l2.value.byte_match, null) != null ? [stmt_l2.value.byte_match] : []
                                  content {
                                    search_string         = byte_match_statement.value.search_string
                                    positional_constraint = byte_match_statement.value.positional_constraint
                                    field_to_match {
                                      dynamic "uri_path" {
                                        for_each = try(byte_match_statement.value.field_to_match.type, "") == "URI_PATH" ? [1] : []
                                        content {}
                                      }
                                      dynamic "query_string" {
                                        for_each = try(byte_match_statement.value.field_to_match.type, "") == "QUERY_STRING" ? [1] : []
                                        content {}
                                      }
                                      dynamic "method" {
                                        for_each = try(byte_match_statement.value.field_to_match.type, "") == "METHOD" ? [1] : []
                                        content {}
                                      }
                                      dynamic "all_query_arguments" {
                                        for_each = try(byte_match_statement.value.field_to_match.type, "") == "ALL_QUERY_ARGUMENTS" ? [1] : []
                                        content {}
                                      }
                                      dynamic "body" {
                                        for_each = try(byte_match_statement.value.field_to_match.type, "") == "BODY" ? [1] : []
                                        content {
                                          oversize_handling = try(byte_match_statement.value.field_to_match.oversize_handling, "NO_MATCH")
                                        }
                                      }
                                      dynamic "single_header" {
                                        for_each = try(byte_match_statement.value.field_to_match.type, "") == "SINGLE_HEADER" ? [1] : []
                                        content {
                                          name = lower(byte_match_statement.value.field_to_match.name)
                                        }
                                      }
                                      dynamic "single_query_argument" {
                                        for_each = try(byte_match_statement.value.field_to_match.type, "") == "SINGLE_QUERY_ARGUMENT" ? [1] : []
                                        content {
                                          name = lower(byte_match_statement.value.field_to_match.name)
                                        }
                                      }
                                    }
                                    dynamic "text_transformation" {
                                      for_each = try(byte_match_statement.value.text_transformations, [{ priority = 0, type = "NONE" }])
                                      content {
                                        priority = text_transformation.value.priority
                                        type     = text_transformation.value.type
                                      }
                                    }
                                  }
                                }
                                dynamic "size_constraint_statement" {
                                  for_each = try(stmt_l2.value.size_constraint, null) != null ? [stmt_l2.value.size_constraint] : []
                                  content {
                                    comparison_operator = size_constraint_statement.value.comparison_operator
                                    size                = size_constraint_statement.value.size
                                    field_to_match {
                                      dynamic "uri_path" {
                                        for_each = try(size_constraint_statement.value.field_to_match.type, "") == "URI_PATH" ? [1] : []
                                        content {}
                                      }
                                      dynamic "query_string" {
                                        for_each = try(size_constraint_statement.value.field_to_match.type, "") == "QUERY_STRING" ? [1] : []
                                        content {}
                                      }
                                      dynamic "method" {
                                        for_each = try(size_constraint_statement.value.field_to_match.type, "") == "METHOD" ? [1] : []
                                        content {}
                                      }
                                      dynamic "all_query_arguments" {
                                        for_each = try(size_constraint_statement.value.field_to_match.type, "") == "ALL_QUERY_ARGUMENTS" ? [1] : []
                                        content {}
                                      }
                                      dynamic "body" {
                                        for_each = try(size_constraint_statement.value.field_to_match.type, "") == "BODY" ? [1] : []
                                        content {
                                          oversize_handling = try(size_constraint_statement.value.field_to_match.oversize_handling, "NO_MATCH")
                                        }
                                      }
                                      dynamic "single_header" {
                                        for_each = try(size_constraint_statement.value.field_to_match.type, "") == "SINGLE_HEADER" ? [1] : []
                                        content {
                                          name = lower(size_constraint_statement.value.field_to_match.name)
                                        }
                                      }
                                      dynamic "single_query_argument" {
                                        for_each = try(size_constraint_statement.value.field_to_match.type, "") == "SINGLE_QUERY_ARGUMENT" ? [1] : []
                                        content {
                                          name = lower(size_constraint_statement.value.field_to_match.name)
                                        }
                                      }
                                    }
                                    dynamic "text_transformation" {
                                      for_each = try(size_constraint_statement.value.text_transformations, [{ priority = 0, type = "NONE" }])
                                      content {
                                        priority = text_transformation.value.priority
                                        type     = text_transformation.value.type
                                      }
                                    }
                                  }
                                }
                                dynamic "sqli_match_statement" {
                                  for_each = try(stmt_l2.value.sqli_match, null) != null ? [stmt_l2.value.sqli_match] : []
                                  content {
                                    sensitivity_level = try(sqli_match_statement.value.sensitivity_level, "LOW")
                                    field_to_match {
                                      dynamic "uri_path" {
                                        for_each = try(sqli_match_statement.value.field_to_match.type, "") == "URI_PATH" ? [1] : []
                                        content {}
                                      }
                                      dynamic "query_string" {
                                        for_each = try(sqli_match_statement.value.field_to_match.type, "") == "QUERY_STRING" ? [1] : []
                                        content {}
                                      }
                                      dynamic "method" {
                                        for_each = try(sqli_match_statement.value.field_to_match.type, "") == "METHOD" ? [1] : []
                                        content {}
                                      }
                                      dynamic "all_query_arguments" {
                                        for_each = try(sqli_match_statement.value.field_to_match.type, "") == "ALL_QUERY_ARGUMENTS" ? [1] : []
                                        content {}
                                      }
                                      dynamic "body" {
                                        for_each = try(sqli_match_statement.value.field_to_match.type, "") == "BODY" ? [1] : []
                                        content {
                                          oversize_handling = try(sqli_match_statement.value.field_to_match.oversize_handling, "NO_MATCH")
                                        }
                                      }
                                      dynamic "single_header" {
                                        for_each = try(sqli_match_statement.value.field_to_match.type, "") == "SINGLE_HEADER" ? [1] : []
                                        content {
                                          name = lower(sqli_match_statement.value.field_to_match.name)
                                        }
                                      }
                                      dynamic "single_query_argument" {
                                        for_each = try(sqli_match_statement.value.field_to_match.type, "") == "SINGLE_QUERY_ARGUMENT" ? [1] : []
                                        content {
                                          name = lower(sqli_match_statement.value.field_to_match.name)
                                        }
                                      }
                                    }
                                    dynamic "text_transformation" {
                                      for_each = try(sqli_match_statement.value.text_transformations, [{ priority = 0, type = "NONE" }])
                                      content {
                                        priority = text_transformation.value.priority
                                        type     = text_transformation.value.type
                                      }
                                    }
                                  }
                                }
                                dynamic "xss_match_statement" {
                                  for_each = try(stmt_l2.value.xss_match, null) != null ? [stmt_l2.value.xss_match] : []
                                  content {
                                    field_to_match {
                                      dynamic "uri_path" {
                                        for_each = try(xss_match_statement.value.field_to_match.type, "") == "URI_PATH" ? [1] : []
                                        content {}
                                      }
                                      dynamic "query_string" {
                                        for_each = try(xss_match_statement.value.field_to_match.type, "") == "QUERY_STRING" ? [1] : []
                                        content {}
                                      }
                                      dynamic "method" {
                                        for_each = try(xss_match_statement.value.field_to_match.type, "") == "METHOD" ? [1] : []
                                        content {}
                                      }
                                      dynamic "all_query_arguments" {
                                        for_each = try(xss_match_statement.value.field_to_match.type, "") == "ALL_QUERY_ARGUMENTS" ? [1] : []
                                        content {}
                                      }
                                      dynamic "body" {
                                        for_each = try(xss_match_statement.value.field_to_match.type, "") == "BODY" ? [1] : []
                                        content {
                                          oversize_handling = try(xss_match_statement.value.field_to_match.oversize_handling, "NO_MATCH")
                                        }
                                      }
                                      dynamic "single_header" {
                                        for_each = try(xss_match_statement.value.field_to_match.type, "") == "SINGLE_HEADER" ? [1] : []
                                        content {
                                          name = lower(xss_match_statement.value.field_to_match.name)
                                        }
                                      }
                                      dynamic "single_query_argument" {
                                        for_each = try(xss_match_statement.value.field_to_match.type, "") == "SINGLE_QUERY_ARGUMENT" ? [1] : []
                                        content {
                                          name = lower(xss_match_statement.value.field_to_match.name)
                                        }
                                      }
                                    }
                                    dynamic "text_transformation" {
                                      for_each = try(xss_match_statement.value.text_transformations, [{ priority = 0, type = "NONE" }])
                                      content {
                                        priority = text_transformation.value.priority
                                        type     = text_transformation.value.type
                                      }
                                    }
                                  }
                                }
                                dynamic "regex_match_statement" {
                                  for_each = try(stmt_l2.value.regex_match, null) != null ? [stmt_l2.value.regex_match] : []
                                  content {
                                    regex_string = regex_match_statement.value.regex_string
                                    field_to_match {
                                      dynamic "uri_path" {
                                        for_each = try(regex_match_statement.value.field_to_match.type, "") == "URI_PATH" ? [1] : []
                                        content {}
                                      }
                                      dynamic "query_string" {
                                        for_each = try(regex_match_statement.value.field_to_match.type, "") == "QUERY_STRING" ? [1] : []
                                        content {}
                                      }
                                      dynamic "method" {
                                        for_each = try(regex_match_statement.value.field_to_match.type, "") == "METHOD" ? [1] : []
                                        content {}
                                      }
                                      dynamic "all_query_arguments" {
                                        for_each = try(regex_match_statement.value.field_to_match.type, "") == "ALL_QUERY_ARGUMENTS" ? [1] : []
                                        content {}
                                      }
                                      dynamic "body" {
                                        for_each = try(regex_match_statement.value.field_to_match.type, "") == "BODY" ? [1] : []
                                        content {
                                          oversize_handling = try(regex_match_statement.value.field_to_match.oversize_handling, "NO_MATCH")
                                        }
                                      }
                                      dynamic "single_header" {
                                        for_each = try(regex_match_statement.value.field_to_match.type, "") == "SINGLE_HEADER" ? [1] : []
                                        content {
                                          name = lower(regex_match_statement.value.field_to_match.name)
                                        }
                                      }
                                      dynamic "single_query_argument" {
                                        for_each = try(regex_match_statement.value.field_to_match.type, "") == "SINGLE_QUERY_ARGUMENT" ? [1] : []
                                        content {
                                          name = lower(regex_match_statement.value.field_to_match.name)
                                        }
                                      }
                                    }
                                    dynamic "text_transformation" {
                                      for_each = try(regex_match_statement.value.text_transformations, [{ priority = 0, type = "NONE" }])
                                      content {
                                        priority = text_transformation.value.priority
                                        type     = text_transformation.value.type
                                      }
                                    }
                                  }
                                }
                                dynamic "regex_pattern_set_reference_statement" {
                                  for_each = try(stmt_l2.value.regex_pattern_set_reference, null) != null ? [stmt_l2.value.regex_pattern_set_reference] : []
                                  content {
                                    arn = try(regex_pattern_set_reference_statement.value.ref, null) != null ? aws_wafv2_regex_pattern_set.this[regex_pattern_set_reference_statement.value.ref].arn : regex_pattern_set_reference_statement.value.arn
                                    field_to_match {
                                      dynamic "uri_path" {
                                        for_each = try(regex_pattern_set_reference_statement.value.field_to_match.type, "") == "URI_PATH" ? [1] : []
                                        content {}
                                      }
                                      dynamic "query_string" {
                                        for_each = try(regex_pattern_set_reference_statement.value.field_to_match.type, "") == "QUERY_STRING" ? [1] : []
                                        content {}
                                      }
                                      dynamic "method" {
                                        for_each = try(regex_pattern_set_reference_statement.value.field_to_match.type, "") == "METHOD" ? [1] : []
                                        content {}
                                      }
                                      dynamic "all_query_arguments" {
                                        for_each = try(regex_pattern_set_reference_statement.value.field_to_match.type, "") == "ALL_QUERY_ARGUMENTS" ? [1] : []
                                        content {}
                                      }
                                      dynamic "body" {
                                        for_each = try(regex_pattern_set_reference_statement.value.field_to_match.type, "") == "BODY" ? [1] : []
                                        content {
                                          oversize_handling = try(regex_pattern_set_reference_statement.value.field_to_match.oversize_handling, "NO_MATCH")
                                        }
                                      }
                                      dynamic "single_header" {
                                        for_each = try(regex_pattern_set_reference_statement.value.field_to_match.type, "") == "SINGLE_HEADER" ? [1] : []
                                        content {
                                          name = lower(regex_pattern_set_reference_statement.value.field_to_match.name)
                                        }
                                      }
                                      dynamic "single_query_argument" {
                                        for_each = try(regex_pattern_set_reference_statement.value.field_to_match.type, "") == "SINGLE_QUERY_ARGUMENT" ? [1] : []
                                        content {
                                          name = lower(regex_pattern_set_reference_statement.value.field_to_match.name)
                                        }
                                      }
                                    }
                                    dynamic "text_transformation" {
                                      for_each = try(regex_pattern_set_reference_statement.value.text_transformations, [{ priority = 0, type = "NONE" }])
                                      content {
                                        priority = text_transformation.value.priority
                                        type     = text_transformation.value.type
                                      }
                                    }
                                  }
                                }
                              }
                            }
                          }
                        }
                      }
                    }
                  }
                }
              }
            }
          }
        }

        ##
        # Byte Match Statement
        ##
        dynamic "byte_match_statement" {
          for_each = try(rule.value.byte_match, null) != null ? [rule.value.byte_match] : []
          content {
            search_string         = byte_match_statement.value.search_string
            positional_constraint = byte_match_statement.value.positional_constraint

            field_to_match {
              dynamic "uri_path" {
                for_each = try(byte_match_statement.value.field_to_match.type, "") == "URI_PATH" ? [1] : []
                content {}
              }
              dynamic "query_string" {
                for_each = try(byte_match_statement.value.field_to_match.type, "") == "QUERY_STRING" ? [1] : []
                content {}
              }
              dynamic "method" {
                for_each = try(byte_match_statement.value.field_to_match.type, "") == "METHOD" ? [1] : []
                content {}
              }
              dynamic "all_query_arguments" {
                for_each = try(byte_match_statement.value.field_to_match.type, "") == "ALL_QUERY_ARGUMENTS" ? [1] : []
                content {}
              }
              dynamic "body" {
                for_each = try(byte_match_statement.value.field_to_match.type, "") == "BODY" ? [1] : []
                content {
                  oversize_handling = try(byte_match_statement.value.field_to_match.oversize_handling, "NO_MATCH")
                }
              }
              dynamic "single_header" {
                for_each = try(byte_match_statement.value.field_to_match.type, "") == "SINGLE_HEADER" ? [1] : []
                content {
                  name = lower(byte_match_statement.value.field_to_match.name)
                }
              }
              dynamic "single_query_argument" {
                for_each = try(byte_match_statement.value.field_to_match.type, "") == "SINGLE_QUERY_ARGUMENT" ? [1] : []
                content {
                  name = lower(byte_match_statement.value.field_to_match.name)
                }
              }
            }

            dynamic "text_transformation" {
              for_each = try(byte_match_statement.value.text_transformations, [{ priority = 0, type = "NONE" }])
              content {
                priority = text_transformation.value.priority
                type     = text_transformation.value.type
              }
            }
          }
        }

        ##
        # Size Constraint Statement
        ##
        dynamic "size_constraint_statement" {
          for_each = try(rule.value.size_constraint, null) != null ? [rule.value.size_constraint] : []
          content {
            comparison_operator = size_constraint_statement.value.comparison_operator
            size                = size_constraint_statement.value.size

            field_to_match {
              dynamic "uri_path" {
                for_each = try(size_constraint_statement.value.field_to_match.type, "") == "URI_PATH" ? [1] : []
                content {}
              }
              dynamic "query_string" {
                for_each = try(size_constraint_statement.value.field_to_match.type, "") == "QUERY_STRING" ? [1] : []
                content {}
              }
              dynamic "method" {
                for_each = try(size_constraint_statement.value.field_to_match.type, "") == "METHOD" ? [1] : []
                content {}
              }
              dynamic "all_query_arguments" {
                for_each = try(size_constraint_statement.value.field_to_match.type, "") == "ALL_QUERY_ARGUMENTS" ? [1] : []
                content {}
              }
              dynamic "body" {
                for_each = try(size_constraint_statement.value.field_to_match.type, "") == "BODY" ? [1] : []
                content {
                  oversize_handling = try(size_constraint_statement.value.field_to_match.oversize_handling, "NO_MATCH")
                }
              }
              dynamic "single_header" {
                for_each = try(size_constraint_statement.value.field_to_match.type, "") == "SINGLE_HEADER" ? [1] : []
                content {
                  name = lower(size_constraint_statement.value.field_to_match.name)
                }
              }
              dynamic "single_query_argument" {
                for_each = try(size_constraint_statement.value.field_to_match.type, "") == "SINGLE_QUERY_ARGUMENT" ? [1] : []
                content {
                  name = lower(size_constraint_statement.value.field_to_match.name)
                }
              }
            }

            dynamic "text_transformation" {
              for_each = try(size_constraint_statement.value.text_transformations, [{ priority = 0, type = "NONE" }])
              content {
                priority = text_transformation.value.priority
                type     = text_transformation.value.type
              }
            }
          }
        }

        ##
        # Regex Pattern Set Reference Statement
        # Use arn for a literal ARN, or ref for a module-managed regex pattern set name.
        ##
        dynamic "regex_pattern_set_reference_statement" {
          for_each = try(rule.value.regex_pattern_set_reference, null) != null ? [rule.value.regex_pattern_set_reference] : []
          content {
            arn = try(regex_pattern_set_reference_statement.value.ref, null) != null ? aws_wafv2_regex_pattern_set.this[regex_pattern_set_reference_statement.value.ref].arn : regex_pattern_set_reference_statement.value.arn

            field_to_match {
              dynamic "uri_path" {
                for_each = try(regex_pattern_set_reference_statement.value.field_to_match.type, "") == "URI_PATH" ? [1] : []
                content {}
              }
              dynamic "query_string" {
                for_each = try(regex_pattern_set_reference_statement.value.field_to_match.type, "") == "QUERY_STRING" ? [1] : []
                content {}
              }
              dynamic "method" {
                for_each = try(regex_pattern_set_reference_statement.value.field_to_match.type, "") == "METHOD" ? [1] : []
                content {}
              }
              dynamic "all_query_arguments" {
                for_each = try(regex_pattern_set_reference_statement.value.field_to_match.type, "") == "ALL_QUERY_ARGUMENTS" ? [1] : []
                content {}
              }
              dynamic "body" {
                for_each = try(regex_pattern_set_reference_statement.value.field_to_match.type, "") == "BODY" ? [1] : []
                content {
                  oversize_handling = try(regex_pattern_set_reference_statement.value.field_to_match.oversize_handling, "NO_MATCH")
                }
              }
              dynamic "single_header" {
                for_each = try(regex_pattern_set_reference_statement.value.field_to_match.type, "") == "SINGLE_HEADER" ? [1] : []
                content {
                  name = lower(regex_pattern_set_reference_statement.value.field_to_match.name)
                }
              }
              dynamic "single_query_argument" {
                for_each = try(regex_pattern_set_reference_statement.value.field_to_match.type, "") == "SINGLE_QUERY_ARGUMENT" ? [1] : []
                content {
                  name = lower(regex_pattern_set_reference_statement.value.field_to_match.name)
                }
              }
            }

            dynamic "text_transformation" {
              for_each = try(regex_pattern_set_reference_statement.value.text_transformations, [{ priority = 0, type = "NONE" }])
              content {
                priority = text_transformation.value.priority
                type     = text_transformation.value.type
              }
            }
          }
        }
      }

      visibility_config {
        cloudwatch_metrics_enabled = try(rule.value.visibility_config.cloudwatch_metrics_enabled, true)
        metric_name                = try(rule.value.visibility_config.metric_name, rule.value.name)
        sampled_requests_enabled   = try(rule.value.visibility_config.sampled_requests_enabled, true)
      }
    }
  }

  visibility_config {
    cloudwatch_metrics_enabled = try(each.value.visibility_config.cloudwatch_metrics_enabled, true)
    metric_name                = try(each.value.visibility_config.metric_name, format("%s-%s", local.waf_name, each.value.name))
    sampled_requests_enabled   = try(each.value.visibility_config.sampled_requests_enabled, true)
  }

  tags = local.all_tags

  lifecycle {
    precondition {
      condition     = length(try(local.invalid_rate_based["rule_groups/${each.key}"], [])) == 0
      error_message = "Rule group '${each.key}': ${join("; ", try(local.invalid_rate_based["rule_groups/${each.key}"], []))}."
    }
  }
}
