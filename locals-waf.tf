##
# (c) 2021-2026
#     Cloud Ops Works LLC - https://cloudops.works/
#     Find us on:
#       GitHub: https://github.com/cloudopsworks
#       WebSite: https://cloudops.works
#     Distributed Under Apache v2.0 License
#

locals {
  # Enforce that exactly one of name or name_prefix is provided.
  # tobool() on a string always errors at plan time, producing a clear message.
  _name_check = (var.name == null && var.name_prefix == null) ? tobool("ERROR: Either 'name' or 'name_prefix' must be provided") : true

  waf_name       = var.name != null ? var.name : format("%s-%s", var.name_prefix, local.system_name)
  waf_scope      = try(var.settings.scope, "REGIONAL")
  default_action = try(var.settings.default_action, "allow")

  managed_rules         = try(var.settings.managed_rules, [])
  rule_group_references = try(var.settings.rule_group_references, [])
  custom_rule_groups    = try(var.settings.rule_groups, [])
  custom_rules          = try(var.settings.custom_rules, [])

  ip_sets              = try(var.settings.ip_sets, [])
  regex_pattern_sets   = try(var.settings.regex_pattern_sets, [])
  api_keys             = try(var.settings.api_keys, [])
  web_acl_associations = try(var.settings.associations, [])

  logging_enabled        = try(var.settings.logging.enabled, false)
  waf_log_retention_days = try(var.settings.logging.retention_in_days, 90)
  logging_destinations = concat(
    local.logging_enabled ? [aws_cloudwatch_log_group.waf_logging[0].arn] : [],
    try(var.settings.logging.destination_arns, [])
  )

  # Statement keys accepted inside not_statement / and_statement / or_statement.
  nested_leaf_statements = [
    "ip_set_reference", "geo_match", "label_match", "asn_match", "byte_match", "size_constraint",
    "sqli_match", "xss_match", "regex_match", "regex_pattern_set_reference",
  ]
  logical_statements = ["not_statement", "and_statement", "or_statement"]
  known_statements   = concat(local.nested_leaf_statements, local.logical_statements, ["rate_based"])

  # Statements found inside each logical level of the custom rules, with their parent type.
  nested_statements_l1 = flatten([
    for r in local.custom_rules : [
      for parent in local.logical_statements : [
        for i, s in try(r[parent].statements, [r[parent]], []) :
        { rule = r.name, parent = parent, path = "${parent}[${i}]", statement = s } if s != null
      ]
    ]
  ])
  nested_statements_l2 = flatten([
    for n in local.nested_statements_l1 : [
      for parent in local.logical_statements : [
        for i, s in try(n.statement[parent].statements, [n.statement[parent]], []) :
        { rule = n.rule, parent = parent, path = "${n.path}.${parent}[${i}]", statement = s } if s != null
      ]
    ]
  ])
  nested_statements_l3 = flatten([
    for n in local.nested_statements_l2 : [
      for parent in local.logical_statements : [
        for i, s in try(n.statement[parent].statements, [n.statement[parent]], []) :
        { rule = n.rule, parent = parent, path = "${n.path}.${parent}[${i}]", statement = s } if s != null
      ]
    ]
  ])

  # Without this check, an unsupported nested statement would be dropped from the rule.
  nested_statement_checks = concat(
    [for n in concat(local.nested_statements_l1, local.nested_statements_l2) : {
      rule  = n.rule
      path  = n.path
      found = [for k in local.known_statements : k if try(n.statement[k], null) != null]
      allowed = concat(
        local.nested_leaf_statements,
        [for k in local.logical_statements : k if k == "not_statement" || k != n.parent]
      )
    }],
    [for n in local.nested_statements_l3 : {
      rule    = n.rule
      path    = n.path
      found   = [for k in local.known_statements : k if try(n.statement[k], null) != null]
      allowed = local.nested_leaf_statements
    }]
  )
  invalid_nested_statements = {
    for c in local.nested_statement_checks :
    c.rule => "${c.path} (found: ${length(c.found) == 0 ? "none" : join(", ", c.found)})"...
    if length(c.found) != 1 || length(setsubtract(c.found, c.allowed)) > 0
  }

  # Every rate_based statement. "owner" is the key that the resource preconditions look up.
  rate_based_statements = concat(
    [for r in local.custom_rules : {
      owner = "custom_rules/${r.name}", path = "rate_based", statement = r.rate_based
    } if try(r.rate_based, null) != null],
    flatten([for rg in local.custom_rule_groups : [for r in try(rg.rules, []) : {
      owner = "rule_groups/${rg.name}", path = "rule '${r.name}' rate_based", statement = r.rate_based
    } if try(r.rate_based, null) != null]])
  )
  rate_based_custom_keys = [
    "ip", "forwarded_ip", "http_method", "asn", "header", "cookie", "query_argument",
    "query_string", "uri_path", "label_namespace", "ja3_fingerprint", "ja4_fingerprint",
  ]

  # Statements found at each logical level of the scope-down statements, with their parent type.
  scope_down_statements_l0 = [
    for r in local.rate_based_statements :
    { owner = r.owner, parent = "none", path = "${r.path}.scope_down_statement", statement = r.statement.scope_down_statement }
    if try(r.statement.scope_down_statement, null) != null
  ]
  scope_down_statements_l1 = flatten([
    for n in local.scope_down_statements_l0 : [
      for parent in local.logical_statements : [
        for i, s in try(n.statement[parent].statements, [n.statement[parent]], []) :
        { owner = n.owner, parent = parent, path = "${n.path}.${parent}[${i}]", statement = s } if s != null
      ]
    ]
  ])
  scope_down_statements_l2 = flatten([
    for n in local.scope_down_statements_l1 : [
      for parent in local.logical_statements : [
        for i, s in try(n.statement[parent].statements, [n.statement[parent]], []) :
        { owner = n.owner, parent = parent, path = "${n.path}.${parent}[${i}]", statement = s } if s != null
      ]
    ]
  ])
  scope_down_checks = concat(
    [for n in concat(local.scope_down_statements_l0, local.scope_down_statements_l1) : {
      owner = n.owner
      path  = n.path
      found = [for k in local.known_statements : k if try(n.statement[k], null) != null]
      allowed = concat(
        local.nested_leaf_statements,
        [for k in local.logical_statements : k if k == "not_statement" || k != n.parent]
      )
    }],
    [for n in local.scope_down_statements_l2 : {
      owner   = n.owner
      path    = n.path
      found   = [for k in local.known_statements : k if try(n.statement[k], null) != null]
      allowed = local.nested_leaf_statements
    }]
  )

  # Without these checks, an unsupported setting would be dropped and the rate limit
  # would count other requests than intended.
  rate_based_errors = concat(
    [for c in local.scope_down_checks : {
      owner = c.owner
      error = "${c.path} (found: ${length(c.found) == 0 ? "none" : join(", ", c.found)}) must set exactly one leaf or logical statement; logical statements nest up to 2 levels, and_statement cannot directly contain and_statement, nor or_statement another or_statement"
    } if length(c.found) != 1 || length(setsubtract(c.found, c.allowed)) > 0],
    flatten([for r in local.rate_based_statements : [
      for i, k in try([for k in r.statement.custom_keys : k], []) : {
        owner = r.owner
        error = "${r.path}.custom_keys[${i}] must set exactly one of: ${join(", ", local.rate_based_custom_keys)}"
      } if try(length(keys(k)) != 1 || !contains(local.rate_based_custom_keys, keys(k)[0]), true)
    ]]),
    [for r in local.rate_based_statements : {
      owner = r.owner
      error = "${r.path} must set custom_keys (1 to 5) when aggregate_key_type is CUSTOM_KEYS, and only then"
    } if try(r.statement.aggregate_key_type, "IP") == "CUSTOM_KEYS" ? !contains(range(1, 6), try(length(r.statement.custom_keys), 0)) : try(length(r.statement.custom_keys), 0) > 0],
    [for r in local.rate_based_statements : {
      owner = r.owner
      error = "${r.path} must set forwarded_ip_config when it aggregates by forwarded IP"
      } if try(r.statement.forwarded_ip_config, null) == null && (
      try(r.statement.aggregate_key_type, "IP") == "FORWARDED_IP" ||
      anytrue([for k in try([for k in r.statement.custom_keys : k], []) : try(contains(keys(k), "forwarded_ip"), false)])
    )],
    [for r in local.rate_based_statements : {
      owner = r.owner
      error = "${r.path} must set scope_down_statement when aggregate_key_type is CONSTANT"
    } if try(r.statement.aggregate_key_type, "IP") == "CONSTANT" && try(r.statement.scope_down_statement, null) == null]
  )
  invalid_rate_based = { for e in local.rate_based_errors : e.owner => e.error... }
}
