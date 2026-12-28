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
}
