package main

import rego.v1

# MGC.VAR.001 — Ensure critical Terraform variables define structurally valid validation blocks.
#
# Critical variable taxonomy (matched on delimited tokens: start/end or '_'/'-'):
# - Network & Addressing : cidr, cidrs, port, ports, protocol, protocols
# - Topology & Location  : region, regions, availability_zone, availability_zones, az, azs
# - Environment          : env, environment
# - Access & Visibility  : role, roles, visibility
# - Data & Lifecycle     : engine, retention
#
# Excluded boolean/action prefixes: enable_, disable_, create_, use_, allow_, skip_, is_, has_, should_.
#
# Limitation:
# This policy verifies the presence and structural integrity of 'validation {}' blocks
# ('condition' and non-empty 'error_message'). It does not evaluate semantic effectiveness
# of Terraform expressions (e.g., 'condition = true' is structurally valid but semantically weak).

__rego_metadata__ contains {
	"id": "MGC.VAR.001",
	"title": "Ensure critical Terraform variables define a validation block",
	"description": "Detects Terraform variables classified as critical configuration inputs (CIDRs, regions, availability zones, ports, environments, roles, protocols, visibility, engines, retention) using token-bounded matching that omit a 'validation' block or define one with missing/invalid 'condition' or 'error_message'. Verifies structural presence only and does not assert semantic effectiveness of the condition expression.",
	"severity": "MEDIUM",
	"category": "HCL Static Analysis",
}

var001_is_critical_name(name) if {
	is_string(name)
	n := lower(trim_space(name))
	regex.match(`(^|[_-])(cidr|cidrs|region|regions|availability[_-]?zone|availability[_-]?zones|az|azs|port|ports|protocol|protocols|env|environment|role|roles|engine|visibility|retention)([_-]|$)`, n)
	not regex.match(`^(enable|disable|create|use|allow|skip|is|has|should)[_-]`, n)
}

var001_valid_condition(blk) if {
	c := object.get(blk, "condition", null)
	is_boolean(c)
}

var001_valid_condition(blk) if {
	c := object.get(blk, "condition", null)
	is_string(c)
	trimmed := trim_space(c)
	trimmed != ""
	trimmed != "${}"
}

var001_valid_error_message(blk) if {
	m := object.get(blk, "error_message", null)
	is_string(m)
	trim_space(m) != ""
}

# 1. Critical variable missing any validation {} block.
deny contains msg if {
	vars := object.get(input, "variable", null)
	is_object(vars)
	some var_name, raw_cfg in vars
	var_cfg := hcl_blocks_of(raw_cfg)[_]
	var001_is_critical_name(var_name)
	validations := hcl_blocks_of(object.get(var_cfg, "validation", null))
	count(validations) == 0

	msg := hcl_format_msg(
		"MGC.VAR.001",
		"MEDIUM",
		sprintf("Critical variable 'variable.%s' does not define a 'validation {}' block.", [var_name]),
	)
}

# 2. Critical variable has a validation {} block missing or with invalid 'condition'.
deny contains msg if {
	vars := object.get(input, "variable", null)
	is_object(vars)
	some var_name, raw_cfg in vars
	var_cfg := hcl_blocks_of(raw_cfg)[_]
	var001_is_critical_name(var_name)
	validations := hcl_blocks_of(object.get(var_cfg, "validation", null))
	some idx, blk in validations
	not var001_valid_condition(blk)

	msg := hcl_format_msg(
		"MGC.VAR.001",
		"MEDIUM",
		sprintf("Critical variable 'variable.%s' has an invalid 'validation[%d]' block: missing or invalid 'condition' attribute.", [var_name, idx]),
	)
}

# 3. Critical variable has a validation {} block missing or with empty 'error_message'.
deny contains msg if {
	vars := object.get(input, "variable", null)
	is_object(vars)
	some var_name, raw_cfg in vars
	var_cfg := hcl_blocks_of(raw_cfg)[_]
	var001_is_critical_name(var_name)
	validations := hcl_blocks_of(object.get(var_cfg, "validation", null))
	some idx, blk in validations
	not var001_valid_error_message(blk)

	msg := hcl_format_msg(
		"MGC.VAR.001",
		"MEDIUM",
		sprintf("Critical variable 'variable.%s' has an invalid 'validation[%d]' block: missing or empty 'error_message' attribute.", [var_name, idx]),
	)
}
