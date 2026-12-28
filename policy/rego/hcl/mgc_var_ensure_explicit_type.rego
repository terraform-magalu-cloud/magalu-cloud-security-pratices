package main

import rego.v1

# MGC.VAR.002 — Ensure Terraform variables declare an explicit type constraint.
#
# Parser contract (Conftest hcl2 / hcl2json):
# All Terraform type expressions (string, number, bool, any, list(...), map(...),
# set(...), object({...}), tuple([...])) are serialized as strings wrapped in "${...}".
# Non-empty object/array representations are also accepted defensively for alternative parsers.
#
# Governance:
# Severity LOW uses WARN so CI pipelines can enforce blocking behavior opt-in via '--fail-on-warn'.

__rego_metadata__ contains {
	"id": "MGC.VAR.002",
	"title": "Ensure Terraform variables declare an explicit type",
	"description": "Detects Terraform 'variable' blocks that omit an explicit 'type' constraint (or leave it empty/invalid) and emits an independent advisory warning when the generic 'any' type is used. Compatible with primitive, collection (list, map, set), structural (object, tuple), and 'any' Terraform type expressions.",
	"severity": "LOW",
	"category": "HCL Static Analysis",
}

var002_has_valid_type(var_cfg) if {
	t := object.get(var_cfg, "type", null)
	is_string(t)
	trimmed := trim_space(t)
	trimmed != ""
	not regex.match(`^\$\{\s*\}$`, trimmed)
}

var002_has_valid_type(var_cfg) if {
	t := object.get(var_cfg, "type", null)
	is_object(t)
	count(t) > 0
}

var002_has_valid_type(var_cfg) if {
	t := object.get(var_cfg, "type", null)
	is_array(t)
	count(t) > 0
}

var002_is_any_type(var_cfg) if {
	t := object.get(var_cfg, "type", null)
	is_string(t)
	regex.match(`^(\$\{\s*any\s*\}|any)$`, lower(trim_space(t)))
}

# 1. Missing, empty, or invalid type constraint.
warn contains msg if {
	vars := object.get(input, "variable", null)
	is_object(vars)
	some var_name, raw_cfg in vars
	var_cfg := hcl_blocks_of(raw_cfg)[_]
	not var002_has_valid_type(var_cfg)

	msg := hcl_format_msg(
		"MGC.VAR.002",
		"LOW",
		sprintf("Variable 'variable.%s' does not declare an explicit 'type' constraint.", [var_name]),
	)
}

# 2. Independent advisory warning when 'any' is explicitly declared.
warn contains msg if {
	vars := object.get(input, "variable", null)
	is_object(vars)
	some var_name, raw_cfg in vars
	var_cfg := hcl_blocks_of(raw_cfg)[_]
	var002_is_any_type(var_cfg)

	msg := hcl_format_msg(
		"MGC.VAR.002",
		"LOW",
		sprintf("Variable 'variable.%s' uses the generic 'any' type constraint. Consider declaring a more specific type when the expected shape is known.", [var_name]),
	)
}
