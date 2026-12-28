package main

import rego.v1

__rego_metadata__ contains {
	"id": "MGC.VAR.002",
	"title": "Ensure Terraform variables declare an explicit type",
	"description": "Detects Terraform 'variable' blocks that omit an explicit 'type' constraint, which can lead to unintended type coercion or misconfiguration.",
	"severity": "LOW",
	"category": "HCL Static Analysis",
}

var002_var_configs(raw) := [raw] if {
	is_object(raw)
} else := [cfg | some cfg in raw; is_object(cfg)] if {
	is_array(raw)
} else := []

deny contains msg if {
	some var_name, raw_cfg in input.variable
	var_cfg := var002_var_configs(raw_cfg)[_]
	t := object.get(var_cfg, "type", null)
	not is_string(t)

	msg := sprintf("[MGC.VAR.002][LOW] Variable '%s' does not declare an explicit 'type'.", [var_name])
}

deny contains msg if {
	some var_name, raw_cfg in input.variable
	var_cfg := var002_var_configs(raw_cfg)[_]
	t := object.get(var_cfg, "type", null)
	is_string(t)
	trim_space(t) == ""

	msg := sprintf("[MGC.VAR.002][LOW] Variable '%s' does not declare an explicit 'type'.", [var_name])
}
