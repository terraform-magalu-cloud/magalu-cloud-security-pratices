package main

import rego.v1

__rego_metadata__ contains {
	"id": "MGC.VAR.001",
	"title": "Ensure critical Terraform variables define a validation block",
	"description": "Detects Terraform variables whose names represent critical configuration inputs (CIDRs, regions, availability zones, ports, environments, roles, protocols, engines, retention) that do not define a 'validation' block.",
	"severity": "MEDIUM",
	"category": "HCL Static Analysis",
}

var001_is_critical_name(name) if {
	n := lower(name)
	regex.match(`(cidr|region|availability_zone|^az$|_az$|port|env|environment|role|engine|visibility|protocol|retention)`, n)
	not regex.match(`^(enable|disable|create|use|allow|skip|is|has)_`, n)
}

var001_has_validation(var_cfg) if {
	v := object.get(var_cfg, "validation", null)
	is_object(v)
}

var001_has_validation(var_cfg) if {
	v := object.get(var_cfg, "validation", null)
	is_array(v)
	count(v) > 0
}

deny contains msg if {
	some var_name, var_cfg in input.variable
	is_object(var_cfg)
	var001_is_critical_name(var_name)
	not var001_has_validation(var_cfg)

	msg := sprintf("[MGC.VAR.001][MEDIUM] Critical variable '%s' does not define a 'validation {}' block.", [var_name])
}
