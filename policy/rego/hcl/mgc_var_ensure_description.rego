package main

import rego.v1

__rego_metadata__ contains {
	"id": "MGC.VAR.003",
	"title": "Ensure Terraform variables and outputs define a description",
	"description": "Detects Terraform 'variable' and 'output' blocks that do not define a non-empty 'description' for documentation and governance.",
	"severity": "LOW",
	"category": "HCL Static Analysis",
}

var003_missing_description(cfg) if {
	d := object.get(cfg, "description", null)
	not is_string(d)
}

var003_missing_description(cfg) if {
	d := object.get(cfg, "description", null)
	is_string(d)
	trim_space(d) == ""
}

deny contains msg if {
	some var_name, var_cfg in input.variable
	is_object(var_cfg)
	var003_missing_description(var_cfg)

	msg := sprintf("[MGC.VAR.003][LOW] Variable '%s' does not define a 'description'.", [var_name])
}

deny contains msg if {
	some out_name, out_cfg in input.output
	is_object(out_cfg)
	var003_missing_description(out_cfg)

	msg := sprintf("[MGC.VAR.003][LOW] Output '%s' does not define a 'description'.", [out_name])
}
