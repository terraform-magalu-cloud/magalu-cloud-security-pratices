package main

import rego.v1

# MGC.VAR.003 — Ensure Terraform variables and outputs define a non-empty description.
#
# Scope note:
# This policy verifies structural presence of a non-empty string 'description' (rejecting
# missing, null, non-string, empty, and whitespace-only values). It intentionally does not
# implement subjective semantic quality scoring; documentation quality belongs to code review.
#
# Governance:
# Severity LOW uses WARN so CI pipelines can enforce blocking behavior opt-in via '--fail-on-warn'.

__rego_metadata__ contains {
	"id": "MGC.VAR.003",
	"title": "Ensure Terraform variables and outputs define a description",
	"description": "Detects Terraform 'variable' and 'output' blocks whose 'description' attribute is missing, non-string, empty, or whitespace-only. Validates structural presence only without subjective semantic evaluation.",
	"severity": "LOW",
	"category": "HCL Static Analysis",
}

var003_description_issue(cfg) := "missing or non-string" if {
	d := object.get(cfg, "description", null)
	not is_string(d)
}

var003_description_issue(cfg) := "empty or whitespace-only" if {
	d := object.get(cfg, "description", null)
	is_string(d)
	trim_space(d) == ""
}

warn contains msg if {
	vars := object.get(input, "variable", null)
	is_object(vars)
	some var_name, raw_cfg in vars
	var_cfg := hcl_blocks_of(raw_cfg)[_]
	issue := var003_description_issue(var_cfg)

	msg := hcl_format_msg(
		"MGC.VAR.003",
		"LOW",
		sprintf("Variable 'variable.%s' has a %s 'description'.", [var_name, issue]),
	)
}

warn contains msg if {
	outs := object.get(input, "output", null)
	is_object(outs)
	some out_name, raw_cfg in outs
	out_cfg := hcl_blocks_of(raw_cfg)[_]
	issue := var003_description_issue(out_cfg)

	msg := hcl_format_msg(
		"MGC.VAR.003",
		"LOW",
		sprintf("Output 'output.%s' has a %s 'description'.", [out_name, issue]),
	)
}
