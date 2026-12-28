package main

import rego.v1

# MGC.SEC.006 — Advisory credential variable controls (sensitive vs. ephemeral).
#
# Conceptual separation:
# - sensitive = true: redacts values from CLI/plan/apply output (applicable on all Terraform versions).
# - ephemeral = true: prevents persisting transient values in state/plan (Terraform >= 1.10 only,
#   and restricted to ephemeral-capable contexts such as provider config, ephemeral resources,
#   and write-only resource attributes '*_wo').
#
# Static analysis limitation:
# By default Conftest evaluates each '.tf' file independently (without '--combine'). When
# 'variables.tf' is scanned separately from 'versions.tf' and 'main.tf', terraform.required_version
# and resource/output references declared in other files are not visible to this policy.

__rego_metadata__ contains {
	"id": "MGC.SEC.006",
	"title": "Recommend ephemeral = true for transient credential variables",
	"description": "Recommends setting 'sensitive = true' (to prevent CLI/log exposure) and, where applicable on Terraform 1.10+, 'ephemeral = true' (to avoid state/plan persistence) on credential variables. Suppresses the ephemeral recommendation when the evaluated file declares Terraform < 1.10 or references the variable in non-ephemeral outputs/resources. Note: per-file static analysis cannot inspect cross-file references unless evaluated with '--combine'.",
	"severity": "LOW",
	"category": "HCL Static Analysis",
}

sec006_constraint_blocks_1_10(constraint) if {
	c := trim_space(constraint)
	matches := regex.find_all_string_submatch_n(`^(~>|<=|<|=)?\s*([0-9]+)\.([0-9]+)(\.[0-9]+)?$`, c, 1)
	count(matches) > 0
	m := matches[0]
	op := m[1]
	major := to_number(m[2])
	minor := to_number(m[3])
	patch := m[4]

	sec006_version_below_1_10(op, major, minor, patch)
}

sec006_version_below_1_10(_, major, _, _) if {
	major < 1
}

sec006_version_below_1_10(op, 1, minor, _) if {
	op in {"", "=", "<", "<="}
	minor < 10
}

sec006_version_below_1_10("<", 1, 10, _)

sec006_version_below_1_10("~>", 1, minor, patch) if {
	minor < 10
	patch != ""
}

sec006_terraform_version_incompatible if {
	tf_blk := hcl_blocks_of(object.get(input, "terraform", null))[_]
	rv := object.get(tf_blk, "required_version", null)
	is_string(rv)
	some part in split(rv, ",")
	sec006_constraint_blocks_1_10(part)
}

sec006_references_var(val, var_name) if {
	is_string(val)
	regex.match(sprintf(`\bvar\.%s\b`, [var_name]), val)
}

sec006_is_write_only_attr(path) if {
	count(path) > 0
	last := path[count(path) - 1]
	is_string(last)
	endswith(last, "_wo")
}

# Ephemeral values cannot be exported in non-ephemeral outputs.
sec006_used_in_non_ephemeral_context(var_name) if {
	outs := object.get(input, "output", null)
	is_object(outs)
	some _, raw_out in outs
	out_cfg := hcl_blocks_of(raw_out)[_]
	object.get(out_cfg, "ephemeral", false) != true
	walk(object.get(out_cfg, "value", null), [_, v])
	sec006_references_var(v, var_name)
}

# Ephemeral values cannot be assigned to persistent resource attributes (only '*_wo' write-only attributes).
sec006_used_in_non_ephemeral_context(var_name) if {
	resources := object.get(input, "resource", null)
	is_object(resources)
	some _, res_instances in resources
	is_object(res_instances)
	some _, raw_res in res_instances
	res_cfg := hcl_blocks_of(raw_res)[_]
	walk(res_cfg, [path, v])
	count(path) > 0
	not sec006_is_write_only_attr(path)
	sec006_references_var(v, var_name)
}

# Control 1 (sensitive): applies to all credential variables regardless of Terraform version or ephemeral eligibility.
warn contains msg if {
	vars := object.get(input, "variable", null)
	is_object(vars)
	some var_name, raw_cfg in vars
	var_cfg := hcl_blocks_of(raw_cfg)[_]
	hcl_is_credential_key(var_name)
	object.get(var_cfg, "sensitive", false) != true

	msg := hcl_format_msg(
		"MGC.SEC.006",
		"LOW",
		sprintf("Credential variable 'variable.%s' does not set 'sensitive = true'. Mark sensitive variables to prevent value exposure in CLI output and logs (also enforced as HIGH in Layer 1 via MGC.SEC.001).", [var_name]),
	)
}

# Control 2 (ephemeral): advisory recommendation when Terraform >= 1.10 and no incompatible context is detected.
warn contains msg if {
	not sec006_terraform_version_incompatible
	vars := object.get(input, "variable", null)
	is_object(vars)
	some var_name, raw_cfg in vars
	var_cfg := hcl_blocks_of(raw_cfg)[_]
	hcl_is_credential_key(var_name)
	object.get(var_cfg, "ephemeral", false) != true
	not sec006_used_in_non_ephemeral_context(var_name)

	msg := hcl_format_msg(
		"MGC.SEC.006",
		"LOW",
		sprintf("Credential variable 'variable.%s' does not set 'ephemeral = true'. If this credential is transient and only used in ephemeral/write-only contexts (Terraform 1.10+), consider enabling 'ephemeral = true' to avoid persisting it in state/plan.", [var_name]),
	)
}
