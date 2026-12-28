package main

import rego.v1

test_mgc_metadata_integrity if {
	valid_severities := {"CRITICAL", "HIGH", "MEDIUM", "LOW"}
	count(__rego_metadata__) == 60
	every meta in __rego_metadata__ {
		startswith(meta.id, "MGC.")
		is_string(meta.title)
		trim_space(meta.title) != ""
		is_string(meta.description)
		trim_space(meta.description) != ""
		meta.severity in valid_severities
		is_string(meta.category)
		trim_space(meta.category) != ""
	}
}
