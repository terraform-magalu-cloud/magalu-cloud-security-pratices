package main

import rego.v1

__rego_metadata__ contains {
	"id": "MGC.SEC.005",
	"title": "Use local_sensitive_file for private keys and certificates",
	"description": "Detects 'local_file' resources writing private keys or certificate files (e.g., .key, .pem, id_rsa) instead of 'local_sensitive_file'.",
	"severity": "MEDIUM",
	"category": "Security",
}

sec005_sensitive_filename(filename) if {
	is_string(filename)
	regex.match(`(?i)(\.(key|pem|p12|pfx)|(^|/)id_(rsa|ed25519|ecdsa))$`, filename)
}

sec005_contains_private_key(content) if {
	is_string(content)
	regex.match(`-----BEGIN [A-Z ]*PRIVATE KEY-----`, content)
}

deny contains msg if {
	resource_change := input.resource_changes[_]
	resource_change.type == "local_file"
	resource_change.change.actions != ["delete"]
	config := resource_change.change.after
	is_object(config)

	sec005_sensitive_filename(config.filename)

	msg := sprintf("[MGC.SEC.005][MEDIUM] Resource '%s' writes sensitive key/certificate file '%s' using 'local_file'. Use 'local_sensitive_file' instead.", [resource_change.address, config.filename])
}

deny contains msg if {
	resource_change := input.resource_changes[_]
	resource_change.type == "local_file"
	resource_change.change.actions != ["delete"]
	config := resource_change.change.after
	is_object(config)

	not sec005_sensitive_filename(config.filename)
	sec005_contains_private_key(config.content)

	msg := sprintf("[MGC.SEC.005][MEDIUM] Resource '%s' writes private key material using 'local_file'. Use 'local_sensitive_file' instead.", [resource_change.address])
}
