import json
import os
import re
from collections import defaultdict

POLICY_ROOTS = ["policy/rego/mgc", "policy/rego/hcl"]
DOCS_OUTPUT_DIR = "docs/policies"

SPECIAL_NOTICES = {
    "MGC.VM.001": """
!!! warning "Write-Only Attribute Limitation"
    `allocate_public_ipv4` is a `write-only` attribute in the `MagaluCloud/mgc` Terraform provider, so its resolved value is omitted from `resource_changes[].change.after`.
    Literal values (e.g. `allocate_public_ipv4 = true`) are detected via `input.configuration` fallback, while dynamic expressions or variables cannot be evaluated until the provider exposes the planned value.
""",
    "MGC.K8S.003": """
!!! warning "Write-Only Attribute Limitation"
    `enabled_server_group` is a `write-only` attribute in the `MagaluCloud/mgc` Terraform provider.
    Literal values (e.g. `enabled_server_group = false`) are detected via `input.configuration` fallback, while dynamic expressions or variables cannot be evaluated until the provider exposes the planned value.
""",
}

CATEGORY_CONFIG = {
    "Container Registry": ("container_registry", "Container Registry"),
    "HCL Static Analysis": ("hcl", "HCL Static Analysis"),
    "Virtual Machine": ("virtual_machine", "Virtual Machine"),
    "Load Balancer": ("loadbalancer", "Load Balancer"),
}


def parse_rego_metadata(file_path):
    """Parses a .rego file to extract the __rego_metadata__ block."""
    try:
        with open(file_path, "r", encoding="utf-8") as f:
            content = f.read()
        metadata_match = re.search(
            r"__rego_metadata__\s*(?::=|contains)\s*(\{.*?\})", content, re.DOTALL
        )
        if not metadata_match:
            return None

        metadata_str = metadata_match.group(1).replace(";", ",")
        metadata_str = re.sub(r",\s*([}\]])", r"\1", metadata_str)
        metadata_dict = json.loads(metadata_str)
        metadata_dict["filepath"] = file_path.replace("\\", "/")
        return metadata_dict
    except Exception as e:
        print(f"Error parsing metadata from {file_path}: {e}")
        return None


def generate_policy_markdown(policy_data):
    """Generates the Markdown content for a single policy."""
    severity_map = {
        "CRITICAL": "failure",
        "HIGH": "danger",
        "MEDIUM": "warning",
        "LOW": "info",
    }
    severity_level = policy_data.get("severity", "UNKNOWN").upper()
    severity_admonition = severity_map.get(severity_level, "note")

    md_parts = [
        f"## {policy_data.get('id', 'N/A')}: {policy_data.get('title', 'No Title')}\n",
        f'!!! {severity_admonition} "Severity: {severity_level}"\n',
        f"**Category:** `{policy_data.get('category', 'Uncategorized')}`\n",
        f"**Description:**\n{policy_data.get('description', 'No description provided.')}\n",
    ]

    if policy_data.get("id") in SPECIAL_NOTICES:
        md_parts.append(f"{SPECIAL_NOTICES[policy_data.get('id')]}\n")

    repo_url = (
        "https://github.com/terraform-magalu-cloud/magalu-cloud-security-pratices"
    )
    md_parts.append(
        f"**Source Code:** [{os.path.basename(policy_data['filepath'])}]({repo_url}/blob/main/{policy_data['filepath']})\n"
    )

    return "\n".join(md_parts)


def main():
    if not os.path.exists(DOCS_OUTPUT_DIR):
        os.makedirs(DOCS_OUTPUT_DIR)

    all_policies = []
    for policy_root in POLICY_ROOTS:
        if not os.path.exists(policy_root):
            continue
        for root, _, files in os.walk(policy_root):
            for file in files:
                if file.endswith(".rego") and not file.endswith("_test.rego"):
                    file_path = os.path.join(root, file)
                    metadata = parse_rego_metadata(file_path)
                    if metadata:
                        all_policies.append(metadata)

    policies_by_category = defaultdict(list)
    for policy in sorted(all_policies, key=lambda p: p.get("id", "")):
        raw_category = policy.get("category", "Uncategorized")
        slug, title = CATEGORY_CONFIG.get(
            raw_category,
            (
                raw_category.lower().replace(" ", ""),
                raw_category.replace("_", " ").title(),
            ),
        )
        policies_by_category[(slug, title)].append(policy)

    print("Generating policy documentation...")
    for (slug, title), policies in policies_by_category.items():
        category_md_path = os.path.join(DOCS_OUTPUT_DIR, f"{slug}.md")
        with open(category_md_path, "w", encoding="utf-8") as f:
            f.write(f"# {title} Policies\n\n")

            blocks = [f"{generate_policy_markdown(policy)}---" for policy in policies]
            f.write("\n\n".join(blocks) + "\n")
        print(f"  - Wrote {len(policies)} policies to {category_md_path}")

    print("\nDocumentation generation complete.")


if __name__ == "__main__":
    main()
