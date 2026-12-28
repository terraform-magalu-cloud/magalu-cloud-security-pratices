import json
import os
import re
import sys
from collections import defaultdict

POLICY_ROOTS = ["policy/rego/mgc", "policy/rego/hcl"]
DOCS_OUTPUT_DIR = "docs/policies"
REPO_URL = "https://github.com/terraform-magalu-cloud/magalu-cloud-security-pratices"
RULE_AS_CODE_SRC = "rule-as-code.md"
RULE_AS_CODE_DST = "docs/rule-as-code.md"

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


def extract_metadata_object(content: str) -> str | None:
    """Extracts the balanced {...} object following __rego_metadata__, ignoring braces inside strings."""
    match = re.search(r"__rego_metadata__\s*(?::=|contains)\s*\{", content)
    if not match:
        return None

    start = match.end() - 1
    depth = 0
    in_string = False
    escaped = False

    for idx in range(start, len(content)):
        ch = content[idx]
        if in_string:
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == '"':
                in_string = False
            continue

        if ch == '"':
            in_string = True
        elif ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                return content[start : idx + 1]

    raise ValueError("Unbalanced braces in __rego_metadata__ block")


def parse_rego_metadata(file_path: str) -> dict | None:
    """Parses a .rego file to extract the __rego_metadata__ block."""
    with open(file_path, "r", encoding="utf-8") as f:
        content = f.read()

    raw_obj = extract_metadata_object(content)
    if raw_obj is None:
        return None

    metadata_str = re.sub(r",\s*([}\]])", r"\1", raw_obj)
    metadata_dict = json.loads(metadata_str)
    metadata_dict["filepath"] = file_path.replace("\\", "/")
    return metadata_dict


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

    md_parts.append(
        f"**Source Code:** [{os.path.basename(policy_data['filepath'])}]({REPO_URL}/blob/main/{policy_data['filepath']})\n"
    )

    return "\n".join(md_parts)


def sync_rule_as_code_doc() -> None:
    """Syncs root rule-as-code.md into docs/rule-as-code.md with GitHub links for MkDocs strict builds."""
    if not os.path.exists(RULE_AS_CODE_SRC):
        return

    with open(RULE_AS_CODE_SRC, "r", encoding="utf-8") as f:
        content = f.read()

    # Rewrite relative repo links (e.g. .github/workflows/..., .releaserc.json) to absolute GitHub URLs
    def rewrite_link(match: re.Match) -> str:
        label, target = match.group(1), match.group(2)
        if target.startswith(("http://", "https://", "#", "mailto:")):
            return match.group(0)
        clean_target = target.lstrip("./")
        return f"[{label}]({REPO_URL}/blob/main/{clean_target})"

    rendered = re.sub(r"\[([^\]]+)\]\(([^)]+)\)", rewrite_link, content)
    with open(RULE_AS_CODE_DST, "w", encoding="utf-8") as f:
        f.write(rendered)
    print(f"  - Synced {RULE_AS_CODE_SRC} to {RULE_AS_CODE_DST}")


def main():
    if not os.path.exists(DOCS_OUTPUT_DIR):
        os.makedirs(DOCS_OUTPUT_DIR)

    all_policies = []
    errors = []
    for policy_root in POLICY_ROOTS:
        if not os.path.exists(policy_root):
            continue
        for root, _, files in os.walk(policy_root):
            for file in sorted(files):
                if file.endswith(".rego") and not file.endswith("_test.rego"):
                    file_path = os.path.join(root, file)
                    try:
                        metadata = parse_rego_metadata(file_path)
                    except Exception as exc:
                        errors.append(f"{file_path}: {exc}")
                        continue
                    if metadata:
                        all_policies.append(metadata)

    if errors:
        for err in errors:
            print(f"ERROR parsing metadata from {err}", file=sys.stderr)
        sys.exit(1)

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

    sync_rule_as_code_doc()
    print("\nDocumentation generation complete.")


if __name__ == "__main__":
    main()
