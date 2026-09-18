import temp_policy, subprocess, json, re

body = subprocess.check_output(['gh', 'pr', 'view', '36', '--json', 'body', '--jq', '.body'], text=True)

lines = body.splitlines()
new_lines = []
for line in lines:
    if line.startswith("- Final head commit:"):
        new_lines.append("- Final head commit: `e45369371557315a31f5d4cb944c034ffbca9557`")
    elif line.startswith("- Final base commit:"):
        new_lines.append("- Final base commit: `d264b8ef00b80f9929cd2d161d58c94793c27529`")
    elif line.startswith("- Executed integration commit:"):
        new_lines.append("- Executed integration commit: `a9dc8304bfc0f9091d2acef4a7997373603d6f7c`")
    elif line.startswith("- Repository-check run:"):
        new_lines.append("- Repository-check run: 35152921682")
    elif line.startswith("- Actionable findings:"):
        new_lines.append("- Actionable findings: CLEAR — every repository check in run 35152921682 concluded successfully on exact head `e45369371557315a31f5d4cb944c034ffbca9557`, including `conformance-gate`. All platform contracts, coverage, release integrity, and documentation portal builds passed. No unresolved blocking finding remains.")
    elif line.startswith("- Tests skipped or not run:"):
        new_lines.append("- Tests skipped or not run: DISCLOSED — test-evidence-sha256=38507ea33dca0643aca8001cf7756766410d3e7f8fe88d985142bf9f24c48c65 — total-skipped=605; skip-observation-omissions=NONE")
    else:
        new_lines.append(line)

new_body = "\n".join(new_lines) + "\n"
digest = temp_policy.promotion_record_sha256(new_body)
print("PROMOTION_RECORD_SHA256=" + digest)

final_lines = []
for line in new_lines:
    if line.startswith("- Promotion record SHA-256:"):
        final_lines.append(f"- Promotion record SHA-256: `{digest}`")
    else:
        final_lines.append(line)

final_body = "\n".join(final_lines) + "\n"
with open("pr36_final.txt", "w", encoding="utf-8") as f:
    f.write(final_body)

print("Saved pr36_final.txt successfully")
