with open("pr36_final.txt", "r", encoding="utf-8") as f:
    text = f.read()

lines = text.splitlines()
new_lines = []
for line in lines:
    if line.startswith("- Human acceptance evidence:"):
        new_lines.append("- Human acceptance evidence: https://github.com/TimeLordRaps/verifier/pull/36#issuecomment-5707069374")
    else:
        new_lines.append(line)

final_body = "\n".join(new_lines) + "\n"
with open("pr36_final.txt", "w", encoding="utf-8") as f:
    f.write(final_body)

import subprocess
subprocess.check_call(["gh", "pr", "edit", "36", "--body-file", "pr36_final.txt"])
print("PR 36 body successfully updated!")
