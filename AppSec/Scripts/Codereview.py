import os
import re

LOG_PATTERN = re.compile(
    r'\b(log|logger|LOGGER)\.(info|debug|error|warn|trace|fatal)\s*\([\s\S]*?\);',
    re.IGNORECASE
)

SENSITIVE_PATTERN = re.compile(
    r'\b(?:user|login|token|access-token|email)\b',
    re.IGNORECASE
)


def find_sensitive_logs(java_file):
    try:
        with open(java_file, 'r', encoding='utf-8') as f:
            content = f.read()

        for match in LOG_PATTERN.finditer(content):
            log_statement = match.group(0)

            if SENSITIVE_PATTERN.search(log_statement):
                yield {
                    "file": java_file,
                    "statement": log_statement.strip()
                }

    except Exception as e:
        print(f"Error reading {java_file}: {e}")


def scan_project(project_root):
    for root, _, files in os.walk(project_root):
        for file in files:
            if file.endswith(".java"):
                yield from find_sensitive_logs(
                    os.path.join(root, file)
                )


if __name__ == "__main__":
    project_path = r"C:\MySpringProject"

    for result in scan_project(project_path):
        print("=" * 120)
        print(f"FILE: {result['file']}")
        print(result['statement'])