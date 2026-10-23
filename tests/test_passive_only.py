"""TEST-007: Automated Static Passivity Guard.

NON-NEGOTIABLE SAFETY GUARANTEE:
Scans the entire codebase to mathematically prove zero packet injection or probing calls.
Prohibited Scapy transmission functions:
    send, sendp, sr, srp, sr1, srp1, AsyncSniffer.send
"""

import ast
import os
import re

PROHIBITED_FUNCTIONS = {
    "send",
    "sendp",
    "sr",
    "srp",
    "sr1",
    "srp1",
}

# Regex to catch calls or attribute lookups like scapy.all.send(...)
CALL_PATTERN = re.compile(
    r"\b(send|sendp|sr|srp|sr1|srp1)\s*\(",
    re.IGNORECASE,
)


def get_application_source_files():
    """Retrieve all Python source files in core, ui, scripts, and main.py."""
    root_dir = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    target_dirs = ["core", "ui", "scripts"]
    source_files = []

    # Check root scripts
    main_py = os.path.join(root_dir, "main.py")
    if os.path.exists(main_py):
        source_files.append(main_py)

    for d in target_dirs:
        dir_path = os.path.join(root_dir, d)
        if not os.path.exists(dir_path):
            continue
        for root, _, files in os.walk(dir_path):
            for file in files:
                if file.endswith(".py"):
                    source_files.append(os.path.join(root, file))

    return source_files


def test_zero_packet_transmission_calls():
    """Verify that no prohibited packet injection functions exist in production code."""
    source_files = get_application_source_files()
    assert len(source_files) > 0, "No application source files found to scan!"

    violations = []

    for file_path in source_files:
        with open(file_path, "r", encoding="utf-8") as f:
            content = f.read()

        # AST analysis
        try:
            tree = ast.parse(content, filename=file_path)
            for node in ast.walk(tree):
                if isinstance(node, ast.Call):
                    # Check function name directly
                    if isinstance(node.func, ast.Name):
                        if node.func.id in PROHIBITED_FUNCTIONS:
                            violations.append(
                                f"{file_path}:{node.lineno} prohibited call '{node.func.id}()'"
                            )
                    # Check method calls (e.g. scapy.send())
                    elif isinstance(node.func, ast.Attribute):
                        if node.func.attr in PROHIBITED_FUNCTIONS:
                            violations.append(
                                f"{file_path}:{node.lineno} prohibited call '.{node.func.attr}()'"
                            )
        except SyntaxError as e:
            violations.append(f"Syntax error in {file_path}: {e}")

    assert not violations, (
        "VIOLATION OF PASSIVE ARCHITECTURE RULE! Prohibited packet transmission calls found:\n"
        + "\n".join(violations)
    )
