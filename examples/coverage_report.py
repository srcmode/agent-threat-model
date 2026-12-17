"""Print a compact coverage report for the bundled threat catalog.

Run it from the repository root with python examples/coverage_report.py
The script groups threats by surface and severity and then names any
controls that no threat references and any references that do not resolve.
"""

import sys
from collections import Counter
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from model.catalog import MODEL


def main():
    surfaces = Counter(threat.surface for threat in MODEL.threats)
    print("Threats by surface")
    for surface in sorted(surfaces):
        print(surface, surfaces[surface])
    print()
    print("Threats by severity")
    for severity, count in MODEL.by_severity().items():
        print(severity, count)
    print()
    uncovered = [control.id for control in MODEL.uncovered_controls()]
    print("Controls without a threat", uncovered or "none")
    print("Unknown control references", MODEL.unknown_control_refs() or "none")


if __name__ == "__main__":
    main()
