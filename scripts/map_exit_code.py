"""Map the reviewer's process exit status to the action's exit-code output.

The reviewer exits 1 both when it reports blocking findings and when Python dies on an
uncaught exception, so the status alone cannot tell a finding from a crash. The audit
record settles it: the reviewer writes status "ok" and critical_high_count only after a
review completes.

  0  the review ran and found nothing blocking
  1  the review ran and reported at least one Critical/High finding
  2  the review did not complete (crash, timeout, bad input, missing or unreadable record)
"""

import json
import sys
from pathlib import Path

CLEAN = 0
FINDINGS = 1
DID_NOT_RUN = 2


def map_exit_code(cli_exit: int, audit_log: Path) -> int:
    try:
        record = json.loads(audit_log.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        record = None
    completed = isinstance(record, dict) and record.get("status") == "ok"
    blocking = record.get("critical_high_count") if completed else None
    if not completed or not isinstance(blocking, int) or isinstance(blocking, bool):
        return DID_NOT_RUN
    if cli_exit == 0 and blocking == 0:
        return CLEAN
    if cli_exit == 1 and blocking > 0:
        return FINDINGS
    return DID_NOT_RUN


def main(argv: list[str]) -> int:
    if len(argv) != 3 or not argv[1].lstrip("-").isdigit():
        print(f"usage: {argv[0]} <cli-exit> <audit-log>", file=sys.stderr)
        return 64
    print(map_exit_code(int(argv[1]), Path(argv[2])))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
