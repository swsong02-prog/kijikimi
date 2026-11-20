"""가짜 gitleaks. FAKE_MODE로 동작을 고른다: clean / found / badjson / crash / hang / empty2."""
import json
import os
import sys
import time

args = sys.argv[1:]
report = args[args.index("--report-path") + 1]
mode = os.environ.get("FAKE_MODE", "clean")

if mode == "clean":
    sys.exit(0)
if mode == "found":
    with open(report, "w", encoding="utf-8") as fh:
        json.dump([{
            "RuleID": "aws-access-token", "File": "src/config.js", "StartLine": 12,
            "Commit": "a" * 40, "Secret": os.environ.get("FAKE_SECRET", "REDACTED"),
            "Match": os.environ.get("FAKE_SECRET", "REDACTED"), "Author": "x", "Email": "x@example.invalid",
        }], fh)
    sys.exit(2)
if mode == "empty2":
    with open(report, "w", encoding="utf-8") as fh:
        fh.write("[]")
    sys.exit(2)
if mode == "badjson":
    with open(report, "w", encoding="utf-8") as fh:
        fh.write("{not json")
    sys.exit(2)
if mode == "hang":
    time.sleep(30)
sys.exit(1)
