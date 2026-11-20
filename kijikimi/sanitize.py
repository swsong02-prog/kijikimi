"""gitleaks raw 보고서 → 안전한 findings (순수 함수).

남기는 것: 한국어 라벨, 경로의 SHA-256, 줄 번호, 40자 커밋 SHA.
버리는 것: Secret, Match, Fingerprint, Author, Email, Message, 경로 원문, RuleID 원문 등 나머지 전부.
"""
import hashlib
import re

from . import rules

HEX40 = re.compile(r"^[0-9a-f]{40}$")
MAX_FINDINGS = 5000  # 이보다 많으면 보고서 이상으로 본다


class ReportError(ValueError):
    """보고서 형식이 예상과 다름. 메시지에 보고서 내용을 담지 않는다."""


def _path_hash(path):
    if isinstance(path, str) and path:
        return hashlib.sha256(path.encode("utf-8")).hexdigest()
    return None


def _line(value):
    if isinstance(value, int) and not isinstance(value, bool) and value > 0:
        return value
    return None


def _commit(value):
    if isinstance(value, str) and HEX40.match(value):
        return value
    return None


def sanitize(report):
    if not isinstance(report, list):
        raise ReportError("report is not a list")
    out = []
    seen = set()
    if len(report) > MAX_FINDINGS:
        raise ReportError("too many findings")
    for item in report:
        if not isinstance(item, dict):
            raise ReportError("report item is not an object")
        f = {
            "rule_label": rules.label_for(item.get("RuleID")),
            "path_hash": _path_hash(item.get("File")),
            "line": _line(item.get("StartLine")),
            "commit": _commit(item.get("Commit")),
        }
        rid = item.get("RuleID") if isinstance(item.get("RuleID"), str) else None
        key = (rid, f["path_hash"], f["line"], f["commit"])   # 원래 규칙 기준. RuleID는 출력하지 않는다
        if key in seen:
            continue
        seen.add(key)
        out.append(f)
    return out
