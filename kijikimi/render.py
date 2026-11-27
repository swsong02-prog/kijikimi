"""comment.md 조립. 경로 문자열은 쓰지 않고, 커밋 화면의 diff 앵커(경로 해시)로만 위치를 가리킨다."""
import re

MARKER = "<!-- kijikimi -->"
MAX_ROWS = 100
REPO_RE = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")
HEX64 = re.compile(r"^[0-9a-f]{64}$")
HEX40 = re.compile(r"^[0-9a-f]{40}$")

SCOPE = "검사 범위: 이번 PR에 새로 들어온 커밋, 알려진 비밀값 패턴만 (모든 유출을 찾지는 못해요)"

STEPS = (
    "### 지금 할 일\n"
    "1. **이 키를 먼저 폐기하고 새로 발급받으세요.** 파일에서 지워도 커밋 기록에 남아서, 이미 새어 나간 것으로 봐야 해요.\n"
    "2. 새 키는 코드에 쓰지 말고 `.env` 파일에 넣으세요.\n"
    "3. `.env`를 `.gitignore`에 추가하세요. 이미 올라간 적이 있다면 Git 추적에서도 빼세요 (`git rm --cached .env`)."
)

ERROR_REASON = {
    "timeout": "시간 안에 검사를 끝내지 못했어요.",
    "exec": "검사 도구가 정상적으로 끝나지 않았어요.",
    "report": "검사 결과 파일을 읽지 못했어요.",
    "input": "검사할 커밋 정보를 확인하지 못했어요.",
}


def _location(repo, f):
    commit = f.get("commit")
    if not (isinstance(commit, str) and HEX40.match(commit)):
        return "위치 확인 불가", "-"
    url = f"https://github.com/{repo}/commit/{commit}"
    ph = f.get("path_hash")
    line = f.get("line")
    if isinstance(ph, str) and HEX64.match(ph):
        url += f"#diff-{ph}"
        if isinstance(line, int) and line > 0:
            url += f"R{line}"
    text = f"줄 {line}" if isinstance(line, int) and line > 0 else "파일 보기"
    return f"[{text}]({url})", f"`{commit[:7]}`"


def footer(source, model, timing=None):
    who = f"AI ({model}) — AI가 쓴 설명이라 틀릴 수 있어요. 아래 '지금 할 일'은 항상 고정 안내예요" if source == "ai" else "고정 문장"
    parts = [f"설명 작성: {who}", SCOPE]
    if timing is not None:
        parts.append(f"검사 시간 {timing:.0f}초")
    return "<sub>" + " · ".join(parts) + "</sub>"


AI_SKIP_REASON = {
    "llm": "AI 응답이 없거나 형식이 맞지 않았어요",
    "budget": "시간이 부족했어요",
    "diff": "변경 내용을 읽지 못했어요",
    "too_big": "변경 내용이 너무 커요",
}
AI_SCOPE = ("AI 검사 범위: PR 최종 변경분에서 새로 추가된 줄 중 비밀값 이름이 붙은 줄만 "
            "(값은 AI에게도 가려서 보냄, AI 판단이라 틀릴 수 있어요)")


def _ai_rows(repo, pr, findings):
    rows = ["| # | 위치 | AI 판단 |", "|---|---|---|"]
    pr_ok = REPO_RE.match(repo or "") and re.fullmatch(r"[0-9]{1,9}", str(pr or ""))
    for i, f in enumerate(findings[:MAX_ROWS], 1):
        ph, line = f.get("path_hash"), f.get("line")
        if pr_ok and isinstance(ph, str) and HEX64.match(ph) and isinstance(line, int) and line > 0:
            loc = f"[줄 {line}](https://github.com/{repo}/pull/{pr}/files#diff-{ph}R{line})"
        else:
            loc = "위치 확인 불가"
        rows.append(f"| {i} | {loc} | {f['kind_text']} |")
    return "\n".join(rows)


def ai_section(repo, pr, ai):
    """AI 탐지 결과 블록 목록. ai가 None이거나 꺼져 있으면 빈 목록."""
    if not ai or ai.get("reason") == "off":
        return []
    if ai.get("status") != "ok":
        why = AI_SKIP_REASON.get(ai.get("reason"), AI_SKIP_REASON["llm"])
        return [f"> **AI 검사는 이번에 생략됐어요** ({why}). 이 결과는 패턴 검사만으로 나온 거예요."]
    parts = []
    if ai["findings"]:
        parts.append(f"### AI가 찾은 검토 필요 항목 {len(ai['findings'])}건\n"
                     "알려진 키 패턴에는 걸리지 않았지만, 검사 서버의 로컬 AI가 코드 구조를 보고 비밀값으로 판단한 곳이에요. "
                     "직접 열어 진짜 값인지 확인해 주세요.\n\n" + _ai_rows(repo, pr, ai["findings"]))
    if ai.get("truncated"):
        parts.append("> 의심 줄이 많아서 AI는 그중 일부만 확인했어요.")
    parts.append(f"<sub>{AI_SCOPE}</sub>")
    return parts


def render_clean(timing=None, repo=None, pr=None, ai=None):
    has_ai = bool(ai and ai.get("status") == "ok" and ai["findings"])
    if has_ai:
        head = [f"### 키지킴이 검사 결과: 검토 필요 {len(ai['findings'])}건",
                "알려진 키 패턴은 없었지만, AI가 비밀값으로 의심하는 줄이 있어요."]
    else:
        head = ["### 키지킴이 검사 결과: 탐지 없음",
                "이번 PR에서 비밀값으로 보이는 문자열을 찾지 못했어요."]
    return "\n\n".join([
        MARKER,
        *head,
        *ai_section(repo, pr, ai),
        *([STEPS] if has_ai else []),
        f"<sub>{SCOPE}" + (f" · 검사 시간 {timing:.0f}초" if timing is not None else "") + "</sub>",
    ])


def render_error(reason, timing=None):
    msg = ERROR_REASON.get(reason, ERROR_REASON["exec"])
    return "\n\n".join([
        MARKER,
        "### 키지킴이 검사 결과: 검사 실패",
        f"{msg} **이건 \"깨끗하다\"는 뜻이 아니에요.** PR에 커밋을 하나 더 올리거나 Actions에서 다시 실행해 주세요.",
        "<sub>키지킴이" + (f" · 검사 시간 {timing:.0f}초" if timing is not None else "") + "</sub>",
    ])


def render_found(repo, findings, why, source, model, timing=None, pr=None, ai=None):
    if not REPO_RE.match(repo or ""):
        raise ValueError("invalid repo name")
    rows = ["| # | 위치 | 커밋 | 종류 |", "|---|---|---|---|"]
    for i, f in enumerate(findings[:MAX_ROWS], 1):
        loc, commit = _location(repo, f)
        rows.append(f"| {i} | {loc} | {commit} | {f['rule_label']} |")
    truncated = len(findings) > MAX_ROWS
    return "\n\n".join([
        MARKER,
        f"### 키지킴이 검사 결과: 위험 {len(findings)}건",
        "\n".join(rows),
        *([f"> **결과 일부만 표시했어요.** 위치 {len(findings) - MAX_ROWS}건은 댓글 길이 제한 때문에 빠졌어요. "
           "내 컴퓨터에서 `gitleaks git --redact` 로 이 브랜치를 검사하면 전체 위치를 볼 수 있어요."] if truncated else []),
        *ai_section(repo, pr, ai),
        "### 왜 위험한가요?\n" + why,
        STEPS,
        footer(source, model, timing),
    ])
