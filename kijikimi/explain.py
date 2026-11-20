"""③ "왜 위험한가요?" 한 칸만 LLM으로 쓴다.

LLM에는 한국어 라벨과 개수만 보낸다. 경로·줄·커밋·코드·키 값은 보내지 않는다.
출력이 검증을 통과하지 못하면 rules.py의 고정 문장을 쓴다.
"""
import collections
import json
import re
import urllib.request

from . import rules
from .budget import call_with_deadline

LLM_CAP_S = 20
LLM_MIN_S = 5
MAX_CHARS = 400

HANGUL = re.compile(r"[가-힣]")
LETTER = re.compile(r"[A-Za-z가-힣]")
LONG_TOKEN = re.compile(r"[A-Za-z0-9_\-+=]{20,}")
FORBIDDEN_CHARS = set("/\\`<>|@#[]{}$")
FORBIDDEN_WORDS = (
    "http", "www.", ".com", "git ", "rm ", "sudo", "curl", "chmod", "export ",
    "삭제만", "지우기만", "지우면 됩니다", "지우면 해결", "지우면 안전", "삭제하면 해결", "삭제하면 됩니다",
)
# 조치·안심을 말하는 문장은 표현이 다양해서 단어 목록으로 다 못 막는다.
# 그래서 문장 단위로 나눠, 조치(지우기·관리 등)·안심·커밋 기록을 언급하는 문장은 통째로 버리고
# "무슨 일이 생길 수 있는지" 설명 문장만 남긴다. 커밋 기록 이야기는 고정 문장(rules.HISTORY_NOTE)으로 붙인다.
DROP_SENTENCE = re.compile(
    r"삭제|지우|지워|지운|제거|폐기|재발급|교체|변경하|바꾸|관리|보관|주의|조심|확인하|하세요|해야|하십시오|바랍니다|권장|추천"
    r"|안전(해|합|하다|하게|한)|해결|괜찮|문제\s*(없|않)|충분|걱정|상관\s*없|그만|끝이|커밋|기록|이력|히스토리"
    # 피해를 축소·부정하는 문장 ("이미 무효라 피해 없어요", "가짜일 수 있어요" 등)
    r"|무효|만료|폐기된|가짜|테스트용|예시|샘플|이미|안심|별일|드물|희박|적어요|적습니다|낮아요|낮습니다|크지 않|심각하지 않"
    r"|피해\s*(가|는|도)?\s*(없|생기지\s*않|적|크지)|위험\s*(하지\s*않|이\s*없|은\s*없|이\s*적|이\s*낮|도\s*없)"
    r"|않을\s*(수|거)|없을\s*(수|거)|아닐\s*(수|거)|아니에요|아닙니다"
)
# 남은 문장은 반드시 '피해가 생길 수 있다'는 방향이어야 한다
HARM_DIRECTION = re.compile(r"(수\s*있|위험|피해|유출|악용|청구|빠져|가로채|탈취|노출)")
SENTENCE_END = re.compile(r"(?<=[.!?。])\s+")
MIN_KEPT_CHARS = 25


def label_counts(findings):
    c = collections.Counter(f["rule_label"] for f in findings)
    return sorted(c.items(), key=lambda kv: (-kv[1], kv[0]))


def build_prompt(counts):
    lines = "\n".join(f"- {label}: {n}건" for label, n in counts)
    return (
        "너는 대학생 개발팀을 돕는 보안 도우미야. GitHub PR에서 아래 종류의 비밀값이 발견됐어.\n"
        f"{lines}\n\n"
        "이 비밀값이 다른 사람 손에 들어가면 어떤 일이 생길 수 있는지 한국어로 2~3문장, 300자 이내로 설명해 줘.\n"
        "규칙:\n"
        "- 해요체로 쉽게 쓴다. 과장하지 않는다.\n"
        "- 파일에서 지워도 커밋 기록에 남는다는 점을 꼭 넣는다.\n"
        "- 해결 방법, 명령어, 코드, 링크, 목록 기호는 쓰지 않는다. 설명 문장만 쓴다.\n"
    )


def validate(text):
    """통과하면 다듬은 문자열, 아니면 None."""
    if not isinstance(text, str):
        return None
    t = " ".join(text.split())
    if not t or len(t) > MAX_CHARS:
        return None
    letters = LETTER.findall(t)
    if not letters or len(HANGUL.findall(t)) / len(letters) < 0.7:
        return None
    if any(ch in FORBIDDEN_CHARS for ch in t):
        return None
    low = t.lower()
    if any(w in low for w in FORBIDDEN_WORDS):
        return None
    if LONG_TOKEN.search(t):
        return None
    if t.startswith(("-", "*", "1.", "1)")):
        return None
    kept = [x for x in SENTENCE_END.split(t)
            if x and not DROP_SENTENCE.search(x) and HARM_DIRECTION.search(x)]
    out = " ".join(kept[:3])
    if len(out) < MIN_KEPT_CHARS or not out.endswith((".", "!", "?", "요")):
        return None
    return out


def call_ollama(url, model, prompt, timeout):
    body = json.dumps({
        "model": model,
        "prompt": prompt,
        "stream": False,
        "keep_alive": -1,
        "options": {"temperature": 0.2, "num_predict": 220},
    }).encode("utf-8")
    req = urllib.request.Request(
        url.rstrip("/") + "/api/generate", data=body, headers={"Content-Type": "application/json"}
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        data = json.loads(resp.read().decode("utf-8"))
    return data.get("response", "")


def explain(findings, budget, url, model, caller=call_ollama):
    """(문단, 출처) 반환. 출처는 "ai" 또는 "template"."""
    labels = [f["rule_label"] for f in findings]
    fallback = rules.fixed_why(labels)
    timeout = budget.for_step(LLM_CAP_S)
    if timeout < LLM_MIN_S or not url:
        return fallback, "template"
    try:
        text = call_with_deadline(caller, (url, model, build_prompt(label_counts(findings)), timeout), timeout)
    except Exception:  # 어떤 실패든 템플릿으로 (봇은 멈추지 않는다)
        return fallback, "template"
    ok = validate(text)
    if ok is None:
        return fallback, "template"
    return ok + " " + rules.HISTORY_NOTE, "ai"
