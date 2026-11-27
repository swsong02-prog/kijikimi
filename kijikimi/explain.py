"""③ "왜 위험한가요?" 한 칸만 LLM으로 쓴다.

LLM에는 한국어 라벨과 개수만 보낸다. 경로·줄·커밋·코드·키 값은 보내지 않는다.
출력이 검증을 통과하지 못하면 rules.py의 고정 문장을 쓴다.
"""
import collections
import json
import os
import re
import urllib.request

from . import rules
from .budget import call_with_deadline, env_cap

LLM_CAP_S = env_cap("KIJIKIMI_EXPLAIN_CAP_S", 20)
LLM_MIN_S = 5
MAX_CHARS = 400

HANGUL = re.compile(r"[가-힣]")
LETTER = re.compile(r"[A-Za-z가-힣]")
LONG_TOKEN = re.compile(r"[A-Za-z0-9_\-+=]{20,}")
FORBIDDEN_CHARS = set("/\\`<>|@#[]{}$*")
LIST_MARK = re.compile(r"(^|\s)\d[.)]\s")          # 문장 중간의 "1. " 목록
# 앞 문장이 버려지면 "그러면 …"처럼 맥락 없이 시작하는 문장이 맨 앞에 올 수 있다 → 템플릿으로
DANGLING_START = ("그러면", "그래서", "이로 인해", "이로써", "이렇게", "이는", "이런", "이를", "이 때문", "또한", "그로 인해",
                  "따라서", "그리고", "하지만", "그러나", "게다가")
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
    # "가짜"는 '가짜 알림을 보낼 수 있어요'(피해)에도 쓰이므로 '키·값이 가짜'라는 축소 표현만 잡는다
    r"|무효|만료|폐기된|가짜\s*(키|값|비밀|토큰|라|이라|일|인|예요|입니다)|테스트용|예시|샘플|이미|안심|별일|드물|희박|적어요|적습니다|낮아요|낮습니다|크지 않|심각하지 않"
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
    # 근거 사실: 사람이 검토한 고정 문장을 주고 그 범위 안에서만 풀어 쓰게 한다 (모델이 사실을 지어내는 것을 줄임).
    # "커밋 기록에 남는다"는 HISTORY_NOTE로 따로 붙이므로 모델에게 요구하지 않는다.
    facts = "\n".join(f"- {rules.WHY.get(label, rules.WHY[rules.OTHER])}" for label, _ in counts[:3])
    return (
        "너는 대학생 개발팀을 돕는 보안 도우미야. GitHub PR에서 아래 종류의 비밀값이 발견됐어.\n"
        f"{lines}\n\n"
        "참고 사실 (이 내용 안에서만 설명하고, 여기 없는 사실은 지어내지 않는다):\n"
        f"{facts}\n\n"
        "이 비밀값이 다른 사람 손에 들어가면 구체적으로 어떤 피해가 생길 수 있는지 한국어 2~3문장으로 설명해 줘.\n"
        "규칙:\n"
        "- 해요체(~할 수 있어요)로 쉽게 쓴다. 과장하거나 비유하지 않는다.\n"
        "- 각 문장은 피해를 설명한다.\n"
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
    if t.startswith(("-", "*", "1.", "1)")) or LIST_MARK.search(t):
        return None
    kept = [x for x in SENTENCE_END.split(t)
            if x and not DROP_SENTENCE.search(x) and HARM_DIRECTION.search(x)]
    if kept and kept[0].startswith(DANGLING_START):
        return None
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


PROBE_S = 1.0


def ping_ollama(url):
    """Ollama가 떠 있는지 1초 안에 확인한다.

    WSL mirrored 네트워크에서는 꺼진 포트에 연결하면 거절되지 않고 기다리기만 해서,
    확인 없이 바로 생성 요청을 보내면 LLM 제한 시간(최대 20초)을 통째로 버린다.
    """
    with urllib.request.urlopen(url.rstrip("/") + "/api/version", timeout=PROBE_S) as resp:
        return resp.status == 200


def explain(findings, budget, url, model, caller=call_ollama, probe=None):
    """(문단, 출처) 반환. 출처는 "ai" 또는 "template"."""
    labels = [f["rule_label"] for f in findings]
    fallback = rules.fixed_why(labels)
    if os.environ.get("KIJIKIMI_EXPLAIN", "ai") == "template":   # LLM 설명을 끄고 고정 문장만 쓴다
        return fallback, "template"
    timeout = budget.for_step(LLM_CAP_S)
    if timeout < LLM_MIN_S or not url:
        return fallback, "template"
    if probe is None and caller is call_ollama:
        probe = ping_ollama
    if probe is not None:
        try:
            if not call_with_deadline(probe, (url,), PROBE_S + 0.5):
                return fallback, "template"
        except Exception:
            return fallback, "template"
        timeout = budget.for_step(LLM_CAP_S)
        if timeout < LLM_MIN_S:
            return fallback, "template"
    try:
        text = call_with_deadline(caller, (url, model, build_prompt(label_counts(findings)), timeout), timeout)
    except Exception:  # 어떤 실패든 템플릿으로 (봇은 멈추지 않는다)
        return fallback, "template"
    ok = validate(text)
    if ok is None:
        return fallback, "template"
    return ok + " " + rules.HISTORY_NOTE, "ai"
