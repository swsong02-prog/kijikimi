# 키지킴이

[![test](https://github.com/swsong02-prog/kijikimi/actions/workflows/test.yml/badge.svg)](https://github.com/swsong02-prog/kijikimi/actions/workflows/test.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

GitHub PR에 비밀값(API 키, 토큰, 개인 키 등)이 들어가면 **머지 전에** 찾아서,
초보 개발자도 이해할 수 있는 **한국어 댓글**로 "왜 위험한지, 지금 뭘 해야 하는지" 알려 주는 PR 봇입니다.

![키지킴이 PR 댓글 예시](docs/comment-example.png)

<sub>실제 PR에 달린 댓글입니다 (가짜 키로 테스트). 키 값은 댓글·로그 어디에도 나오지 않고, 위치는 커밋 화면의 해당 줄 링크로만 보여 줍니다.</sub>

## 왜 만들었나

- 학생 프로젝트에서는 "일단 돌아가게" 키를 코드에 넣었다가 그대로 GitHub에 올리는 일이 흔합니다.
  파일에서 지워도 **커밋 기록에 남는다**는 걸 모르는 경우가 많습니다.
- 기존 도구는 영어로 "Secret detected"만 알려 줍니다. 초보자는 왜 위험한지, 무엇부터 해야 하는지 모릅니다.
- 키 모양이 정해진 패턴만 찾는 도구는 `os.getenv("SECRET_KEY", "기본값")`처럼
  **코드에 적힌 기본 비밀값**을 놓칩니다. 실제 학생 서비스의 공개 저장소 이력을 검사했을 때
  gitleaks 기본 규칙은 0건이었지만, 커밋 이력에는 로그인 토큰 서명 키와 서버 인증 키의 기본값이 남아 있었습니다.
  키지킴이 추가 규칙은 이 2건을 모두 찾습니다.
- 그런데 `DB_PASSWORD = "qwer1234!"`처럼 **모양이 제각각인 비밀번호**는 규칙으로 다 적을 수 없습니다.
  규칙을 넓히면 `TOKEN_TYPE = "bearer"` 같은 정상 코드까지 걸립니다. 이 판단을 **로컬 AI**에게 맡겼습니다.

## 무엇이 다른가

| | 키지킴이 |
|---|---|
| 알려 주는 방식 | PR에 **한국어 댓글** 1개. 키 종류별로 "왜 위험한가요?" + 고정된 "지금 할 일" 3단계 |
| 탐지 | [gitleaks](https://github.com/gitleaks/gitleaks) 기본 규칙 + **키지킴이 추가 규칙**(코드에 적힌 기본 비밀값) + **로컬 AI 판정**(모양이 제각각인 비밀번호, 따옴표 없는 `.env` 값, 비밀번호가 든 접속 주소) |
| 로컬 AI | 노트북의 Ollama `qwen2.5:3b`. 코드를 외부 AI 서비스로 보내지 않고, 노트북 안에서도 **값은 가린 채** 코드 구조만 보여 줌 |
| 우회 방지 | PR 안의 무시 설정(`.gitleaks.toml`, `.gitleaksignore`, `gitleaks:allow`)으로 검사를 끌 수 없음. 단, gitleaks 기본 설정이 건너뛰는 경로(이미지·문서 확장자, `node_modules/` 등)에 일부러 숨기는 경우는 막지 않음 |
| AI 안전장치 | AI 문장은 사람이 검토한 사실 범위 안에서만 쓰게 하고, 조치·안심·축소 표현은 걸러 냄. 실패하면 고정 문장 |
| 속도 | PR 이벤트부터 댓글까지 목표 45초, 실측 5~12초 |

## 로컬 AI 탐지 (v0.6)

```
PR 변경분 ─▶ 비밀값 이름이 붙은 줄만 고름 ─▶ 값 가리기 ─▶ 로컬 AI ─▶ "비밀/아님/모름"만 답함 ─▶ 고정 문장으로 댓글
```

- **값 가리기**: `DB_PASSWORD = "qwer1234!"`는 AI에게 `DB_PASSWORD = <STR len=9 kind=lower+digit+symbol>`로 갑니다.
  이름과 값의 모양(길이, 문자 종류)만 보이고 값은 보이지 않습니다. 주석도 지웁니다.
  숫자, 숫자가 섞인 단어, 따옴표 없는 설정값도 가립니다. 글자로만 된 변수 이름(`db_pass` 등)은 코드 구조를 읽기 위해 남깁니다.
- **AI는 정해진 답만**: JSON 스키마로 `secret / not_secret / unsure`와 종류만 답하게 합니다.
  답이 하나라도 빠지거나 형식이 틀리면 그 회차는 "AI 검사 생략"으로 표시합니다. AI가 쓴 문장은 댓글에 들어가지 않습니다.
- **AI는 추가만**: gitleaks 결과를 지우거나 낮추지 못합니다. PR이 코드 안에 AI를 속이는 글을 넣어도 최악은 AI 항목이 빠지는 것입니다.
- **범위**: PR 최종 변경분에서 새로 추가된 줄만 봅니다 (중간 커밋에서 넣었다 지운 값은 gitleaks 이력 검사가 맡음).
  AI 항목은 "검토 필요"로 표시하고 기본 설정에서는 검사를 실패시키지 않습니다 (`KIJIKIMI_FAIL_ON_REVIEW=1`로 변경).

**실측** (진짜 비밀값 6개 + 헷갈리는 정상 코드 4개를 넣은 PR, 실제 gitleaks 8.30.1 + `qwen2.5:3b`)

| 검사 방식 | 진짜 비밀값 6개 중 탐지 | 정상 코드 오탐 |
|---|---|---|
| gitleaks 기본 설정 | 0 | 0 |
| + 키지킴이 추가 규칙 | 3 | 0 |
| + 로컬 AI | **6** | **0** |

전체 소요 약 7초 (AI 판정 약 3초). 모델이 작아서 같은 질문에도 답이 흔들릴 수 있고, 위 표는 이 예시 기준입니다.

## 검증한 것

**실제 GitHub PR 테스트** (비공개 데모 저장소, 매번 무작위로 만든 가짜 키)

| 시나리오 | 결과 |
|---|---|
| 깨끗한 PR | "탐지 없음" 댓글, 검사 통과 |
| AWS 키가 들어간 PR | "위험 1건" + AI 설명, 검사 실패(머지 차단에 사용) |
| 같은 PR에 커밋 추가 | 새 댓글 없이 기존 댓글이 갱신 |
| 무시 설정으로 숨기기 시도 | 탐지 (아래 "개발하며 찾은 문제" 참고) |
| 머지 충돌을 풀면서 넣은 키 | 탐지, 머지 커밋을 정확히 가리킴 |
| Ollama가 꺼져 있을 때 | 2초 안에 고정 문장으로 전환 |
| 로그·댓글 전체에서 키 문자열 | 0건 |

**자동 테스트 79개** — 실제 gitleaks를 돌리는 통합 테스트 포함. PR마다 GitHub Actions에서 실행됩니다.

### 개발하며 찾은 문제

- **우회 구멍**: gitleaks는 따로 지정한 무시 파일과 별개로 "검사하는 폴더의 `.gitleaksignore`"를 항상 읽습니다.
  그래서 PR이 자기 키의 지문을 이 파일에 넣으면 숨길 수 있었습니다. 단위 테스트는 통과했지만 **실제 PR 테스트에서 발견**했고,
  PR이 파일을 넣을 수 없는 `.git` 폴더를 검사하도록 바꿨습니다. 기존 테스트가 왜 못 잡았는지도 고쳐서,
  예전 코드에서는 새 테스트가 실패하는 것을 확인했습니다.
- **20초 대기**: WSL 네트워크에서는 꺼진 Ollama에 연결하면 거절되지 않고 기다리기만 해서, 1초 상태 확인을 넣었습니다.
- **AI가 사실을 지어냄**: 두 모델(qwen2.5, exaone3.5)을 같은 조건으로 비교했더니 둘 다 근거 없는 피해를 지어냈습니다.
  사람이 검토한 고정 문장을 "참고 사실"로 주고 그 안에서만 쓰게 해서 정확도를 올렸습니다.

### AI 교차 검수

Claude Code로 만들고, **다른 회사의 AI(OpenAI Codex)가 독립적으로 코드를 검수**하는 방식으로 개발했습니다.
9차례 검수(9차 승인)에서 나온 지적(병합 커밋 누락, 취소 시 보고서 잔여물, 댓글 쓰기 경쟁 상태, 추가 규칙의 오탐·누락 등)을 모두 고치고
각 지적마다 그 문제를 재현하는 테스트를 추가했습니다.
v0.6 AI 탐지는 설계 검토 1회와 코드 검수 4회(4차 승인)를 거쳤습니다. 주요 지적: 가린 코드에 값이 남는 경로,
이상한 AI 응답으로 실행이 멈추는 문제, `++`로 시작하는 줄 때문에 diff 줄 번호가 어긋나는 문제.

## 로컬 검사 + 스킬 (커밋 전 1차)

PR 검사(2차, 강제) 전에 같은 규칙으로 먼저 걸러 주는 권고 단계입니다.

```
python kj_local.py .          # staged 변경 + push 안 한 커밋
python kj_local.py . --ai     # 로컬 Ollama로 staged 변경 추가 검사
```

- 같은 `gitleaks.toml`, 같은 우회 방지 플래그(`--gitleaks-ignore-path`, `--ignore-gitleaks-allow`, `.git` 폴더 대상)를 씁니다.
- 검사 범위는 PR 검사와 다릅니다(staged + push 안 한 커밋). 로컬 통과가 PR 통과를 보장하지 않습니다.
- 출력에 비밀값과 파일 경로 원문을 넣지 않습니다(경로는 해시). 사람이 볼 때만 `--show-paths`.
- 종료 코드: 0 깨끗 · 2 탐지 · 1 검사 미완료 · 4 AI 미완료(후보 상한 초과 포함) · 5 이력 미검사(원격 브랜치 없음) · 3 AI 검토 필요. 겹치면 2 > 1 > 4 > 5 > 3 > 0.
- AI 코딩 도구용 스킬: `skills/kijikimi/SKILL.md` (0·3만 커밋 가능으로 취급).

### 로컬 검사 설치

1. gitleaks 8.30.1 설치 (`winget install Gitleaks.Gitleaks` 등) 후 `gitleaks version` 확인
2. 이 저장소를 내려받고 그 폴더를 `KIJIKIMI_HOME` 환경변수로 지정
   - Windows: `setx KIJIKIMI_HOME "C:\Users\me\kijikimi"` (새 터미널부터 적용)
   - macOS·Linux: `~/.bashrc` 등에 `export KIJIKIMI_HOME=/path/to/kijikimi`
3. Claude Code: `skills/kijikimi` 폴더를 `~/.claude/skills/kijikimi`로 복사
4. 확인: 검사할 저장소에서 `python "$KIJIKIMI_HOME/kj_local.py" .`
- `GIT_INDEX_FILE`·`GIT_DIR` 같은 Git 환경변수가 설정된 상태에서는 검사하지 않습니다(종료 코드 1).
- 한계: linked worktree는 지원하지 않음(종료 코드 1). 스킬은 AI가 지침을 따를 때만 작동하므로 강제는 PR 검사가 맡습니다.

## 동작 순서

```
PR 열림/커밋 추가
  → ① gitleaks로 이번 PR에 새로 들어온 커밋만 검사 (머지 충돌 해결 중 넣은 내용 포함)
  → ② 결과 정리: 규칙 이름·파일 경로 해시·줄 번호·커밋만 남기고 나머지는 버림
  → ③ 종류별 설명: 로컬 LLM이 쓰고, 필터를 통과 못 하면 고정 문장
  → ④ PR 댓글 1개를 만들거나 갱신 (새 커밋을 올리면 같은 댓글이 바뀜)
```

## 안전 설계

| 위험 | 대응 |
|---|---|
| 키가 댓글·로그에 노출 | `--redact`, 결과에서 키·코드 줄·작성자 정보를 버림. 로그는 상태·건수·시간만 |
| 보고서 파일이 디스크에 남음 | 보고서를 파일로 쓰지 않음 (`--report-path -` → 메모리) |
| PR이 검사를 끄려는 시도 | PR 안의 무시 설정을 모두 무시. 고정 설정 사용, 작업 트리 대신 `.git` 폴더를 검사 |
| PR 코드가 노트북에서 실행됨 | PR 코드는 데이터로만 읽음. 실행하는 코드는 노트북에 미리 설치한 버전뿐. 포크 PR은 실행 안 함, 비공개 저장소에서만 사용 |
| AI가 틀린 안심·조치를 씀 | 조치·안심·축소 표현 문장은 버리고, 조치는 항상 고정 안내. 댓글에 "AI가 쓴 설명" 표시 |
| LLM·GitHub API가 느림 | 단계마다 절대 마감 시간. Ollama가 꺼져 있으면 1초 안에 고정 문장으로 전환 |
| 오래된 결과가 새 결과를 덮음 | 댓글 쓰기 전후로 PR의 최신 커밋 확인, 쓴 뒤 되읽어 확인, 중복 댓글 정리 |
| 워크플로 공급망 | 외부 Action은 커밋 SHA로 고정, gitleaks는 체크섬 확인 후 설치, 최소 권한 |

## 설치 (노트북)

필요한 것: WSL Ubuntu 24.04, Python 3.12, git 2.36+, gitleaks 8.30, Ollama.
Python 표준 라이브러리만 써서 설치할 패키지가 없습니다.

```bash
# 1) 봇 코드 (태그 버전으로 고정)
git clone --branch v0.5.0 https://github.com/swsong02-prog/kijikimi.git ~/kijikimi

# 2) gitleaks: https://github.com/gitleaks/gitleaks/releases 에서 linux_x64를 받아
#    체크섬을 확인하고 ~/bin/gitleaks 에 둔다

# 3) Ollama (Windows에 설치한 경우 ~/.wslconfig 에 networkingMode=mirrored)
ollama pull qwen2.5:3b

# 4) 검사할 저장소 Settings → Actions → Runners 에서 self-hosted 러너 등록
#    라벨: self-hosted, linux, kijikimi
cd ~/actions-runner && ./run.sh
```

검사할 저장소의 `.github/workflows/`에 [examples/workflow/kijikimi.yml](examples/workflow/kijikimi.yml)을 복사합니다.
**공개 저장소에는 쓰지 마세요.** 외부인의 PR이 팀 노트북에서 실행될 수 있습니다.

### 환경 변수 (선택)

| 이름 | 기본값 | 설명 |
|---|---|---|
| `KIJIKIMI_MODEL` | `qwen2.5:3b` | Ollama 모델 |
| `OLLAMA_URL` | `http://localhost:11434` | Ollama 주소 |
| `KIJIKIMI_BUDGET_S` | `45` | 전체 목표 시간(초) |
| `KIJIKIMI_FAIL_ON_FOUND` | `1` | 탐지 시 검사를 실패로 표시 (머지 차단에 사용) |
| `KIJIKIMI_DRY_RUN` | — | `1`이면 댓글 대신 화면에 출력 |

## 테스트

```bash
python3 -m unittest discover -s tests -t .
```

테스트에 쓰는 키는 실행할 때마다 무작위로 만든 가짜 값이며 저장소에 남기지 않습니다.

## 한계

- 알려진 패턴과 키지킴이 추가 규칙에 맞는 비밀값만 찾습니다. 모든 유출을 찾지는 못합니다.
- 이미 올라간 키는 지워도 기록에 남으므로, 탐지되면 키를 폐기하는 것이 먼저입니다.
- 노트북이 꺼져 있으면 검사가 돌지 않습니다 (해커톤 시연용 구성).

## 기여 · 보안

- 기여 방법: [CONTRIBUTING.md](CONTRIBUTING.md)
- 취약점 제보: [SECURITY.md](SECURITY.md) (공개 이슈 대신 비공개 제보)

## 라이선스

[MIT](LICENSE). 사용하는 gitleaks도 MIT 라이선스입니다.
