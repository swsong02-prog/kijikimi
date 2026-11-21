# 키지킴이

GitHub PR에 비밀값(API 키, 토큰, 개인 키 등)이 들어가면 **머지 전에** 찾아서,
초보 개발자도 이해할 수 있는 **한국어 댓글**로 알려 주는 PR 봇입니다.

- 탐지: [gitleaks](https://github.com/gitleaks/gitleaks) 기본 규칙 (오픈소스)
- 설명: 노트북에서 돌아가는 로컬 LLM (Ollama, `qwen2.5:3b`). 코드나 키를 외부 AI 서비스로 보내지 않습니다.
- 실행: 팀 노트북의 GitHub Actions self-hosted 러너 (WSL Ubuntu)

## 댓글 예시

```
### 키지킴이 검사 결과: 위험 1건

| # | 위치  | 커밋     | 종류        |
|---|-------|----------|-------------|
| 1 | 줄 3  | 12501f7  | AWS 접근 키 |

### 왜 위험한가요?
(AI가 쓴 2~3문장. 실패하면 사람이 검토한 고정 문장)
파일에서 지워도 Git 커밋 기록에는 그대로 남기 때문에, 한 번 올라간 키는 이미 새어 나간 것으로 봐야 해요.

### 지금 할 일
1. 이 키를 먼저 폐기하고 새로 발급받으세요.
2. 새 키는 코드에 쓰지 말고 .env 파일에 넣으세요.
3. .env를 .gitignore에 추가하세요.
```

키 값은 댓글·로그 어디에도 나오지 않습니다. 위치는 커밋 화면의 해당 줄 링크로만 보여 줍니다.

## 동작 순서

```
PR 열림/커밋 추가
  → ① gitleaks로 이번 PR에 새로 들어온 커밋만 검사 (머지 충돌 해결 중 넣은 내용 포함)
  → ② 결과 정리: 규칙 이름·파일 경로 해시·줄 번호·커밋만 남기고 나머지는 버림
  → ③ 종류별 설명: 로컬 LLM이 쓰고, 필터를 통과 못 하면 고정 문장
  → ④ PR 댓글 1개를 만들거나 갱신 (새 커밋을 올리면 같은 댓글이 바뀜)
```

목표 시간: PR 이벤트부터 댓글까지 45초 이내 (실측 5~12초).

## 안전 설계

| 위험 | 대응 |
|---|---|
| 키가 댓글·로그에 노출 | `--redact`, 결과에서 키·코드 줄·작성자 정보를 버림. 로그는 상태·건수·시간만 |
| 보고서 파일이 디스크에 남음 | 보고서를 파일로 쓰지 않음 (`--report-path -` → 메모리) |
| PR이 검사를 끄려는 시도 | PR 안의 `.gitleaks.toml`, `.gitleaksignore`, `gitleaks:allow` 주석을 모두 무시. 고정 설정 사용, 작업 트리 대신 `.git` 폴더를 검사 |
| PR 코드가 노트북에서 실행됨 | PR 코드는 데이터로만 읽음. 실행하는 코드는 노트북에 미리 설치한 버전뿐. 포크 PR은 실행 안 함, 비공개 저장소에서만 사용 |
| AI가 틀린 안심·조치를 씀 | AI에는 키 종류·건수만 보냄. 조치·안심·축소 표현 문장은 버리고, 조치는 항상 고정 안내. 댓글에 "AI가 쓴 설명" 표시 |
| LLM·GitHub API가 느림 | 단계마다 절대 마감 시간. Ollama가 꺼져 있으면 1초 안에 고정 문장으로 전환 |
| 오래된 커밋 결과로 댓글이 덮임 | 댓글 쓰기 전후로 PR의 최신 커밋을 확인 |

## 설치 (노트북)

필요한 것: WSL Ubuntu 24.04, Python 3.12, git 2.36+, gitleaks 8.30, Ollama

```bash
# 1) 봇 코드 (태그 버전으로 고정)
git clone --branch v0.3 <이 저장소> ~/kijikimi

# 2) gitleaks
#    https://github.com/gitleaks/gitleaks/releases 에서 linux_x64 받아 ~/bin/gitleaks 에 둔다

# 3) Ollama (Windows에 설치한 경우 ~/.wslconfig 에 networkingMode=mirrored)
ollama pull qwen2.5:3b

# 4) 저장소 Settings → Actions → Runners 에서 self-hosted 러너 등록
#    라벨: self-hosted, linux, kijikimi
cd ~/actions-runner && ./run.sh
```

검사할 저장소의 `.github/workflows/`에 [examples/workflow/kijikimi.yml](examples/workflow/kijikimi.yml)을 복사합니다.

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
실제 gitleaks로 탐지·우회 시도·머지 충돌 등을 검사하는 통합 테스트가 포함되어 있습니다.

## 한계

- 알려진 패턴의 비밀값만 찾습니다. 모든 유출을 찾지는 못합니다.
- 이미 올라간 키는 지워도 기록에 남으므로, 탐지되면 키를 폐기하는 것이 먼저입니다.
- 노트북이 꺼져 있으면 검사가 돌지 않습니다 (해커톤 시연용 구성).

## 라이선스

미정 — 팀에서 정한 뒤 `LICENSE` 파일을 추가합니다. (사용하는 gitleaks는 MIT 라이선스)
