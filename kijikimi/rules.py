"""gitleaks RuleID → 한국어 라벨 허용 목록과 규칙별 고정 설명.

RuleID 원문은 댓글·로그·LLM 어디에도 내보내지 않는다. 목록에 없으면 "기타 비밀값".
"""

OTHER = "기타 비밀값"

LABELS = {
    "aws-access-token": "AWS 접근 키",
    "aws-secret-access-key": "AWS 비밀 접근 키",
    "github-pat": "GitHub 개인 토큰",
    "github-fine-grained-pat": "GitHub 개인 토큰",
    "github-oauth": "GitHub 로그인 토큰",
    "github-app-token": "GitHub 앱 토큰",
    "github-refresh-token": "GitHub 로그인 토큰",
    "gcp-api-key": "Google API 키",
    "openai-api-key": "OpenAI API 키",
    "anthropic-api-key": "Anthropic API 키",
    "slack-bot-token": "Slack 봇 토큰",
    "slack-user-token": "Slack 사용자 토큰",
    "slack-webhook-url": "Slack 웹훅 주소",
    "discord-api-token": "Discord 토큰",
    "stripe-access-token": "Stripe 결제 키",
    "private-key": "개인 키 (인증서·SSH)",
    "jwt": "로그인 토큰 (JWT)",
    "generic-api-key": "API 키로 보이는 값",
    "kijikimi-fallback-secret": "코드에 적힌 기본 비밀값",   # 키지킴이 추가 규칙 (gitleaks.toml)
}

# LLM이 실패했을 때 "왜 위험한가요?" 칸에 쓰는 고정 문장
WHY = {
    "AWS 접근 키": "AWS 키가 있으면 누구나 이 계정으로 서버를 만들거나 데이터를 꺼낼 수 있어 요금 폭탄과 정보 유출로 이어질 수 있어요.",
    "AWS 비밀 접근 키": "AWS 비밀 키는 접근 키와 함께 계정 전체를 조작하는 데 쓰여요. 노출되면 남이 내 이름으로 자원을 쓸 수 있어요.",
    "GitHub 개인 토큰": "GitHub 토큰이 있으면 다른 사람이 내 계정 권한으로 저장소를 읽거나 코드를 바꿀 수 있어요.",
    "GitHub 로그인 토큰": "이 토큰으로 다른 사람이 내 GitHub 계정에 로그인한 것처럼 행동할 수 있어요.",
    "GitHub 앱 토큰": "앱 토큰이 새면 그 앱이 가진 저장소 권한을 남이 그대로 쓸 수 있어요.",
    "Google API 키": "Google API 키가 새면 남이 내 프로젝트 이름으로 유료 API를 호출해 요금이 청구될 수 있어요.",
    "OpenAI API 키": "AI API 키가 새면 남이 내 계정으로 모델을 호출해 사용료가 빠르게 쌓일 수 있어요.",
    "Anthropic API 키": "AI API 키가 새면 남이 내 계정으로 모델을 호출해 사용료가 빠르게 쌓일 수 있어요.",
    "Slack 봇 토큰": "Slack 토큰이 있으면 남이 우리 워크스페이스의 메시지를 읽거나 봇인 척 글을 쓸 수 있어요.",
    "Slack 사용자 토큰": "Slack 토큰이 있으면 남이 우리 워크스페이스의 메시지를 읽거나 내 이름으로 글을 쓸 수 있어요.",
    "Slack 웹훅 주소": "웹훅 주소만 알면 누구나 우리 채널에 가짜 알림이나 피싱 링크를 보낼 수 있어요.",
    "Discord 토큰": "Discord 토큰이 새면 남이 봇이나 계정을 가로채 서버에 글을 쓰거나 설정을 바꿀 수 있어요.",
    "Stripe 결제 키": "결제 키가 새면 남이 결제 정보를 조회하거나 환불·결제를 일으킬 수 있어요.",
    "개인 키 (인증서·SSH)": "개인 키는 서버 접속이나 인증서 서명에 쓰여서, 새면 남이 우리 서버에 들어오거나 우리인 척할 수 있어요.",
    "로그인 토큰 (JWT)": "로그인 토큰이 유효하다면 남이 그 사용자로 로그인한 것처럼 서비스를 쓸 수 있어요.",
    "API 키로 보이는 값": "API 키나 비밀번호로 보이는 값이에요. 진짜 키라면 남이 이 값으로 서비스에 접근할 수 있어요.",
    "코드에 적힌 기본 비밀값": "환경변수가 없을 때 쓰는 비밀값이 코드에 그대로 적혀 있어요. 서버에 환경변수를 넣지 않으면 "
                         "앱이 누구나 아는 이 값으로 돌아가서, 남이 로그인 토큰을 위조하거나 서비스에 접근할 수 있어요.",
    OTHER: "비밀값으로 보이는 문자열이에요. 진짜 값이라면 남이 이 값으로 서비스에 접근할 수 있어요.",
}

HISTORY_NOTE = "파일에서 지워도 Git 커밋 기록에는 그대로 남기 때문에, 한 번 올라간 키는 이미 새어 나간 것으로 봐야 해요."


def label_for(rule_id):
    if isinstance(rule_id, str):
        return LABELS.get(rule_id, OTHER)
    return OTHER


def fixed_why(labels):
    """라벨 목록(중복 가능)으로 고정 설명 문단을 만든다."""
    seen = []
    for lb in labels:
        if lb not in seen:
            seen.append(lb)
    sentences = [WHY.get(lb, WHY[OTHER]) for lb in seen[:3]]
    return " ".join(sentences + [HISTORY_NOTE])
