# 격리 콘솔 검증

Linux, OpenSSL 명령 도구, Rust, protoc, 한글 글꼴과 Chromium 의존성이 필요하다.
저장소 루트에서 Python 가상환경을 활성화한 뒤 실행한다.

```sh
python3 -m pip install playwright
python3 -m playwright install chromium
cargo build --workspace --locked
NAL_TEST_SERVER="$PWD/target/debug/policy-server" \
NAL_TEST_CAPTURE="$(mktemp -d)" \
cargo test --workspace --locked --lib browser_workflow -- --ignored --nocapture
```

NAL_TEST_CAPTURE에 비공개 임시 폴더를 지정하면 운영 현황, 로그, 결정 검토, 지원번호 추적, 모바일 폭 고대비 화면을 기록한다.
변수를 생략하면 저장하지 않는다. 합성 요청 2개와 다른 링의 비공개 이벤트 구간을 만들고 임시 LDAPS,
HTTPS 콘솔, 정책 서명 작업자를 로컬에서 실행한다. 테스트 서버의 일회성 공개키만 Chromium 신뢰 예외에 추가한다.
첫 요청 반려 전 취소와 재시도를 거쳐 다른 요청을 한 번 승인한다. 실제 Windows 실행, 강제 모드 전환, 사람의 사용성 평가는 포함하지 않는다.
