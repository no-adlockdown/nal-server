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

운영 현황은 320~1280px 사이 9개 너비와 강제 색상 모드에서 확인한다. 요약과 단말 목록 요청을 하나씩 중단해
다른 쪽 결과가 남는지, 오류 알림을 닫을 수 있는지 확인한다. 단말 세부 정보와 결재 양식은 처음 펼칠 때 생성한다.
기본 단말 두 대를 필터링한 뒤 브라우저에서만 두 페이지 분량의 단말 응답을 만들어 대기 시각 미확인과 전송 적체를 구별하고,
다음 페이지에서도 선택한 필터를 유지하는지 확인한다. 결재함에서는 미보고 값과 해시 원문을 확인하고
정책 편집에서는 데스크톱의 AppLocker 해시 표시 폭과 좁은 화면의 가로 넘침을 검사한다.

위 명령에 `NAL_TEST_TIMING=1`을 추가하면 처음 한 번을 제외한 새로 고침 10회의 개별 시간과 중앙값을 출력한다.
버튼 클릭부터 요약 수치와 합성 단말 행이 모두 생성되고 브라우저가 그릴 기회를 한 번 가질 때까지 측정한다.
동일한 장비와 빌드 설정에서 비교한다. 단말 2대와 루프백 통신을 사용하므로 운영망 응답 시간과는 차이가 있다.
