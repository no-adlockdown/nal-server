# NAL 관리 콘솔 화면 기준

[Oh My Design의 카카오뱅크 공개 웹 자료](https://oh-my-design.kr/kakaobank/design.md)를 참고해 NAL의 운영 화면에 맞췄다. 제품 이름과 방패는 NAL의 기존 표기를 사용한다.

- 바탕은 흰색, 정보 묶음은 `#f7f7f7`, 구분선은 `#e6e6e6`을 쓴다. 검은색 제목과 기본 동작을 먼저 읽도록 한다. 노란색 `#ffe300`은 제품 표식과 결재함 진입에 쓴다.
- 연결·오류·검토 상태에는 글자와 모양을 함께 쓴다. 글자가 없는 색상이나 움직임만으로 상태를 알리지 않는다.
- PC 화면의 제목은 최대 42px, 영역 제목은 24px, 본문은 16px, 메뉴와 표는 14px을 기준으로 한다. 동작 버튼의 모서리는 6px, 영역은 16px이다.
- 여섯 메뉴는 작은 화면에서도 모두 표시한다. 계정 식별자는 역할을 눌러 확인한다. 키보드로 초점을 확인하고 Esc로 계정 정보를 닫을 수 있어야 한다.
- 단말 목록과 요약은 따로 조회한다. 요약에서 숫자를 선택하면 불러온 단말에만 필터를 적용한다. 다음 페이지에 같은 필터를 유지한다.

## 사내망 글꼴

[Pretendard Variable 1.3.9](https://github.com/orioncactus/pretendard/tree/v1.3.9)를 콘솔 문자에 맞춰 축소하고 내부 이름을 NALConsole로 변경했다. 글꼴 원본과 파생본에는 [SIL OFL 1.1](assets/OFL.txt)이 적용된다. 글꼴 안에도 라이선스를 포함했다. 외부 폰트 서버에 요청하지 않는다. 부분 글꼴에 없는 문자는 운영체제 글꼴로 표시한다.

문구를 변경하면 이 디렉터리에서 [변환 스크립트](assets/subset.py)에 표시된 원본 파일을 받아 다음과 같이 생성할 수 있다. 실행 중인 제품에는 Python이나 변환 도구가 필요하지 않다.

```sh
python3 -m pip install 'fonttools[woff]==4.69.1'
python3 assets/subset.py /path/to/PretendardVariable.woff2
```

[브라우저 시험](../policy-server/tests/browser.md)으로 키보드, 반응형 배치, 실제 동작과 응답 시간을 확인한다.
