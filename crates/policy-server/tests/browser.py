"""Run from the ignored browser_workflow test. All credentials are disposable."""
import base64
import hashlib
import json
import os
from pathlib import Path
import secrets
import socket
import sqlite3
import statistics
import subprocess
import sys
import time
from contextlib import closing, ExitStack
from playwright.sync_api import sync_playwright, expect

root = Path(sys.argv[1])
ticket = sys.argv[2]
keys = root / "keys"
server = Path(os.environ["NAL_TEST_SERVER"]).resolve(strict=True)
capture = os.environ.get("NAL_TEST_CAPTURE")


def screenshot(page, name):
    if capture:
        page.screenshot(path=str(Path(capture) / (name + ".png")), full_page=True)


def start(stack, args, **kwargs):
    p = subprocess.Popen(args, **kwargs)
    stack.callback(p.wait)
    stack.callback(p.terminate)


def available(stack):
    sock = stack.enter_context(socket.socket())
    sock.bind(("127.0.0.1", 0))
    return sock.getsockname()[1]


def time_dashboard(page):
    """Measure warm refreshes, including both data panels and one paint opportunity."""
    samples = []
    for _ in range(11):
        elapsed = page.evaluate("""() => new Promise((resolve, reject) => {
            const content = document.querySelector('#content');
            const start = performance.now();
            const timeout = setTimeout(() => reject(new Error("dashboard timeout")), 5000);
            const observer = new MutationObserver(() => {
                if (!content.querySelector(".metrics strong")) return;
                const devices = content.querySelectorAll("summary");
                if (![...devices].some(el => el.textContent.includes("Demo-01"))) return;
                observer.disconnect();
                clearTimeout(timeout);
                requestAnimationFrame(() => requestAnimationFrame(() => {
                    resolve(performance.now() - start);
                }));
            });
            observer.observe(content, {subtree: true, childList: true});
            document.querySelector('#refresh').click();
        })""")
        samples.append(round(elapsed, 1))
    print("Dashboard warm median ms", statistics.median(samples[1:]), "samples", samples[1:])


def expiry_workflow(page, button, check_view):
    """Only the test's temporary database is used. Never alter immutable facts."""
    def soon(name, lifetime=4):
        deadline = int(time.time()) + lifetime
        args = dict(name=name, ticket=ticket, deadline=deadline)
        with closing(sqlite3.connect(root / "db")) as db, db:
            db.execute("""INSERT INTO approvals(id,host,state,request,revision)
                SELECT :name,host,state,json_set(request,'$.request_id',:name,'$.reason',:name),revision
                FROM approvals WHERE id=:ticket""", args)
            db.execute("""INSERT INTO approval_facts
                SELECT :name,rev,action,target_path,args_json,argv_digest,template_id,evidence,
                scope,:deadline-86400,:deadline FROM approval_facts WHERE approval_id=:ticket""", args)
        return deadline

    toggle = page.get_by_label("표시할 요청")
    rows = page.locator(".request-row")
    first = rows.first
    expect(rows).to_have_count(2)
    with page.expect_response("**/api/v2/approvals?expired=true") as expired:
        toggle.select_option("expired")
    snapshot = expired.value.json()
    assert snapshot["items"][0]["id"] == "archived"
    check_view()
    expect(rows).to_have_count(1)
    expect(first).to_contain_text("신청 만료")
    expect(first).to_contain_text("재신청")
    first.click()
    expect(page.locator(".review-pair")).to_contain_text("archived")
    expect(page.locator(".review-pair")).to_contain_text("결재 기한")
    expect(page.locator(".records .notice")).to_contain_text("새 지원번호")
    expect(page.locator(".decision")).to_have_count(0)
    screenshot(page, "expired")
    for width in [320, 390, 720, 1280]:
        page.set_viewport_size({"width": width, "height": 900})
        check_view()
        if width == 390:
            screenshot(page, "expired-narrow")
    button("지원번호로 진행 확인").click()
    expect(page.get_by_text("요청 · 신청 만료")).to_be_visible()
    expect(page.get_by_text("결정 없음")).to_be_visible()
    expect(page.locator(".records .support strong")).to_contain_text("새 지원번호")
    screenshot(page, "expired-trace")

    # Present an old snapshot to the browser. The real server sees an expired
    # request. Both endpoints must return the specific conflict, even if an
    # apparently usable preview survived on screen.
    def stale(route):
        snapshot["items"][0].update(state="pending", request_expired=False, expires=int(time.time()) + 60)
        route.fulfill(json=snapshot)

    for endpoint in ("preview", "decision"):
        page.route("**/api/v2/approvals?pending=true", stale, times=1)
        toggle.select_option("pending")
        check_view()
        first.click()
        if endpoint == "decision":
            page.get_by_label("결정", exact=True).select_option("reject")
            page.get_by_label("결정 사유").fill("기한 확인")
            page.route("**/archived/preview", lambda route: route.fulfill(json={
                "preview_digest": "00" * 32, "layer_diff": {}, "warnings": [],
                "expires": int(time.time()) + 60}), times=1)
            button("결정 미리보기").click()
            page.once("dialog", lambda dialog: dialog.accept())
        with page.expect_response(lambda r: r.url.endswith("/archived/" + endpoint)) as response:
            button("결정 미리보기" if endpoint == "preview" else "확인한 결정 제출").click()
        assert response.value.status == 409
        assert response.value.json()["code"] == "ApprovalExpired"
        expect(rows).to_have_count(0)
        expect(page.locator("#content .notice")).to_contain_text("새 지원번호")
        assert "409" not in page.inner_text("body")
        button("만료된 신청 보기").click()
        expect(toggle).to_have_value("expired")
    toggle.select_option("pending")
    check_view()
    first.click()
    for code, expected in [
        ("PreviewExpired", "미리보기"),
        ("AlreadyDecided", "이미 결정"),
        ("RequiresPolicyPublication", "정책 검토"),
        ("IdempotencyConflict", "이전에 제출"),
        ("ResubmitApproval", "정보가 없는 이전 신청"),
        ("OtherConflict", "현재 상태와 충돌"),
    ]:
        page.route("**/preview", lambda route: route.fulfill(status=409, json={"code": code}), times=1)
        button("결정 미리보기").click()
        expect(page.locator("#status")).to_contain_text(expected)
        assert "결재 기한이 지나" not in page.locator("#status").inner_text()
        expect(first).to_contain_text("검토 대기")
        button("알림 닫기").click()

    # An expired preview can be rebuilt for the same still-live request.
    page.route("**/preview", lambda route: route.fulfill(json={
        "preview_digest": "00" * 32, "layer_diff": {"max_uses": 1},
        "warnings": [], "expires": int(time.time()) + 2}), times=1)
    button("결정 미리보기").click()
    expect(button("확인한 결정 제출")).to_be_visible()
    expect(page.locator(".review-result")).to_contain_text("미리보기 유효 시간")
    expect(button("확인한 결정 제출")).to_have_count(0)
    expect(button("결정 미리보기")).to_be_enabled()
    expect(first).to_contain_text("검토 대기")

    # A skewed workstation clock must not change the deadline. The live
    # dashboard and a trace are updated in place, with no user refresh.
    page.evaluate("window.originalNow = Date.now; Date.now = () => 0")
    soon("dashboard")
    button("운영 현황").click()
    expect(page.locator(".inbox strong")).to_have_text("3건")
    page.get_by_label("지원번호로 요청 추적").fill("dashboard")
    button("이력 조회").click()
    expect(page.get_by_text("요청 · 검토 대기")).to_be_visible()
    expect(page.get_by_text("요청 · 신청 만료")).to_be_visible()
    expect(page.locator(".inbox strong")).to_have_text("2건")
    expect(page.get_by_label("지원번호로 요청 추적")).to_have_value("dashboard")

    soon("completed", lifetime=6)
    soon("detail", lifetime=6)
    button("결재함").click()
    toggle.select_option("all")
    check_view()
    first.click()
    expect(page.locator(".review-pair")).to_contain_text("detail")
    # A second tab completes review in time. Its stale row in the first tab
    # must show the actual decision when the request window ends.
    with page.expect_popup() as opened:
        page.evaluate("window.open('/'); void 0")
    other = opened.value
    other.locator(".inbox").click()
    other.locator(".request-row").nth(1).click()
    expect(other.locator(".review-pair")).to_contain_text("completed")
    other.get_by_label("결정", exact=True).select_option("reject")
    other.get_by_label("결정 사유").fill("검토 완료")
    other.get_by_role("button", name="결정 미리보기").click()
    other.once("dialog", lambda dialog: dialog.accept())
    other.get_by_role("button", name="확인한 결정 제출").click()
    expect(other.get_by_text("결정 접수 · 반려")).to_be_visible()
    other.close()
    button("결정 미리보기").click()
    expect(button("확인한 결정 제출")).to_be_visible()
    expect(first).to_contain_text("신청 만료", timeout=9000)
    expect(rows.nth(1)).to_contain_text("반려")
    expect(rows.nth(1)).not_to_contain_text("재신청")
    expect(page.locator(".decision,.review-result")).to_have_count(0)
    expect(page.locator(".records .notice:visible")).to_contain_text("새 지원번호")

    # Confirming a rejection after the deadline must not even issue a POST.
    deadline = soon("dialog")
    toggle.select_option("pending")
    check_view()
    first.click()
    page.get_by_label("결정", exact=True).select_option("reject")
    page.get_by_label("결정 사유").fill("검토 중 만료")
    button("결정 미리보기").click()
    sent = []
    def record_post(route):
        sent.append(True)
        route.abort()

    page.route("**/dialog/decision", record_post)

    def delayed_accept(dialog):
        time.sleep(max(0, deadline + 0.15 - time.time()))
        dialog.accept()

    page.once("dialog", delayed_accept)
    button("확인한 결정 제출").click()
    expect(button("만료된 신청 보기")).to_be_visible()
    expect(rows).to_have_count(2)
    assert not sent
    screenshot(page, "expired-open")
    # The expired tab has no pending rows. Its first-page refresh should
    # discover the next due record and keep the old selection expanded.
    soon("arrival")
    toggle.select_option("expired")
    check_view()
    first.click()
    expect(page.locator(".review-pair")).to_contain_text("dialog")
    expect(rows).to_have_count(5)
    expect(page.locator(".review-pair")).to_contain_text("dialog")
    first.click()
    expect(page.locator(".review-pair").first).to_contain_text("arrival")
    page.evaluate("Date.now = window.originalNow")
    toggle.select_option("pending")
    check_view()


def workflow(page):
    def button(name):
        return page.get_by_role("button", name=name, exact=True)

    page.set_default_timeout(7000)

    def check_view():
        expect(page.locator("#content")).to_have_attribute("aria-busy", "false")
        expect(page.locator("#updated")).to_contain_text(" 조회")
        assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")
        assert page.evaluate("document.getAnimations().length === 0")
        assert page.locator("nav [aria-current=true]").inner_text() == page.locator("#title").inner_text()

    assert page.evaluate("""async () => {
        await document.fonts.ready;
        const fonts = await document.fonts.load('700 24px "NAL Console"', '관리자 로그인');
        const fetched = performance.getEntriesByType("resource").filter(e =>
            new URL(e.name).pathname === "/console.woff2");
        return fonts.length === 1 && fetched.length === 1 &&
            fetched[0].encodedBodySize > 0 && fetched[0].encodedBodySize < 100 * 1024;
    }""")
    screenshot(page, "login")
    page.locator("#account").fill("alice")
    page.locator("#secret").fill("user-password")
    page.locator("#secret").press("Enter")
    expect(page.locator("#identity")).to_contain_text("Admin")
    check_view()
    expect(page.locator(".devices details dl")).to_have_count(0)
    expect(page.locator(".devices summary")).to_have_count(2)
    expect(page.locator(".devices summary").filter(has_text="Demo-02")).to_contain_text("상태 미보고")
    screenshot(page, "dashboard")
    role = page.locator(".profile summary")
    role.click()
    expect(page.locator("#identity")).to_be_visible()
    page.keyboard.press("Escape")
    expect(page.locator("#identity")).to_be_hidden()
    expect(role).to_be_focused()
    if os.environ.get("NAL_TEST_TIMING") == "1":
        time_dashboard(page)
    for width in [320, 360, 390, 540, 541, 720, 800, 801, 940, 1050, 1051, 1180, 1280]:
        page.set_viewport_size({"width": width, "height": 900})
        check_view()
        assert page.locator("nav button:visible").count() == 6
        if width == 320:
            role.click()
            check_view()
            page.locator("#title").click()
            expect(page.locator("#identity")).to_be_hidden()
        if width == 390:
            screenshot(page, "narrow")
    # The same host can have a failed channel and a queue backlog.
    selector = page.get_by_label("단말 필터")
    for shortcut, host in [("failed", "Demo-01"), ("offline", "Demo-02"),
                            ("backlog", "Demo-01")]:
        page.locator(f'.metrics [data-filter="{shortcut}"]').click()
        expect(selector).to_be_focused()
        expect(selector).to_have_value(shortcut)
        expect(page.locator(".devices summary:visible")).to_have_count(1)
        expect(page.locator(".devices summary:visible")).to_contain_text(host)
    for value, expected in [("failed", "Demo-01"), ("backlog", "Demo-01"),
                            ("offline", "Demo-02"), ("unreported", "Demo-02")]:
        selector.select_option(value)
        expect(page.locator(".devices summary:visible")).to_have_count(1)
        expect(page.locator(".devices summary:visible")).to_contain_text(expected)
        expect(page.locator(".device-filter [role=status]")).to_have_text("불러온 2대 중 1대 표시")
    selector.select_option("all")
    expect(page.locator(".devices summary:visible")).to_have_count(2)
    expect(page.locator(".devices summary").filter(has_text="Demo-01")).to_contain_text("3묶음 · 적체")
    expect(page.locator(".devices summary").filter(has_text="Demo-01")).to_contain_text("수집 실패")
    expect(page.locator(".devices details dl")).to_have_count(0)
    # Exercise the UI at a page boundary without adding hosts to the directory.
    # An unknown queue start alone does not imply a backlog.
    now = int(time.time())
    sample = dict(hostname="Clock-01", seen=now, online=True, policy_version=4,
                  status={"telemetry_v1": [3, 0, now, now, now, now, now]})
    next_host = dict(sample, hostname="Clock-02",
                     status={"telemetry_v1": [3276, 0, now, now, now, now, now]})
    page.route("**/api/v2/hosts", lambda route: route.fulfill(
        json={"items": [sample], "next_cursor": "tail"}), times=1)
    page.route("**/api/v2/hosts?cursor=tail", lambda route: route.fulfill(
        json={"items": [next_host]}), times=1)
    button("새로 고침").click()
    expect(page.locator(".devices summary")).to_contain_text("대기 시각 미확인")
    selector.select_option("backlog")
    expect(page.locator(".devices summary:visible")).to_have_count(0)
    button("다음 항목").click()
    expect(page.locator(".devices summary:visible")).to_contain_text("Clock-02")
    expect(page.locator(".device-filter [role=status]")).to_have_text("불러온 2대 중 1대 표시")
    selector.select_option("all")
    expect(page.locator(".devices summary:visible")).to_have_count(2)
    # A failed sibling request must not convert unknown state to zero or hide
    # the usable panel. No background retries or polling are needed.
    for endpoint, intact, missing in [
        ("hosts", ".metrics", ".devices summary"),
        ("summary", ".devices summary", ".metrics"),
    ]:
        page.route("**/api/v2/" + endpoint, lambda route: route.abort(), times=1)
        button("새로 고침").click()
        expect(page.locator("#updated")).to_have_text("조회 실패")
        expect(page.locator(intact).first).to_be_visible()
        expect(page.locator(missing)).to_have_count(0)
        if endpoint == "hosts":
            expect(page.locator(".metrics [data-filter]").first).to_be_disabled()
        button("알림 닫기").click()
        expect(page.locator("#status")).to_be_hidden()
        expect(page.locator(intact).first).to_be_visible()
    button("새로 고침").click()
    check_view()
    unit = page.locator("summary").filter(has_text="Demo-01")
    unit.click()
    expect(page.locator(".devices dd").filter(has_text="수집 실패 · ")).to_be_visible()
    assert "OtherRing" not in page.inner_text("body")
    screenshot(page, "overview")
    unit.click()
    unit.click()
    expect(page.locator(".devices details dl")).to_have_count(1)
    page.get_by_label("지원번호로 요청 추적").fill(ticket)
    button("이력 조회").click()
    expect(page.get_by_text("inventory", exact=True)).to_be_visible()
    expect(page.get_by_text("실행은 아직 예정되지 않았습니다.", exact=False)).to_be_visible()
    button("로그 검색 · 감사").click()
    check_view()
    expect(button("다음 구간")).to_be_visible()
    button("다음 구간").click()
    page.locator("summary").filter(has_text="채널 기록 누락 가능성").click()
    expect(page.get_by_text("누락 건수는 미확인", exact=False)).to_be_visible()
    screenshot(page,"gap")
    page.get_by_label("파일명 또는 호스트").fill("setup")
    page.get_by_label("결과", exact=True).select_option("audit")
    with page.expect_response(lambda r: "/events?target=setup" in r.url):
        button("검색").click()
    button("다음 구간").click()
    page.locator("summary").filter(has_text="setup.msi").click()
    expect(button("이벤트로 규칙 초안 작성")).to_be_visible()
    screenshot(page, "event")
    button("이벤트로 규칙 초안 작성").click()
    expect(page.get_by_label("대상 호스트")).to_have_value("h")
    expect(page.get_by_label("AppLocker SHA-256")).to_have_value("07" * 32)
    check_view()
    expect(page.get_by_label("파일 종류", exact=True)).to_be_visible()
    assert page.get_by_label("AppLocker SHA-256").evaluate("e => e.scrollWidth <= e.clientWidth")
    screenshot(page, "policy")
    for width in (320, 720, 960, 1280):
        page.set_viewport_size({"width": width, "height": 900})
        check_view()
    button("결재함").click()
    check_view()
    expiry_workflow(page, button, check_view)
    expect(page.get_by_label("결정 사유")).to_have_count(0)
    first = page.locator("summary").filter(has_text="검토 대기").first
    first.click()
    evidence = page.locator(".review-pair section").nth(1)
    expect(evidence.locator("dd.digest")).to_have_count(2)
    expect(evidence.locator("dd.digest").first).to_have_text("07" * 32)
    expect(evidence.locator("dd").first).to_have_text("미보고")
    expect(evidence.locator("dd").last).to_have_text("01" * 16)
    page.set_viewport_size({"width": 320, "height": 844})
    check_view()
    page.set_viewport_size({"width": 1280, "height": 900})
    page.get_by_label("결정", exact=True).first.select_option("reject")
    page.get_by_label("결정 사유").first.fill("범위를 줄여 다시 요청하세요")
    button("결정 미리보기").click()
    page.once("dialog", lambda d: d.dismiss())
    button("확인한 결정 제출").click()
    expect(button("확인한 결정 제출")).to_be_enabled()
    page.route("**/decision", lambda route: route.abort(), times=1)
    page.once("dialog", lambda d: d.accept())
    button("확인한 결정 제출").click()
    expect(page.get_by_text("재제출 전에 지원번호로 현재 상태", exact=False)).to_be_visible()
    expect(page.get_by_text("실행은 아직 예정되지 않았습니다.", exact=False)).to_be_visible()
    expect(button("확인한 결정 제출")).to_have_count(0)
    button("결정 미리보기").click()
    page.once("dialog", lambda d: d.accept())
    button("확인한 결정 제출").click()
    expect(page.get_by_text("결정 접수 · 반려")).to_be_visible()
    expect(page.get_by_text("반려되어 권한이 부여되지 않았습니다.", exact=False)).to_be_visible()
    expect(button("작업 상태 조회")).to_have_count(0)
    screenshot(page, "rejected")
    # A revision event may already have changed the refresh button's label.
    page.locator("#refresh").click()
    first.click()
    page.locator("details[open]").get_by_label("결정 사유").fill("재고 확인용 1회")
    button("결정 미리보기").click()
    expect(page.get_by_text("최대 1회 사용", exact=False)).to_be_visible()
    page.evaluate("window.scrollTo(0,0)")
    screenshot(page, "review")
    page.once("dialog", lambda d: d.accept())
    button("확인한 결정 제출").click()
    expect(page.get_by_text("결정 접수 · 서명 대기")).to_be_visible()
    expect(page.get_by_text("적용 확인", exact=True)).to_be_visible()
    expect(page.get_by_text("단기 실행 권한 준비 중", exact=False)).to_be_visible()
    expect(page.get_by_text("현재 표시할 단기 권한 영수증이 없습니다.")).to_be_visible()
    screenshot(page, "trace")
    for name, screen in [("파일 · 디렉터리 권한", "acl"), ("AD 사용자 · 그룹", "directory")]:
        button(name).click()
        check_view()
        if screen == "acl":
            expect(page.locator(".records").first.locator(".empty")).to_be_visible()
        screenshot(page, screen)
        page.set_viewport_size({"width": 320, "height": 800})
        check_view()
        page.set_viewport_size({"width": 1280, "height": 900})
    button("결재함").click()
    page.get_by_label("표시할 요청").select_option("all")
    check_view()
    button("운영 현황").click()
    check_view()
    page.locator(".metrics .inbox").click()
    expect(page.get_by_label("표시할 요청")).to_have_value("pending")
    check_view()
    page.set_viewport_size({"width": 390, "height": 844})
    page.emulate_media(forced_colors="active")
    button("운영 현황").click()
    expect(page.get_by_label("지원번호로 요청 추적")).to_be_visible()
    check_view()
    page.keyboard.press("Tab")
    assert page.evaluate("document.activeElement !== document.body")
    screenshot(page, "contrast")
    button("로그아웃").click()
    expect(page.locator("#login")).to_be_visible()
    expect(page.locator("#identity")).to_be_empty()
    expect(page.locator("#role")).to_be_empty()
    page.route("**/console.woff2", lambda route: route.abort(), times=1)
    page.reload()
    expect(page.locator("#loginform")).to_be_visible()
    assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")


with ExitStack() as stack:
    port_file = root / "ldap.port"
    start(stack, [sys.executable, Path(__file__).parent / "fixtures/directory.py", keys, port_file])
    for _ in range(100):
        if port_file.exists() and port_file.read_text():
            break
        time.sleep(0.05)
    principals = [
        dict(dn="CN=alice", classes=["user"], sid="S-1-5-21-1-2-3-1000", primary_group=513),
        dict(dn="CN=users", classes=["group"], sid="S-1-5-21-1-2-3-513",
             group_type=-2147483646, member_of=["CN=admins"]),
        dict(dn="CN=admins", classes=["group"], sid="S-1-5-21-1-2-3-2000", group_type=-2147483646),
    ]
    fixture = root / "directory.json"
    fixture.write_text(json.dumps(principals))
    with ExitStack() as sockets:
        admin, grpc = available(sockets), available(sockets)
    origin = f"https://localhost:{admin}"
    start(stack, [server, "serve"], env=dict(
        PATH=os.environ["PATH"], NAL_KEYS=str(keys), NAL_DB=str(root / "db"),
        NAL_ADMIN_TOKEN=secrets.token_hex(32), NAL_ADMIN_ADDR=f"127.0.0.1:{admin}",
        NAL_GRPC_ADDR=f"127.0.0.1:{grpc}", NAL_ADMIN_ORIGIN=origin,
        NAL_AD_FIXTURE=str(fixture), NAL_ADMIN_GROUP_SID=principals[-1]["sid"],
        NAL_LDAP_URL="ldaps://localhost:" + port_file.read_text(),
        NAL_LDAP_BIND_DN="CN=sync", NAL_LDAP_BASE_DN="DC=test",
        NAL_LDAP_PASSWORD="service", SSL_CERT_FILE=str(keys / "ca.pem")))
    # Trust only the ephemeral test certificate's public key in this browser.
    pub = subprocess.check_output(["openssl", "x509", "-in", keys / "server.pem", "-pubkey", "-noout"])
    der = subprocess.check_output(["openssl", "pkey", "-pubin", "-outform", "DER"], input=pub)
    pin = base64.b64encode(hashlib.sha256(der).digest()).decode()
    with sync_playwright() as p:
        browser = p.chromium.launch(args=["--ignore-certificate-errors-spki-list=" + pin])
        page = browser.new_page(locale="ko-KR", timezone_id="Asia/Seoul",
                                viewport={"width": 1280, "height": 900})
        errors = []
        page.on("pageerror", lambda e: errors.append(str(e)))
        page.goto(origin)
        try:
            workflow(page)
            assert not errors, errors
        except Exception:
            print("Browser diagnostics", errors, page.locator("#status").inner_text())
            raise
        finally:
            browser.close()
