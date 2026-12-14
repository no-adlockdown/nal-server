"""Run from the ignored browser_workflow test. All credentials are disposable."""
import base64
import hashlib
import json
import os
from pathlib import Path
import secrets
import socket
import subprocess
import sys
import time
from contextlib import ExitStack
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


def workflow(page):
    def button(name):
        return page.get_by_role("button", name=name, exact=True)

    page.set_default_timeout(7000)
    page.locator("#account").fill("alice")
    page.locator("#secret").fill("user-password")
    page.locator("#secret").press("Enter")
    expect(page.locator("#identity")).to_contain_text("Admin")
    page.locator("summary").filter(has_text="Demo-01").click()
    expect(page.get_by_text("수집 실패", exact=False).first).to_be_visible()
    assert "OtherRing" not in page.inner_text("body")
    screenshot(page, "overview")
    page.get_by_label("지원번호로 요청 추적").fill(ticket)
    button("이력 조회").click()
    expect(page.get_by_text("inventory", exact=True)).to_be_visible()
    expect(page.get_by_text("실행은 아직 예정되지 않았습니다.", exact=False)).to_be_visible()
    button("로그 검색 · 감사").click()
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
    screenshot(page, "event")
    button("이벤트로 규칙 초안 작성").click()
    expect(page.get_by_label("대상 호스트")).to_have_value("h")
    expect(page.get_by_label("AppLocker SHA-256")).to_have_value("07" * 32)
    button("결재함").click()
    first = page.locator("summary").filter(has_text="검토 대기").first
    first.click()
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
    button("새로 고침").click()
    first.click()
    page.locator("details[open]").get_by_label("결정 사유").fill("재고 확인용 1회")
    button("결정 미리보기").click()
    expect(page.get_by_text("최대 1회 사용", exact=False)).to_be_visible()
    screenshot(page, "review")
    page.once("dialog", lambda d: d.accept())
    button("확인한 결정 제출").click()
    expect(page.get_by_text("결정 접수 · 서명 대기")).to_be_visible()
    expect(page.get_by_text("적용 확인", exact=True)).to_be_visible()
    expect(page.get_by_text("단기 실행 권한 준비 중", exact=False)).to_be_visible()
    expect(page.get_by_text("현재 표시할 단기 권한 영수증이 없습니다.")).to_be_visible()
    screenshot(page, "trace")
    page.set_viewport_size({"width": 390, "height": 844})
    page.emulate_media(forced_colors="active")
    button("운영 현황").click()
    expect(page.get_by_label("지원번호로 요청 추적")).to_be_visible()
    assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")
    page.keyboard.press("Tab")
    assert page.evaluate("document.activeElement !== document.body")
    screenshot(page, "contrast")
    button("로그아웃").click()
    expect(page.locator("#login")).to_be_visible()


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
        page = browser.new_page(locale="ko-KR", viewport={"width": 1280, "height": 900})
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
