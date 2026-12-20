// Preserve Windows volume identifiers and policy versions across JSON editing.
function readJSON(text) {
  return JSON.parse(text, (key, value, context) => {
    if (
      typeof value === "number" &&
      Number.isInteger(value) &&
      !Number.isSafeInteger(value)
    ) {
      if (!context?.source || !JSON.rawJSON)
        throw Error("64비트 식별자를 편집하려면 최신 브라우저가 필요합니다.");
      return BigInt(context.source);
    }
    return value;
  });
}
function writeJSON(value, unused = null, indent) {
  return JSON.stringify(
    value,
    (key, item) =>
      typeof item === "bigint" ? JSON.rawJSON(item.toString()) : item,
    indent,
  );
}
const $ = (id) => document.getElementById(id);
const views = [
  "운영 현황",
  "결재함",
  "실행 규칙 · 정책 발행",
  "파일 · 디렉터리 권한",
  "로그 검색 · 감사",
  "AD 사용자 · 그룹",
];
let requestFilter = "pending";
const expiredAdvice =
  "결재 기한이 지나 승인하거나 반려할 수 없습니다. 여전히 필요하면 신청자에게 단말에서 재신청하도록 안내하고 새 지원번호로 검토하세요.";
const resubmitAdvice =
  "검토에 필요한 정보가 없는 이전 신청입니다. 신청자에게 단말에서 재신청하도록 안내하세요.";
const previewAdvice =
  "미리보기 유효 시간이 지났습니다. 결정 내용을 확인하고 미리보기를 새로 만드세요.";
let page = 0,
  actor,
  stream,
  epoch = 0,
  policyDraft = "",
  eventDraft;
let csrf = sessionStorage.getItem("nal-csrf") || "";

// Only server samples set the time. The monotonic clock measures elapsed
// time between responses, even when the workstation clock is wrong.
let serverOffset = -Infinity,
  lastSample = -Infinity,
  deadlinesQueued = false,
  deadlineTimer;
const deadlines = new Map();
function reached(seconds) {
  return (
    Number.isSafeInteger(seconds) &&
    seconds * 1000 <= performance.now() + serverOffset
  );
}
function updateDeadlines() {
  clearTimeout(deadlineTimer);
  let next = Infinity;
  for (const [node, { seconds, run }] of deadlines) {
    if (!node.isConnected) deadlines.delete(node);
    else if (reached(seconds)) {
      deadlines.delete(node);
      run();
    } else next = Math.min(next, seconds * 1000);
  }
  if (Number.isFinite(next) && Number.isFinite(serverOffset))
    deadlineTimer = setTimeout(
      updateDeadlines,
      Math.min(2147483647, Math.ceil(next - serverOffset - performance.now())),
    );
}
function serverSample(ms, started = performance.now()) {
  // A slower, earlier query must not move the clock behind a newer sample.
  if (!Number.isSafeInteger(ms) || started < lastSample) return;
  lastSample = started;
  serverOffset = ms - performance.now();
  updateDeadlines();
}
function onDeadline(node, seconds, run) {
  if (!Number.isSafeInteger(seconds)) return;
  deadlines.set(node, { seconds, run });
  // Rows in a document fragment are attached at the end of their batch.
  if (deadlinesQueued) return;
  deadlinesQueued = true;
  queueMicrotask(() => {
    deadlinesQueued = false;
    updateDeadlines();
  });
}
function clearDeadlines() {
  clearTimeout(deadlineTimer);
  deadlines.clear();
}
document.addEventListener("visibilitychange", updateDeadlines);
window.addEventListener("pageshow", updateDeadlines);
function el(tag, text, parent) {
  const n = document.createElement(tag);
  if (text != null) n.textContent = text;
  if (parent) parent.append(n);
  return n;
}
// All symbols are bundled with the document. Only known icon names reach href.
function icon(name) {
  const ns = "http://www.w3.org/2000/svg";
  const svg = document.createElementNS(ns, "svg");
  svg.setAttribute("aria-hidden", "true");
  const use = document.createElementNS(ns, "use");
  use.setAttribute("href", "#i-" + name);
  svg.append(use);
  return svg;
}
function badge(parent, text, tone = "neutral") {
  const label = el("span", text, parent);
  label.className = "badge " + tone;
  return label;
}
// A long page only needs its row labels until a user opens a record.
function onOpen(box, build) {
  const open = () => {
    if (!box.open || !box.isConnected) return;
    box.removeEventListener("toggle", open);
    build();
  };
  box.addEventListener("toggle", open);
}
function report(s) {
  $("status").textContent = s;
  $("status").parentElement.hidden = !s;
}
$("dismiss").onclick = () => report("");
async function action(fn) {
  try {
    await fn();
  } catch (e) {
    report(e.message);
  }
}
function button(text, fn, parent) {
  const b = el("button", text, parent);
  b.type = "button";
  b.onclick = () =>
    action(async () => {
      b.disabled = true;
      try {
        await fn();
      } finally {
        b.disabled = false;
      }
    });
  return b;
}
function field(parent, label, tag = "input", values = []) {
  const wrapper = el("label", label, parent),
    i = el(tag, null, wrapper);
  i.setAttribute("aria-label", label);
  for (const [value, text] of values) {
    const o = el("option", text, i);
    o.value = value;
  }
  return i;
}
function facts(parent, entries) {
  const grid = el("dl", null, parent);
  for (const [name, value] of Object.entries(entries)) {
    el("dt", name, grid);
    const dd = el(
      "dd",
      value == null || value === ""
        ? "미보고"
        : typeof value === "object"
          ? writeJSON(value)
          : String(value),
      grid,
    );
    if (typeof value === "string" && /^[a-fA-F0-9]{64}$/.test(value)) {
      dd.className = "digest";
      // Wrap exactly between halves where possible, preserving the copy buffer.
      dd.replaceChildren(value.slice(0, 32), el("wbr"), value.slice(32));
    }
  }
  return grid;
}
function pretty(parent, obj) {
  return el("pre", writeJSON(obj, null, 2), parent);
}
function hex(bytes) {
  return Array.from(bytes || [], (b) => b.toString(16).padStart(2, "0")).join(
    "",
  );
}
async function api(path, body, headers = {}) {
  const started = performance.now();
  const session = csrf;
  const r = await fetch("/api/v2/" + path, {
    method: body === undefined ? "GET" : "POST",
    headers: {
      "content-type": "application/json",
      "x-nal-csrf": csrf,
      ...headers,
    },
    body: body === undefined ? undefined : writeJSON(body),
  });
  if (r.status === 204) return {};
  const data = readJSON(await r.text());
  if (session !== csrf) throw Error("세션이 변경되었습니다.");
  if (!r.ok) {
    if (r.status === 401) signedOut();
    const reason = {
      RequestNotFound: "현재 관리 범위에서 해당 지원번호를 찾지 못했습니다.",
      RequiresPolicyPublication:
        "현재 정책에서 허용되지 않습니다. 정책 검토가 먼저 필요합니다.",
      PreviewExpired: previewAdvice,
      ApprovalExpired: expiredAdvice,
      ResubmitApproval: resubmitAdvice,
      PreviewChanged: "미리보기 내용이 변경되었습니다. 다시 검토하세요.",
      IdempotencyConflict:
        "이전에 제출한 내용과 다릅니다. 결정 이력을 확인하세요.",
      AlreadyDecided: "이미 결정되었습니다. 새로 고침하세요.",
    }[data.code];
    const error = Error(
      reason ||
        {
          401: "로그인 정보 또는 세션을 확인하세요.",
          403: "이 작업을 수행할 권한이 없습니다.",
          409: "현재 상태와 충돌합니다. 새로 고침 후 변경 내용을 확인하세요.",
          412: "내용이 변경되었습니다. 새로 고침하세요.",
          422: "입력 형식과 범위를 확인하세요.",
          429: "요청이 많습니다. 잠시 후 다시 시도하세요.",
        }[r.status] ||
        "처리할 수 없습니다 · " + r.status,
    );
    error.code = data.code;
    error.status = r.status;
    throw error;
  }
  serverSample(data?.as_of_ms, started);
  return data;
}
function mutation(rev, key = crypto.randomUUID()) {
  return { "If-Match": '"' + rev + '"', "Idempotency-Key": key };
}
function signedOut() {
  epoch++;
  clearDeadlines();
  checking.clear();
  lastSample = performance.now();
  serverOffset = -Infinity;
  $("updated").textContent = "";
  $("content").removeAttribute("aria-busy");
  stream?.close();
  actor = null;
  policyDraft = "";
  eventDraft = null;
  requestFilter = "pending";
  page = 0;
  $("content").replaceChildren();
  csrf = "";
  sessionStorage.removeItem("nal-csrf");
  $("workspace").hidden = true;
  $("login").hidden = false;
  $("logout").hidden = true;
  $("identity").textContent = "";
  $("role").textContent = "";
  profile.open = false;
}
function signedIn(a) {
  actor = a;
  $("login").hidden = true;
  $("workspace").hidden = false;
  $("logout").hidden = false;
  const identity = $("identity");
  identity.replaceChildren();
  $("role").textContent = a.role;
  el("strong", a.role, identity);
  el("span", a.sid, identity);
  stream?.close();
  stream = new EventSource("/api/v2/stream");
  stream.addEventListener("time", (e) => serverSample(Number(e.data)));
  let last = "";
  stream.addEventListener("revision", (e) => {
    if (last && last !== e.data)
      $("refreshLabel").textContent = "변경 사항 새로 고침";
    last = e.data;
  });
  return render();
}
$("method").onchange = () => {
  const tok = $("method").value === "token";
  $("accountLabel").hidden = tok;
  $("secretLabel").textContent = tok ? "부트스트랩 토큰" : "암호";
};
$("loginform").onsubmit = (e) => {
  e.preventDefault();
  action(async () => {
    const value = $("secret").value;
    $("secret").value = "";
    const data = await api(
      "auth/login",
      $("method").value === "token"
        ? { token: value }
        : { account: $("account").value, password: value },
    );
    csrf = data.csrf;
    sessionStorage.setItem("nal-csrf", csrf);
    await signedIn(data);
  });
};
$("logout").onclick = () =>
  action(async () => {
    await api("auth/logout", {});
    signedOut();
    report("로그아웃했습니다.");
  });
$("refresh").onclick = () => action(render);
const nav = document.querySelector("nav");
const profile = document.querySelector(".profile");
profile.addEventListener("keydown", (e) => {
  if (e.key === "Escape" && profile.open) {
    profile.open = false;
    profile.querySelector("summary").focus();
  }
});
document.addEventListener("click", (e) => {
  if (profile.open && !profile.contains(e.target)) profile.open = false;
});
profile.addEventListener("focusout", (e) => {
  if (e.relatedTarget && !profile.contains(e.relatedTarget))
    profile.open = false;
});
for (const i of [0, 1, 4, 2, 3, 5]) {
  const item = button(views[i], () => go(i), nav);
  item.dataset.page = i;
}
async function records(parent, resource, row, first, afterBatch) {
  const list = el("div", null, parent);
  list.className = "records";
  let shown = false;
  let empty, more;
  async function load(cursor, refresh = false) {
    const result =
      !cursor && first && !refresh
        ? first
        : await api(
            resource +
              (cursor
                ? (resource.includes("?") ? "&" : "?") + "cursor=" + cursor
                : ""),
            undefined,
            refresh ? passive : {},
          );
    if (!list.isConnected) return;
    const batch = document.createDocumentFragment();
    for (const item of result.items) row(batch, item);
    // A folder-only view can filter out an entire page of file requests.
    const added = batch.childElementCount;
    if (added) shown = true;
    if (refresh) list.prepend(batch);
    else list.append(batch);
    afterBatch?.();
    if (shown) {
      empty?.remove();
      empty = null;
    } else {
      empty ??= el("p", null, list);
      empty.className = "empty";
      empty.textContent = result.next_cursor
        ? "불러온 항목 중 표시할 내용이 없습니다. 다음 항목을 확인하세요."
        : "조회된 항목이 없습니다.";
    }
    // Prepend new expirations without replacing an expanded history or
    // losing the existing cursor when the refreshed page overlaps it.
    if (!cursor)
      onDeadline(list, result.next_expiry, () =>
        action(() => load(null, true)),
      );
    if (refresh && (added < result.items.length || !result.next_cursor)) return;
    more?.remove();
    if (result.next_cursor)
      more = button("다음 항목", () => load(result.next_cursor), list);
  }
  await load();
}
function detail(p, label, data) {
  const box = el("details", null, p);
  el("summary", label, box);
  const body = el("div", null, box);
  onOpen(box, () => pretty(body, data));
  return box;
}
// Re-read the status when a deadline passes. Another reviewer may have
// decided the request since this tab loaded. Never repeat a write.
const passive = { "x-nal-passive": "1" };
const checking = new Map();
function watchRequest(node, record, lock, show) {
  if (record.state !== "pending") return;
  onDeadline(node, record.expires, async () => {
    if (record.state !== "pending") return;
    lock();
    const id = record.id;
    const check =
      checking.get(id) ||
      api("trace/" + encodeURIComponent(id), undefined, passive);
    checking.set(id, check);
    let latest;
    try {
      latest = await check;
    } catch {
      // Remain read-only until an explicit refresh succeeds.
    } finally {
      if (checking.get(id) === check) checking.delete(id);
    }
    if (node.isConnected && record.state === "pending") show(latest);
  });
}
function requestPhase(r) {
  return r.request_expired ? "신청 만료" : phase(r.state);
}
function requestHint(r) {
  if (r.request_expired) return expiredAdvice;
  if (r.state === "pending" && r.expires == null) return resubmitAdvice;
  return "";
}
async function approvals(p, aclOnly = false) {
  let resource = "approvals";
  const filter = aclOnly ? "all" : requestFilter;
  if (!aclOnly) {
    const toggle = field(p, "표시할 요청", "select", [
      ["pending", "검토 대기만"],
      ["expired", "신청 만료"],
      ["all", "전체 이력"],
    ]);
    toggle.parentElement.className = "request-filter";
    toggle.value = filter;
    toggle.onchange = () => {
      requestFilter = toggle.value;
      action(render);
    };
    if (filter !== "all") resource += "?" + filter + "=true";
  }
  const notice = el("div", null, p);
  notice.setAttribute("role", "status");
  let movedCount = 0;
  function moved(id) {
    movedCount++;
    if (movedCount > 1) {
      notice.firstChild.textContent =
        "만료된 신청 " + movedCount + "건을 검토 대기에서 제외했습니다.";
      return;
    }
    notice.className = "notice expired-notice";
    el("strong", "신청 만료 · 지원번호 " + id, notice);
    el("p", expiredAdvice, notice);
    button(
      "만료된 신청 보기",
      () => {
        requestFilter = "expired";
        return render();
      },
      notice,
    );
  }
  const shown = new Set();
  await records(p, resource, (parent, a) => {
    if (aclOnly && !a.request.acl_request) return;
    if (filter === "expired") {
      if (shown.has(a.id)) return;
      shown.add(a.id);
    }
    const r = a.request,
      box = el("details", null, parent);
    const summary = el("summary", null, box);
    summary.className = "request-row";
    const title = el(
      "strong",
      a.target_path || r.acl_request?.root_id || a.id,
      summary,
    );
    const deadline = el("small", null, title);
    el("span", a.host, summary);
    const state = badge(summary, "");
    state.setAttribute("aria-live", "polite");
    summary.append(icon("chevron-down"));
    const hint = el("p", null, box);
    hint.className = "notice";
    function showStatus() {
      state.textContent = requestPhase(a);
      state.className =
        "badge " +
        (a.state === "pending"
          ? "wait"
          : a.state === "rejected" || a.request_expired
            ? "bad"
            : "neutral");
      deadline.textContent = a.request_expired
        ? when(a.expires) + " 만료 · 단말에서 재신청 필요"
        : a.state === "pending" && a.expires
          ? "결재 기한 " + when(a.expires)
          : "";
      hint.textContent = requestHint(a);
      hint.hidden = !hint.textContent;
    }
    function stopReview() {
      box
        .querySelectorAll(".decision, .review-result")
        .forEach((n) => n.remove());
      state.textContent = "상태 확인 중";
    }
    function resolved(latest) {
      if (!latest || latest.state === "pending") {
        a.state = "unconfirmed";
        state.textContent = "상태 확인 필요";
        hint.textContent =
          "결재 기한이 지났습니다. 새로 고침하여 최종 상태를 확인하세요.";
        hint.hidden = false;
        return;
      }
      a.state = latest.state;
      a.request_expired = latest.request_expired;
      a.job_id = latest.job;
      if (a.request_expired && filter === "pending") {
        box.remove();
        moved(a.id);
      } else showStatus();
    }
    function expiredResponse(error) {
      if (error.status !== 409 || error.code !== "ApprovalExpired")
        return false;
      deadlines.delete(box);
      stopReview();
      resolved({ state: "expired", request_expired: true });
      return true;
    }
    showStatus();
    watchRequest(box, a, stopReview, resolved);
    onOpen(box, () => populateReview(box, a, showStatus, expiredResponse));
  });
}
function populateReview(box, a, showStatus, expiredResponse) {
  const r = a.request,
    e = r.evidence || {};
  const history = el("div", null, box);
  const pair = el("div", null, box);
  pair.className = "review-pair";
  const request = el("section", null, pair);
  const heading = el("h2", "신청 내용", request);
  button(
    "지원번호로 진행 확인",
    () => {
      history.replaceChildren();
      support(history, a.id);
    },
    heading,
  );
  facts(request, {
    지원번호: a.id,
    "신청 시각": when(a.requested),
    "결재 기한": when(a.expires),
    요청자: r.user_sid,
    호스트: a.host,
    사유: r.reason,
    인자: Array.isArray(r.args)
      ? r.args.map((v) => writeJSON(v)).join("\n") || "인자 없음"
      : r.args,
    템플릿: r.template_id,
    ...(r.acl_request ? { ACL: r.acl_request } : {}),
  });
  const evidence = el("section", null, pair);
  el("h2", r.acl_request ? "폴더 확인 정보" : "파일 확인 정보", evidence);
  facts(evidence, {
    "서명 게시자": e.publisher_dn,
    제조사: e.attribs?.company,
    버전: e.file_version,
    "파일 SHA-256": hex(e.full_sha256),
    "인자 해시": a.argv_digest,
    ...(Array.isArray(e.volume_file_id?.file_id)
      ? {
          "볼륨 번호": e.volume_file_id.volume,
          "파일 ID": hex(e.volume_file_id.file_id),
        }
      : { "객체 ID": e.volume_file_id }),
  });
  if (e.msi_has_custom_actions)
    el("p", "MSI Custom Action은 WDAC UMCI에서 별도 허용이 필요합니다.", box);
  if (a.job_id)
    button("배포와 적용 확인", async () => jobStatus(box, a.job_id), box);
  function reviewable() {
    updateDeadlines();
    return box.isConnected && a.state === "pending" && !reached(a.expires);
  }
  if (
    !reviewable() ||
    !a.argv_digest ||
    ["Auditor", "Bootstrap"].includes(actor.role)
  )
    return;
  const decision = panel(box);
  decision.classList.add("decision");
  el("h2", "결정 검토", decision);
  const kind = field(
    decision,
    "결정",
    "select",
    r.acl_request
      ? [
          ["acl", "ACL 부여"],
          ["reject", "반려"],
        ]
      : [
          ["grant", "단기 실행 승인"],
          ["promote", "영구 승격"],
          ["reject", "반려"],
        ],
  );
  for (const option of [...kind.options]) {
    if (
      !{
        grant: ["Admin", "Approver"],
        promote: ["Admin", "Approver", "PolicyPublisher"],
        reject: ["Admin", "Approver"],
        acl: ["Admin", "AclAdmin"],
      }[option.value].includes(actor.role)
    )
      option.remove();
  }
  if (!kind.options.length) {
    kind.parentElement.remove();
    return;
  }
  const matcher = field(decision, "승격 규칙", "select", [
    ["hash", "정확한 해시"],
    ["signer_attrs", "게시자와 파일 속성"],
  ]);
  const flow = field(decision, "상승 절차", "select", [
    ["2", "사용자 동의"],
    ["3", "사유 입력"],
    ["1", "자동"],
  ]);
  let aclScope, aclMask, aclExpiry;
  if (r.acl_request) {
    const acl = r.acl_request;
    aclScope = field(
      decision,
      "폴더 범위",
      "select",
      acl.scope === "tree"
        ? [
            ["tree", "Tree · 하위 포함"],
            ["self", "Self · 대상만"],
          ]
        : [["self", "Self · 대상만"]],
    );
    aclMask = field(decision, "권한 마스크 (16진수)");
    aclMask.value = acl.mask.toString(16);
    aclExpiry = field(decision, "만료 (UTC 초)");
    aclExpiry.type = "number";
    aclExpiry.value = acl.exp;
  }
  function choices() {
    matcher.parentElement.hidden = kind.value !== "promote";
    flow.parentElement.hidden = kind.value !== "grant" || r.action !== 3;
    for (const n of [aclScope, aclMask, aclExpiry].filter(Boolean))
      n.parentElement.hidden = kind.value !== "acl";
  }
  choices();
  kind.onchange = choices;
  let edits = 0;
  const note = field(decision, "결정 사유");
  note.parentElement.className = "note";
  const out = el("div", null, box);
  out.className = "review-result";
  for (const i of [
    kind,
    matcher,
    flow,
    note,
    aclScope,
    aclMask,
    aclExpiry,
  ].filter(Boolean))
    i.oninput = () => {
      edits++;
      out.replaceChildren();
    };
  button(
    "결정 미리보기",
    async () => {
      if (!reviewable()) return;
      out.replaceChildren();
      const revision = edits;
      const options = { action: kind.value };
      if (kind.value === "grant" && r.action === 3)
        options.flow = Number(flow.value);
      if (kind.value === "promote") options.selector = matcher.value;
      if (kind.value === "acl") {
        options.scope = aclScope.value;
        options.mask = parseInt(aclMask.value, 16);
        options.acl_expires = Number(aclExpiry.value);
      }
      let v;
      try {
        v = await api(
          "approvals/" + encodeURIComponent(a.id) + "/preview",
          options,
        );
      } catch (error) {
        if (!box.isConnected || expiredResponse(error)) return;
        throw error;
      }
      if (!reviewable() || revision !== edits || kind.value !== options.action)
        return;
      if (
        kind.value === "grant" &&
        !(
          Number.isSafeInteger(v.layer_diff?.max_uses) &&
          v.layer_diff.max_uses > 0
        )
      )
        throw Error("사용 한도를 확인할 수 없어 제출을 중단했습니다.");
      el("h2", "제출 전 확인", out);
      facts(out, {
        결정: kind.selectedOptions[0].text,
        대상: a.target_path || a.host,
        영향:
          kind.value === "grant"
            ? "이 단말에서 최대 " +
              v.layer_diff.max_uses +
              "회 사용 · 실패해도 소진될 수 있음"
            : kind.value === "reject"
              ? "신청 반려 · 권한 부여 없음"
              : "정책 검토와 발행 후 적용",
        "검토 기한": when(v.review_until ?? v.expires),
      });
      for (const warning of v.warnings) el("p", warning, out);
      detail(out, "변경 상세", v.layer_diff);
      const headers = mutation(a.revision);
      const submit = button(
        "확인한 결정 제출",
        async () => {
          if (!reviewable() || !submit.isConnected) return;
          if (!note.value.trim()) {
            note.focus();
            throw Error("결정 사유를 입력하세요.");
          }
          if (
            !confirm(
              [
                kind.selectedOptions[0].text,
                kind.value === "grant"
                  ? "최대 " + v.layer_diff.max_uses + "회 사용"
                  : "범위를 다시 확인하세요.",
                a.host,
                a.target_path || a.id,
                note.value,
                "이 결정을 제출할까요?",
              ].join("\n"),
            )
          )
            return;
          // A native confirmation dialog can block timers past the deadline.
          if (!reviewable() || !submit.isConnected) return;
          let j;
          try {
            j = await api(
              "approvals/" + encodeURIComponent(a.id) + "/decision",
              {
                decision: kind.value,
                reason: note.value,
                preview_digest: v.preview_digest,
              },
              headers,
            );
          } catch (error) {
            if (!box.isConnected || expiredResponse(error)) return;
            out.replaceChildren();
            el(
              "strong",
              "결정 결과 확인 필요 · 재제출 전에 지원번호로 현재 상태를 확인하세요.",
              out,
            );
            el("p", error.message, out);
            support(out, a.id);
            return;
          }
          if (!box.isConnected) return;
          deadlines.delete(box);
          if (a.state === "pending" || a.state === "unconfirmed")
            a.state = j.state;
          showStatus();
          for (const n of box.querySelectorAll("input,select,button"))
            n.disabled = true;
          // The server may have committed in time while the response was
          // still in transit when the review controls were removed.
          if (!out.isConnected) box.append(out);
          out.replaceChildren();
          el("strong", "결정 접수 · " + phase(j.state), out);
          support(out, a.id);
          if (j.job_id && j.state !== "rejected")
            button("작업 상태 조회", async () => jobStatus(out, j.job_id), out);
        },
        out,
      );
      submit.className = kind.value === "reject" ? "reject" : "primary";
      if (v.expires < a.expires)
        onDeadline(submit, v.expires, () => {
          out.replaceChildren(el("strong", previewAdvice));
        });
    },
    decision,
  ).className = "primary";
}
function fromHex(value, required = true) {
  if (!required && !value) return null;
  if (!/^[a-f0-9]{64}$/i.test(value))
    throw Error("SHA-256은 64자리 16진수입니다.");
  return value.match(/../g).map((h) => parseInt(h, 16));
}
function blankBundle(host, ring) {
  const t = Math.floor(Date.now() / 1000);
  return {
    schema_major: 2,
    group_id: ring,
    host_ids: [host],
    version: 1,
    issued: t,
    expires: t + 7 * 86400,
    required_features: [1],
    artifacts: [],
    rules: [],
    acl: [],
    roots: [],
    recovery_manifest_digest: Array(32).fill(0),
    collection_modes: ["WDAC", "Exe", "Dll", "Msi", "Script", "Appx"].map(
      (collection) => ({ collection, mode: "Audit" }),
    ),
    target_generation: 1,
    retained_admin_sids: [],
    enforce_local_admins: false,
  };
}
function ruleEditor(parent, editor) {
  const disclosure = el("details", null, parent);
  el("summary", "실행 규칙 편집", disclosure);
  const box = el("div", null, disclosure);
  box.className = "editor";
  const action = field(box, "동작", "select", [
    [1, "허용"],
    [2, "차단"],
    [3, "상승"],
    [4, "하강"],
  ]);
  const kind = field(box, "파일 종류", "select", [
    [0, "EXE"],
    [1, "DLL"],
    [2, "MSI"],
    [3, "Script"],
    [4, "Packaged"],
  ]);
  const sid = field(box, "대상 SID (Everyone은 S-1-1-0)");
  sid.value = "S-1-1-0";
  const selector = field(box, "식별 방식", "select", [
    ["hash", "파일 해시"],
    ["signer", "검증된 서명 게시자와 속성"],
    ["device", "서명 무관 기기 속성 차단"],
  ]);
  const hashes = el("div", null, box),
    full = field(hashes, "전체 SHA-256"),
    ci = field(hashes, "CI SHA-256"),
    app = field(hashes, "AppLocker SHA-256");
  hashes.className = "hash-fields";
  const attrs = el("div", null, box),
    property = field(attrs, "속성", "select", [
      ["product", "제품명"],
      ["original_filename", "원본 파일명"],
      ["description", "설명"],
      ["internal_name", "내부 이름"],
    ]),
    value = field(attrs, "속성 값"),
    min = field(attrs, "최소 버전"),
    max = field(attrs, "최대 버전");
  const signer = el("div", null, box),
    ca = field(signer, "서명 CA TBS SHA-256"),
    leaf = field(signer, "인증서 CN"),
    dn = field(signer, "게시자 DN");
  const tmpl = field(box, "실행 템플릿"),
    flow = field(box, "상승 절차", "select", [
      [4, "결재 필요"],
      [2, "사용자 동의"],
      [3, "사유 입력"],
      [1, "자동"],
    ]);
  const update = () => {
    hashes.hidden = selector.value !== "hash";
    attrs.hidden = selector.value === "hash";
    signer.hidden = selector.value !== "signer";
    tmpl.parentElement.hidden = Number(action.value) < 3;
    flow.parentElement.hidden = action.value !== "3";
    tmpl.value = action.value === "4" ? "drop.standard" : "elev.app.nochild";
  };
  selector.onchange = action.onchange = update;
  update();
  if (eventDraft) {
    if (eventDraft.provider === "Microsoft-Windows-AppLocker")
      app.value = hex(eventDraft.authenticode_sha256);
    else ci.value = hex(eventDraft.authenticode_sha256);
    el(
      "p",
      "선택한 이벤트 · " +
        eventDraft.path +
        " · 나머지 해시와 파일 종류를 확인하세요.",
      box,
    );
    action.value = "2";
    disclosure.open = true;
    eventDraft = null;
    update();
  }
  button(
    "초안에 규칙 추가",
    () => {
      const draft = readJSON(editor.value),
        attr = {
          product: null,
          original_filename: null,
          description: null,
          internal_name: null,
          min_version: min.value || null,
          max_version: max.value || null,
          company: null,
          [property.value]: value.value || null,
        };
      const match =
        selector.value === "hash"
          ? {
              Hash: {
                file_sha256: fromHex(full.value),
                authenticode_sha256: fromHex(ci.value),
                applocker_hash: fromHex(app.value),
                page_hashes: [],
                authenticode_sha1: null,
              },
            }
          : selector.value === "device"
            ? { DeviceDenyAttrs: attr }
            : {
                SignerAndAttrs: {
                  publisher: {
                    ca_tbs_hash: fromHex(ca.value),
                    leaf_cn: leaf.value,
                    publisher_dn: dn.value,
                    product: null,
                    original_filename: null,
                    min_version: null,
                    max_version: null,
                  },
                  attrs: attr,
                  leaf_pin: null,
                  root_pin: null,
                },
              };
      const exec =
        action.value === "3"
          ? {
              Elevation: {
                template_id: tmpl.value,
                flow: Number(flow.value),
                max_duration_seconds: null,
                require_staging: true,
              },
            }
          : action.value === "4"
            ? { DropTemplateId: tmpl.value }
            : null;
      draft.rules.push({
        id: crypto.randomUUID(),
        kind: Number(kind.value),
        scope: {
          value:
            sid.value === "S-1-1-0"
              ? { Everyone: {} }
              : { Principals: { sids: [sid.value] } },
        },
        selector: match,
        action: Number(action.value),
        execution: exec,
        conditions: null,
        start: null,
        end: null,
      });
      editor.value = policyDraft = writeJSON(draft, null, 2);
      report("정책 초안에 규칙을 추가했습니다.");
    },
    box,
  );
}
async function policy(p) {
  const wrap = el("div", null, p);
  wrap.className = "panel policy";
  const source = el("div", null, wrap);
  source.className = "policy-controls";
  const hosts = (await api("hosts?limit=100")).items,
    select = field(
      source,
      "대상 호스트",
      "select",
      hosts.map((h) => [h.host, h.hostname + " · " + h.ring]),
    );
  if (eventDraft) {
    if (!hosts.some((h) => h.host === eventDraft.host)) {
      const h = await api(
        "hosts/" + encodeURIComponent(eventDraft.host) + "/policy",
      );
      select.add(new Option(h.host + " · " + h.ring, h.host));
    }
    select.value = eventDraft.host;
  }
  const editor = el("textarea");
  editor.setAttribute("aria-label", "정책 원문");
  editor.value = policyDraft;
  editor.oninput = () => (policyDraft = editor.value);
  const pending = el("div", null, wrap);
  async function loadHost() {
    if (!select.value) return;
    const r = await api(
      "hosts/" + encodeURIComponent(select.value) + "/policy",
    );
    const draft = r.bundle || blankBundle(r.host, r.ring);
    draft.host_ids = [r.host];
    draft.roots = draft.roots.filter((x) => x.host === r.host);
    draft.acl = draft.acl.filter((x) => x.host === r.host);
    editor.value = policyDraft = writeJSON(draft, null, 2);
    pending.replaceChildren();
    for (const job of r.pending_changes) {
      const panel = detail(pending, job.kind + " · " + job.job, job.change);
      button(
        "승인된 변경을 초안에 반영",
        () => {
          const policy = readJSON(editor.value);
          if (policy.host_ids.length !== 1 || policy.host_ids[0] !== r.host)
            throw Error("승인된 대상 호스트를 다시 선택하세요.");
          if (job.kind === "promote") {
            policy.rules = policy.rules.filter((x) => x.id !== job.change.id);
            policy.rules.push(job.change);
          } else {
            policy.acl = policy.acl.filter(
              (x) => x.rule_id !== job.change.rule_id,
            );
            if (job.kind === "acl") policy.acl.push(job.change);
          }
          editor.value = policyDraft = writeJSON(policy, null, 2);
          panel.remove();
        },
        panel,
      );
    }
  }
  button("대상 정책 불러오기", loadHost, source);
  if (!editor.value) await loadHost();
  ruleEditor(wrap, editor);
  const raw = el("details", null, wrap);
  el("summary", "정책 원문과 관리 루트", raw);
  raw.append(editor);
  const collections = el("div", null, wrap);
  collections.className = "policy-controls";
  const mode = field(collections, "컬렉션 모드", "select", [
    ["Audit", "Audit · 감사"],
    ["Enforce", "Enforce · 강제"],
  ]);
  const col = field(
    collections,
    "컬렉션",
    "select",
    ["WDAC", "Exe", "Dll", "Msi", "Script", "Appx"].map((x) => [x, x]),
  );
  button(
    "선택한 컬렉션 모드 반영",
    () => {
      const d = readJSON(editor.value);
      d.collection_modes.find((m) => m.collection === col.value).mode =
        mode.value;
      editor.value = policyDraft = writeJSON(d, null, 2);
    },
    collections,
  );
  const manifest = field(wrap, "서명된 복구 매니페스트 (hex)", "textarea");
  const out = el("div", null, wrap);
  button(
    "계층별 변경 미리보기",
    async () => {
      const data = await api("policies/preview", {
        bundle: readJSON(editor.value),
        recovery_manifest_hex: manifest.value,
      });
      out.replaceChildren();
      facts(out, {
        "미리보기 다이제스트": data.preview_digest,
        "검토 리비전": data.revision,
      });
      pretty(out, data.layer_diff);
      const file = el("a", "컴파일된 정책 JSON 저장", out);
      const url = URL.createObjectURL(
        new Blob([writeJSON(data.bundle)], { type: "application/json" }),
      );
      file.href = url;
      file.download = "bundle.json";
    },
    wrap,
  ).className = "primary";
  el("h2", "발행 검토", p);
  await records(p, "policy-previews", (parent, row) => {
    const box = el("details", null, parent);
    el("summary", row.ring + " · " + row.actor, box);
    button(
      "변경 내용 확인",
      async () => {
        const data = await api("policies/previews/" + row.preview_digest);
        pretty(box, data.layer_diff);
        detail(box, "검토할 정책 전체", data.bundle);
        if (actor.sid !== data.actor) {
          const path = data.bundle.collection_modes.some(
            (m) => m.mode === "Enforce",
          )
            ? "rings/" + encodeURIComponent(data.bundle.group_id) + "/enforce"
            : "policies/publish";
          const headers = mutation(data.revision);
          button(
            "이 변경 발행",
            async () => {
              if (
                !confirm(
                  [
                    "대상 링 " + row.ring,
                    "단말 " + data.bundle.host_ids.join(", "),
                    path.endsWith("/enforce")
                      ? "강제 적용으로 실행이 차단될 수 있습니다."
                      : "정책 배포를 시작합니다.",
                    "검토한 변경을 발행할까요?",
                  ].join("\n"),
                )
              )
                return;
              const published = await api(
                path,
                { preview_digest: row.preview_digest },
                headers,
              );
              facts(box, {
                발행: phase(published.state),
                버전: published.version,
              });
              if (published.job_id)
                button(
                  "적용 상태 확인",
                  async () => jobStatus(box, published.job_id),
                  box,
                );
            },
            box,
          );
        }
      },
      box,
    );
  });
}
async function jobStatus(parent, id) {
  const job = await api("jobs/" + encodeURIComponent(id));
  parent.querySelector(":scope > .job")?.remove();
  const box = panel(parent);
  box.classList.add("job");
  facts(box, {
    "작업 번호": job.id,
    상태: phase(job.state),
    "정책 버전": job.version,
  });
  if (!job.receipts.length)
    el("p", "적용 영수증이 없습니다. 전달 상태와 단말 연결을 확인하세요.", box);
  for (const r of job.receipts) {
    const failed = r.phase !== r.state || r.phase === "Failed";
    el("p", r.host + " · " + (failed ? "오류" : phase(r.phase)), box);
    if (failed || r.phase === "Partial")
      el(
        "p",
        "배포 확대를 중지하고 해당 단말과 복구 정책을 확인하세요. 마지막 정상 버전과 서명된 복구 절차를 대조하세요.",
        box,
      );
  }
  if (job.change) detail(box, "승인된 변경 내용", job.change);
}
// One unambiguous local clock for device, event and decision comparisons.
const timeFormat = new Intl.DateTimeFormat("sv-SE", {
  year: "numeric",
  month: "2-digit",
  day: "2-digit",
  hour: "2-digit",
  minute: "2-digit",
  second: "2-digit",
  hourCycle: "h23",
});
const zone = timeFormat.resolvedOptions().timeZone;
function when(t) {
  if (!t) return "시각 미확인";
  const d = new Date(Number(t) * 1000);
  return Number.isFinite(d.getTime()) ? timeFormat.format(d) : "시각 미확인";
}
function phase(v) {
  return (
    {
      pending: "검토 대기",
      expired: "권한 만료",
      rejected: "반려",
      Queued: "서명 대기",
      Signed: "서명 완료 · 전달 대기",
      Delivered: "전달됨 · 적용 확인 필요",
      AwaitingPublication: "정책 반영 대기",
      published: "발행됨",
      approved_grant: "단기 실행 승인",
      GrantInstalled: "실행 권한 설치됨",
      GrantConsumed: "권한 사용 · 실행 시도",
      GrantFailed: "실행 실패",
      Expired: "만료됨",
      Prepared: "적용 준비",
      Applying: "적용 중",
      Applied: "적용 완료",
      Partial: "일부만 적용",
      Failed: "적용 실패",
      recovery: "복구 보고",
    }[v] ||
    v ||
    "정보 없음"
  );
}
const results = {
  allowed: "정책 허용",
  audit: "감사 · 강제 모드라면 차단",
  blocked: "실제 차단 또는 거부",
  attempt: "실행 시도 · 결과 미확인",
  created: "프로세스 생성 확인",
  gap: "채널 기록 누락 가능성",
  unknown: "판정 정보 없음",
};
function go(index) {
  page = index;
  return render();
}
function panel(parent) {
  const n = el("div", null, parent);
  n.className = "panel";
  return n;
}
function nextAction(r) {
  const hint = requestHint(r);
  if (hint) return hint;
  if (r.state === "pending")
    return "검토 대기 중입니다. 결재함에서 대상과 사유를 확인하세요. 실행은 아직 예정되지 않았습니다.";
  if (r.state === "rejected" || r.kind === "reject")
    return "반려되어 권한이 부여되지 않았습니다. 요청자에게 반려 사유를 안내하세요.";
  if (r.phase === "Expired" || r.state === "expired")
    return "권한이 만료되었습니다. 여전히 필요한 경우 새 신청을 안내하세요.";
  if (
    r.phase === "Failed" ||
    r.apply.some((x) => x.failed || x.phase === "Partial")
  )
    return "변경을 확대하지 마세요. 단말 적용 상태와 복구 정책을 확인하세요.";
  if (r.kind === "acl" || r.kind === "promote") {
    if (r.apply.some((x) => x.ok))
      return "정책 적용을 확인했습니다. 별도 단기 실행 영수증이 필요하지 않습니다.";
    if (r.phase === "AwaitingPublication")
      return "정책 발행 화면에서 승인된 변경을 반영한 후 독립 검토를 요청하세요.";
    return "정책 발행 및 단말 적용 상태를 확인하세요. 별도 단기 실행 영수증이 필요하지 않습니다.";
  }
  if (r.kind !== "grant")
    return "확인된 작업 정보가 없습니다. 요청 상태를 다시 조회하세요.";
  switch (r.phase) {
    case "Queued":
    case "Signed":
      return "단기 실행 권한 준비 중 · 서명과 전달을 기다리세요. 결재 시점의 정책 적용은 새 권한의 전달을 뜻하지 않습니다.";
    case "Delivered":
      return "단기 권한 전달 후 설치 확인 대기 · 지연 시 단말 연결과 마지막 동기화를 확인하세요.";
    case "GrantInstalled":
      return "권한 설치 확인 · 사용자가 트레이에서 승인된 항목을 실행할 수 있습니다.";
    case "GrantFailed":
      return "실행 실패 · 사용 횟수와 대상 변경 여부를 확인하세요.";
    case "GrantConsumed":
      return r.receipts.some(
        (x) => !x.failed && x.phase === "GrantConsumed" && x.pid,
      )
        ? "프로세스 시작 기록이 있습니다. 종료 결과는 사용자에게 확인하세요."
        : "권한 사용 확인 · 시작 결과가 없어 단말과 영수증 동기화를 확인해야 합니다.";
    default:
      return "단기 권한의 최신 단계를 확인하세요.";
  }
}
function support(parent, initial = "") {
  const wrap = panel(parent),
    line = el("div", null, wrap);
  wrap.classList.add("support");
  line.className = "actions";
  const id = field(line, "지원번호로 요청 추적");
  id.parentElement.prepend(icon("search"));
  id.placeholder = "지원번호를 입력하세요";
  id.value = initial;
  id.maxLength = 128;
  const out = el("div", null, wrap);
  const find = button(
    "이력 조회",
    async () => {
      out.replaceChildren();
      if (!id.value.trim()) {
        id.focus();
        throw Error("지원번호를 입력하세요.");
      }
      const r = await api("trace/" + encodeURIComponent(id.value.trim()));
      showTrace(r);
      out.tabIndex = -1;
      out.focus();
    },
    line,
  );
  function showTrace(r) {
    out.replaceChildren();
    if (!r) {
      el(
        "strong",
        "결재 기한이 지났습니다. 이력을 다시 조회해 최종 상태를 확인하세요.",
        out,
      );
      return;
    }
    const title = el("h2", "요청 · " + requestPhase(r), out);
    title.setAttribute("aria-live", "polite");
    facts(out, {
      지원번호: r.id,
      호스트: r.hostname + " · " + r.host,
      링: r.ring,
      대상: r.target,
      요청자: r.requester,
      "요청 시각": when(r.requested),
      "결재 기한": when(r.expires),
      "요청 사유": r.reason || "정보 없음 또는 제한됨",
      ...(r.decided != null || (!r.request_expired && r.state !== "pending")
        ? {
            결재자: r.reviewer,
            "결정 사유": r.note || "정보 없음 또는 제한됨",
            "결재 시각": when(r.decided),
          }
        : { "결재 기록": "결정 없음" }),
    });
    const advice = el("strong", nextAction(r), out);
    watchRequest(
      title,
      r,
      () => {
        title.textContent = "요청 · 상태 확인 중";
        advice.textContent = "결재 기한이 지나 최종 상태를 확인하고 있습니다.";
      },
      showTrace,
    );
    if (!r.kind || r.kind === "reject") return;
    el(
      "h2",
      r.kind === "grant"
        ? "결재 시점의 정책과 새 단기 권한"
        : "변경한 정책의 적용 상태",
      out,
    );
    facts(out, {
      작업: r.job,
      "진행 상태": phase(r.phase),
      "정책 버전": r.version,
      "정책 적용":
        r.apply
          .map((x) =>
            x.failed
              ? "실패 · 단말 상태 점검"
              : x.ok
                ? "적용 확인"
                : phase(x.phase),
          )
          .join(" / ") || "영수증 없음",
      ...(r.kind === "grant" ? { "단기 권한 서명": phase(r.grant) } : {}),
    });
    if (r.kind !== "grant") return;
    el("h2", "단말 영수증 · 최신순", out);
    if (r.truncated)
      el(
        "p",
        "최근 작업 기록 64개에서만 표시합니다. 이전 이력은 관리자 감사 로그에서 확인하세요.",
        out,
      );
    if (!r.receipts.length)
      el("p", "현재 표시할 단기 권한 영수증이 없습니다.", out);
    for (const x of r.receipts) {
      const label = x.failed
        ? "실행 실패 · 권한 소진 여부를 확인하세요"
        : x.phase === "GrantConsumed" && x.pid
          ? "프로세스 시작 확인 · PID " + x.pid
          : phase(x.phase);
      el("strong", label, out);
      facts(out, {
        "영수증 순번": x.seq,
        발생: when(x.occurred),
        수신: when(x.received),
        "감사 번호": x.audit,
      });
    }
    el(
      "p",
      "승인이나 권한 소진만으로 실행을 확인할 수 없습니다. 시작 기록은 종료 결과를 포함하지 않습니다.",
      out,
    );
  }
  find.className = "primary";
  id.onkeydown = (e) => {
    if (e.key === "Enter") find.click();
  };
  if (initial) find.click();
}
async function overview(p) {
  const metrics = el("div", null, p);
  support(p);
  const grid = el("div", null, p);
  grid.className = "overview";
  const devices = panel(grid);
  devices.classList.add("devices");
  const bar = el("div", null, devices);
  bar.className = "device-tools";
  const heading = el("h2", "단말별 상태", bar);
  const loading = el("p", "단말 목록 조회 중…", devices);
  loading.className = "empty";
  const check = panel(grid);
  check.classList.add("checks");
  const summary = api("summary").then(
    (s) => {
      overviewMetrics(metrics, s, bar);
      const totals = el("small", null, heading);
      if (s.hosts > 0) {
        const meter = el("meter", null, totals);
        meter.max = s.hosts;
        meter.value = s.hosts - s.offline;
        meter.setAttribute("aria-label", "연결된 단말");
      }
      el(
        "span",
        "연결 " + (s.hosts - s.offline) + "대 / 전체 " + s.hosts + "대",
        totals,
      );
      collectionChecks(check, s);
    },
    (error) => {
      check.hidden = true;
      grid.classList.add("single");
      el(
        "p",
        "운영 요약을 가져오지 못했습니다. 새로 고침하세요.",
        metrics,
      ).className = "notice";
      throw error;
    },
  );
  const list = api("hosts").then(
    (hosts) => {
      loading.remove();
      return hostList(devices, hosts, bar);
    },
    (error) => {
      loading.textContent = "단말 목록을 가져오지 못했습니다. 새로 고침하세요.";
      throw error;
    },
  );
  const results = await Promise.allSettled([summary, list]);
  // Keep the two requests independent. Shortcuts require a working host list.
  if (results[1].status === "fulfilled") {
    for (const item of metrics.querySelectorAll("[data-filter]"))
      item.disabled = false;
  }
  const failure = results.find((result) => result.status === "rejected");
  if (failure) throw failure.reason;
}
function overviewMetrics(strip, s, bar) {
  strip.className = "metrics";
  for (const [title, n, glyph, tone, filter] of [
    ["검토 대기", s.pending, "clipboard-list", "", ""],
    ["연결 끊김", s.offline, "device-desktop-off", "bad", "offline"],
    ["전송 적체", s.backlog, "stack-2", "wait", "backlog"],
    ["수집 오류", s.errors, "alert-triangle", "bad", "failed"],
  ]) {
    const pending = !filter;
    let item;
    if (pending) {
      item = button(
        "",
        () => {
          requestFilter = "pending";
          return go(1);
        },
        strip,
      );
      item.className = "inbox";
    } else if (n > 0) {
      item = button(
        "",
        () => {
          const select = bar.querySelector("select");
          select.value = filter;
          select.dispatchEvent(new Event("change"));
          select.focus({ preventScroll: true });
          bar.scrollIntoView({ block: "nearest" });
        },
        strip,
      );
      item.dataset.filter = filter;
      item.disabled = true;
      item.setAttribute("aria-label", title + " " + n + "대 · 단말 보기");
    } else {
      item = el("div", null, strip);
    }
    const label = el("span", title, item);
    label.prepend(icon(glyph));
    if (n && tone) label.className = tone;
    const count = el("strong", n, item);
    el("small", pending ? "건" : "대", count);
    if (pending) {
      count.setAttribute("aria-live", "polite");
      el("small", "결재함 열기", item).append(icon("arrow-right"));
      function refreshAtDeadline(snapshot) {
        onDeadline(count, snapshot.next_expiry, async () => {
          count.firstChild.textContent = "…";
          try {
            const fresh = await api("summary", undefined, passive);
            if (!count.isConnected) return;
            count.firstChild.textContent = fresh.pending;
            refreshAtDeadline(fresh);
          } catch {
            count.firstChild.textContent = "—";
            if (count.isConnected)
              report("검토 대기 건수를 확인하지 못했습니다. 새로 고침하세요.");
          }
        });
      }
      refreshAtDeadline(s);
    } else if (n > 0) item.append(icon("arrow-right"));
  }
}
function collectionChecks(check, s) {
  const issues = el("section", null, check);
  el("h2", "수집 점검", issues).prepend(icon("activity"));
  const rows = el("div", null, issues);
  rows.className = "check-list";
  for (const [label, n] of [
    ["상태 미보고", s.unknown],
    ["채널 미확인", s.unconfirmed],
    ["수집 정체", s.stale],
    ["대기 시각 미확인", s.queue_unknown],
  ]) {
    const row = el("div", label, rows);
    const count = el("strong", n + "대", row);
    if (n) count.className = "wait";
  }
  const note = s.errors
    ? "수집 실패 단말을 펼쳐 오류가 발생한 채널과 시각을 확인하세요."
    : s.offline
      ? "연결이 끊긴 단말의 최근 보고 시각과 네트워크를 확인하세요."
      : s.backlog || s.stale
        ? "전송 대기량과 로그 서비스, 남은 디스크 공간을 확인하세요."
        : s.unknown || s.unconfirmed || s.queue_unknown
          ? "미보고 또는 미확인 항목이 있는 단말의 수집 상태를 확인하세요."
          : "집계된 단말 수는 점검 항목별로 중복될 수 있습니다.";
  if (s.hosts) el("p", note, issues);
  const directory = el("section", null, check);
  el("h2", "관리 작업", directory).prepend(icon("clock"));
  el("span", "디렉터리 마지막 정상 동기화", directory);
  el("time", when(s.directory), directory);
  if (!s.directory || Date.now() / 1000 - s.directory >= 1800)
    badge(directory, "인증 연결 점검 필요", "wait");
  const tools = el("footer", null, directory);
  button("로그 검색", () => go(4), tools);
  button("정책 배포 확인", () => go(2), tools);
}
// Channel timestamps use zero for unknown and negative seconds for failures.
// A missing queue timestamp is not evidence of a delay.
function collectionState(m, now) {
  if (!m) return ["상태 미보고", "neutral", false];
  const channels = m.slice(3);
  const backlog = m[0] >= 3276 || (m[0] > 0 && m[1] > 0 && now - m[1] >= 61);
  if (channels.some((t) => t < 0)) return ["수집 실패", "bad", backlog];
  if (channels.some((t) => t > now + 60))
    return ["시계 확인 필요", "wait", backlog];
  if (channels.some((t) => t > 0 && now - t > 180))
    return ["수집 정체", "wait", backlog];
  if (channels.length < 4 || channels.some((t) => !t))
    return ["채널 미확인", "neutral", backlog];
  if (backlog) return ["전송 적체", "wait", true];
  if (m[0] > 0 && !m[1]) return ["대기 시각 미확인", "wait", false];
  return ["최근 수집 정상", "ok", false];
}
async function hostList(devices, hosts, bar) {
  const rows = [];
  const hasMore = Boolean(hosts.next_cursor);
  const filter = field(bar, "단말 필터", "select", [
    ["all", "전체 상태"],
    ["offline", "연결 끊김"],
    ["failed", "수집 실패"],
    ["backlog", "전송 적체"],
    ["unreported", "상태 미보고"],
  ]);
  filter.parentElement.className = "device-filter";
  const totals = el("span", null, filter.parentElement);
  totals.setAttribute("role", "status");
  let visible = 0;
  function updateCount() {
    totals.textContent =
      filter.value === "all" && !hasMore
        ? ""
        : "불러온 " + rows.length + "대 중 " + visible + "대 표시";
  }
  function apply({ box, flags }) {
    box.hidden = filter.value !== "all" && !flags[filter.value];
    if (!box.hidden) visible++;
  }
  filter.onchange = () => {
    visible = 0;
    rows.forEach(apply);
    updateCount();
  };
  if (hosts.items.length) {
    const labels = el("div", null, devices);
    labels.className = "host-row captions";
    for (const label of [
      "단말",
      "연결",
      "수집 상태",
      "전송 대기",
      "적용 정책",
      "최근 보고",
    ])
      el("span", label, labels);
  }
  await records(
    devices,
    "hosts",
    (list, h) => {
      const m = h.status?.telemetry_v1;
      const now = Math.floor(Date.now() / 1000);
      const [warning, tone, backlog] = collectionState(m, now);
      const b = el("details", null, list);
      const flags = {
        offline: !h.online,
        failed: tone === "bad",
        backlog,
        unreported: !m,
      };
      const entry = { box: b, flags };
      rows.push(entry);
      apply(entry);
      const row = el("summary", null, b);
      row.className = "host-row";
      const name = el("strong", null, row);
      name.append(icon("device-desktop"));
      el("span", h.hostname, name);
      badge(row, h.online ? "연결됨" : "연결 끊김", h.online ? "ok" : "bad");
      badge(row, warning, tone);
      const queued = el(
        "span",
        m ? m[0] + "묶음" + (backlog ? " · 적체" : "") : "미보고",
        row,
      );
      queued.className = "queue" + (backlog ? " wait" : "");
      queued.setAttribute("aria-label", "전송 대기 " + queued.textContent);
      const version = el("span", "v" + h.policy_version, row);
      version.className = "version";
      version.setAttribute("aria-label", "적용 정책 " + version.textContent);
      const seen = el("time", when(h.seen), row);
      seen.setAttribute("aria-label", "최근 보고 " + seen.textContent);
      row.append(icon("chevron-down"));
      onOpen(b, () => {
        const channels = [
          "코드 무결성",
          "AppLocker · EXE / DLL",
          "AppLocker · MSI / Script",
          "보안 · 프로세스 생성",
        ];
        const checks = {};

        for (const [i, label] of channels.entries()) {
          const t = m?.[3 + i];
          checks[label] = !t
            ? "미확인"
            : t < 0
              ? "수집 실패 · " + when(-t)
              : t > now + 60
                ? "시계 확인 필요"
                : (now - t > 180 ? "정체" : "조회 정상") + " · " + when(t);
        }
        facts(b, {
          "호스트 ID": h.host,
          링: h.ring,
          "최근 보고": when(h.seen),
          "마지막 정상 동기화": when(m?.[2]),
          "전송 대기 묶음": m?.[0],
          "가장 오래된 대기": m?.[0] === 0 ? "없음" : when(m?.[1]),
          ...checks,
          "적용 모드": h.collection_modes,
        });
        detail(b, "단말 기능과 운영체제", h.status);
      });
    },
    hosts,
    updateCount,
  );
}
async function search(p) {
  const form = panel(p),
    controls = el("div", null, form);
  controls.className = "filters";
  const target = field(controls, "파일명 또는 호스트"),
    outcome = field(controls, "결과", "select", [
      ["", "전체"],
      ...Object.entries(results),
    ]),
    from = field(controls, "발생 시작"),
    until = field(controls, "발생 종료");
  target.maxLength = 128;
  from.type = until.type = "datetime-local";
  const out = el("div", null, p);
  out.className = "log-results";
  let request = 0;
  async function load(filters, cursor) {
    const current = ++request;
    const q = new URLSearchParams(filters);
    if (cursor) q.set("cursor", cursor);
    const data = await api("events?" + q);
    if (current !== request) return;
    out.replaceChildren();
    el("h2", "실행 이벤트 · 수신 순", out);
    if (data.received_since)
      el(
        "p",
        when(data.received_since) +
          " 이후 서버가 받은 기록만 표시합니다. 수신 시각 미상은 제외합니다.",
        out,
      );
    if (!data.items.length)
      el(
        "p",
        data.next_cursor
          ? "이 구간에는 일치하는 항목이 없습니다. 다음 구간을 확인하세요."
          : "이 구간에 표시할 기록이 없습니다. 단말별 수집 상태도 확인하세요.",
        out,
      );
    for (const d of data.items) {
      const e = d.event,
        b = el("details", null, out);
      const row = el("summary", null, b);
      row.className = "event-row";
      badge(
        row,
        results[d.outcome] || results.unknown,
        {
          blocked: "bad",
          audit: "wait",
          gap: "wait",
          allowed: "ok",
          created: "ok",
        }[d.outcome] || "neutral",
      );
      el("strong", e.path || "대상 미보고", row);
      el("span", d.hostname, row);
      el("span", when(e.timestamp), row);
      row.append(icon("chevron-down"));
      onOpen(b, () => {
        facts(b, {
          출처: e.provider + " · " + e.event_id,
          단말: d.host,
          "사용자 식별값": e.user_sid,
          발생: when(e.timestamp),
          "서버 수신": when(e.received_at),
          "단말 순번": e.sequence,
          "인증 해시": hex(e.authenticode_sha256) || "없음",
        });
        el(
          "p",
          d.outcome === "gap"
            ? "이전 기록이 사라졌거나 바뀌었습니다. 로그 초기화와 보존 용량을 확인하고 사본과 대조하세요. 누락 건수는 미확인입니다."
            : d.outcome === "audit"
              ? "감사 이벤트입니다. 실제 차단으로 집계하지 마세요."
              : d.outcome === "blocked"
                ? "대상과 정책 적용 상태를 확인한 뒤 필요한 범위만 심사하세요."
                : "요청과의 관계는 지원번호로 확인하세요.",
          b,
        );
        if (
          e.authenticode_sha256?.length === 32 &&
          ["Admin", "PolicyPublisher"].includes(actor.role)
        )
          button(
            "이벤트로 규칙 초안 작성",
            () => {
              if (
                policyDraft &&
                !confirm(
                  "현재 초안을 지우고 " + d.hostname + "의 정책을 불러올까요?",
                )
              )
                return;
              policyDraft = "";
              eventDraft = { ...e, host: d.host };
              return go(2);
            },
            b,
          );
      });
    }
    if (data.next_cursor)
      button(
        "다음 구간",
        async () => {
          await load(filters, data.next_cursor);
          out.tabIndex = -1;
          out.focus();
        },
        out,
      );
  }
  const run = button(
    "검색",
    () => {
      const q = { target: target.value.trim(), outcome: outcome.value };
      if (from.value)
        q.from = Math.floor(new Date(from.value).getTime() / 1000);
      if (until.value)
        q.until = Math.floor(new Date(until.value).getTime() / 1000) + 59;
      return load(q);
    },
    form,
  );
  run.className = "primary";
  target.onkeydown = (e) => {
    if (e.key === "Enter") run.click();
  };
  button("단말 수집 상태 확인", () => go(0), form);
  await load({});
}

async function render() {
  const current = ++epoch;
  clearDeadlines();
  const selected = page;
  report("");
  $("refreshLabel").textContent = "새로 고침";
  $("updated").textContent = "조회 중…";
  $("content").setAttribute("aria-busy", "true");
  $("title").textContent = views[page];
  document
    .querySelectorAll("nav button")
    .forEach((b) =>
      b.setAttribute("aria-current", String(+b.dataset.page === page)),
    );
  const dest = el("div");
  $("content").replaceChildren(dest);
  $("title").tabIndex = -1;
  $("title").focus({ preventScroll: true });
  window.scrollTo(0, 0);
  try {
    if (selected === 0) await overview(dest);
    if (selected === 1) {
      support(dest);
      await approvals(dest);
    }
    if (selected === 2) await policy(dest);
    if (selected === 3) {
      el("h2", "폴더 권한 신청", dest);
      await approvals(dest, true);
      el("h2", "부여한 권한", dest);
      await records(dest, "acl-grants", (p, a) => {
        const box = detail(p, a.id + " · " + a.state, a);
        if (a.state === "Published")
          button(
            "회수 요청",
            async () => {
              if (
                !confirm(
                  "폴더 권한 회수를 요청할까요? 단말 " +
                    a.host +
                    " · 규칙 " +
                    a.id,
                )
              )
                return;
              pretty(
                box,
                await api(
                  "acl-grants/revoke",
                  { rule_id: a.id },
                  mutation(a.revision),
                ),
              );
            },
            box,
          );
      });
      el("h2", "호스트별 원복 상태", dest);
      await records(dest, "acl-status", (p, a) =>
        detail(p, a.host + " · " + a.rule_id, a),
      );
    }
    if (selected === 4) {
      support(dest);
      const events = search(dest);
      el("h2", "발견한 파일", dest);
      const discovery = records(dest, "discovery", (p, d) =>
        detail(p, d.host + " · " + d.hash, d),
      );
      el("h2", "관리자 감사 체인", dest);
      button(
        "체인 검증",
        async () => pretty(dest, await api("admin-audit/verify")),
        dest,
      );
      const audit = records(dest, "admin-audit", (p, d) =>
        detail(p, "#" + d.seq + " · " + (d.event.actor || d.event.state), d),
      );
      await Promise.all([events, discovery, audit]);
    }
    if (selected === 5) {
      const toolbar = panel(dest);
      toolbar.classList.add("directory-tools");
      el("strong", "현재 역할 · " + actor.role, toolbar);
      button(
        "LDAPS 동기화",
        async () => {
          const r = await api("ad/sync", {});
          await render();
          report(r.count + "개 주체 동기화 완료");
        },
        toolbar,
      ).className = "primary";
      el("h2", "관리 역할 연결", dest);
      const roles = records(dest, "role-bindings", (p, d) =>
        facts(p, { "그룹 SID": d.group_sid, 역할: d.role, 링: d.ring }),
      );
      el("h2", "사용자와 그룹", dest);
      const principals = records(dest, "principals", (p, d) =>
        detail(p, d.account || d.dn, d),
      );
      await Promise.all([roles, principals]);
    }
    if (current === epoch) {
      const queried = Number.isFinite(serverOffset)
        ? new Date(performance.now() + serverOffset)
        : new Date();
      $("updated").textContent = timeFormat.format(queried) + " 조회 · " + zone;
    }
  } catch (error) {
    if (current === epoch) {
      $("updated").textContent = "조회 실패";
      throw error;
    }
  } finally {
    if (current !== epoch) dest.remove();
    else $("content").setAttribute("aria-busy", "false");
  }
}
if (csrf) action(async () => signedIn(await api("me")));
