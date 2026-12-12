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
  "호스트 현황",
  "결재함",
  "실행 규칙 · 정책 발행",
  "파일 · 디렉터리 권한",
  "디스커버리 · 감사 로그",
  "AD 사용자 · 그룹",
];
let page = 0,
  actor,
  stream,
  epoch = 0,
  policyDraft = "",
  eventDraft;
let csrf = sessionStorage.getItem("nal-csrf") || "";
function el(tag, text, parent) {
  const n = document.createElement(tag);
  if (text != null) n.textContent = text;
  if (parent) parent.append(n);
  return n;
}
function report(s) {
  $("status").textContent = s;
}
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
    el(
      "dd",
      value == null
        ? "미보고"
        : typeof value === "object"
          ? writeJSON(value)
          : String(value),
      grid,
    );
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
  if (!r.ok) {
    if (r.status === 401) signedOut();
    throw Error(r.status + " · " + (data.code || r.statusText));
  }
  return data;
}
function mutation(rev, key = crypto.randomUUID()) {
  return { "If-Match": '"' + rev + '"', "Idempotency-Key": key };
}
function signedOut() {
  stream?.close();
  actor = null;
  csrf = "";
  sessionStorage.removeItem("nal-csrf");
  $("workspace").hidden = true;
  $("login").hidden = false;
  $("logout").hidden = true;
  $("identity").textContent = "";
}
function signedIn(a) {
  actor = a;
  $("login").hidden = true;
  $("workspace").hidden = false;
  $("logout").hidden = false;
  $("identity").textContent = a.sid + " · " + a.role;
  stream?.close();
  stream = new EventSource("/api/v2/stream");
  let last = "";
  stream.addEventListener("revision", (e) => {
    if (last && last !== e.data)
      $("refresh").textContent = "변경 사항 새로 고침";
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
views.forEach((label, i) =>
  button(
    label,
    () => {
      page = i;
      return render();
    },
    document.querySelector("nav"),
  ),
);
async function records(parent, resource, row) {
  const list = el("div", null, parent);
  async function load(cursor) {
    const result = await api(resource + (cursor ? "?cursor=" + cursor : ""));
    for (const item of result.items) row(list, item);
    if (!result.items.length && !cursor)
      el("p", "조회된 항목이 없습니다.", list);
    if (result.next_cursor) {
      const more = button(
        "다음 항목",
        async () => {
          await load(result.next_cursor);
          more.remove();
        },
        list,
      );
    }
  }
  await load();
}
function detail(p, label, data) {
  const box = el("details", null, p);
  el("summary", label, box);
  pretty(box, data);
  return box;
}
async function approvals(p, aclOnly = false) {
  await records(p, "approvals", (parent, a) => {
    if (aclOnly && !a.request.acl_request) return;
    const r = a.request,
      e = r.evidence || {},
      box = el("details", null, parent);
    el(
      "summary",
      (a.target_path || r.acl_request?.root_id || a.id) + " · " + a.state,
      box,
    );
    facts(box, {
      요청자: r.user_sid,
      호스트: a.host,
      사유: r.reason,
      인자: r.args,
      "인자 해시": a.argv_digest,
      "파일 SHA-256": hex(e.full_sha256),
      "서명 게시자": e.publisher_dn,
      제조사: e.attribs?.company,
      버전: e.file_version,
      "객체 ID": e.volume_file_id,
      템플릿: r.template_id,
      ACL: r.acl_request,
    });
    if (e.msi_has_custom_actions)
      el("p", "MSI Custom Action은 WDAC UMCI에서 별도 허용이 필요합니다.", box);
    if (a.job_id)
      button(
        "작업과 실효 ACK 조회",
        async () => pretty(box, await api("jobs/" + a.job_id)),
        box,
      );
    if (
      a.state !== "pending" ||
      !a.argv_digest ||
      ["Auditor", "Bootstrap"].includes(actor.role)
    )
      return;
    const kind = field(
      box,
      "결정",
      "select",
      r.acl_request
        ? [
            ["acl", "ACL 부여"],
            ["reject", "반려"],
          ]
        : [
            ["grant", "1회 단기 실행"],
            ["promote", "영구 승격"],
            ["reject", "반려"],
          ],
    );
    const matcher = field(box, "승격 규칙", "select", [
      ["hash", "정확한 해시"],
      ["signer_attrs", "게시자와 파일 속성"],
    ]);
    const flow = field(box, "상승 절차", "select", [
      ["2", "사용자 동의"],
      ["3", "사유 입력"],
      ["1", "자동"],
    ]);
    let aclScope, aclMask, aclExpiry;
    if (r.acl_request) {
      const acl = r.acl_request;
      aclScope = field(
        box,
        "폴더 범위",
        "select",
        acl.scope === "tree"
          ? [
              ["tree", "Tree · 하위 포함"],
              ["self", "Self · 대상만"],
            ]
          : [["self", "Self · 대상만"]],
      );
      aclMask = field(box, "권한 마스크 (16진수)");
      aclMask.value = acl.mask.toString(16);
      aclExpiry = field(box, "만료 (UTC 초)");
      aclExpiry.type = "number";
      aclExpiry.value = acl.exp;
    }
    const note = field(box, "결정 사유");
    const out = el("div", null, box);
    for (const i of [
      kind,
      matcher,
      flow,
      note,
      aclScope,
      aclMask,
      aclExpiry,
    ].filter(Boolean))
      i.oninput = () => out.replaceChildren();
    button(
      "결정 미리보기",
      async () => {
        out.replaceChildren();
        const options = { action: kind.value };
        if (kind.value === "grant" && r.action === 3)
          options.flow = Number(flow.value);
        if (kind.value === "promote") options.selector = matcher.value;
        if (kind.value === "acl") {
          options.scope = aclScope.value;
          options.mask = parseInt(aclMask.value, 16);
          options.acl_expires = Number(aclExpiry.value);
        }
        const v = await api(
          "approvals/" + encodeURIComponent(a.id) + "/preview",
          options,
        );
        pretty(out, v);
        const headers = mutation(a.revision);
        button(
          "확인한 결정 제출",
          async () => {
            const j = await api(
              "approvals/" + encodeURIComponent(a.id) + "/decision",
              {
                decision: kind.value,
                reason: note.value,
                preview_digest: v.preview_digest,
              },
              headers,
            );
            out.replaceChildren();
            pretty(out, j);
            button(
              "작업 상태 조회",
              async () => pretty(out, await api("jobs/" + j.job_id)),
              out,
            );
          },
          out,
        );
      },
      box,
    );
  });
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
  const box = el("details", null, parent);
  el("summary", "실행 규칙 편집", box);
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
    ci.value = hex(eventDraft.authenticode_sha256);
    action.value = "2";
    box.open = true;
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
  wrap.className = "panel";
  const hosts = (await api("hosts?limit=100")).items,
    select = field(
      wrap,
      "대상 호스트",
      "select",
      hosts.map((h) => [h.host, h.hostname + " · " + h.ring]),
    );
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
  button("대상 정책 불러오기", loadHost, wrap);
  if (!editor.value) await loadHost();
  ruleEditor(wrap, editor);
  const raw = el("details", null, wrap);
  el("summary", "정책 원문과 관리 루트", raw);
  raw.append(editor);
  const mode = field(wrap, "컬렉션 모드", "select", [
    ["Audit", "Audit · 감사"],
    ["Enforce", "Enforce · 강제"],
  ]);
  const col = field(
    wrap,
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
    wrap,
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
  );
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
            async () =>
              pretty(
                box,
                await api(
                  path,
                  { preview_digest: row.preview_digest },
                  headers,
                ),
              ),
            box,
          );
        }
      },
      box,
    );
  });
}
async function render() {
  const current = ++epoch;
  report("");
  $("refresh").textContent = "새로 고침";
  $("title").textContent = views[page];
  document
    .querySelectorAll("nav button")
    .forEach((b, i) => b.setAttribute("aria-current", String(i === page)));
  const dest = el("div");
  $("content").replaceChildren(dest);
  if (page === 0)
    await records(dest, "hosts", (p, h) => {
      const os = h.status?.capabilities || h.status;
      detail(
        p,
        h.hostname +
          " · " +
          (h.online ? "온라인" : "오프라인") +
          " · 정책 v" +
          h.policy_version,
        {
          OS:
            os?.build >= 22000
              ? "Windows 11"
              : os?.build
                ? "Windows 10"
                : "미보고",
          "실효 모드 (ACK)": h.collection_modes,
          "기능 비트": h.capabilities_v2,
          "호스트 ID": h.host,
          "최근 보고": new Date(h.seen * 1000).toLocaleString(),
          상태: h.status,
        },
      );
    });
  if (page === 1) await approvals(dest);
  if (page === 2) await policy(dest);
  if (page === 3) {
    el("h2", "폴더 권한 신청", dest);
    await approvals(dest, true);
    el("h2", "부여한 권한", dest);
    await records(dest, "acl-grants", (p, a) => {
      const box = detail(p, a.id + " · " + a.state, a);
      if (a.state === "Published")
        button(
          "회수 요청",
          async () =>
            pretty(
              box,
              await api(
                "acl-grants/revoke",
                { rule_id: a.id },
                mutation(a.revision),
              ),
            ),
          box,
        );
    });
    el("h2", "호스트별 원복 상태", dest);
    await records(dest, "acl-status", (p, a) =>
      detail(p, a.host + " · " + a.rule_id, a),
    );
  }
  if (page === 4) {
    el("h2", "발견한 파일", dest);
    await records(dest, "discovery", (p, d) =>
      detail(p, d.host + " · " + d.hash, d),
    );
    el("h2", "실행 이벤트", dest);
    await records(dest, "events", (p, d) => {
      const box = detail(p, d.event.path + " · " + d.event.event_id, d);
      button(
        "이벤트로 규칙 초안 작성",
        () => {
          eventDraft = d.event;
          page = 2;
          return render();
        },
        box,
      );
    });
    el("h2", "관리자 감사 체인", dest);
    button(
      "체인 검증",
      async () => pretty(dest, await api("admin-audit/verify")),
      dest,
    );
    await records(dest, "admin-audit", (p, d) =>
      detail(p, "#" + d.seq + " · " + (d.event.actor || d.event.state), d),
    );
  }
  if (page === 5) {
    el("p", "현재 역할 · " + actor.role, dest);
    button(
      "LDAPS 동기화",
      async () => {
        const r = await api("ad/sync", {});
        await render();
        report(r.count + "개 주체 동기화 완료");
      },
      dest,
    );
    await records(dest, "role-bindings", (p, d) =>
      facts(p, { "그룹 SID": d.group_sid, 역할: d.role, 링: d.ring }),
    );
    await records(dest, "principals", (p, d) =>
      detail(p, d.account || d.dn, d),
    );
  }
  if (current !== epoch) dest.remove();
}
if (csrf) action(async () => signedIn(await api("me")));
