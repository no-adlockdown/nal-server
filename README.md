# nal-server v0.3.0

Linux policy server and HTTPS administration client. Build with Rust from
`rust-toolchain.toml`, protoc, a C toolchain, Perl and Make. Integration tests
also use curl and Python 3 for the local LDAPS fixture. Cargo.lock pins the shared contract to the nal-common v0.3.0 release.

    cargo test --locked
    cargo build --release --locked

## Lab installation

On policy-srv (192.0.2.11), run the following as root with a mounted offline
medium at /mnt/offline. The final key directories must be new. The TLS name
must match the address used by clients.

    install -m 755 target/release/{policy-server,nal-admin} /usr/local/bin/
    id nal >/dev/null 2>&1 || useradd --system --user-group --home /var/lib/nal --shell /usr/sbin/nologin nal
    install -d -m 0755 /etc/nal
    umask 077
    policy-server init-keys /etc/nal/keys /mnt/offline/nal-root 192.0.2.11
    chown -R root:nal /etc/nal/keys
    find /etc/nal/keys -type d -exec chmod 0750 {} +
    find /etc/nal/keys -type f -exec chmod 0640 {} +
    { echo "NAL_ADMIN_TOKEN=$(openssl rand -hex 32)"; echo 'NAL_ADMIN_ADDR=192.0.2.11:9443'; } > /etc/nal/server.env
    install -m 644 deploy/nal-server.service /etc/systemd/system/
    systemctl daemon-reload
    systemctl enable --now nal-server

Unmount and secure the offline root. Provision clients with authentic copies
of ca.pem (PEM TLS trust anchor) and root.pub (32 raw Ed25519 bytes).
The daemon only reads the online directory. Keep private keys, server.env
credentials and SQLite backups access-controlled. Client/server TLS leaves
and the online signing certificate last 90 days. Server TLS and signing
certificate rotation require operator provisioning before expiry.

Systemd creates /var/lib/nal. Set NAL_DB to override
/var/lib/nal/server.sqlite, NAL_KEYS to override /etc/nal/keys,
NAL_GRPC_ADDR to override 0.0.0.0:8443 or NAL_ADMIN_ADDR to override
127.0.0.1:9443. Restrict TCP 9443 to the management network.

## Administration

On a trusted administration host set NAL_ADMIN_TOKEN to the provisioned
secret, NAL_CA to the CA PEM file, and NAL_ADMIN_URL=https://192.0.2.11:9443.
The legacy CLI sends the bearer token to the v1 management endpoints.

| Command after nal-admin | HTTP endpoint | Result |
|---|---|---|
| hosts | GET /hosts | IDs, capabilities/status, applied version, last seen and sequence |
| token | POST /tokens | Single-use random bootstrap secret valid for 15 minutes |
| validate policy.json | POST /policies/validate | Audit compiler validation and warnings |
| publish policy.json | POST /policies | Signed immutable new version for group default |
| events | GET /events | Latest 1,000 audit/discovery records across hosts |
| sync-ad | POST /ad/sync | Refresh the directory snapshot |
| principals | GET /ad/principals | Cached DNs, classes, account names and SIDs |

Publish and validate accept the nal-common Policy JSON representation.
For an empty audit policy:

    echo '{"rules":[],"offline_grace_seconds":0,"travel_ttl_seconds":0}' > policy.json
    nal-admin validate policy.json
    nal-admin publish policy.json

Bundles last seven days. Re-publish a previous policy as a new version to
restore its rules. This draft uses the audit compiler and one host group,
with no configured trusted path exceptions.

## Agent transport

Connect with verified server TLS to port 8443 and submit the token and a
signed PKCS#10 CSR (PEM or DER) to Enroll. Use the returned PEM certificate
and locally held CSR private key for every subsequent RPC. Agents are
identified by the verified TLS leaf fingerprint. GetBundle, Watch, Heartbeat,
RenewCert, RequestApproval and ReportEvents use the shared gRPC contract.
Event sequence starts at 1 with 32 zero bytes as the previous digest.
Compute batch_hash using common_crypto::batch_digest. The server commits and
acknowledges per batch, accepts exact retries, and preserves the last valid
batch if a later batch fails. Heartbeat returns the latest digest and a
signed challenge-bound time token. UploadSample returns UNIMPLEMENTED.
Legacy approval requests remain visible and require resubmission with v2 evidence before a decision.

## AD synchronization

Add these variables to /etc/nal/server.env and restart the service. Use the
DC DNS name matching the server certificate and install its issuing CA in
the host trust store. Set SSL_CERT_FILE to the trusted PEM CA bundle when
using an explicit CA file.

    NAL_LDAP_URL=ldaps://ad-dc.example.test:636
    NAL_LDAP_BASE_DN=DC=example,DC=test
    NAL_LDAP_BIND_DN=CN=svc-nal-sync,OU=Service,DC=example,DC=test
    NAL_LDAP_PASSWORD=<read-only account secret>

The server performs a paged full refresh at startup and every 15 minutes.
A failed refresh preserves the previous snapshot. For a local test set
NAL_AD_FIXTURE to a JSON file instead, for example:

    [{"dn":"CN=Alice,DC=test","classes":["user"],"sid":"S-1-5-21-1","account":"alice"}]


## Upgrade policy-srv from 0.1.0

Build the tagged release with the locked HTTPS dependency. Use the existing CA, offline root, database and server.env.
On the trusted key provisioning machine mount the original offline root and run
the new binary against a copy of the existing online key directory.

    target/release/policy-server upgrade-keys /secure/copy/of/keys /mnt/offline/nal-root

Transfer the generated usage-keys directory to /etc/nal/keys/ on policy-srv.
Each of domains 1, 2, 4, 8 and 9 has a separate online key and certificate.
Keep the root private key offline. Install and restart on policy-srv with the
existing unit and environment.

    chown -R root:nal /etc/nal/keys/usage-keys
    chmod 0750 /etc/nal/keys/usage-keys
    chmod 0640 /etc/nal/keys/usage-keys/*
    install -m 0755 target/release/policy-server /usr/local/bin/policy-server.new
    mv /usr/local/bin/policy-server.new /usr/local/bin/policy-server
    install -m 0755 target/release/nal-admin /usr/local/bin/nal-admin
    systemctl restart nal-server
    systemctl is-active nal-server

Startup takes a SQLite online snapshot alongside a schema-1 database, then
applies migration 002 in one immediate transaction. Look for
`server.sqlite.v1-*.sqlite` in the database directory. SQL readers can continue
using WAL snapshots during the migration. Restarting the single service process
briefly disconnects clients. Keep the old binary and its online keys alongside
the backup for rollback. A rollback to schema 1 restores the snapshot and
requires reconciliation of changes committed afterward.

## 관리 콘솔

관리망에서 **https://192.0.2.11:9443/** 으로 접속한다. 관리 클라이언트의 신뢰
저장소에 기존 ca.pem을 설치한다. TCP 8443은 에이전트 등록과 인증서 기반 RPC에 쓴다.
브라우저용 주소를 서버의 /etc/nal/server.env에 설정한다.

    NAL_ADMIN_ADDR=192.0.2.11:9443
    NAL_ADMIN_ORIGIN=https://192.0.2.11:9443

로컬 관리자 토큰으로 호스트와 결재, 정책, ACL, 디스커버리·감사, AD 화면을 열고
디렉터리를 동기화할 수 있다. 사용자 결재에는 AD 계정으로 로그인한다.
LDAPS 연결에서 확인한 계정 상태·tokenGroups와 동기화된 memberOf 및 주 그룹의
전이 폐쇄를 대조한다. 기본 링 역할 그룹의 실제 SID를 환경에 설정한다.

    NAL_ADMIN_GROUP_SID=<Admin group SID>
    NAL_APPROVER_GROUP_SID=<Approver group SID>
    NAL_AUDITOR_GROUP_SID=<Auditor group SID>
    NAL_ACL_GROUP_SID=<AclAdmin group SID>
    NAL_PUBLISHER_GROUP_SID=<PolicyPublisher group SID>

추가 링은 DB의 hosts.ring 및 role_binding(group_sid,role,ring)으로 배정한다.
접근 세션은 idle 15분·절대 8시간이다. 요청마다 역할과 링을 재검증한다.
쓰기에는 동일 출처와 X-NAL-CSRF 토큰이 필요하다. 결정 및 발행·회수에는
따옴표로 감싼 If-Match 리비전과 Idempotency-Key를 보낸다. CLI의 기존
운영 엔드포인트는 기존 토큰 인증을 유지한다.

### 정책 및 복구

NAL_HOST_INVENTORY에는 운영자가 검증한 JSON 파일의 절대 경로를 지정한다.
최상위 키는 등록한 호스트 ID이고 값에는 group, build_profile, elevated_sid,
base_inventory_ids, protected_dirs, trusted_paths, writable_or_staging_dirs가
들어간다. managed_roots에는 호스트에서 확인한 ManagedRoot 객체, strict_root_ids에는
strict 회수가 가능한 루트 ID, verified_sid_publishers에는 대상별 검증을 마친
RuleV2 객체를 넣는다. 권한이 있는 운영자만 파일을 수정할 수 있게 한다.

정책 편집 화면에서 대상 호스트의 정책을 불러온 뒤 변경하고 계층별 미리보기를
실행한다. 다른 발행자가 원문·계층별 영향을 검토하고 발행한다. XML은
Artifact.inline_xml에 담기며 에이전트는 GetBundleV2에서 최초 커밋한 봉투를 받는다.
감사 전용 정책에서 복구 봉투가 생략된 경우 recovery_manifest_digest는 32개의
0 바이트다. 강제 모드 및 로컬 관리자 정비에는 일치하는 서명 복구 봉투와
정상·비상 CIP 원문이 필요하다.

보호된 Windows 변환 과정에서 정상·비상 XML과 CIP, PolicyID, BasePolicyID 및
VersionEx를 수집한다. 서버의 보호된 artifact 디렉터리에 각 원문을 SHA-256
소문자 64자리 파일명으로 저장한다. 검증된 빌드 결과로 작성한
RecoveryManifest JSON 및 미리보기에서 저장한 BundleV2 JSON을 사용한다.

    policy-server prepare-recovery /etc/nal/keys bundle.json manifest.json /var/lib/nal/artifacts

명령은 NAL_DB(기본값 /var/lib/nal/server.sqlite)에 등록된 키 폐기를 확인한다. 발행마다 32바이트 arm_nonce를 생성하고, 복구 종료 시각을 manifest.issued 이후 30일과 두 서명 인증서 만료일 중 가장 이른 시각으로 정한다. 온라인 번들보다 오래 유효해야 하며, 모든 프로필에서 Audit 복구 XML·CIP와 허용 SID를 공통 복구 검증기로 검사한다. 타입 9 봉투를 저장한 뒤
그 파일명을 출력한다. NAL_ARTIFACTS를 해당 디렉터리로 설정한다. 출력한
파일의 원문을 hex로 변환하여 정책 미리보기의 복구 봉투 필드에 넣고 다시
미리보기·발행한다. 관리 세션에서 GET /api/v2/artifacts/{lowercase_sha256}으로
해당 링에 발행된 봉투·CIP 원문을 내보낼 수 있다. 실제 Windows CI 변환과
복구 부팅 시험은 대상 프로필에서 수행한다.

### 결재·영수증

결재함의 **검토 대기만**과 운영 현황의 **검토 대기** 건수에는 결재 기한이 지난
신청을 포함하지 않는다. 서버가 v2 신청을 처음 접수한 시각부터 24시간이 지나면
미결 건은 **신청 만료**로 표시된다. 이전에 접수한 신청에도 같은 기준을 적용한다.
**신청 만료** 또는 **전체 이력**에서 신청 내용을 펼치거나 지원번호로 이력을 조회하면
기한을 확인할 수 있다. 화면의 시각은 상단에 표시된 시간대를 따른다.
만료된 신청은 승인·반려할 수 없다. 권한이 계속 필요하면 신청자에게 단말에서
재신청하도록 안내하고 새 지원번호로 검토한다.

서버는 조회 시점에 미결 신청의 기한을 판정한다. 원본 신청과 처리된 결정, 감사 기록은
변경하지 않는다. `GET /api/v2/approvals?pending=true`는 검토 대기,
`?expired=true`는 기한이 지난 미결 신청만 조회한다. 목록과 지원번호 이력의
`state=expired` 중 `request_expired=true`가 신청 만료이며 이미 발급한 단기 권한의
만료와 구별된다. 기한 정보가 없는 구형 신청은 기존처럼 v2 증거로 재신청해야 한다.

미리보기나 결정 제출에 대한 HTTP 409의 `ApprovalExpired`는 신청 기한이 지났다는
뜻이다. `PreviewExpired`는 미리보기의 유효 시간이 지난 경우로, 신청이 유효하면
다시 미리보기할 수 있다. 자동 상태 조회는 세션의 유휴 기한을 연장하지 않는다.

RequestApproval은 서버 측 공통 검증기로 인자를 재검산한 뒤 호스트별로
처리한다. 영구 승격과 ACL 결정은 AwaitingPublication 작업을 생성한다.
대상 정책을 불러오면 승인된 변경을 선택해 초안에 반영할 수 있다. ACL 회수
요청은 다음 정책에서 해당 규칙을 제거한다. 화면에서 보는 Signed, Delivered,
Applied 및 Partial은 각각 별도 상태다. 승인 시점 활성 OS 정책에서 동일한
해시·템플릿·SID에 해당하는 규칙과 Applied 영수증을 확인할 수 없는
단기 승인은 409 RequiresPolicyPublication을 반환한다.

Heartbeat의 capabilities_v2는 기능 번호 n에 비트 n-1을 쓰는 양 서비스의
교집합이다. Bundle 영수증의 phase는 Prepared, Applying, Applied, Partial,
Failed이고 raw_sha256은 전체 봉투의 해시다. GrantInstalled, GrantConsumed,
GrantFailed 영수증은 observed JSON의 grant_id 및 전체 Grant 봉투 해시와
결합한다. ACL 영수증의 phase는 acl-status이며 observed JSON에 rule_id,
revision, counts, 선택적 conflict_cursor 및 complete를 싣는다. counts는
new_handle_io_denied, existing_open_handles, protected_children_excluded, other_rights_preserved, conflict_unrecovered를
독립 집계한다. revocation의 version은 규칙 제거 번들의 버전이다.
관리 감사 해시 체인의 seq와 head는 서비스 저널에 주기적으로 기록된다.


Heartbeat는 호스트별 분당 60회, 영수증 256개, 요청당 영수증 64개로 제한한다.
일반 영수증의 observed는 16 KiB, error는 1 KiB까지 허용하며 호스트별 최근 1,024행을 보존한다.
grant_receipts에는 설치(GrantInstalled), 실행 전 차감(GrantConsumed), 실행 실패 시 GrantFailed를 순서대로 보낸다.
다회용 Grant는 남은 사용 횟수 안에서 차감과 실패를 추가로 보고할 수 있다. 서버는 새 시퀀스마다 PID와 발생 시각을 포함한 영수증을 감사 체인에 한 번 기록하고 최근 4,096개 이벤트 원문과 연속 ACK를 보존한다.
시퀀스가 비면 해당 배치를 롤백하므로 마지막 ACK 다음부터 재전송한다.
Artifact 다운로드는 프로세스당 8개, 관리자 SID당 2개로 제한하며 한도 초과 시 HTTP 429를 반환한다. SQLite 스냅샷에서 64 KiB씩 SHA-256을 검증하고 같은 바이트를 익명 임시 파일에 보관한다. DB 읽기를 마친 뒤 64 KiB 청크를 전송한다. 파일 기반 DB에서는 같은 디렉터리에 다운로드당 최대 32 MiB의 임시 공간이 필요하다.

### 서명 키 폐기

오프라인 장비에서 epoch, revoked_key_ids, issued_at_unix, expires_at_unix 필드가 있는
JSON을 준비한다. 목록에는 해당 epoch에 폐기 상태인 모든 키 ID를 포함한다.

    policy-server sign-revocations OFFLINE_DIR revocations.json revocations.pb

서명 파일을 서버로 옮겨 서비스가 사용하는 DB와 온라인 키 디렉터리를 지정한다.

    policy-server register-revocations /var/lib/nal/server.sqlite /etc/nal/keys revocations.pb

동일 epoch에는 같은 payload만 재등록할 수 있다. 단말은 Heartbeat 및 GetBundleV2 응답에서
목록을 받는다. 등록된 목록이 만료되면 최신 목록을 등록할 때까지 검증이 실패하므로 만료 전에 갱신한다.
