use async_trait::async_trait;
use axum::body::{to_bytes, Body};
use axum::http::{header, Method, Request, StatusCode};
use ps_agent_hub::config::{HubConfig, PsnConfig};
use ps_agent_hub::hook_cmd::{run_hook, FAST_PATH_TIMEOUT};
use ps_agent_hub::hub::{
    Hub, HubEvent, IncomingHookEvent, InterceptDecision, ShouldInterceptResponse,
    PRESENCE_CHECK_TIMEOUT,
};
use ps_agent_hub::model::{
    AgentKind, DecisionAction, DecisionKind, DecisionResponse, Lang, RequestStatus, ResponseSource,
    RiskLevel, RoutingMode, SessionGrant,
};
use ps_agent_hub::platform::PlatformHost;
use ps_agent_hub::psn::{
    PsnBridge, PsnBridgeConfig, PsnBridgeEvent, PsnError, PsnMessage, PsnPollConfig, PsnResult,
    PsnTransport,
};
use ps_agent_hub::push::{
    PushDispatcher, PushNotificationPayload, PushSendError, PushUrgency, WebPushService,
};
use ps_agent_hub::server::{build_router, HOOK_TOKEN_HEADER};
use ps_agent_hub::store::{PushSubscriptionRecord, Store};
use serde_json::{json, Value};
use std::collections::VecDeque;
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tempfile::TempDir;
use tower::ServiceExt;

struct MockPlatform {
    idle_secs: AtomicU64,
    notifications: Mutex<Vec<(String, String)>>,
}

impl MockPlatform {
    fn new(idle_secs: u64) -> Self {
        Self {
            idle_secs: AtomicU64::new(idle_secs),
            notifications: Mutex::new(Vec::new()),
        }
    }

    fn set_idle(&self, secs: u64) {
        self.idle_secs.store(secs, Ordering::SeqCst);
    }
}

impl PlatformHost for MockPlatform {
    fn hid_idle_seconds(&self) -> anyhow::Result<u64> {
        Ok(self.idle_secs.load(Ordering::SeqCst))
    }

    fn confirm_local(
        &self,
        _title: &str,
        _message: &str,
        _risk: RiskLevel,
    ) -> anyhow::Result<bool> {
        Ok(false)
    }

    fn notify_desktop(&self, title: &str, body: &str) -> anyhow::Result<()> {
        self.notifications
            .lock()
            .unwrap()
            .push((title.to_string(), body.to_string()));
        Ok(())
    }

    fn render_service_manifest(&self, _bin_path: &Path, _home_dir: &Path) -> String {
        String::new()
    }
}

struct MockPsnTransport {
    online: AtomicBool,
    presence_calls: AtomicUsize,
    presence_delay: Mutex<Duration>,
    get_calls: AtomicUsize,
    fail_send: AtomicBool,
    send_delay: Mutex<Duration>,
    sent_messages: Mutex<Vec<String>>,
    incoming: Mutex<VecDeque<PsnResult<Vec<PsnMessage>>>>,
    days_remaining: Mutex<Option<i64>>,
}

impl MockPsnTransport {
    fn new(online: bool) -> Self {
        Self {
            online: AtomicBool::new(online),
            presence_calls: AtomicUsize::new(0),
            presence_delay: Mutex::new(Duration::ZERO),
            get_calls: AtomicUsize::new(0),
            fail_send: AtomicBool::new(false),
            send_delay: Mutex::new(Duration::ZERO),
            sent_messages: Mutex::new(Vec::new()),
            incoming: Mutex::new(VecDeque::new()),
            days_remaining: Mutex::new(Some(30)),
        }
    }

    fn set_online(&self, online: bool) {
        self.online.store(online, Ordering::SeqCst);
    }

    fn set_fail_send(&self, fail: bool) {
        self.fail_send.store(fail, Ordering::SeqCst);
    }

    fn set_presence_delay(&self, delay: Duration) {
        *self.presence_delay.lock().unwrap() = delay;
    }

    fn set_send_delay(&self, delay: Duration) {
        *self.send_delay.lock().unwrap() = delay;
    }

    fn sent(&self) -> Vec<String> {
        self.sent_messages.lock().unwrap().clone()
    }

    fn presence_calls(&self) -> usize {
        self.presence_calls.load(Ordering::SeqCst)
    }

    fn get_calls(&self) -> usize {
        self.get_calls.load(Ordering::SeqCst)
    }
}

#[async_trait]
impl PsnTransport for MockPsnTransport {
    async fn is_user_online_on_playstation(
        &self,
        _online_id: &str,
        _allowed_platforms: &[String],
    ) -> PsnResult<bool> {
        self.presence_calls.fetch_add(1, Ordering::SeqCst);
        let delay = *self.presence_delay.lock().unwrap();
        if !delay.is_zero() {
            tokio::time::sleep(delay).await;
        }
        Ok(self.online.load(Ordering::SeqCst))
    }

    async fn send_group_message(&self, _group_id: &str, body: &str) -> PsnResult<()> {
        let delay = *self.send_delay.lock().unwrap();
        if !delay.is_zero() {
            tokio::time::sleep(delay).await;
        }
        if self.fail_send.load(Ordering::SeqCst) {
            return Err(PsnError::Http("503 PSN unavailable".to_string()));
        }
        self.sent_messages.lock().unwrap().push(body.to_string());
        Ok(())
    }

    async fn get_group_messages(
        &self,
        _group_id: &str,
        _limit: usize,
    ) -> PsnResult<Vec<PsnMessage>> {
        self.get_calls.fetch_add(1, Ordering::SeqCst);
        if let Some(next) = self.incoming.lock().unwrap().pop_front() {
            return next;
        }
        Ok(Vec::new())
    }

    fn refresh_token_days_remaining(&self) -> Option<i64> {
        *self.days_remaining.lock().unwrap()
    }
}

struct MockPushDispatcher {
    sent: Mutex<Vec<(String, PushNotificationPayload, PushUrgency)>>,
    expire_endpoints: Mutex<Vec<String>>,
}

impl MockPushDispatcher {
    fn new() -> Self {
        Self {
            sent: Mutex::new(Vec::new()),
            expire_endpoints: Mutex::new(Vec::new()),
        }
    }

    fn expire_endpoint(&self, endpoint: &str) {
        self.expire_endpoints
            .lock()
            .unwrap()
            .push(endpoint.to_string());
    }

    fn sent(&self) -> Vec<(String, PushNotificationPayload, PushUrgency)> {
        self.sent.lock().unwrap().clone()
    }
}

#[async_trait]
impl PushDispatcher for MockPushDispatcher {
    async fn send(
        &self,
        sub: &PushSubscriptionRecord,
        payload: &PushNotificationPayload,
        urgency: PushUrgency,
    ) -> Result<(), PushSendError> {
        if self
            .expire_endpoints
            .lock()
            .unwrap()
            .iter()
            .any(|e| e == &sub.endpoint)
        {
            return Err(PushSendError::Expired);
        }
        self.sent
            .lock()
            .unwrap()
            .push((sub.endpoint.clone(), payload.clone(), urgency));
        Ok(())
    }
}

struct TestHarness {
    _tmp: TempDir,
    home: std::path::PathBuf,
    hub: Arc<Hub>,
    platform: Arc<MockPlatform>,
    psn_transport: Arc<MockPsnTransport>,
    push_dispatcher: Arc<MockPushDispatcher>,
}

impl TestHarness {
    fn new(mode: RoutingMode, idle_secs: u64, ps_online: bool) -> Self {
        Self::with_poll_config(mode, idle_secs, ps_online, PsnPollConfig::default())
    }

    fn with_poll_config(
        mode: RoutingMode,
        idle_secs: u64,
        ps_online: bool,
        poll: PsnPollConfig,
    ) -> Self {
        Self::with_options(mode, idle_secs, ps_online, poll, PRESENCE_CHECK_TIMEOUT)
    }

    fn with_options(
        mode: RoutingMode,
        idle_secs: u64,
        ps_online: bool,
        poll: PsnPollConfig,
        presence_timeout: Duration,
    ) -> Self {
        let tmp = TempDir::new().expect("create tempdir");
        let home = tmp.path().to_path_buf();
        let store = Arc::new(Store::open(&home.join("hub.db")).expect("open store"));
        let platform = Arc::new(MockPlatform::new(idle_secs));
        let psn_transport = Arc::new(MockPsnTransport::new(ps_online));
        let push_dispatcher = Arc::new(MockPushDispatcher::new());

        let config = HubConfig {
            mode,
            idle_threshold_secs: 20,
            hook_expiry_secs: 30,
            lang: Lang::En,
            psn: PsnConfig {
                enabled: true,
                main_online_id: Some("player_main".to_string()),
                bot_online_id: Some("player_bot".to_string()),
                group_id: Some("grp-1".to_string()),
                platforms: vec!["PS5".to_string(), "PS4".to_string()],
            },
            ..HubConfig::default()
        };

        let psn_bridge = Arc::new(PsnBridge::new(
            psn_transport.clone(),
            store.clone(),
            PsnBridgeConfig {
                group_id: "grp-1".to_string(),
                main_online_id: "player_main".to_string(),
                bot_online_id: Some("player_bot".to_string()),
                platforms: vec!["PS5".to_string(), "PS4".to_string()],
                lang: Lang::En,
                poll,
            },
        ));

        let push = Arc::new(
            WebPushService::with_dispatcher(&home, store.clone(), push_dispatcher.clone())
                .expect("init push service"),
        );

        let hub = Arc::new(
            Hub::new(
                home.clone(),
                config,
                store,
                platform.clone(),
                Some(psn_bridge),
                push,
            )
            .expect("create hub")
            .with_presence_check_timeout(presence_timeout),
        );

        Self {
            _tmp: tmp,
            home,
            hub,
            platform,
            psn_transport,
            push_dispatcher,
        }
    }

    fn router(&self) -> axum::Router {
        build_router(self.hub.clone())
    }

    async fn pair_mobile_cookie(&self) -> String {
        let token = self
            .hub
            .create_pairing_token(60_000)
            .expect("create pairing token");
        let resp = self
            .router()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/v1/pair/consume")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(json!({ "token": token }).to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let set_cookie = resp
            .headers()
            .get(header::SET_COOKIE)
            .expect("Set-Cookie header")
            .to_str()
            .unwrap()
            .to_string();
        assert!(set_cookie.contains("ps_hub_session="));
        assert!(set_cookie.contains("HttpOnly"));
        assert!(set_cookie.contains("SameSite=Lax"));
        assert!(set_cookie.contains("Path=/"));

        let cookie_pair = set_cookie.split(';').next().unwrap().to_string();

        // Single-use: second consume of same token must fail with 401
        let replay = self
            .router()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/v1/pair/consume")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(json!({ "token": token }).to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(replay.status(), StatusCode::UNAUTHORIZED);

        cookie_pair
    }
}

async fn response_json(resp: axum::response::Response) -> Value {
    let bytes = to_bytes(resp.into_body(), usize::MAX).await.unwrap();
    serde_json::from_slice(&bytes).unwrap()
}

async fn wait_for_condition<F>(timeout: Duration, mut pred: F) -> bool
where
    F: FnMut() -> bool,
{
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        if pred() {
            return true;
        }
        if tokio::time::Instant::now() >= deadline {
            return false;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
}

#[tokio::test]
async fn auto_mode_routing_matrix() {
    // 1. Auto + Mac idle 5s + PS online -> LocalPassThrough (and 0 PSN presence calls!)
    let h = TestHarness::new(RoutingMode::Auto, 5, true);
    assert_eq!(
        h.hub.should_intercept().await,
        InterceptDecision::LocalPassThrough
    );
    assert_eq!(
        h.psn_transport.presence_calls(),
        0,
        "must not query PSN when Mac is active"
    );

    // 2. Auto + Mac idle 25s + PS offline -> LocalPassThrough
    h.platform.set_idle(25);
    h.psn_transport.set_online(false);
    assert_eq!(
        h.hub.should_intercept().await,
        InterceptDecision::LocalPassThrough
    );
    assert_eq!(h.psn_transport.presence_calls(), 1);

    // Second call within 60s uses presence cache (still 1 call)
    assert_eq!(
        h.hub.should_intercept().await,
        InterceptDecision::LocalPassThrough
    );
    assert_eq!(h.psn_transport.presence_calls(), 1);

    // 3. Auto + Mac idle 25s + PS online -> Remote { send_psn: true, send_push: true }
    let h_online = TestHarness::new(RoutingMode::Auto, 25, true);
    assert_eq!(
        h_online.hub.should_intercept().await,
        InterceptDecision::Remote {
            send_psn: true,
            send_push: true
        }
    );
    assert_eq!(h_online.psn_transport.presence_calls(), 1);
    // Cached on second check
    assert_eq!(
        h_online.hub.should_intercept().await,
        InterceptDecision::Remote {
            send_psn: true,
            send_push: true
        }
    );
    assert_eq!(h_online.psn_transport.presence_calls(), 1);

    // Verify via HTTP /v1/hook/should-intercept as well
    let http_resp = h_online
        .router()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/v1/hook/should-intercept")
                .header(HOOK_TOKEN_HEADER, h_online.hub.hook_token())
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(http_resp.status(), StatusCode::OK);
    let body: ShouldInterceptResponse =
        serde_json::from_value(response_json(http_resp).await).unwrap();
    assert!(body.intercept);
    assert!(body.send_psn);
    assert!(body.send_push);

    // 4. RoutingMode::Ps -> always Remote { send_psn: true, send_push: true }
    h.hub.set_mode(RoutingMode::Ps).unwrap();
    h.platform.set_idle(0);
    h.psn_transport.set_online(false);
    assert_eq!(
        h.hub.should_intercept().await,
        InterceptDecision::Remote {
            send_psn: true,
            send_push: true
        }
    );

    // 5. RoutingMode::Iphone -> Remote { send_psn: false, send_push: true }
    h.hub.set_mode(RoutingMode::Iphone).unwrap();
    assert_eq!(
        h.hub.should_intercept().await,
        InterceptDecision::Remote {
            send_psn: false,
            send_push: true
        }
    );

    // 6. RoutingMode::Off -> LocalPassThrough
    h.hub.set_mode(RoutingMode::Off).unwrap();
    assert_eq!(
        h.hub.should_intercept().await,
        InterceptDecision::LocalPassThrough
    );
}

#[tokio::test]
async fn long_poll_wakes_immediately_on_resolve_and_syncs_psn() {
    let h = TestHarness::new(RoutingMode::Ps, 30, true);
    let cookie = h.pair_mobile_cookie().await;
    let mut sse_rx = h.hub.subscribe_events();

    let router_for_hook = h.router();
    let hook_token = h.hub.hook_token().to_string();

    let hook_task = tokio::spawn(async move {
        let payload = IncomingHookEvent {
            id: Some("dec-long-poll-1".to_string()),
            agent: AgentKind::Claude,
            kind: DecisionKind::ToolApproval,
            session_id: "sess-1".to_string(),
            project_name: "demo-app".to_string(),
            tool_name: Some("Bash".to_string()),
            command: Some("npm test".to_string()),
            file_path: None,
            scope_pattern: None,
            summary: Some("Run: npm test".to_string()),
            detail: "npm test".to_string(),
            options: None,
            risk: Some(RiskLevel::Medium),
            blocking: Some(true),
            ttl_ms: Some(30_000),
        };

        let resp = router_for_hook
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/v1/hook/decisions")
                    .header(header::CONTENT_TYPE, "application/json")
                    .header(HOOK_TOKEN_HEADER, hook_token)
                    .body(Body::from(serde_json::to_vec(&payload).unwrap()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let parsed: DecisionResponse = serde_json::from_value(response_json(resp).await).unwrap();
        parsed
    });

    // Wait for SSE DecisionCreated event
    let created = tokio::time::timeout(Duration::from_secs(3), sse_rx.recv())
        .await
        .expect("timed out waiting for DecisionCreated")
        .expect("sse recv");
    let request_id = match created {
        HubEvent::DecisionCreated { request } => {
            assert_eq!(request.id, "dec-long-poll-1");
            assert_eq!(request.short_id, 1);
            request.id
        }
        other => panic!("expected DecisionCreated, got {other:?}"),
    };

    // Resolve via mobile cookie endpoint
    let resolve_resp = h
        .router()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(format!("/v1/decisions/{request_id}/resolve"))
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::COOKIE, &cookie)
                .body(Body::from(
                    json!({
                        "action": "allow",
                        "source": "iphone"
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resolve_resp.status(), StatusCode::OK);

    // Hook long-poll wakes immediately with Allow
    let hook_decision = tokio::time::timeout(Duration::from_secs(2), hook_task)
        .await
        .expect("hook did not wake up immediately")
        .expect("hook task panicked");
    assert_eq!(hook_decision.action, DecisionAction::Allow);
    assert_eq!(hook_decision.source, ResponseSource::Iphone);

    // SSE emits DecisionResolved
    let resolved_evt = tokio::time::timeout(Duration::from_secs(2), sse_rx.recv())
        .await
        .expect("timed out waiting for DecisionResolved")
        .expect("sse recv");
    match resolved_evt {
        HubEvent::DecisionResolved {
            request_id: evt_id,
            response,
        } => {
            assert_eq!(evt_id, "dec-long-poll-1");
            assert_eq!(response.action, DecisionAction::Allow);
            assert_eq!(response.source, ResponseSource::Iphone);
        }
        other => panic!("expected DecisionResolved, got {other:?}"),
    }

    // MockPsnTransport received initial prompt AND [OK #1 ...] confirmation (dispatched asynchronously)
    assert!(
        wait_for_condition(Duration::from_secs(1), || {
            let sent = h.psn_transport.sent();
            sent.iter().any(|m| m.contains("[#1 Claude MED]"))
                && sent.iter().any(|m| m.starts_with("[OK #1"))
        })
        .await,
        "expected PSN prompt and '[OK #1 ...]' confirmation, got: {:?}",
        h.psn_transport.sent()
    );

    // Second resolve on same decision returns 409 Conflict
    let conflict = h
        .router()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(format!("/v1/decisions/{request_id}/resolve"))
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::COOKIE, &cookie)
                .body(Body::from(json!({ "action": "deny" }).to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(conflict.status(), StatusCode::CONFLICT);
}

#[tokio::test]
async fn session_grant_auto_allows_medium_but_blocks_high_in_hub() {
    let h = TestHarness::new(RoutingMode::Iphone, 30, false);
    let cookie = h.pair_mobile_cookie().await;
    let mut sse_rx = h.hub.subscribe_events();

    // 1. Submit Medium risk decision and resolve with AllowSession
    let hub_clone = h.hub.clone();
    let first_task = tokio::spawn(async move {
        hub_clone
            .submit_and_wait(IncomingHookEvent {
                id: Some("dec-grant-1".to_string()),
                agent: AgentKind::Claude,
                kind: DecisionKind::ToolApproval,
                session_id: "sess-grant".to_string(),
                project_name: "app".to_string(),
                tool_name: Some("Bash".to_string()),
                command: Some("npm test".to_string()),
                file_path: None,
                scope_pattern: Some("npm test".to_string()),
                summary: Some("Run: npm test".to_string()),
                detail: "npm test".to_string(),
                options: None,
                risk: Some(RiskLevel::Medium),
                blocking: Some(true),
                ttl_ms: Some(10_000),
            })
            .await
            .unwrap()
    });

    // Wait for created event
    let _ = tokio::time::timeout(Duration::from_secs(2), sse_rx.recv())
        .await
        .unwrap()
        .unwrap();

    let resolve_resp = h
        .router()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/v1/decisions/dec-grant-1/resolve")
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::COOKIE, &cookie)
                .body(Body::from(
                    json!({
                        "action": "allow_session",
                        "source": "iphone"
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resolve_resp.status(), StatusCode::OK);
    let first_res = first_task.await.unwrap();
    assert_eq!(first_res.action, DecisionAction::AllowSession);

    // Confirm grant is listed via GET /v1/grants
    let grants_resp = h
        .router()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/v1/grants")
                .header(header::COOKIE, &cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(grants_resp.status(), StatusCode::OK);
    let grants_json = response_json(grants_resp).await;
    let grants = grants_json["grants"].as_array().unwrap();
    assert_eq!(grants.len(), 1);
    let grant_id = grants[0]["id"].as_str().unwrap().to_string();

    // 2. Second matching Medium request auto-allows immediately via SessionGrant
    let auto_allowed = tokio::time::timeout(
        Duration::from_secs(1),
        h.hub.submit_and_wait(IncomingHookEvent {
            id: Some("dec-grant-2".to_string()),
            agent: AgentKind::Claude,
            kind: DecisionKind::ToolApproval,
            session_id: "sess-grant".to_string(),
            project_name: "app".to_string(),
            tool_name: Some("Bash".to_string()),
            command: Some("npm test -- --watch".to_string()),
            file_path: None,
            scope_pattern: Some("npm test".to_string()),
            summary: Some("Run: npm test -- --watch".to_string()),
            detail: "npm test -- --watch".to_string(),
            options: None,
            risk: Some(RiskLevel::Medium),
            blocking: Some(true),
            ttl_ms: Some(10_000),
        }),
    )
    .await
    .expect("medium grant must return immediately")
    .unwrap();
    assert_eq!(auto_allowed.action, DecisionAction::Allow);
    assert_eq!(auto_allowed.source, ResponseSource::SessionGrant);
    assert!(
        h.hub.store().list_pending().unwrap().is_empty(),
        "auto-allowed request must not be queued"
    );

    // Also add a wildcard (scope_pattern = None) grant for Bash in the same session
    h.hub
        .store()
        .add_session_grant(SessionGrant {
            id: "wildcard-bash".to_string(),
            agent: AgentKind::Claude,
            session_id: "sess-grant".to_string(),
            tool_name: "Bash".to_string(),
            scope_pattern: None,
            created_at: 1_700_000_000_000,
        })
        .unwrap();

    // 3. HIGH risk request MUST bypass session grant and block in queue (Review Focus #3)
    let hub_high = h.hub.clone();
    let high_task = tokio::spawn(async move {
        hub_high
            .submit_and_wait(IncomingHookEvent {
                id: Some("dec-high-1".to_string()),
                agent: AgentKind::Claude,
                kind: DecisionKind::ToolApproval,
                session_id: "sess-grant".to_string(),
                project_name: "app".to_string(),
                tool_name: Some("Bash".to_string()),
                command: Some("rm -rf /tmp/prod".to_string()),
                file_path: None,
                scope_pattern: None,
                summary: Some("Run: rm -rf /tmp/prod".to_string()),
                detail: "rm -rf /tmp/prod".to_string(),
                options: None,
                // Even if caller mistakenly passes Medium, classifier upgrades to High!
                risk: Some(RiskLevel::Medium),
                blocking: Some(true),
                ttl_ms: Some(10_000),
            })
            .await
            .unwrap()
    });

    // Wait briefly and confirm HIGH decision is queued as PENDING (not auto-allowed!)
    tokio::time::sleep(Duration::from_millis(80)).await;
    let pending = h.hub.store().list_pending().unwrap();
    assert_eq!(pending.len(), 1);
    assert_eq!(pending[0].id, "dec-high-1");
    assert_eq!(pending[0].risk, RiskLevel::High);
    assert_eq!(pending[0].status, RequestStatus::Pending);

    // Explicitly deny the HIGH decision so task finishes cleanly
    let mut deny_resp = DecisionResponse {
        request_id: "dec-high-1".to_string(),
        action: DecisionAction::Deny,
        selected_option: None,
        text: None,
        source: ResponseSource::Iphone,
        resolved_at: chrono::Utc::now().timestamp_millis(),
    };
    h.hub.resolve("dec-high-1", &mut deny_resp).await.unwrap();
    let high_res = high_task.await.unwrap();
    assert_eq!(high_res.action, DecisionAction::Deny);

    // 4. DELETE /v1/grants/{id} revokes grant
    let del_resp = h
        .router()
        .oneshot(
            Request::builder()
                .method(Method::DELETE)
                .uri(format!("/v1/grants/{grant_id}"))
                .header(header::COOKIE, &cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(del_resp.status(), StatusCode::OK);
}

#[tokio::test]
async fn turn_stop_info_is_non_blocking() {
    let h = TestHarness::new(RoutingMode::Ps, 30, true);
    h.hub
        .store()
        .save_push_subscription(&PushSubscriptionRecord {
            endpoint: "https://push.example/sub1".to_string(),
            p256dh: "p256dh-key".to_string(),
            auth: "auth-key".to_string(),
            user_agent: Some("iOS Safari".to_string()),
            created_at: 1_700_000_000_000,
        })
        .unwrap();

    let mut sse_rx = h.hub.subscribe_events();

    let payload = IncomingHookEvent {
        id: Some("info-1".to_string()),
        agent: AgentKind::Codex,
        kind: DecisionKind::TurnStopInfo,
        session_id: "sess-info".to_string(),
        project_name: "demo".to_string(),
        tool_name: None,
        command: None,
        file_path: None,
        scope_pattern: None,
        summary: Some("Build succeeded and all tests pass".to_string()),
        detail: "18/18 tests passed".to_string(),
        options: None,
        risk: None,
        blocking: Some(false),
        ttl_ms: Some(30_000),
    };

    let resp = tokio::time::timeout(
        Duration::from_secs(1),
        h.router().oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/v1/hook/decisions")
                .header(header::CONTENT_TYPE, "application/json")
                .header(HOOK_TOKEN_HEADER, h.hub.hook_token())
                .body(Body::from(serde_json::to_vec(&payload).unwrap()))
                .unwrap(),
        ),
    )
    .await
    .expect("turn_stop_info must return immediately")
    .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);

    let decision_resp: DecisionResponse =
        serde_json::from_value(response_json(resp).await).unwrap();
    assert_eq!(decision_resp.action, DecisionAction::Continue);

    // Must not sit in PENDING queue
    assert!(h.hub.store().list_pending().unwrap().is_empty());

    // SSE + PSN + Push all received notification (PSN/Push dispatched asynchronously)
    let evt = tokio::time::timeout(Duration::from_secs(1), sse_rx.recv())
        .await
        .unwrap()
        .unwrap();
    assert!(matches!(evt, HubEvent::DecisionCreated { .. }));
    assert!(
        wait_for_condition(Duration::from_secs(1), || {
            h.psn_transport.sent().len() == 1 && h.push_dispatcher.sent().len() == 1
        })
        .await,
        "expected async PSN & Push delivery for turn_stop_info"
    );
}

#[tokio::test]
async fn unauthenticated_requests_rejected_with_401() {
    let h = TestHarness::new(RoutingMode::Auto, 0, false);

    // Health is unauthenticated
    let health = h
        .router()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/health")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(health.status(), StatusCode::OK);
    assert_eq!(response_json(health).await, json!({ "ok": true }));

    // All protected endpoints must reject unauthenticated requests with 401
    let cases = vec![
        (Method::GET, "/v1/state", None),
        (Method::GET, "/v1/events", None),
        (
            Method::POST,
            "/v1/decisions/x/resolve",
            Some(json!({"action": "allow"}).to_string()),
        ),
        (
            Method::POST,
            "/v1/mode",
            Some(json!({"mode": "ps"}).to_string()),
        ),
        (Method::GET, "/v1/grants", None),
        (Method::DELETE, "/v1/grants/x", None),
        (Method::GET, "/v1/push/vapid-key", None),
        (
            Method::POST,
            "/v1/push/subscribe",
            Some(
                json!({
                    "endpoint": "https://push.example/x",
                    "p256dh": "k",
                    "auth": "a"
                })
                .to_string(),
            ),
        ),
        (Method::POST, "/v1/hook/should-intercept", None),
        (
            Method::POST,
            "/v1/hook/decisions",
            Some(
                json!({
                    "agent": "claude",
                    "kind": "tool_approval",
                    "session_id": "s",
                    "project_name": "p",
                    "detail": "ls"
                })
                .to_string(),
            ),
        ),
    ];

    for (method, uri, body) in cases {
        let mut builder = Request::builder().method(method.clone()).uri(uri);
        let req_body = if let Some(b) = body {
            builder = builder.header(header::CONTENT_TYPE, "application/json");
            Body::from(b)
        } else {
            Body::empty()
        };
        let resp = h
            .router()
            .oneshot(builder.body(req_body).unwrap())
            .await
            .unwrap();
        assert_eq!(
            resp.status(),
            StatusCode::UNAUTHORIZED,
            "expected 401 for {method} {uri}"
        );
    }

    // All protected POST routes MUST also return 401 BEFORE JSON body extraction
    // even when Content-Type is missing and body is empty (Review Focus #5).
    for uri in [
        "/v1/hook/decisions",
        "/v1/decisions/x/resolve",
        "/v1/mode",
        "/v1/push/subscribe",
    ] {
        let resp = h
            .router()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri(uri)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(
            resp.status(),
            StatusCode::UNAUTHORIZED,
            "expected 401 (not 400/415/422) for unauthenticated empty POST {uri}"
        );
    }

    // Mobile session cookie must NOT be accepted on hook endpoints
    let cookie = h.pair_mobile_cookie().await;
    let hook_with_cookie = h
        .router()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/v1/hook/should-intercept")
                .header(header::COOKIE, &cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(hook_with_cookie.status(), StatusCode::UNAUTHORIZED);

    // Mac CLI Bearer <hook_token> IS accepted on user endpoints (/v1/state, /v1/mode)
    let state_with_bearer = h
        .router()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/v1/state")
                .header(
                    header::AUTHORIZATION,
                    format!("Bearer {}", h.hub.hook_token()),
                )
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(state_with_bearer.status(), StatusCode::OK);
}

#[tokio::test]
async fn psn_failure_does_not_block_iphone_sse_and_resolve() {
    let h = TestHarness::new(RoutingMode::Ps, 30, true);
    h.psn_transport.set_fail_send(true);
    h.hub
        .store()
        .save_push_subscription(&PushSubscriptionRecord {
            endpoint: "https://push.example/iphone".to_string(),
            p256dh: "p256dh".to_string(),
            auth: "auth".to_string(),
            user_agent: None,
            created_at: 1_700_000_000_000,
        })
        .unwrap();

    let cookie = h.pair_mobile_cookie().await;
    let mut sse_rx = h.hub.subscribe_events();

    let hub_clone = h.hub.clone();
    let submit_task = tokio::spawn(async move {
        hub_clone
            .submit_and_wait(IncomingHookEvent {
                id: Some("dec-psn-fail".to_string()),
                agent: AgentKind::GeminiCli,
                kind: DecisionKind::ToolApproval,
                session_id: "sess-fail".to_string(),
                project_name: "resilient".to_string(),
                tool_name: Some("Bash".to_string()),
                command: Some("cargo test".to_string()),
                file_path: None,
                scope_pattern: None,
                summary: Some("Run: cargo test".to_string()),
                detail: "cargo test".to_string(),
                options: None,
                risk: Some(RiskLevel::Medium),
                blocking: Some(true),
                ttl_ms: Some(15_000),
            })
            .await
            .unwrap()
    });

    // SSE still delivers DecisionCreated despite PSN failure
    let evt = tokio::time::timeout(Duration::from_secs(2), sse_rx.recv())
        .await
        .expect("SSE must not be blocked by PSN failure")
        .unwrap();
    assert!(matches!(evt, HubEvent::DecisionCreated { .. }));

    // Give Push a moment to record
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert_eq!(h.push_dispatcher.sent().len(), 1);

    // iPhone resolution still succeeds cleanly despite PSN failing on resolution sync too
    let resolve_resp = h
        .router()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/v1/decisions/dec-psn-fail/resolve")
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::COOKIE, &cookie)
                .body(Body::from(
                    json!({
                        "action": "allow",
                        "source": "iphone"
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resolve_resp.status(), StatusCode::OK);

    let res = tokio::time::timeout(Duration::from_secs(2), submit_task)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(res.action, DecisionAction::Allow);
    assert_eq!(res.source, ResponseSource::Iphone);
}

#[tokio::test]
async fn psn_handoff_phone_and_resolve_events_wire_into_hub() {
    let h = TestHarness::new(RoutingMode::Ps, 30, true);
    h.hub
        .store()
        .save_push_subscription(&PushSubscriptionRecord {
            endpoint: "https://push.example/iphone-handoff".to_string(),
            p256dh: "p256dh".to_string(),
            auth: "auth".to_string(),
            user_agent: None,
            created_at: 1_700_000_000_000,
        })
        .unwrap();

    let mut sse_rx = h.hub.subscribe_events();
    let hub_clone = h.hub.clone();
    let submit_task = tokio::spawn(async move {
        hub_clone
            .submit_and_wait(IncomingHookEvent {
                id: Some("dec-psn-evt".to_string()),
                agent: AgentKind::Claude,
                kind: DecisionKind::ToolApproval,
                session_id: "sess-psn".to_string(),
                project_name: "psn-proj".to_string(),
                tool_name: Some("Bash".to_string()),
                command: Some("git status".to_string()),
                file_path: None,
                scope_pattern: None,
                summary: Some("Run: git status".to_string()),
                detail: "git status".to_string(),
                options: None,
                risk: Some(RiskLevel::Low),
                blocking: Some(true),
                ttl_ms: Some(15_000),
            })
            .await
            .unwrap()
    });

    // Drain DecisionCreated
    let _ = tokio::time::timeout(Duration::from_secs(2), sse_rx.recv())
        .await
        .unwrap()
        .unwrap();

    // Simulate PsnBridge HandoffPhone event -> high-priority Web Push + SSE highlight
    h.hub
        .handle_psn_bridge_event(PsnBridgeEvent::HandoffPhone {
            request_id: "dec-psn-evt".to_string(),
            short_id: 1,
        })
        .await;

    let handoff_evt = tokio::time::timeout(Duration::from_secs(2), sse_rx.recv())
        .await
        .unwrap()
        .unwrap();
    assert!(matches!(
        handoff_evt,
        HubEvent::HandoffPhone { short_id: 1, .. }
    ));
    let pushes = h.push_dispatcher.sent();
    assert!(
        pushes
            .iter()
            .any(|(_, payload, urgency)| payload.urgent && *urgency == PushUrgency::High),
        "expected urgent high-priority push for handoff_phone, got {pushes:?}"
    );

    // Simulate PsnBridge Resolved event -> wakes waiting hook + SSE DecisionResolved
    let psn_resp = DecisionResponse {
        request_id: "dec-psn-evt".to_string(),
        action: DecisionAction::Allow,
        selected_option: None,
        text: None,
        source: ResponseSource::PlayStation,
        resolved_at: chrono::Utc::now().timestamp_millis(),
    };
    h.hub
        .handle_psn_bridge_event(PsnBridgeEvent::Resolved {
            request_id: "dec-psn-evt".to_string(),
            response: psn_resp.clone(),
        })
        .await;

    let hook_res = tokio::time::timeout(Duration::from_secs(2), submit_task)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(hook_res.action, DecisionAction::Allow);
    assert_eq!(hook_res.source, ResponseSource::PlayStation);
}

#[tokio::test]
async fn vapid_key_file_perms_and_expired_subscription_pruning() {
    let h = TestHarness::new(RoutingMode::Iphone, 30, false);
    let cookie = h.pair_mobile_cookie().await;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        for file in ["vapid.json", "auth.json"] {
            let mode = std::fs::metadata(h.home.join(file))
                .expect(file)
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600, "{file} must have 0600 permissions");
        }
    }

    // Fetch VAPID public key
    let vapid_resp = h
        .router()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/v1/push/vapid-key")
                .header(header::COOKIE, &cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(vapid_resp.status(), StatusCode::OK);
    let vapid_json = response_json(vapid_resp).await;
    let pub_key = vapid_json["public_key"].as_str().unwrap();
    assert_eq!(
        pub_key.len(),
        87,
        "uncompressed P-256 base64url public key should be 87 chars"
    );

    // Subscribe two endpoints; mark one as expired (404/410)
    for ep in ["https://push.example/dead", "https://push.example/live"] {
        let sub_resp = h
            .router()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/v1/push/subscribe")
                    .header(header::CONTENT_TYPE, "application/json")
                    .header(header::COOKIE, &cookie)
                    .body(Body::from(
                        json!({
                            "endpoint": ep,
                            "keys": {
                                "p256dh": "p256dh-val",
                                "auth": "auth-val"
                            }
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(sub_resp.status(), StatusCode::OK);
    }

    h.push_dispatcher
        .expire_endpoint("https://push.example/dead");

    // Trigger non-blocking push notification
    let _ = h
        .hub
        .submit_and_wait(IncomingHookEvent {
            id: Some("info-prune".to_string()),
            agent: AgentKind::Claude,
            kind: DecisionKind::TurnStopInfo,
            session_id: "s".to_string(),
            project_name: "p".to_string(),
            tool_name: None,
            command: None,
            file_path: None,
            scope_pattern: None,
            summary: Some("Done".to_string()),
            detail: "Done".to_string(),
            options: None,
            risk: None,
            blocking: Some(false),
            ttl_ms: Some(10_000),
        })
        .await
        .unwrap();

    assert!(
        wait_for_condition(Duration::from_secs(1), || {
            h.hub.store().list_push_subscriptions().unwrap().len() == 1
        })
        .await,
        "expected expired push subscription to be pruned asynchronously"
    );
    let remaining = h.hub.store().list_push_subscriptions().unwrap();
    assert_eq!(remaining.len(), 1);
    assert_eq!(remaining[0].endpoint, "https://push.example/live");
}

#[tokio::test]
async fn expired_decision_returns_defer_local() {
    let h = TestHarness::new(RoutingMode::Iphone, 30, false);
    let mut sse_rx = h.hub.subscribe_events();

    let resp = h
        .hub
        .submit_and_wait(IncomingHookEvent {
            id: Some("dec-expire-1".to_string()),
            agent: AgentKind::Claude,
            kind: DecisionKind::ToolApproval,
            session_id: "sess-exp".to_string(),
            project_name: "exp-proj".to_string(),
            tool_name: Some("Bash".to_string()),
            command: Some("echo hi".to_string()),
            file_path: None,
            scope_pattern: None,
            summary: Some("Run: echo hi".to_string()),
            detail: "echo hi".to_string(),
            options: None,
            risk: Some(RiskLevel::Low),
            blocking: Some(true),
            ttl_ms: Some(120),
        })
        .await
        .unwrap();

    assert_eq!(resp.action, DecisionAction::DeferLocal);
    assert_eq!(resp.source, ResponseSource::Timeout);

    // Drain DecisionCreated then expect DecisionExpired
    let mut saw_expired = false;
    for _ in 0..4 {
        if let Ok(Ok(HubEvent::DecisionExpired { request_id, .. })) =
            tokio::time::timeout(Duration::from_millis(300), sse_rx.recv()).await
        {
            if request_id == "dec-expire-1" {
                saw_expired = true;
                break;
            }
        }
    }
    assert!(saw_expired, "expected DecisionExpired SSE event");
}

#[tokio::test]
async fn http_sse_stream_delivers_snapshot_and_live_mode_events() {
    use futures_util::StreamExt;

    let h = TestHarness::new(RoutingMode::Auto, 10, false);
    let cookie = h.pair_mobile_cookie().await;

    let resp = h
        .router()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/v1/events")
                .header(header::COOKIE, &cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let content_type = resp
        .headers()
        .get(header::CONTENT_TYPE)
        .unwrap()
        .to_str()
        .unwrap();
    assert!(content_type.contains("text/event-stream"));

    let mut body_stream = resp.into_body().into_data_stream();

    // First SSE chunk should contain the initial `snapshot` event
    let first_chunk = tokio::time::timeout(Duration::from_secs(2), body_stream.next())
        .await
        .expect("timed out waiting for SSE snapshot")
        .expect("stream ended")
        .expect("chunk ok");
    let first_text = String::from_utf8_lossy(&first_chunk);
    assert!(
        first_text.contains("event: snapshot"),
        "expected snapshot event, got: {first_text}"
    );

    // Change mode via POST /v1/mode and verify live `mode_changed` SSE frame arrives
    let mode_resp = h
        .router()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/v1/mode")
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::COOKIE, &cookie)
                .body(Body::from(json!({ "mode": "iphone" }).to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(mode_resp.status(), StatusCode::OK);
    assert_eq!(response_json(mode_resp).await, json!({ "mode": "iphone" }));

    let second_chunk = tokio::time::timeout(Duration::from_secs(2), body_stream.next())
        .await
        .expect("timed out waiting for SSE mode_changed")
        .expect("stream ended")
        .expect("chunk ok");
    let second_text = String::from_utf8_lossy(&second_chunk);
    assert!(
        second_text.contains("event: mode_changed"),
        "expected mode_changed event, got: {second_text}"
    );
    assert!(second_text.contains("\"iphone\""));
}

#[tokio::test]
async fn psn_55_day_token_renewal_warning_surfaces_in_state_and_alerts() {
    let h = TestHarness::new(RoutingMode::Ps, 30, true);
    *h.psn_transport.days_remaining.lock().unwrap() = Some(4);
    h.hub
        .store()
        .save_push_subscription(&PushSubscriptionRecord {
            endpoint: "https://push.example/token-warn".to_string(),
            p256dh: "p256dh".to_string(),
            auth: "auth".to_string(),
            user_agent: None,
            created_at: 1_700_000_000_000,
        })
        .unwrap();

    let cookie = h.pair_mobile_cookie().await;
    let state_resp = h
        .router()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/v1/state")
                .header(header::COOKIE, &cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(state_resp.status(), StatusCode::OK);
    let state_json = response_json(state_resp).await;
    assert_eq!(state_json["psn_token_days_remaining"], json!(4));
    assert_eq!(state_json["psn_token_renewal_warning"], json!(true));

    let mut sse_rx = h.hub.subscribe_events();
    assert_eq!(h.hub.check_psn_token_renewal().await, Some(4));

    let evt = tokio::time::timeout(Duration::from_secs(1), sse_rx.recv())
        .await
        .unwrap()
        .unwrap();
    assert!(matches!(
        evt,
        HubEvent::TokenRenewalWarning { days_remaining: 4 }
    ));
    assert_eq!(h.platform.notifications.lock().unwrap().len(), 1);
    assert_eq!(h.push_dispatcher.sent().len(), 1);

    // Immediate second check is throttled (no duplicate desktop/push spam)
    assert_eq!(h.hub.check_psn_token_renewal().await, Some(4));
    assert_eq!(h.platform.notifications.lock().unwrap().len(), 1);
    assert_eq!(h.push_dispatcher.sent().len(), 1);
}

#[tokio::test]
async fn background_psn_bridge_relay_wakes_waiting_hook_on_psn_reply() {
    let h = TestHarness::new(RoutingMode::Ps, 30, true);
    let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
    let handles = h.hub.spawn_background_tasks(shutdown_rx);

    let mut sse_rx = h.hub.subscribe_events();
    let hub_clone = h.hub.clone();
    let submit_task = tokio::spawn(async move {
        hub_clone
            .submit_and_wait(IncomingHookEvent {
                id: Some("dec-psn-bg-1".to_string()),
                agent: AgentKind::Claude,
                kind: DecisionKind::ToolApproval,
                session_id: "sess-bg".to_string(),
                project_name: "bg-proj".to_string(),
                tool_name: Some("Bash".to_string()),
                command: Some("cargo check".to_string()),
                file_path: None,
                scope_pattern: None,
                summary: Some("Run: cargo check".to_string()),
                detail: "cargo check".to_string(),
                options: None,
                risk: Some(RiskLevel::Medium),
                blocking: Some(true),
                ttl_ms: Some(15_000),
            })
            .await
            .unwrap()
    });

    // Wait for DecisionCreated
    let _ = tokio::time::timeout(Duration::from_secs(2), sse_rx.recv())
        .await
        .unwrap()
        .unwrap();

    // Queue a PSN reply 'y' from main player and trigger a single poll
    h.psn_transport
        .incoming
        .lock()
        .unwrap()
        .push_back(Ok(vec![PsnMessage {
            id: "psn-msg-1".to_string(),
            sender_online_id: "player_main".to_string(),
            body: "y".to_string(),
            created_at_ms: chrono::Utc::now().timestamp_millis() + 1_000,
        }]));
    let processed = h.hub.psn().unwrap().poll_once().await.unwrap();
    assert_eq!(processed, 1);

    // Waiting hook wakes automatically via the background PSN relay
    let hook_res = tokio::time::timeout(Duration::from_secs(2), submit_task)
        .await
        .expect("hook did not wake on PSN reply")
        .unwrap();
    assert_eq!(hook_res.action, DecisionAction::Allow);
    assert_eq!(hook_res.source, ResponseSource::PlayStation);

    // Clean shutdown of all background tasks
    let _ = shutdown_tx.send(true);
    for handle in handles {
        tokio::time::timeout(Duration::from_secs(2), handle)
            .await
            .expect("background task did not exit on shutdown")
            .expect("background task panicked");
    }
}

#[tokio::test]
async fn psn_stall_does_not_block_turn_stop_info_or_iphone_resolve() {
    let h = TestHarness::new(RoutingMode::Ps, 30, true);
    h.psn_transport.set_send_delay(Duration::from_secs(3));
    let cookie = h.pair_mobile_cookie().await;

    // 1. Non-blocking turn_stop_info returns immediately (< 300ms) despite 3s PSN delay
    let info_payload = IncomingHookEvent {
        id: Some("info-stall-1".to_string()),
        agent: AgentKind::Codex,
        kind: DecisionKind::TurnStopInfo,
        session_id: "sess-stall".to_string(),
        project_name: "demo".to_string(),
        tool_name: None,
        command: None,
        file_path: None,
        scope_pattern: None,
        summary: Some("Task completed".to_string()),
        detail: "All green".to_string(),
        options: None,
        risk: None,
        blocking: Some(false),
        ttl_ms: Some(15_000),
    };
    let info_resp = tokio::time::timeout(
        Duration::from_millis(300),
        h.router().oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/v1/hook/decisions")
                .header(header::CONTENT_TYPE, "application/json")
                .header(HOOK_TOKEN_HEADER, h.hub.hook_token())
                .body(Body::from(serde_json::to_vec(&info_payload).unwrap()))
                .unwrap(),
        ),
    )
    .await
    .expect("turn_stop_info must not be blocked by slow PSN dispatch")
    .unwrap();
    assert_eq!(info_resp.status(), StatusCode::OK);

    // 2. Blocking decision: iPhone /resolve and hook wakeup both finish in < 300ms despite 3s PSN delay
    let mut sse_rx = h.hub.subscribe_events();
    let hub_clone = h.hub.clone();
    let hook_task = tokio::spawn(async move {
        hub_clone
            .submit_and_wait(IncomingHookEvent {
                id: Some("dec-stall-1".to_string()),
                agent: AgentKind::Claude,
                kind: DecisionKind::ToolApproval,
                session_id: "sess-stall".to_string(),
                project_name: "demo".to_string(),
                tool_name: Some("Bash".to_string()),
                command: Some("npm test".to_string()),
                file_path: None,
                scope_pattern: None,
                summary: Some("Run: npm test".to_string()),
                detail: "npm test".to_string(),
                options: None,
                risk: Some(RiskLevel::Medium),
                blocking: Some(true),
                ttl_ms: Some(15_000),
            })
            .await
            .unwrap()
    });

    // Wait for DecisionCreated SSE
    let evt = tokio::time::timeout(Duration::from_millis(300), sse_rx.recv())
        .await
        .expect("DecisionCreated SSE must not wait on slow PSN")
        .unwrap();
    assert!(matches!(evt, HubEvent::DecisionCreated { .. }));

    let resolve_resp = tokio::time::timeout(
        Duration::from_millis(300),
        h.router().oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/v1/decisions/dec-stall-1/resolve")
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::COOKIE, &cookie)
                .body(Body::from(
                    json!({ "action": "allow", "source": "iphone" }).to_string(),
                ))
                .unwrap(),
        ),
    )
    .await
    .expect("iPhone /resolve must not block on slow PSN resolution sync")
    .unwrap();
    assert_eq!(resolve_resp.status(), StatusCode::OK);

    let hook_res = tokio::time::timeout(Duration::from_millis(300), hook_task)
        .await
        .expect("waiting hook must wake immediately despite slow PSN dispatch")
        .unwrap();
    assert_eq!(hook_res.action, DecisionAction::Allow);
    assert_eq!(hook_res.source, ResponseSource::Iphone);
}

#[tokio::test]
async fn high_risk_allow_session_http_resolve_returns_effective_allow_action() {
    let h = TestHarness::new(RoutingMode::Iphone, 30, false);
    let cookie = h.pair_mobile_cookie().await;
    let mut sse_rx = h.hub.subscribe_events();

    let hub_clone = h.hub.clone();
    let hook_task = tokio::spawn(async move {
        hub_clone
            .submit_and_wait(IncomingHookEvent {
                id: Some("dec-high-downgrade".to_string()),
                agent: AgentKind::Claude,
                kind: DecisionKind::ToolApproval,
                session_id: "sess-hd".to_string(),
                project_name: "prod".to_string(),
                tool_name: Some("Bash".to_string()),
                command: Some("rm -rf /tmp/prod".to_string()),
                file_path: None,
                scope_pattern: None,
                summary: Some("Run: rm -rf /tmp/prod".to_string()),
                detail: "rm -rf /tmp/prod".to_string(),
                options: None,
                risk: Some(RiskLevel::High),
                blocking: Some(true),
                ttl_ms: Some(15_000),
            })
            .await
            .unwrap()
    });

    let _ = tokio::time::timeout(Duration::from_secs(2), sse_rx.recv())
        .await
        .unwrap()
        .unwrap();

    // Client sends allow_session on a HIGH risk request; server must downgrade to allow in HTTP body too
    let resolve_resp = h
        .router()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/v1/decisions/dec-high-downgrade/resolve")
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::COOKIE, &cookie)
                .body(Body::from(
                    json!({ "action": "allow_session", "source": "iphone" }).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resolve_resp.status(), StatusCode::OK);
    let body = response_json(resolve_resp).await;
    assert_eq!(
        body["response"]["action"],
        json!("allow"),
        "HTTP response must reflect downgraded effective action 'allow', got: {body}"
    );

    let hook_res = tokio::time::timeout(Duration::from_secs(2), hook_task)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(hook_res.action, DecisionAction::Allow);
    assert!(
        h.hub.list_grants().unwrap().is_empty(),
        "no session grant may be created for HIGH risk"
    );
}

#[tokio::test]
async fn iphone_mode_resolve_does_not_wake_psn_polling_loop() {
    let fast_poll = PsnPollConfig {
        fast_min: Duration::from_millis(10),
        fast_max: Duration::from_millis(15),
        fast_window: Duration::from_secs(60),
        slow_min: Duration::from_millis(20),
        slow_max: Duration::from_millis(25),
        default_cooldown: Duration::from_secs(1),
        fetch_limit: 5,
    };
    let h = TestHarness::with_poll_config(RoutingMode::Iphone, 30, true, fast_poll);
    let cookie = h.pair_mobile_cookie().await;
    let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
    let handles = h.hub.spawn_background_tasks(shutdown_rx);

    let mut sse_rx = h.hub.subscribe_events();

    // Submit two pending decisions in Iphone-only mode
    let hub1 = h.hub.clone();
    let t1 = tokio::spawn(async move {
        hub1.submit_and_wait(IncomingHookEvent {
            id: Some("dec-ip-1".to_string()),
            agent: AgentKind::Claude,
            kind: DecisionKind::ToolApproval,
            session_id: "sess-ip".to_string(),
            project_name: "app".to_string(),
            tool_name: Some("Bash".to_string()),
            command: Some("npm test".to_string()),
            file_path: None,
            scope_pattern: None,
            summary: Some("Run: npm test".to_string()),
            detail: "npm test".to_string(),
            options: None,
            risk: Some(RiskLevel::Medium),
            blocking: Some(true),
            ttl_ms: Some(15_000),
        })
        .await
        .unwrap()
    });
    let hub2 = h.hub.clone();
    let t2 = tokio::spawn(async move {
        hub2.submit_and_wait(IncomingHookEvent {
            id: Some("dec-ip-2".to_string()),
            agent: AgentKind::Claude,
            kind: DecisionKind::ToolApproval,
            session_id: "sess-ip".to_string(),
            project_name: "app".to_string(),
            tool_name: Some("Bash".to_string()),
            command: Some("npm run lint".to_string()),
            file_path: None,
            scope_pattern: None,
            summary: Some("Run: npm run lint".to_string()),
            detail: "npm run lint".to_string(),
            options: None,
            risk: Some(RiskLevel::Medium),
            blocking: Some(true),
            ttl_ms: Some(15_000),
        })
        .await
        .unwrap()
    });

    // Wait for both DecisionCreated events
    for _ in 0..2 {
        let _ = tokio::time::timeout(Duration::from_secs(2), sse_rx.recv())
            .await
            .unwrap()
            .unwrap();
    }

    // Resolve first decision while second remains PENDING
    let resp1 = h
        .router()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/v1/decisions/dec-ip-1/resolve")
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::COOKIE, &cookie)
                .body(Body::from(
                    json!({ "action": "allow", "source": "iphone" }).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp1.status(), StatusCode::OK);
    let _ = t1.await.unwrap();

    // Wait several poll intervals; PSN must NOT have been polled because neither decision was sent to PSN
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(
        h.psn_transport.get_calls(),
        0,
        "resolving an Iphone-only decision must not wake PsnBridge polling loop"
    );

    // Cleanly resolve second decision and shut down
    let resp2 = h
        .router()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/v1/decisions/dec-ip-2/resolve")
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::COOKIE, &cookie)
                .body(Body::from(
                    json!({ "action": "deny", "source": "iphone" }).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp2.status(), StatusCode::OK);
    let _ = t2.await.unwrap();

    let _ = shutdown_tx.send(true);
    for handle in handles {
        tokio::time::timeout(Duration::from_secs(2), handle)
            .await
            .unwrap()
            .unwrap();
    }
}

#[tokio::test]
async fn embedded_pwa_assets_served_with_correct_mime() {
    let h = TestHarness::new(RoutingMode::Auto, 0, false);

    // 1. GET / -> 200 text/html; charset=utf-8
    let index_resp = h
        .router()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(index_resp.status(), StatusCode::OK);
    let index_ct = index_resp
        .headers()
        .get(header::CONTENT_TYPE)
        .expect("Content-Type on /")
        .to_str()
        .unwrap();
    assert!(
        index_ct.starts_with("text/html"),
        "expected text/html, got {index_ct}"
    );
    let index_body = String::from_utf8(
        to_bytes(index_resp.into_body(), usize::MAX)
            .await
            .unwrap()
            .to_vec(),
    )
    .unwrap();
    assert!(index_body.contains("PS Agent Hub"));
    assert!(index_body.contains("viewport-fit=cover"));
    assert!(index_body.contains("/manifest.json"));
    assert!(index_body.contains("/app.css"));
    assert!(index_body.contains("/app.js"));

    // 2. GET /manifest.json -> 200 application/json
    let manifest_resp = h
        .router()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/manifest.json")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(manifest_resp.status(), StatusCode::OK);
    let manifest_ct = manifest_resp
        .headers()
        .get(header::CONTENT_TYPE)
        .expect("Content-Type on /manifest.json")
        .to_str()
        .unwrap();
    assert!(
        manifest_ct.starts_with("application/json"),
        "expected application/json, got {manifest_ct}"
    );
    let manifest_json = response_json(manifest_resp).await;
    assert_eq!(manifest_json["display"], "standalone");
    assert_eq!(manifest_json["start_url"], "/");

    // 3. GET /sw.js -> 200 application/javascript + Service-Worker-Allowed: / + Cache-Control: no-cache
    let sw_resp = h
        .router()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/sw.js")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(sw_resp.status(), StatusCode::OK);
    let sw_ct = sw_resp
        .headers()
        .get(header::CONTENT_TYPE)
        .expect("Content-Type on /sw.js")
        .to_str()
        .unwrap();
    assert!(
        sw_ct.starts_with("application/javascript"),
        "expected application/javascript, got {sw_ct}"
    );
    assert_eq!(
        sw_resp
            .headers()
            .get("service-worker-allowed")
            .and_then(|v| v.to_str().ok()),
        Some("/")
    );
    assert!(
        sw_resp
            .headers()
            .get(header::CACHE_CONTROL)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|v| v.contains("no-cache")),
        "expected Cache-Control: no-cache on /sw.js"
    );
    let sw_body = String::from_utf8(
        to_bytes(sw_resp.into_body(), usize::MAX)
            .await
            .unwrap()
            .to_vec(),
    )
    .unwrap();
    assert!(sw_body.contains("push"));
    assert!(sw_body.contains("notificationclick"));

    // 4. GET /app.css -> 200 text/css
    let css_resp = h
        .router()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/app.css")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(css_resp.status(), StatusCode::OK);
    let css_ct = css_resp
        .headers()
        .get(header::CONTENT_TYPE)
        .expect("Content-Type on /app.css")
        .to_str()
        .unwrap();
    assert!(
        css_ct.starts_with("text/css"),
        "expected text/css, got {css_ct}"
    );
    assert_eq!(
        css_resp
            .headers()
            .get(header::CACHE_CONTROL)
            .and_then(|v| v.to_str().ok()),
        Some("no-cache"),
        "stale CSS must not survive a ps-hub upgrade"
    );
    let css_body = to_bytes(css_resp.into_body(), usize::MAX).await.unwrap();
    assert!(!css_body.is_empty());

    // 5. GET /app.js -> 200 application/javascript (and strict XSS safety: no innerHTML)
    let js_resp = h
        .router()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/app.js")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(js_resp.status(), StatusCode::OK);
    let js_ct = js_resp
        .headers()
        .get(header::CONTENT_TYPE)
        .expect("Content-Type on /app.js")
        .to_str()
        .unwrap();
    assert!(
        js_ct.starts_with("application/javascript"),
        "expected application/javascript, got {js_ct}"
    );
    assert_eq!(
        js_resp
            .headers()
            .get(header::CACHE_CONTROL)
            .and_then(|v| v.to_str().ok()),
        Some("no-cache"),
        "stale JS must not survive a ps-hub upgrade"
    );
    let js_body = String::from_utf8(
        to_bytes(js_resp.into_body(), usize::MAX)
            .await
            .unwrap()
            .to_vec(),
    )
    .unwrap();
    assert!(!js_body.is_empty());
    assert!(
        !js_body.contains("innerHTML"),
        "app.js must never use innerHTML to prevent XSS"
    );

    // 6. GET /icon.svg -> 200 image/svg+xml
    let icon_resp = h
        .router()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/icon.svg")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(icon_resp.status(), StatusCode::OK);
    let icon_ct = icon_resp
        .headers()
        .get(header::CONTENT_TYPE)
        .expect("Content-Type on /icon.svg")
        .to_str()
        .unwrap();
    assert!(
        icon_ct.starts_with("image/svg+xml"),
        "expected image/svg+xml, got {icon_ct}"
    );
    let icon_body = String::from_utf8(
        to_bytes(icon_resp.into_body(), usize::MAX)
            .await
            .unwrap()
            .to_vec(),
    )
    .unwrap();
    assert!(icon_body.contains("<svg"));
}

fn bash_event(id: &str, session_id: &str, command: &str) -> IncomingHookEvent {
    IncomingHookEvent {
        id: Some(id.to_string()),
        agent: AgentKind::Claude,
        kind: DecisionKind::ToolApproval,
        session_id: session_id.to_string(),
        project_name: "app".to_string(),
        tool_name: Some("Bash".to_string()),
        command: Some(command.to_string()),
        file_path: None,
        scope_pattern: None,
        summary: None,
        detail: command.to_string(),
        options: None,
        risk: None,
        blocking: Some(true),
        ttl_ms: Some(15_000),
    }
}

/// Read SSE chunks until `needle` appears, returning everything read so far.
async fn read_sse_until<S, B, E>(stream: &mut S, needle: &str) -> String
where
    S: futures_util::Stream<Item = Result<B, E>> + Unpin,
    B: AsRef<[u8]>,
    E: std::fmt::Debug,
{
    use futures_util::StreamExt;

    let mut seen = String::new();
    tokio::time::timeout(Duration::from_secs(3), async {
        while !seen.contains(needle) {
            let chunk = stream.next().await.expect("SSE ended").expect("SSE chunk");
            seen.push_str(&String::from_utf8_lossy(chunk.as_ref()));
        }
    })
    .await
    .unwrap_or_else(|_| panic!("timed out waiting for {needle:?} in SSE stream"));
    seen
}

#[tokio::test]
async fn psn_http_error_keeps_state_and_sse_serializable() {
    let h = TestHarness::new(RoutingMode::Ps, 30, true);
    let cookie = h.pair_mobile_cookie().await;
    let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
    let _handles = h.hub.spawn_background_tasks(shutdown_rx);

    let get = |uri: &str| {
        h.router().oneshot(
            Request::builder()
                .method(Method::GET)
                .uri(uri)
                .header(header::COOKIE, &cookie)
                .body(Body::empty())
                .unwrap(),
        )
    };

    let mut live = get("/v1/events")
        .await
        .unwrap()
        .into_body()
        .into_data_stream();
    read_sse_until(&mut live, "event: snapshot").await;

    h.psn_transport.set_fail_send(true);
    let hub = h.hub.clone();
    let hook_task = tokio::spawn(async move {
        hub.submit_and_wait(bash_event("dec-err", "s", "npm test"))
            .await
    });

    // The live stream reports the error instead of dying on serialization.
    let frames = read_sse_until(&mut live, "503 PSN unavailable").await;
    assert!(
        frames.contains("event: psn_health_changed"),
        "got: {frames}"
    );
    assert!(frames.contains(r#""state":"error""#), "got: {frames}");

    // GET /v1/state still answers with a structured error.
    let resp = get("/v1/state").await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let state = response_json(resp).await;
    assert_eq!(state["psn_health"]["state"], "error");
    assert!(state["psn_health"]["message"]
        .as_str()
        .is_some_and(|m| m.contains("503 PSN unavailable")));

    // A client connecting while PSN is down still gets a valid snapshot.
    let mut fresh = get("/v1/events")
        .await
        .unwrap()
        .into_body()
        .into_data_stream();
    let snapshot = read_sse_until(&mut fresh, "503 PSN unavailable").await;
    assert!(snapshot.contains("event: snapshot"), "got: {snapshot}");

    hook_task.abort();
    let _ = shutdown_tx.send(true);
}

#[tokio::test]
async fn allow_session_on_chained_command_creates_no_wildcard_grant() {
    let h = TestHarness::new(RoutingMode::Iphone, 30, false);
    let mut events = h.hub.subscribe_events();

    let hub = h.hub.clone();
    let chained = tokio::spawn(async move {
        hub.submit_and_wait(bash_event("dec-chain", "sess-chain", "npm test && echo ok"))
            .await
            .unwrap()
    });
    let created = tokio::time::timeout(Duration::from_secs(2), events.recv())
        .await
        .unwrap()
        .unwrap();
    let HubEvent::DecisionCreated { request } = created else {
        panic!("expected DecisionCreated, got {created:?}");
    };
    assert_eq!(request.risk, RiskLevel::Medium);
    assert_eq!(request.scope_pattern, None);

    let mut resp = DecisionResponse {
        request_id: "dec-chain".to_string(),
        action: DecisionAction::AllowSession,
        selected_option: None,
        text: None,
        source: ResponseSource::Iphone,
        resolved_at: 0,
    };
    h.hub.resolve("dec-chain", &mut resp).await.unwrap();
    assert_eq!(resp.action, DecisionAction::Allow);
    assert_eq!(chained.await.unwrap().action, DecisionAction::Allow);
    assert!(h.hub.list_grants().unwrap().is_empty());

    // An unrelated command in the same session must still ask.
    let hub = h.hub.clone();
    let push = tokio::spawn(async move {
        hub.submit_and_wait(bash_event("dec-push", "sess-chain", "git push origin main"))
            .await
    });
    let asked = wait_for_condition(Duration::from_secs(2), || {
        matches!(events.try_recv(), Ok(HubEvent::DecisionCreated { request }) if request.id == "dec-push")
    })
    .await;
    assert!(asked, "git push must create a new pending decision");
    assert!(!push.is_finished(), "git push must not be auto-approved");
    push.abort();
}

#[tokio::test]
async fn slow_presence_check_still_routes_hook_to_playstation_in_auto_mode() {
    // The hook must outwait the hub's own presence timeout, or `auto` mode silently breaks.
    assert!(FAST_PATH_TIMEOUT > PRESENCE_CHECK_TIMEOUT);

    let h = TestHarness::new(RoutingMode::Auto, 60, true);
    h.psn_transport
        .set_presence_delay(Duration::from_millis(500));

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base_url = format!("http://{}", listener.local_addr().unwrap());
    let app = h.router();
    let server = tokio::spawn(async move { axum::serve(listener, app).await });

    let hub = h.hub.clone();
    let mut events = hub.subscribe_events();
    let resolver = tokio::spawn(async move {
        loop {
            if let HubEvent::DecisionCreated { request } = events.recv().await.unwrap() {
                let mut resp = DecisionResponse {
                    request_id: request.id.clone(),
                    action: DecisionAction::Allow,
                    selected_option: None,
                    text: None,
                    source: ResponseSource::PlayStation,
                    resolved_at: 0,
                };
                hub.resolve(&request.id, &mut resp).await.unwrap();
                return;
            }
        }
    });

    let stdin = json!({
        "session_id": "slow-presence",
        "cwd": "/tmp/demo",
        "tool_name": "Bash",
        "tool_input": { "command": "cargo test" }
    })
    .to_string();
    let out = tokio::time::timeout(
        Duration::from_secs(5),
        run_hook(
            AgentKind::Claude,
            "PermissionRequest",
            &stdin,
            &base_url,
            h.hub.hook_token(),
            None,
            h.platform.as_ref(),
        ),
    )
    .await
    .expect("hook must finish");
    server.abort();

    // Falling back to the local prompt would produce empty stdout instead.
    let stdout: Value = serde_json::from_str(out.stdout.as_deref().unwrap_or("null")).unwrap();
    assert_eq!(
        stdout["hookSpecificOutput"]["decision"]["behavior"], "allow",
        "hook fell back to local instead of waiting for presence: {out:?}"
    );
    resolver.await.unwrap();
}

#[tokio::test]
async fn stalled_presence_check_falls_back_to_local() {
    let h = TestHarness::with_options(
        RoutingMode::Auto,
        60,
        true,
        PsnPollConfig::default(),
        Duration::from_millis(50),
    );
    h.psn_transport.set_presence_delay(Duration::from_secs(30));

    let decision = tokio::time::timeout(Duration::from_secs(2), h.hub.should_intercept())
        .await
        .expect("a stalled PSN server must not hang the hook");
    assert!(matches!(decision, InterceptDecision::LocalPassThrough));
}
