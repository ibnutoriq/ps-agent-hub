(function () {
  "use strict";

  const I18N = {
    en: {
      pairSubtitle: "Pair this device with your local PS Agent Hub daemon.",
      pairLabel: "Pairing Code",
      pairPlaceholder: "Paste code from ps-hub pair",
      pairSubmit: "Pair Device",
      pairBusy: "Pairing...",
      pairFailed: "Invalid or expired pairing code.",
      connLive: "Live",
      connReconnecting: "Reconnecting",
      connOffline: "Offline",
      pushEnable: "Enable Push",
      pushEnabled: "Push On",
      pushUnsupported: "Push N/A",
      pushIosHint: "Install to Home Screen in Safari to enable iOS Web Push.",
      pushDenied: "Notification permission was denied.",
      pushReady: "Web Push notifications enabled.",
      pushFailed: "Failed to enable Web Push.",
      psnHealthy: "PSN Ready",
      psnDisabled: "PSN Off",
      psnCooldown: "PSN Cooldown",
      psnAuthExpired: "PSN Auth Expired",
      psnError: "PSN Error",
      tokenWarning: "PSN refresh token expires in {days}d. Run `ps-hub psn-auth` on your host.",
      tokenExpiredWarning: "PSN authentication expired. Run `ps-hub psn-auth` on your host.",
      pendingTitle: "Pending Decisions",
      pendingEmpty: "No pending agent requests. You are all caught up.",
      grantsTitle: "Active Session Grants",
      grantsEmpty: "No active session grants.",
      historyTitle: "Recent Activity",
      historyEmpty: "No recent decisions yet.",
      detailLabel: "Details / Diff",
      copy: "Copy",
      copied: "Copied",
      approve: "Approve",
      confirmHigh: "Confirm HIGH-Risk Approve",
      allowSession: "Allow Session",
      deny: "Deny",
      denyReasonPlaceholder: "Optional deny reason...",
      replyPlaceholder: "Type your reply...",
      sendReply: "Send Reply",
      continueBtn: "Continue",
      deferLocal: "Hand off to Local",
      readOnlyInfo: "Informational notice (read-only).",
      revoke: "Revoke",
      revokedToast: "Session grant revoked.",
      resolvedToast: "Decision #{id} resolved.",
      alreadyResolvedToast: "Decision #{id} was already resolved.",
      modeUpdatedToast: "Routing mode set to {mode}.",
      actionFailed: "Request failed. Please retry.",
      expiresIn: "Expires {time}",
      expired: "Expired",
      kindTool: "Tool Approval",
      kindQuestion: "Question",
      kindStopQuestion: "Turn Question",
      kindStopInfo: "Info",
      highRiskHint: "High risk — one-time approval only.",
    },
    id: {
      pairSubtitle: "Pasangkan perangkat ini dengan daemon PS Agent Hub lokal.",
      pairLabel: "Kode Pairing",
      pairPlaceholder: "Tempel kode dari ps-hub pair",
      pairSubmit: "Pasangkan Perangkat",
      pairBusy: "Memasangkan...",
      pairFailed: "Kode pairing tidak valid atau kedaluwarsa.",
      connLive: "Aktif",
      connReconnecting: "Menyambung...",
      connOffline: "Terputus",
      pushEnable: "Aktifkan Push",
      pushEnabled: "Push Aktif",
      pushUnsupported: "Push T/A",
      pushIosHint: "Tambahkan ke Layar Utama di Safari untuk mengaktifkan Web Push iOS.",
      pushDenied: "Izin notifikasi ditolak.",
      pushReady: "Notifikasi Web Push aktif.",
      pushFailed: "Gagal mengaktifkan Web Push.",
      psnHealthy: "PSN Siap",
      psnDisabled: "PSN Mati",
      psnCooldown: "PSN Cooldown",
      psnAuthExpired: "Auth PSN Kedaluwarsa",
      psnError: "PSN Bermasalah",
      tokenWarning: "Token PSN habis dalam {days} hari. Jalankan `ps-hub psn-auth` di host.",
      tokenExpiredWarning: "Autentikasi PSN kedaluwarsa. Jalankan `ps-hub psn-auth` di host.",
      pendingTitle: "Keputusan Menunggu",
      pendingEmpty: "Tidak ada permintaan agen yang menunggu.",
      grantsTitle: "Izin Sesi Aktif",
      grantsEmpty: "Tidak ada izin sesi aktif.",
      historyTitle: "Aktivitas Terbaru",
      historyEmpty: "Belum ada riwayat keputusan.",
      detailLabel: "Detail / Diff",
      copy: "Salin",
      copied: "Tersalin",
      approve: "Setujui",
      confirmHigh: "Konfirmasi Approve HIGH",
      allowSession: "Izinkan Sesi",
      deny: "Tolak",
      denyReasonPlaceholder: "Alasan penolakan (opsional)...",
      replyPlaceholder: "Ketik balasan Anda...",
      sendReply: "Kirim Balasan",
      continueBtn: "Lanjutkan",
      deferLocal: "Serahkan ke Lokal",
      readOnlyInfo: "Notifikasi informasi (hanya baca).",
      revoke: "Cabut",
      revokedToast: "Izin sesi dicabut.",
      resolvedToast: "Keputusan #{id} selesai.",
      alreadyResolvedToast: "Keputusan #{id} sudah diselesaikan.",
      modeUpdatedToast: "Mode routing diubah ke {mode}.",
      actionFailed: "Permintaan gagal. Coba lagi.",
      expiresIn: "Sisa {time}",
      expired: "Kedaluwarsa",
      kindTool: "Izin Tool",
      kindQuestion: "Pertanyaan",
      kindStopQuestion: "Pertanyaan Akhir",
      kindStopInfo: "Info",
      highRiskHint: "Risiko tinggi — hanya persetujuan satu kali.",
    },
  };

  const HIGH_CONFIRM_GUARD_MS = 500;
  const HIGH_CONFIRM_WINDOW_MS = 6000;

  const AGENT_LABELS = {
    claude: "Claude",
    codex: "Codex",
    "gemini-cli": "Gemini",
    antigravity: "Antigravity",
  };

  const RISK_LABELS = {
    low: "LOW",
    medium: "MED",
    high: "HIGH",
  };

  const MODE_LABELS = {
    auto: "Auto",
    ps: "PS",
    iphone: "iPhone",
    off: "Off",
  };

  const state = {
    lang: "en",
    langOverridden: false,
    authenticated: false,
    mode: "auto",
    psnHealth: { state: "disabled" },
    psnTokenDaysRemaining: null,
    psnTokenRenewalWarning: false,
    pending: [],
    grants: [],
    recent: [],
    // Unsent reply / deny-reason text keyed by decision id, kept across re-renders.
    drafts: new Map(),
    focusedDecisionId: null,
    eventSource: null,
    reconnectTimer: null,
    toastTimer: null,
    pushEnabled: false,
  };

  const els = {
    pairingView: document.getElementById("pairing-view"),
    mainView: document.getElementById("main-view"),
    pairSubtitle: document.getElementById("pair-subtitle"),
    pairLabel: document.getElementById("pair-label"),
    pairForm: document.getElementById("pair-form"),
    pairInput: document.getElementById("pair-code-input"),
    pairError: document.getElementById("pair-error"),
    pairSubmitBtn: document.getElementById("pair-submit-btn"),
    connBadge: document.getElementById("conn-badge"),
    pushBtn: document.getElementById("push-btn"),
    langBtn: document.getElementById("lang-btn"),
    modeSwitcher: document.getElementById("mode-switcher"),
    psnHealthBadge: document.getElementById("psn-health-badge"),
    tokenWarningBanner: document.getElementById("token-warning-banner"),
    toastBanner: document.getElementById("toast-banner"),
    pendingHeading: document.getElementById("pending-heading"),
    pendingCount: document.getElementById("pending-count"),
    pendingList: document.getElementById("pending-list"),
    pendingEmpty: document.getElementById("pending-empty"),
    grantsHeading: document.getElementById("grants-heading"),
    grantsCount: document.getElementById("grants-count"),
    grantsList: document.getElementById("grants-list"),
    grantsEmpty: document.getElementById("grants-empty"),
    historyHeading: document.getElementById("history-heading"),
    historyCount: document.getElementById("history-count"),
    historyList: document.getElementById("history-list"),
    historyEmpty: document.getElementById("history-empty"),
  };

  function t(key, vars) {
    const dict = I18N[state.lang] || I18N.en;
    let str = dict[key] || I18N.en[key] || key;
    if (vars) {
      for (const k of Object.keys(vars)) {
        str = str.replace("{" + k + "}", String(vars[k]));
      }
    }
    return str;
  }

  function showToast(message) {
    if (state.toastTimer) {
      clearTimeout(state.toastTimer);
    }
    els.toastBanner.textContent = message;
    els.toastBanner.classList.remove("hidden");
    state.toastTimer = setTimeout(() => {
      els.toastBanner.classList.add("hidden");
    }, 3200);
  }

  function setConnectionStatus(kind) {
    els.connBadge.classList.remove("status-live", "status-connecting", "status-offline");
    if (kind === "live") {
      els.connBadge.classList.add("status-live");
      els.connBadge.textContent = t("connLive");
    } else if (kind === "connecting") {
      els.connBadge.classList.add("status-connecting");
      els.connBadge.textContent = t("connReconnecting");
    } else {
      els.connBadge.classList.add("status-offline");
      els.connBadge.textContent = t("connOffline");
    }
  }

  function showPairingView(errorMessage) {
    state.authenticated = false;
    closeEventSource();
    els.mainView.classList.add("hidden");
    els.pairingView.classList.remove("hidden");
    applyStaticCopy();
    if (errorMessage) {
      els.pairError.textContent = errorMessage;
      els.pairError.classList.remove("hidden");
    } else {
      els.pairError.classList.add("hidden");
    }
  }

  function showMainView() {
    state.authenticated = true;
    els.pairingView.classList.add("hidden");
    els.mainView.classList.remove("hidden");
    applyStaticCopy();
  }

  function applyStaticCopy() {
    els.pairSubtitle.textContent = t("pairSubtitle");
    els.pairLabel.textContent = t("pairLabel");
    els.pairInput.placeholder = t("pairPlaceholder");
    els.pairSubmitBtn.textContent = t("pairSubmit");
    els.langBtn.textContent = state.lang.toUpperCase();
    els.pendingHeading.textContent = t("pendingTitle");
    els.pendingEmpty.textContent = t("pendingEmpty");
    els.grantsHeading.textContent = t("grantsTitle");
    els.grantsEmpty.textContent = t("grantsEmpty");
    els.historyHeading.textContent = t("historyTitle");
    els.historyEmpty.textContent = t("historyEmpty");
    renderPushButton();
    renderPsnHealth();
    renderTokenWarning();
  }

  function renderModeSwitcher() {
    const buttons = els.modeSwitcher.querySelectorAll(".mode-btn");
    for (const btn of buttons) {
      const m = btn.getAttribute("data-mode");
      if (m === state.mode) {
        btn.classList.add("active");
        btn.setAttribute("aria-pressed", "true");
      } else {
        btn.classList.remove("active");
        btn.setAttribute("aria-pressed", "false");
      }
    }
  }

  function renderPsnHealth() {
    const health = state.psnHealth || { state: "disabled" };
    const st = typeof health === "string" ? health : health.state || "disabled";
    els.psnHealthBadge.classList.remove("psn-healthy", "psn-warn", "psn-error");

    if (st === "healthy") {
      els.psnHealthBadge.classList.add("psn-healthy");
      const days = state.psnTokenDaysRemaining;
      els.psnHealthBadge.textContent =
        typeof days === "number" ? t("psnHealthy") + " (" + days + "d)" : t("psnHealthy");
    } else if (st === "cooldown") {
      els.psnHealthBadge.classList.add("psn-warn");
      els.psnHealthBadge.textContent = t("psnCooldown");
    } else if (st === "auth_expired") {
      els.psnHealthBadge.classList.add("psn-error");
      els.psnHealthBadge.textContent = t("psnAuthExpired");
    } else if (st === "error") {
      els.psnHealthBadge.classList.add("psn-error");
      els.psnHealthBadge.textContent = t("psnError");
    } else {
      els.psnHealthBadge.textContent = t("psnDisabled");
    }
  }

  function renderTokenWarning() {
    const health = state.psnHealth || { state: "disabled" };
    const st = typeof health === "string" ? health : health.state || "disabled";
    const days = state.psnTokenDaysRemaining;

    if (st === "auth_expired") {
      els.tokenWarningBanner.textContent = t("tokenExpiredWarning");
      els.tokenWarningBanner.classList.remove("hidden");
      return;
    }

    if (state.psnTokenRenewalWarning || (typeof days === "number" && days <= 5)) {
      const displayDays = typeof days === "number" ? Math.max(0, days) : 0;
      els.tokenWarningBanner.textContent = t("tokenWarning", { days: displayDays });
      els.tokenWarningBanner.classList.remove("hidden");
      return;
    }

    els.tokenWarningBanner.classList.add("hidden");
  }

  function renderPushButton() {
    const supported =
      "serviceWorker" in navigator &&
      "PushManager" in window &&
      "Notification" in window;

    els.pushBtn.classList.toggle("active", state.pushEnabled);
    if (!supported) {
      els.pushBtn.textContent = t("pushUnsupported");
    } else if (state.pushEnabled) {
      els.pushBtn.textContent = t("pushEnabled");
    } else {
      els.pushBtn.textContent = t("pushEnable");
    }
  }

  function kindLabel(kind) {
    if (kind === "tool_approval") return t("kindTool");
    if (kind === "user_question") return t("kindQuestion");
    if (kind === "turn_stop_question") return t("kindStopQuestion");
    if (kind === "turn_stop_info") return t("kindStopInfo");
    return String(kind || "");
  }

  function formatRemaining(expiresAtMs) {
    const diffSecs = Math.floor((expiresAtMs - Date.now()) / 1000);
    if (diffSecs <= 0) {
      return { text: t("expired"), urgent: true };
    }
    const mins = Math.floor(diffSecs / 60);
    const secs = diffSecs % 60;
    const mmss = String(mins).padStart(2, "0") + ":" + String(secs).padStart(2, "0");
    return {
      text: t("expiresIn", { time: mmss }),
      urgent: diffSecs <= 60,
    };
  }

  function formatRelativeTime(tsMs) {
    if (!tsMs) return "";
    const diffSecs = Math.max(0, Math.floor((Date.now() - tsMs) / 1000));
    if (diffSecs < 60) return diffSecs + "s";
    const mins = Math.floor(diffSecs / 60);
    if (mins < 60) return mins + "m";
    const hrs = Math.floor(mins / 60);
    if (hrs < 24) return hrs + "h";
    return Math.floor(hrs / 24) + "d";
  }

  function buildDiffViewer(detailText) {
    const box = document.createElement("div");
    box.className = "detail-box";

    const toolbar = document.createElement("div");
    toolbar.className = "detail-toolbar";

    const label = document.createElement("span");
    label.textContent = t("detailLabel");
    toolbar.appendChild(label);

    const copyBtn = document.createElement("button");
    copyBtn.type = "button";
    copyBtn.className = "btn btn-copy";
    copyBtn.textContent = t("copy");
    copyBtn.addEventListener("click", async () => {
      try {
        if (navigator.clipboard && navigator.clipboard.writeText) {
          await navigator.clipboard.writeText(detailText);
          copyBtn.textContent = t("copied");
          setTimeout(() => {
            copyBtn.textContent = t("copy");
          }, 1500);
        }
      } catch (_err) {
        // Ignore clipboard errors on restricted contexts
      }
    });
    toolbar.appendChild(copyBtn);
    box.appendChild(toolbar);

    const pre = document.createElement("pre");
    pre.className = "diff-content";

    const lines = String(detailText || "").split("\n");
    for (const line of lines) {
      const span = document.createElement("span");
      span.className = "diff-line";
      if (line.startsWith("+") && !line.startsWith("+++")) {
        span.classList.add("diff-add");
      } else if (line.startsWith("-") && !line.startsWith("---")) {
        span.classList.add("diff-del");
      } else if (line.startsWith("@@")) {
        span.classList.add("diff-hunk");
      }
      span.textContent = line;
      pre.appendChild(span);
    }

    box.appendChild(pre);
    return box;
  }

  function bindDraft(input, decisionId) {
    input.dataset.draftFor = decisionId;
    input.value = state.drafts.get(decisionId) || "";
    input.addEventListener("input", () => {
      if (input.value) {
        state.drafts.set(decisionId, input.value);
      } else {
        state.drafts.delete(decisionId);
      }
    });
  }

  // HIGH risk needs two deliberate taps, mirroring the `y!` guard on PlayStation. The second tap
  // is ignored briefly so a double-tap cannot approve, and the button disarms when left alone.
  function wireHighRiskApprove(btn, onConfirm) {
    let armedAt = 0;
    let disarmTimer = null;
    btn.addEventListener("click", () => {
      if (!armedAt) {
        armedAt = Date.now();
        btn.textContent = t("confirmHigh");
        btn.classList.add("btn-confirm-high");
        disarmTimer = setTimeout(() => {
          armedAt = 0;
          btn.textContent = t("approve");
          btn.classList.remove("btn-confirm-high");
        }, HIGH_CONFIRM_WINDOW_MS);
        return;
      }
      if (Date.now() - armedAt < HIGH_CONFIRM_GUARD_MS) return;
      clearTimeout(disarmTimer);
      onConfirm();
    });
  }

  function buildDecisionCard(req) {
    const card = document.createElement("article");
    card.className = "card";
    card.id = "decision-" + req.id;
    card.dataset.decisionId = req.id;
    if (req.risk === "high") {
      card.classList.add("risk-high-card");
    }
    if (state.focusedDecisionId === req.id) {
      card.classList.add("focused-card");
    }

    // Meta row
    const meta = document.createElement("div");
    meta.className = "card-meta";

    const badges = document.createElement("div");
    badges.className = "badge-group";

    const shortIdEl = document.createElement("span");
    shortIdEl.className = "short-id";
    shortIdEl.textContent = "#" + req.short_id;
    badges.appendChild(shortIdEl);

    const agentBadge = document.createElement("span");
    agentBadge.className = "badge agent-" + (req.agent || "claude");
    agentBadge.textContent = AGENT_LABELS[req.agent] || String(req.agent || "");
    badges.appendChild(agentBadge);

    const riskBadge = document.createElement("span");
    riskBadge.className = "badge risk-" + (req.risk || "low");
    riskBadge.textContent = RISK_LABELS[req.risk] || String(req.risk || "").toUpperCase();
    badges.appendChild(riskBadge);

    const kindBadge = document.createElement("span");
    kindBadge.className = "badge kind-badge";
    kindBadge.textContent = kindLabel(req.kind);
    badges.appendChild(kindBadge);

    meta.appendChild(badges);

    if (req.kind !== "turn_stop_info" && req.expires_at) {
      const timerEl = document.createElement("span");
      timerEl.className = "countdown";
      timerEl.dataset.expiresAt = String(req.expires_at);
      const rem = formatRemaining(req.expires_at);
      timerEl.textContent = rem.text;
      if (rem.urgent) timerEl.classList.add("urgent");
      meta.appendChild(timerEl);
    }

    card.appendChild(meta);

    // Project & tool line
    const proj = document.createElement("div");
    proj.className = "card-project";
    const projText = req.tool_name
      ? req.project_name + " • " + req.tool_name
      : req.project_name;
    proj.textContent = projText;
    card.appendChild(proj);

    // Summary
    const summary = document.createElement("p");
    summary.className = "card-summary";
    summary.textContent = req.summary || "";
    card.appendChild(summary);

    // Detail / Diff viewer
    if (req.detail && req.detail.trim().length > 0) {
      card.appendChild(buildDiffViewer(req.detail));
    }

    // Read-only turn_stop_info MUST NOT render Approve/Deny or freeform reply inputs
    if (req.kind === "turn_stop_info") {
      const note = document.createElement("p");
      note.className = "read-only-note";
      note.textContent = t("readOnlyInfo");
      card.appendChild(note);
      return card;
    }

    // Action controls for tool_approval
    if (req.kind === "tool_approval") {
      if (req.risk === "high") {
        const hint = document.createElement("p");
        hint.className = "read-only-note";
        hint.textContent = t("highRiskHint");
        card.appendChild(hint);
      }

      const denyRow = document.createElement("div");
      denyRow.className = "deny-row";
      const reasonInput = document.createElement("input");
      reasonInput.type = "text";
      reasonInput.className = "text-input";
      reasonInput.placeholder = t("denyReasonPlaceholder");
      bindDraft(reasonInput, req.id);
      denyRow.appendChild(reasonInput);
      card.appendChild(denyRow);

      const grid = document.createElement("div");
      grid.className = "action-grid";

      const approveBtn = document.createElement("button");
      approveBtn.type = "button";
      approveBtn.className = "btn btn-approve";
      approveBtn.textContent = t("approve");
      const approve = () => {
        resolveDecision(req, { action: "allow", source: "iphone" }, card);
      };
      if (req.risk === "high") {
        wireHighRiskApprove(approveBtn, approve);
      } else {
        approveBtn.addEventListener("click", approve);
      }
      grid.appendChild(approveBtn);

      // Allow Session MUST be hidden on HIGH risk decisions, and when there is no scope to limit
      // the grant to (e.g. chained shell commands)
      if (req.risk !== "high" && String(req.scope_pattern || "").trim()) {
        const allowSessionBtn = document.createElement("button");
        allowSessionBtn.type = "button";
        allowSessionBtn.className = "btn btn-session";
        allowSessionBtn.textContent = t("allowSession");
        allowSessionBtn.addEventListener("click", () => {
          resolveDecision(req, { action: "allow_session", source: "iphone" }, card);
        });
        grid.appendChild(allowSessionBtn);
      }

      const denyBtn = document.createElement("button");
      denyBtn.type = "button";
      denyBtn.className = "btn btn-deny";
      denyBtn.textContent = t("deny");
      denyBtn.addEventListener("click", () => {
        const reason = reasonInput.value.trim();
        resolveDecision(
          req,
          { action: "deny", text: reason || null, source: "iphone" },
          card
        );
      });
      grid.appendChild(denyBtn);

      const deferBtn = document.createElement("button");
      deferBtn.type = "button";
      deferBtn.className = "btn btn-secondary";
      deferBtn.textContent = t("deferLocal");
      deferBtn.addEventListener("click", () => {
        resolveDecision(req, { action: "defer_local", source: "iphone" }, card);
      });
      grid.appendChild(deferBtn);

      card.appendChild(grid);
      return card;
    }

    // Action controls for user_question and turn_stop_question
    if (req.kind === "user_question" || req.kind === "turn_stop_question") {
      if (Array.isArray(req.options) && req.options.length > 0) {
        const optStack = document.createElement("div");
        optStack.className = "option-stack";
        req.options.forEach((optText, idx) => {
          const optBtn = document.createElement("button");
          optBtn.type = "button";
          optBtn.className = "btn btn-option";
          optBtn.textContent = String(idx + 1) + ". " + String(optText);
          optBtn.addEventListener("click", () => {
            resolveDecision(
              req,
              {
                action: "answer",
                selected_option: idx + 1,
                text: String(optText),
                source: "iphone",
              },
              card
            );
          });
          optStack.appendChild(optBtn);
        });
        card.appendChild(optStack);
      }

      const replyBox = document.createElement("div");
      replyBox.className = "reply-box";

      const textarea = document.createElement("textarea");
      textarea.className = "reply-textarea";
      textarea.placeholder = t("replyPlaceholder");
      bindDraft(textarea, req.id);
      replyBox.appendChild(textarea);

      const grid = document.createElement("div");
      grid.className = "action-grid";

      const sendBtn = document.createElement("button");
      sendBtn.type = "button";
      sendBtn.className = "btn btn-primary";
      sendBtn.textContent = t("sendReply");
      sendBtn.addEventListener("click", () => {
        const text = textarea.value.trim();
        if (!text) {
          textarea.focus();
          return;
        }
        resolveDecision(
          req,
          { action: "answer", text: text, source: "iphone" },
          card
        );
      });
      grid.appendChild(sendBtn);

      if (req.kind === "turn_stop_question") {
        const contBtn = document.createElement("button");
        contBtn.type = "button";
        contBtn.className = "btn btn-approve";
        contBtn.textContent = t("continueBtn");
        contBtn.addEventListener("click", () => {
          resolveDecision(req, { action: "continue", source: "iphone" }, card);
        });
        grid.appendChild(contBtn);
      }

      const deferBtn = document.createElement("button");
      deferBtn.type = "button";
      deferBtn.className = "btn btn-secondary";
      deferBtn.textContent = t("deferLocal");
      deferBtn.addEventListener("click", () => {
        resolveDecision(req, { action: "defer_local", source: "iphone" }, card);
      });
      grid.appendChild(deferBtn);

      replyBox.appendChild(grid);
      card.appendChild(replyBox);
    }

    return card;
  }

  function renderPending() {
    for (const id of Array.from(state.drafts.keys())) {
      if (!state.pending.some((item) => item.id === id)) state.drafts.delete(id);
    }

    els.pendingCount.textContent = String(state.pending.length);
    if (state.pending.length === 0) {
      els.pendingList.replaceChildren();
      els.pendingEmpty.classList.remove("hidden");
      return;
    }

    els.pendingEmpty.classList.add("hidden");
    const frag = document.createDocumentFragment();
    for (const req of state.pending) {
      frag.appendChild(buildDecisionCard(req));
    }

    // Rebuilding the list drops focus, so put the caret back where the user was typing.
    const active = document.activeElement;
    const draftId = active && active.dataset ? active.dataset.draftFor : null;
    const selection = draftId ? [active.selectionStart, active.selectionEnd] : null;
    els.pendingList.replaceChildren(frag);
    if (draftId) {
      for (const input of els.pendingList.querySelectorAll("[data-draft-for]")) {
        if (input.dataset.draftFor === draftId) {
          input.focus({ preventScroll: true });
          input.setSelectionRange(selection[0], selection[1]);
        }
      }
    }
  }

  function renderGrants() {
    els.grantsCount.textContent = String(state.grants.length);
    if (state.grants.length === 0) {
      els.grantsList.replaceChildren();
      els.grantsEmpty.classList.remove("hidden");
      return;
    }

    els.grantsEmpty.classList.add("hidden");
    const frag = document.createDocumentFragment();
    for (const grant of state.grants) {
      const row = document.createElement("div");
      row.className = "grant-row";

      const info = document.createElement("div");
      info.className = "grant-info";

      const title = document.createElement("div");
      title.className = "grant-title";
      const scope = grant.scope_pattern ? " (" + grant.scope_pattern + ")" : " (*)";
      title.textContent = grant.tool_name + scope;
      info.appendChild(title);

      const sub = document.createElement("div");
      sub.className = "grant-sub";

      const agentBadge = document.createElement("span");
      agentBadge.className = "badge agent-" + (grant.agent || "claude");
      agentBadge.textContent = AGENT_LABELS[grant.agent] || String(grant.agent || "");
      sub.appendChild(agentBadge);

      const sessSpan = document.createElement("span");
      const shortSess = String(grant.session_id || "").slice(0, 12);
      sessSpan.textContent = shortSess + " • " + formatRelativeTime(grant.created_at);
      sub.appendChild(sessSpan);

      info.appendChild(sub);
      row.appendChild(info);

      const revokeBtn = document.createElement("button");
      revokeBtn.type = "button";
      revokeBtn.className = "btn btn-deny";
      revokeBtn.textContent = t("revoke");
      revokeBtn.addEventListener("click", () => revokeGrant(grant.id, revokeBtn));
      row.appendChild(revokeBtn);

      frag.appendChild(row);
    }
    els.grantsList.replaceChildren(frag);
  }

  function renderHistory() {
    const items = state.recent.slice(0, 20);
    els.historyCount.textContent = String(items.length);
    if (items.length === 0) {
      els.historyList.replaceChildren();
      els.historyEmpty.classList.remove("hidden");
      return;
    }

    els.historyEmpty.classList.add("hidden");
    const frag = document.createDocumentFragment();
    for (const rec of items) {
      const req = rec.request;
      const resp = rec.response;
      if (!req) continue;

      const row = document.createElement("div");
      row.className = "history-row";

      const info = document.createElement("div");
      info.className = "history-info";

      const summary = document.createElement("div");
      summary.className = "history-summary";
      summary.textContent = "#" + req.short_id + " " + (req.summary || "");
      info.appendChild(summary);

      const sub = document.createElement("div");
      sub.className = "history-sub";

      const agentBadge = document.createElement("span");
      agentBadge.className = "badge agent-" + (req.agent || "claude");
      agentBadge.textContent = AGENT_LABELS[req.agent] || String(req.agent || "");
      sub.appendChild(agentBadge);

      const riskBadge = document.createElement("span");
      riskBadge.className = "badge risk-" + (req.risk || "low");
      riskBadge.textContent = RISK_LABELS[req.risk] || String(req.risk || "").toUpperCase();
      sub.appendChild(riskBadge);

      const statusText = document.createElement("span");
      const actionStr = resp ? resp.action + " (" + resp.source + ")" : req.status;
      const ts = resp && resp.resolved_at ? resp.resolved_at : req.created_at;
      statusText.textContent = actionStr + " • " + formatRelativeTime(ts);
      sub.appendChild(statusText);

      info.appendChild(sub);
      row.appendChild(info);
      frag.appendChild(row);
    }
    els.historyList.replaceChildren(frag);
  }

  function renderAll() {
    applyStaticCopy();
    renderModeSwitcher();
    renderPending();
    renderGrants();
    renderHistory();
  }

  function applySnapshot(snap) {
    if (!snap || typeof snap !== "object") return;
    if (snap.mode) state.mode = snap.mode;
    if (!state.langOverridden && (snap.lang === "en" || snap.lang === "id")) {
      state.lang = snap.lang;
    }
    if (snap.psn_health) state.psnHealth = snap.psn_health;
    state.psnTokenDaysRemaining =
      typeof snap.psn_token_days_remaining === "number"
        ? snap.psn_token_days_remaining
        : null;
    state.psnTokenRenewalWarning = Boolean(snap.psn_token_renewal_warning);
    state.pending = Array.isArray(snap.pending) ? snap.pending : [];
    state.grants = Array.isArray(snap.grants) ? snap.grants : [];
    state.recent = Array.isArray(snap.recent) ? snap.recent.slice(0, 20) : [];
    renderAll();
    focusDecisionFromHash();
  }

  async function apiFetch(path, options) {
    const opts = Object.assign({ credentials: "same-origin" }, options || {});
    const resp = await fetch(path, opts);
    if (resp.status === 401) {
      showPairingView();
      throw new Error("unauthorized");
    }
    return resp;
  }

  async function refreshState() {
    const resp = await apiFetch("/v1/state", { method: "GET" });
    if (!resp.ok) {
      throw new Error("state_failed");
    }
    const snap = await resp.json();
    showMainView();
    applySnapshot(snap);
  }

  async function resolveDecision(req, payload, cardEl) {
    const buttons = cardEl.querySelectorAll("button");
    for (const b of buttons) b.disabled = true;

    try {
      const resp = await apiFetch(
        "/v1/decisions/" + encodeURIComponent(req.id) + "/resolve",
        {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify(payload),
        }
      );

      if (resp.status === 409) {
        showToast(t("alreadyResolvedToast", { id: req.short_id }));
        await refreshState();
        return;
      }

      if (!resp.ok) {
        for (const b of buttons) b.disabled = false;
        showToast(t("actionFailed"));
        return;
      }

      showToast(t("resolvedToast", { id: req.short_id }));
      state.pending = state.pending.filter((item) => item.id !== req.id);
      renderPending();
      refreshState().catch(() => {});
    } catch (err) {
      if (err && err.message !== "unauthorized") {
        for (const b of buttons) b.disabled = false;
        showToast(t("actionFailed"));
      }
    }
  }

  async function revokeGrant(grantId, btnEl) {
    btnEl.disabled = true;
    try {
      const resp = await apiFetch("/v1/grants/" + encodeURIComponent(grantId), {
        method: "DELETE",
      });
      if (!resp.ok) {
        btnEl.disabled = false;
        showToast(t("actionFailed"));
        return;
      }
      state.grants = state.grants.filter((g) => g.id !== grantId);
      renderGrants();
      showToast(t("revokedToast"));
    } catch (err) {
      if (err && err.message !== "unauthorized") {
        btnEl.disabled = false;
        showToast(t("actionFailed"));
      }
    }
  }

  async function setMode(mode) {
    try {
      const resp = await apiFetch("/v1/mode", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ mode: mode }),
      });
      if (!resp.ok) {
        showToast(t("actionFailed"));
        return;
      }
      state.mode = mode;
      renderModeSwitcher();
      showToast(t("modeUpdatedToast", { mode: MODE_LABELS[mode] || mode }));
    } catch (err) {
      if (err && err.message !== "unauthorized") {
        showToast(t("actionFailed"));
      }
    }
  }

  function closeEventSource() {
    if (state.reconnectTimer) {
      clearTimeout(state.reconnectTimer);
      state.reconnectTimer = null;
    }
    if (state.eventSource) {
      state.eventSource.close();
      state.eventSource = null;
    }
  }

  function connectEvents() {
    closeEventSource();
    setConnectionStatus("connecting");

    const es = new EventSource("/v1/events", { withCredentials: true });
    state.eventSource = es;

    es.onopen = () => {
      setConnectionStatus("live");
    };

    es.addEventListener("snapshot", (evt) => {
      setConnectionStatus("live");
      try {
        applySnapshot(JSON.parse(evt.data));
      } catch (_err) {
        // Ignore malformed frame
      }
    });

    es.addEventListener("decision_created", (evt) => {
      try {
        const data = JSON.parse(evt.data);
        const req = data && data.request;
        if (!req) return;
        if (req.kind === "turn_stop_info" || req.blocking === false) {
          refreshState().catch(() => {});
          return;
        }
        if (!state.pending.some((item) => item.id === req.id)) {
          state.pending.push(req);
          renderPending();
        }
      } catch (_err) {
        refreshState().catch(() => {});
      }
    });

    es.addEventListener("decision_resolved", (evt) => {
      try {
        const data = JSON.parse(evt.data);
        if (data && data.request_id) {
          state.pending = state.pending.filter((item) => item.id !== data.request_id);
          renderPending();
        }
      } catch (_err) {
        // Fallback to full refresh
      }
      refreshState().catch(() => {});
    });

    es.addEventListener("decision_expired", (evt) => {
      try {
        const data = JSON.parse(evt.data);
        if (data && data.request_id) {
          state.pending = state.pending.filter((item) => item.id !== data.request_id);
          renderPending();
        }
      } catch (_err) {
        // Fallback to full refresh
      }
      refreshState().catch(() => {});
    });

    es.addEventListener("handoff_phone", (evt) => {
      try {
        const data = JSON.parse(evt.data);
        if (data && data.request_id) {
          focusDecision(data.request_id);
        }
      } catch (_err) {
        // Ignore
      }
    });

    es.addEventListener("mode_changed", (evt) => {
      try {
        const data = JSON.parse(evt.data);
        if (data && data.mode) {
          state.mode = data.mode;
          renderModeSwitcher();
        }
      } catch (_err) {
        // Ignore
      }
    });

    es.addEventListener("psn_health_changed", (evt) => {
      try {
        const data = JSON.parse(evt.data);
        if (data && data.health) {
          state.psnHealth = data.health;
          renderPsnHealth();
          renderTokenWarning();
        }
      } catch (_err) {
        // Ignore
      }
    });

    es.addEventListener("token_renewal_warning", (evt) => {
      try {
        const data = JSON.parse(evt.data);
        if (data && typeof data.days_remaining === "number") {
          state.psnTokenDaysRemaining = data.days_remaining;
          state.psnTokenRenewalWarning = true;
          renderPsnHealth();
          renderTokenWarning();
        }
      } catch (_err) {
        // Ignore
      }
    });

    es.addEventListener("resync", () => {
      refreshState().catch(() => {});
    });

    es.onerror = () => {
      setConnectionStatus("connecting");
      es.close();
      state.eventSource = null;
      state.reconnectTimer = setTimeout(async () => {
        try {
          await refreshState();
          connectEvents();
        } catch (_err) {
          if (state.authenticated) {
            setConnectionStatus("offline");
            state.reconnectTimer = setTimeout(connectEvents, 4000);
          }
        }
      }, 2500);
    };
  }

  function focusDecision(decisionId) {
    state.focusedDecisionId = decisionId;
    const cards = els.pendingList.querySelectorAll(".card");
    for (const card of cards) {
      const isTarget = card.dataset.decisionId === decisionId;
      card.classList.toggle("focused-card", isTarget);
      if (isTarget) {
        card.scrollIntoView({ behavior: "smooth", block: "center" });
      }
    }
  }

  function focusDecisionFromHash() {
    const hash = window.location.hash || "";
    if (hash.startsWith("#decision-")) {
      const id = decodeURIComponent(hash.slice("#decision-".length));
      if (id) {
        focusDecision(id);
      }
    }
  }

  function urlBase64ToUint8Array(base64String) {
    const padding = "=".repeat((4 - (base64String.length % 4)) % 4);
    const base64 = (base64String + padding).replace(/-/g, "+").replace(/_/g, "/");
    const rawData = window.atob(base64);
    const output = new Uint8Array(rawData.length);
    for (let i = 0; i < rawData.length; i += 1) {
      output[i] = rawData.charCodeAt(i);
    }
    return output;
  }

  async function checkExistingPushSubscription() {
    if (!("serviceWorker" in navigator) || !("PushManager" in window)) {
      state.pushEnabled = false;
      renderPushButton();
      return;
    }
    try {
      const reg = await navigator.serviceWorker.getRegistration("/");
      if (reg) {
        const sub = await reg.pushManager.getSubscription();
        state.pushEnabled = Boolean(sub);
      }
    } catch (_err) {
      state.pushEnabled = false;
    }
    renderPushButton();
  }

  async function enablePush() {
    if (!("serviceWorker" in navigator) || !("PushManager" in window) || !("Notification" in window)) {
      showToast(t("pushIosHint"));
      return;
    }

    els.pushBtn.disabled = true;
    try {
      const permission = await Notification.requestPermission();
      if (permission !== "granted") {
        showToast(t("pushDenied"));
        return;
      }

      const keyResp = await apiFetch("/v1/push/vapid-key", { method: "GET" });
      if (!keyResp.ok) {
        showToast(t("pushFailed"));
        return;
      }
      const keyData = await keyResp.json();
      const publicKey = keyData && keyData.public_key;
      if (!publicKey) {
        showToast(t("pushFailed"));
        return;
      }

      await navigator.serviceWorker.register("/sw.js", { scope: "/" });
      const reg = await navigator.serviceWorker.ready;
      let sub = await reg.pushManager.getSubscription();
      if (!sub) {
        sub = await reg.pushManager.subscribe({
          userVisibleOnly: true,
          applicationServerKey: urlBase64ToUint8Array(publicKey),
        });
      }

      const subJson = sub.toJSON();
      const subResp = await apiFetch("/v1/push/subscribe", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          endpoint: subJson.endpoint,
          keys: subJson.keys,
        }),
      });

      if (!subResp.ok) {
        showToast(t("pushFailed"));
        return;
      }

      state.pushEnabled = true;
      renderPushButton();
      showToast(t("pushReady"));
    } catch (err) {
      if (err && err.message !== "unauthorized") {
        showToast(t("pushFailed"));
      }
    } finally {
      els.pushBtn.disabled = false;
    }
  }

  async function submitPairingCode(rawCode) {
    const code = String(rawCode || "").trim();
    if (!code) return;

    els.pairSubmitBtn.disabled = true;
    els.pairSubmitBtn.textContent = t("pairBusy");
    els.pairError.classList.add("hidden");

    try {
      const resp = await fetch("/v1/pair/consume", {
        method: "POST",
        credentials: "same-origin",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ token: code }),
      });

      if (window.location.search) {
        window.history.replaceState(
          null,
          "",
          window.location.pathname + window.location.hash
        );
      }

      if (!resp.ok) {
        els.pairError.textContent = t("pairFailed");
        els.pairError.classList.remove("hidden");
        return;
      }

      els.pairInput.value = "";
      await refreshState();
      connectEvents();
      checkExistingPushSubscription();
    } catch (_err) {
      els.pairError.textContent = t("pairFailed");
      els.pairError.classList.remove("hidden");
    } finally {
      els.pairSubmitBtn.disabled = false;
      els.pairSubmitBtn.textContent = t("pairSubmit");
    }
  }

  function tickCountdowns() {
    const timers = els.pendingList.querySelectorAll(".countdown[data-expires-at]");
    for (const el of timers) {
      const expiresAt = Number(el.dataset.expiresAt);
      if (!Number.isFinite(expiresAt)) continue;
      const rem = formatRemaining(expiresAt);
      el.textContent = rem.text;
      el.classList.toggle("urgent", rem.urgent);
    }
  }

  function wireUiEvents() {
    els.pairForm.addEventListener("submit", (evt) => {
      evt.preventDefault();
      submitPairingCode(els.pairInput.value);
    });

    els.modeSwitcher.addEventListener("click", (evt) => {
      const btn = evt.target.closest(".mode-btn");
      if (!btn) return;
      const mode = btn.getAttribute("data-mode");
      if (mode && mode !== state.mode) {
        setMode(mode);
      }
    });

    els.langBtn.addEventListener("click", () => {
      state.langOverridden = true;
      state.lang = state.lang === "en" ? "id" : "en";
      renderAll();
    });

    els.pushBtn.addEventListener("click", () => {
      enablePush();
    });

    window.addEventListener("hashchange", focusDecisionFromHash);

    if ("serviceWorker" in navigator) {
      navigator.serviceWorker.addEventListener("message", (evt) => {
        const msg = evt.data;
        if (msg && msg.type === "focus_decision" && msg.request_id) {
          focusDecision(msg.request_id);
        }
      });
    }

    setInterval(tickCountdowns, 1000);
  }

  async function boot() {
    applyStaticCopy();
    wireUiEvents();

    const params = new URLSearchParams(window.location.search);
    const qrCode = params.get("code") || params.get("token");
    if (qrCode) {
      showPairingView();
      els.pairInput.value = qrCode;
      await submitPairingCode(qrCode);
      return;
    }

    try {
      await refreshState();
      connectEvents();
      checkExistingPushSubscription();
    } catch (_err) {
      showPairingView();
    }
  }

  boot();
})();
